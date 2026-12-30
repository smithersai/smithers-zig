//! Typed row ownership, optimistic batches and injected persistence.
const std = @import("std");
const schema = @import("schema.zig");

const Allocator = std.mem.Allocator;
const Arena = std.heap.ArenaAllocator;
const Key = schema.Key;
pub const HostError = Allocator.Error || std.Io.Cancelable;
pub const Operation = enum { insert, update, delete };
pub const View = enum { optimistic, committed };
pub const Definition = struct { id: []const u8, schemaVersion: u32 = 0 };
pub const Limits = struct {
    rows: usize = 65_536,
    row_bytes: usize = 1024 * 1024,
    collection_bytes: usize = 64 * 1024 * 1024,
    batch: usize = 1024,
    listeners: usize = 64,
};
pub const StoredChange = struct { type: Operation, key: Key, value: []const u8 };
pub const Storage = struct {
    context: ?*anyopaque,
    /// Restores row JSON. The caller owns the result allocator.
    load: *const fn (?*anyopaque, Allocator, std.Io, Definition, Limits) anyerror![]const []const u8,
    /// Installs the whole batch or leaves storage unchanged. The arguments
    /// borrow until return. A delete includes the row being removed.
    apply: *const fn (?*anyopaque, std.Io, Definition, u64, []const StoredChange) anyerror!void,
};
pub const LoadFailed = struct { _tag: []const u8 = "LoadFailed", cause: anyerror, row: ?usize = null };
pub const TransactionFailed = struct { _tag: []const u8 = "TransactionFailed", cause: anyerror };
pub const MutationRefused = struct {
    _tag: []const u8 = "MutationRefused",
    operation: Operation,
    cause: Cause,

    pub const Cause = enum { busy, limit, duplicate_key, missing_key, invalid_row, invalid_key, key_changed, repeated_key, invalid_recipe };
};
pub const Transaction = struct {
    id: u64,
    collection: ?*const anyopaque = null,

    pub fn equal(tx: Transaction, other: Transaction) bool {
        return tx.id == other.id and tx.collection == other.collection;
    }
};
pub const Settlement = union(enum) { persisted, failed: TransactionFailed };
pub const SourceSettlement = union(enum) { persisted, failed: TransactionFailed, refused: MutationRefused };
pub const Mutation = union(Operation) {
    insert: []const u8,
    update: struct { key: Key, value: []const u8 },
    delete: Key,
};

pub fn Collection(comptime Row: type) type {
    return struct {
        const Self = @This();
        const Rows = std.array_hash_map.Custom(Key, *Owned, Key.Context, true);
        const Index = std.array_hash_map.Custom(Key, usize, Key.Context, true);
        const Owned = struct { arena: Arena, value: Row, key: Key, encoded: []const u8, bytes: usize };
        pub const Change = struct { type: Operation, key: Key, value: Row, previousValue: ?Row = null };
        const Edit = struct { type: Operation, key: Key, old: ?*Owned, fresh: ?*Owned };
        const Publication = enum { optimistic, committed };
        const Batch = struct {
            arena: Arena,
            tx: Transaction,
            publication: Publication,
            edits: []Edit,
            wires: []StoredChange,
            changes: []Change,
            index: Index = .empty,
            used: usize = 0,
            final_bytes: usize,
        };

        pub const OpenResult = union(enum) { ok: Self, fail: LoadFailed };
        pub const PrepareResult = union(enum) { ok: Transaction, fail: MutationRefused };
        pub const Listener = struct {
            context: ?*anyopaque,
            /// Called inline with a complete batch. Row data borrows the
            /// publication. Read APIs are permitted inside the callback.
            publish: *const fn (?*anyopaque, []const Change) void,
        };
        pub const CommitListener = struct {
            context: ?*anyopaque,
            /// Inline after a complete local settlement. In committed views,
            /// rows are already durable and the pending overlay is gone.
            publish: *const fn (?*anyopaque, u64) void,
        };
        const Subscription = union(enum) { visible: Listener, committed: CommitListener };
        const Registration = struct { id: u64, listener: Subscription };
        const SubscribeError = Allocator.Error || error{ Busy, SubscriptionLimit };

        allocator: Allocator,
        definition: Definition,
        codec: schema.Codec(Row),
        storage: ?Storage,
        limits: Limits,
        rows: Rows = .empty,
        committed_bytes: usize = 0,
        committed_version: u64 = 0,
        pending: ?Batch = null,
        listeners: std.ArrayList(Registration) = .empty,
        next_id: u64 = 1,
        next_listener: u64 = 1,
        busy: bool = false,

        pub fn local(allocator: Allocator, definition: Definition, codec: schema.Codec(Row), limits: Limits, initial: []const []const u8) Allocator.Error!OpenResult {
            return fromRows(allocator, definition, codec, null, limits, initial);
        }

        pub fn open(allocator: Allocator, io: std.Io, definition: Definition, codec: schema.Codec(Row), limits: Limits, storage: ?Storage) HostError!OpenResult {
            if (!validId(definition.id)) return .{ .fail = .{ .cause = error.InvalidCollection } };
            const service = storage orelse return fromRows(allocator, definition, codec, null, limits, &.{});
            try io.checkCancel();
            var scratch: Arena = .init(allocator);
            defer scratch.deinit();
            const initial = service.load(service.context, scratch.allocator(), io, definition, limits) catch |err| switch (err) {
                error.Canceled, error.OutOfMemory => |host| return host,
                else => return .{ .fail = .{ .cause = err } },
            };
            return fromRows(allocator, definition, codec, service, limits, initial);
        }

        fn fromRows(allocator: Allocator, definition: Definition, codec: schema.Codec(Row), storage: ?Storage, limits: Limits, initial: []const []const u8) Allocator.Error!OpenResult {
            if (!validId(definition.id)) return .{ .fail = .{ .cause = error.InvalidCollection } };
            if (initial.len > limits.rows) return .{ .fail = .{ .cause = error.CollectionLimit } };
            var self: Self = .{
                .allocator = allocator,
                .definition = .{ .id = try allocator.dupe(u8, definition.id), .schemaVersion = definition.schemaVersion },
                .codec = codec,
                .storage = storage,
                .limits = limits,
            };
            var transferred = false;
            defer if (!transferred) self.deinit();
            try self.rows.ensureUnusedCapacity(allocator, initial.len);
            for (initial, 0..) |encoded, index| {
                const owned = self.decode(encoded) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return .{ .fail = .{ .cause = err, .row = index } },
                };
                const entry = self.rows.getOrPutAssumeCapacity(owned.key);
                if (entry.found_existing) {
                    self.destroy(owned);
                    return .{ .fail = .{ .cause = error.DuplicateKey, .row = index } };
                }
                entry.value_ptr.* = owned;
                if (owned.bytes > self.limits.collection_bytes - self.committed_bytes)
                    return .{ .fail = .{ .cause = error.CollectionLimit, .row = index } };
                self.committed_bytes += owned.bytes;
            }
            transferred = true;
            return .{ .ok = self };
        }

        pub fn deinit(self: *Self) void {
            if (self.pending) |*pending| self.release(pending);
            for (self.rows.values()) |owned| self.destroy(owned);
            self.rows.deinit(self.allocator);
            self.listeners.deinit(self.allocator);
            self.allocator.free(self.definition.id);
            self.* = undefined;
        }

        /// Returned row data borrows the collection until its next mutation.
        pub fn get(self: *const Self, key: Key) ?Row {
            return if (self.rowForView(key, .optimistic)) |owned| owned.value else null;
        }

        /// Wire bytes belong to the selected row and borrow the source.
        pub fn rowBytes(self: *const Self, key: Key, view: View) ?[]const u8 {
            return if (self.rowForView(key, view)) |owned| owned.encoded else null;
        }

        fn rowForView(self: *const Self, key: Key, view: View) ?*Owned {
            if (view == .optimistic) {
                if (self.pending) |pending| {
                    if (pending.publication == .optimistic) {
                        if (pending.index.get(key)) |index| return pending.edits[index].fresh;
                    }
                }
            }
            return self.rows.get(key);
        }

        pub fn isSynced(self: *const Self, key: Key) bool {
            return self.pendingWrites(key) == null and self.rows.contains(key);
        }

        pub fn pendingWrites(self: *const Self, key: Key) ?Transaction {
            const pending = self.pending orelse return null;
            return if (pending.publication == .optimistic and pending.index.contains(key)) pending.tx else null;
        }

        /// The returned slice is caller-owned. The rows borrow the collection
        /// until its next mutation.
        pub fn toArray(self: *const Self, allocator: Allocator) Allocator.Error![]Row {
            return self.rowsForView(allocator, .optimistic);
        }

        /// Borrow rows in collection order without allocating a list.
        /// Do not modify the collection while using this iterator or its rows.
        pub fn iterate(self: *const Self, view: View) Iterator {
            return .{ .source = self, .view = view };
        }

        pub const Iterator = struct {
            source: *const Self,
            view: View,
            index: usize = 0,
            edit_index: usize = 0,

            pub fn next(it: *Iterator) ?Row {
                const keys = it.source.rows.keys();
                while (it.index < keys.len) {
                    const key = keys[it.index];
                    it.index += 1;
                    if (it.source.rowForView(key, it.view)) |row| return row.value;
                }
                // Updates keep their place. Only new rows follow the
                // committed keys, in the order of the pending edits.
                if (it.view == .committed) return null;
                const pending = it.source.pending orelse return null;
                if (pending.publication != .optimistic) return null;
                while (it.edit_index < pending.edits.len) {
                    const edit = pending.edits[it.edit_index];
                    it.edit_index += 1;
                    if (edit.type == .insert) return edit.fresh.?.value;
                }
                return null;
            }
        };

        /// The slice is owned, with rows borrowing the serialized source.
        pub fn rowsForView(self: *const Self, allocator: Allocator, view: View) Allocator.Error![]Row {
            var rows: std.ArrayList(Row) = .empty;
            defer rows.deinit(allocator);
            try rows.ensureTotalCapacity(allocator, self.rows.count());
            var it = self.iterate(view);
            while (it.next()) |row| try rows.append(allocator, row);
            return rows.toOwnedSlice(allocator);
        }

        /// A version local to this open collection. Restored rows start at
        /// version zero and each later successful write advances it.
        pub fn committedVersion(self: *const Self) u64 {
            return self.committed_version;
        }

        /// Registers before sending an optional initial insert batch.
        pub fn subscribe(self: *Self, listener: Listener, initial: bool) SubscribeError!u64 {
            try self.checkSubscription();
            var scratch: Arena = .init(self.allocator);
            defer scratch.deinit();
            const changes = if (initial) blk: {
                const rows = try self.toArray(scratch.allocator());
                const events = try scratch.allocator().alloc(Change, rows.len);
                for (rows, events) |row, *event| event.* = .{ .type = .insert, .key = self.codec.get_key(self.codec.context, row), .value = row };
                break :blk events;
            } else &.{};
            const id = try self.register(.{ .visible = listener });
            if (initial) {
                self.busy = true;
                defer self.busy = false;
                listener.publish(listener.context, changes);
            }
            return id;
        }

        /// Registers before optional replay of the installed version. Source
        /// controls and mutations share one serialized collection owner.
        pub fn subscribeCommitted(self: *Self, listener: CommitListener, initial: bool) SubscribeError!u64 {
            try self.checkSubscription();
            const id = try self.register(.{ .committed = listener });
            if (initial) {
                self.busy = true;
                defer self.busy = false;
                listener.publish(listener.context, self.committed_version);
            }
            return id;
        }

        fn checkSubscription(self: *const Self) SubscribeError!void {
            if (self.busy) return error.Busy;
            if (self.listeners.items.len == self.limits.listeners or self.next_listener == std.math.maxInt(u64)) return error.SubscriptionLimit;
        }

        fn register(self: *Self, listener: Subscription) Allocator.Error!u64 {
            const id = self.next_listener;
            try self.listeners.append(self.allocator, .{ .id = id, .listener = listener });
            self.next_listener += 1;
            return id;
        }

        pub fn unsubscribe(self: *Self, id: u64) error{Busy}!bool {
            if (self.busy) return error.Busy;
            for (self.listeners.items, 0..) |registration, index| {
                if (registration.id != id) continue;
                _ = self.listeners.orderedRemove(index);
                return true;
            }
            return false;
        }

        pub const Recipe = struct {
            context: ?*const anyopaque,
            apply: *const fn (?*const anyopaque, Allocator, Row) schema.CodecError!Row,
        };

        pub fn insert(self: *Self, rows: []const []const u8) Allocator.Error!PrepareResult {
            return self.prepareMany(.insert, rows);
        }

        pub fn delete(self: *Self, keys: []const Key) Allocator.Error!PrepareResult {
            return self.prepareMany(.delete, keys);
        }

        fn prepareMany(self: *Self, comptime operation: Operation, values: anytype) Allocator.Error!PrepareResult {
            if (self.busy or self.pending != null) return refuse(operation, .busy);
            if (values.len == 0 or values.len > self.limits.batch) return refuse(operation, .limit);
            const changes = try self.allocator.alloc(Mutation, values.len);
            defer self.allocator.free(changes);
            for (values, changes) |value, *change| change.* = @unionInit(Mutation, @tagName(operation), value);
            return self.prepare(changes);
        }

        pub fn update(self: *Self, key: Key, recipe: Recipe) Allocator.Error!PrepareResult {
            if (self.busy or self.pending != null) return refuse(.update, .busy);
            if (!key.valid()) return refuse(.update, .invalid_key);
            const current = self.rows.get(key) orelse return refuse(.update, .missing_key);
            var scratch: Arena = .init(self.allocator);
            defer scratch.deinit();
            const allocator = scratch.allocator();
            const encoded = blk: {
                self.busy = true;
                defer self.busy = false;
                const replacement = recipe.apply(recipe.context, allocator, current.value) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidRow => return refuse(.update, .invalid_recipe),
                };
                break :blk self.codec.encode(self.codec.context, allocator, replacement) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidRow => return refuse(.update, .invalid_row),
                };
            };
            return self.prepare(&.{.{ .update = .{ .key = key, .value = encoded } }});
        }

        /// A source receipt cannot displace a pending local mutation.
        pub fn acceptsBatch(self: *const Self) bool {
            return !self.busy and self.pending == null;
        }

        /// Publishes an optimistic batch after every row has been validated.
        /// Settle the active batch before preparing another one.
        pub fn prepare(self: *Self, mutations: []const Mutation) Allocator.Error!PrepareResult {
            return self.prepareBatch(mutations, .optimistic);
        }

        /// Installs a complete provider receipt. Source rows publish only
        /// after persistence and never participate in the local overlay.
        pub fn commitSource(self: *Self, io: std.Io, mutations: []const Mutation) (HostError || error{ UnknownTransaction, Busy })!SourceSettlement {
            const tx = switch (try self.prepareBatch(mutations, .committed)) {
                .ok => |saved| saved,
                .fail => |refused| return .{ .refused = refused },
            };
            return switch (try self.persist(io, tx)) {
                .persisted => .persisted,
                .failed => |failure| .{ .failed = failure },
            };
        }

        fn prepareBatch(self: *Self, mutations: []const Mutation, publication: Publication) Allocator.Error!PrepareResult {
            const operation: Operation = if (mutations.len == 0) .insert else mutations[0];
            if (self.busy or self.pending != null) return refuse(operation, .busy);
            if (mutations.len == 0 or mutations.len > self.limits.batch or self.next_id == std.math.maxInt(u64)) return refuse(operation, .limit);
            self.busy = true;
            defer self.busy = false;
            var arena: Arena = .init(self.allocator);
            errdefer arena.deinit();
            const allocator = arena.allocator();
            const edits = try allocator.alloc(Edit, mutations.len);
            const wires = try allocator.alloc(StoredChange, mutations.len);
            const changes = try allocator.alloc(Change, mutations.len);
            var batch: Batch = .{
                .arena = arena,
                .tx = .{ .id = self.next_id, .collection = self.definition.id.ptr },
                .publication = publication,
                .edits = edits,
                .wires = wires,
                .changes = changes,
                .final_bytes = self.committed_bytes,
            };
            // The arena has moved into batch, so subsequent allocations use it.
            arena = .init(self.allocator);
            var transferred = false;
            defer if (!transferred) self.release(&batch);
            try batch.index.ensureUnusedCapacity(batch.arena.allocator(), mutations.len);
            var added: usize = 0;
            var removed: usize = 0;
            var incoming_bytes: usize = 0;
            for (mutations) |mutation| {
                const op: Operation = mutation;
                const encoded: ?[]const u8 = switch (mutation) {
                    .insert => |data| data,
                    .update => |change| change.value,
                    .delete => null,
                };
                const fresh = if (encoded) |data| self.decode(data) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidKey => return refuse(op, .invalid_key),
                    else => return refuse(op, .invalid_row),
                } else null;
                var keep = false;
                defer if (!keep) {
                    if (fresh) |row| self.destroy(row);
                };
                const supplied = switch (mutation) {
                    .insert => fresh.?.key,
                    .update => |change| change.key,
                    .delete => |key| key,
                };
                if (!supplied.valid()) return refuse(op, .invalid_key);
                if (fresh) |row| {
                    if (!supplied.equal(row.key)) return refuse(op, .key_changed);
                    if (row.bytes > self.limits.collection_bytes - incoming_bytes) return refuse(op, .limit);
                    incoming_bytes += row.bytes;
                }
                const old = self.rows.get(supplied);
                if (op == .insert and old != null) return refuse(op, .duplicate_key);
                if (op != .insert and old == null) return refuse(op, .missing_key);
                const value = fresh orelse old.?;
                const key = value.key;
                const positioned = batch.index.getOrPutAssumeCapacity(key);
                if (positioned.found_existing) return refuse(op, .repeated_key);
                const index = batch.used;
                positioned.value_ptr.* = index;
                batch.edits[index] = .{ .type = op, .key = key, .old = old, .fresh = fresh };
                batch.wires[index] = .{ .type = op, .key = key, .value = value.encoded };
                batch.changes[index] = .{ .type = op, .key = key, .value = value.value, .previousValue = if (op == .update) old.?.value else null };
                batch.used += 1;
                keep = true;
                if (old) |row| batch.final_bytes -= row.bytes;
                switch (op) {
                    .insert => added += 1,
                    .delete => removed += 1,
                    .update => {},
                }
            }
            if (added > self.limits.rows - (self.rows.count() - removed)) return refuse(operation, .limit);
            if (incoming_bytes > self.limits.collection_bytes - batch.final_bytes) return refuse(operation, .limit);
            batch.final_bytes += incoming_bytes;
            try self.rows.ensureUnusedCapacity(self.allocator, added);
            self.pending = batch;
            self.next_id += 1;
            transferred = true;
            if (publication == .optimistic) self.publish(batch.changes);
            return .{ .ok = batch.tx };
        }

        /// Returns the actual storage receipt. Failed or canceled writes
        /// withdraw the optimistic batch before returning to the caller.
        pub fn persist(self: *Self, io: std.Io, tx: Transaction) (std.Io.Cancelable || error{ UnknownTransaction, Busy })!Settlement {
            if (self.busy) return error.Busy;
            const batch = self.pending orelse return error.UnknownTransaction;
            if (!tx.equal(batch.tx)) return error.UnknownTransaction;
            self.busy = true;
            defer self.busy = false;
            io.checkCancel() catch |err| {
                self.reject();
                return err;
            };
            if (self.storage) |store| {
                store.apply(store.context, io, self.definition, tx.id, batch.wires) catch |err| {
                    self.reject();
                    if (err == error.Canceled) return error.Canceled;
                    return .{ .failed = .{ .cause = err } };
                };
            }
            self.accept();
            for (self.listeners.items) |registration| {
                if (registration.listener == .committed) {
                    const listener = registration.listener.committed;
                    listener.publish(listener.context, tx.id);
                }
            }
            return .persisted;
        }

        pub fn rollback(self: *Self, tx: Transaction, cause: anyerror) error{ UnknownTransaction, Busy }!TransactionFailed {
            if (self.busy) return error.Busy;
            const batch = self.pending orelse return error.UnknownTransaction;
            if (!tx.equal(batch.tx)) return error.UnknownTransaction;
            self.busy = true;
            defer self.busy = false;
            self.reject();
            return .{ .cause = cause };
        }

        fn accept(self: *Self) void {
            var batch = self.pending.?;
            self.pending = null;
            for (batch.edits) |*edit| {
                if (edit.fresh) |fresh| {
                    const entry = self.rows.getOrPutAssumeCapacity(fresh.key);
                    entry.key_ptr.* = fresh.key;
                    entry.value_ptr.* = fresh;
                    edit.fresh = null;
                } else {
                    _ = self.rows.orderedRemove(edit.key);
                }
            }
            self.committed_bytes = batch.final_bytes;
            self.committed_version = batch.tx.id;
            if (batch.publication == .committed) self.publish(batch.changes);
            for (batch.edits) |edit| if (edit.old) |old| self.destroy(old);
            self.release(&batch);
        }

        fn reject(self: *Self) void {
            var batch = self.pending.?;
            self.pending = null;
            if (batch.publication == .committed) {
                self.release(&batch);
                return;
            }
            for (batch.edits, batch.changes) |edit, *change| {
                change.* = switch (edit.type) {
                    .insert => .{ .type = .delete, .key = edit.key, .value = edit.fresh.?.value },
                    .update => .{ .type = .update, .key = edit.old.?.key, .value = edit.old.?.value, .previousValue = edit.fresh.?.value },
                    .delete => .{ .type = .insert, .key = edit.key, .value = edit.old.?.value },
                };
            }
            self.publish(batch.changes);
            self.release(&batch);
        }

        fn publish(self: *Self, changes: []const Change) void {
            const previous = self.busy;
            self.busy = true;
            defer self.busy = previous;
            for (self.listeners.items) |registration| {
                if (registration.listener == .visible) {
                    const listener = registration.listener.visible;
                    listener.publish(listener.context, changes);
                }
            }
        }

        fn decode(self: *const Self, encoded: []const u8) (schema.CodecError || error{InvalidKey})!*Owned {
            if (encoded.len > self.limits.row_bytes) return error.InvalidRow;
            const owned = try self.allocator.create(Owned);
            errdefer self.allocator.destroy(owned);
            var arena: Arena = .init(self.allocator);
            errdefer arena.deinit();
            const allocator = arena.allocator();
            const input = try allocator.dupe(u8, encoded);
            const value = try self.codec.decode(self.codec.context, allocator, input);
            const key = self.codec.get_key(self.codec.context, value);
            if (!key.valid()) return error.InvalidKey;
            const canonical = try self.codec.encode(self.codec.context, allocator, value);
            if (canonical.len > self.limits.row_bytes) return error.InvalidRow;
            owned.* = .{ .arena = arena, .value = value, .key = key, .encoded = canonical, .bytes = input.len +| canonical.len };
            return owned;
        }

        fn destroy(self: *const Self, owned: *Owned) void {
            owned.arena.deinit();
            self.allocator.destroy(owned);
        }

        fn release(self: *const Self, batch: *Batch) void {
            for (batch.edits[0..batch.used]) |edit| if (edit.fresh) |fresh| self.destroy(fresh);
            batch.arena.deinit();
        }

        fn refuse(operation: Operation, cause: MutationRefused.Cause) PrepareResult {
            return .{ .fail = .{ .operation = operation, .cause = cause } };
        }
    };
}

fn validId(id: []const u8) bool {
    return id.len != 0 and std.unicode.utf8ValidateSlice(id);
}
