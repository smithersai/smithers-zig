//! Scoped reactive views of a serialized local collection owner.
const std = @import("std");
const collection = @import("collection.zig");
const query = @import("query.zig");

const Allocator = std.mem.Allocator;
const Arena = std.heap.ArenaAllocator;
const Io = std.Io;
pub const ReadError = Io.Cancelable || error{ Closed, Timeout, ObservationLimit, ReferenceLimit };
pub const Options = struct {
    view: collection.View = .committed,
    result_bytes: usize = 64 * 1024 * 1024,
    loader: ?Loader = null,
};

/// Authoritative data for a finite prefix of the filtered source order.
/// The source uses this prefix to settle the requested window locally.
pub const Demand = struct {
    prefix: usize,
    window: query.Window,
    where: ?*const query.Expr,
    order: query.Order,
};

pub const Loader = struct {
    context: ?*anyopaque,
    /// Return the whole ordered prefix or the available rows when it is
    /// exhausted. The returned wire rows use the supplied allocator. This
    /// callback reads from the provider and leaves collection writes to the
    /// query owner. It may return a complete superset for local filtering.
    load: *const fn (?*anyopaque, Allocator, Io, Demand) anyerror![]const []const u8,
};

/// An existing Collection remains the serialized owner of mutations and
/// subscription controls. Async readers access retained immutable snapshots.
pub fn LiveQuery(comptime Row: type) type {
    return struct {
        const Self = @This();
        const Source = collection.Collection(Row);
        const Plan = query.Plan(Row);
        const Buffer = struct {
            refs: std.atomic.Value(usize) = .init(1),
            allocator: Allocator,
            storage: Arena,
            values: []const Row,
            encoded: []const []const u8,
            source_version: u64,

            fn retain(buffer: *Buffer) error{ReferenceLimit}!Snapshot {
                var refs = buffer.refs.load(.monotonic);
                while (true) {
                    const next = std.math.add(usize, refs, 1) catch return error.ReferenceLimit;
                    refs = buffer.refs.cmpxchgWeak(refs, next, .monotonic, .monotonic) orelse return .{ .buffer = buffer };
                }
            }

            fn release(buffer: *Buffer) void {
                if (buffer.refs.fetchSub(1, .acq_rel) != 1) return;
                const allocator = buffer.allocator;
                buffer.storage.deinit();
                allocator.destroy(buffer);
            }
        };

        /// One retained result. Release exactly once. Rows borrow this
        /// snapshot and remain valid across writes and after scope close.
        pub const Snapshot = struct {
            buffer: *Buffer,

            pub fn rows(self: Snapshot) []const Row {
                return self.buffer.values;
            }

            pub fn sourceVersion(self: Snapshot) u64 {
                return self.buffer.source_version;
            }

            pub fn deinit(self: *Snapshot) void {
                self.buffer.release();
                self.* = undefined;
            }
        };

        pub const OpenResult = union(enum) { ok: *Self, fail: collection.LoadFailed };
        pub const Result = union(enum) { ok: Snapshot, fail: collection.LoadFailed };
        pub const WindowResult = union(enum) { ok, fail: collection.LoadFailed };

        /// Coalesces unread publications, including the initial result. Each
        /// handle owns its cursor. The query scope outlives its handles.
        pub const Rows = struct {
            owner: *Self,
            seen: ?u64 = null,

            pub fn next(self: *Rows, timeout: Io.Clock.Duration) ReadError!Result {
                const owner = self.owner;
                const io = owner.io;
                const deadline: Io.Timeout = .{ .deadline = .fromNow(io, timeout) };
                try owner.gate.lock(io);
                defer owner.gate.unlock(io);
                if (owner.readers == 128) return error.ObservationLimit;
                owner.readers += 1;
                defer owner.readers -= 1;
                while (true) {
                    if (owner.closed) return error.Closed;
                    if (self.seen != owner.generation and (owner.latest != null or owner.failure != null)) {
                        const result: Result = if (owner.failure) |failure|
                            .{ .fail = failure }
                        else
                            try owner.currentLocked();
                        self.seen = owner.generation;
                        return result;
                    }
                    owner.changed.waitTimeout(io, &owner.gate, deadline) catch |err| switch (err) {
                        error.Timeout => return error.Timeout,
                        error.Canceled => return error.Canceled,
                    };
                }
            }
        };

        allocator: Allocator,
        io: Io,
        source: *Source,
        plan: Plan,
        options: Options,
        registration: ?u64 = null,
        loading_window: bool = false,
        window_dirty: bool = false,
        gate: Io.Mutex = .init,
        changed: Io.Condition = .init,
        latest: ?*Buffer = null,
        failure: ?collection.LoadFailed = null,
        generation: u64 = 0,
        readers: usize = 0,
        closed: bool = false,

        /// Keep the source, its codec, and plan expressions alive until the
        /// query closes. The allocator supports concurrent snapshot release.
        pub fn open(allocator: Allocator, io: Io, source: *Source, plan: Plan, options: Options) collection.HostError!OpenResult {
            try io.checkCancel();
            if (options.result_bytes == 0) return .{ .fail = .{ .cause = error.ResultLimit } };
            plan.validate() catch |err| return .{ .fail = .{ .cause = err } };
            if (options.loader != null) {
                if (plan.window == null or plan.order == null) return .{ .fail = .{ .cause = error.WindowNeedsOrder } };
                if (options.view != .committed) return .{ .fail = .{ .cause = error.InvalidLazyView } };
            }
            const self = try allocator.create(Self);
            errdefer allocator.destroy(self);
            self.* = .{
                .allocator = allocator,
                .io = io,
                .source = source,
                .plan = plan,
                .options = options,
                .window_dirty = options.loader != null,
            };
            const id = switch (options.view) {
                .committed => source.subscribeCommitted(.{ .context = self, .publish = settled }, options.loader == null),
                .optimistic => source.subscribe(.{ .context = self, .publish = visible }, true),
            };
            self.registration = id catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    allocator.destroy(self);
                    return .{ .fail = .{ .cause = err } };
                },
            };
            return .{ .ok = self };
        }

        /// Returns the last settled result. A failed local refill keeps that
        /// result available, and a subscriber can observe the load failure.
        pub fn current(self: *Self) ReadError!Result {
            try self.gate.lock(self.io);
            defer self.gate.unlock(self.io);
            if (self.closed) return error.Closed;
            return self.currentLocked();
        }

        fn currentLocked(self: *Self) ReadError!Result {
            if (self.latest) |latest| return .{ .ok = try latest.retain() };
            return .{ .fail = self.failure orelse .{ .cause = error.AwaitingSubset } };
        }

        pub fn subscribeRows(self: *Self) ReadError!Rows {
            try self.gate.lock(self.io);
            defer self.gate.unlock(self.io);
            if (self.closed) return error.Closed;
            return .{ .owner = self };
        }

        /// The serialized owner loads the first lazy window before readers
        /// can receive a result. A later source commit invalidates coverage.
        pub fn preload(self: *Self) Io.Cancelable!WindowResult {
            try self.io.checkCancel();
            if (self.registration == null) return .{ .fail = .{ .cause = error.Closed } };
            if (self.options.loader != null) return self.setWindow(null, null);
            if (self.failure) |failure| return .{ .fail = failure };
            return .ok;
        }

        /// Serialized with source writes. Installs the new window only after
        /// the full local projection and any required durable refill succeed.
        pub fn setWindow(self: *Self, offset: ?usize, limit: ?usize) Io.Cancelable!WindowResult {
            try self.io.checkCancel();
            if (self.registration == null) return .{ .fail = .{ .cause = error.Closed } };
            if (self.loading_window) return .{ .fail = .{ .cause = error.SetWindowReentrancy } };
            var candidate = self.plan;
            candidate.setWindow(offset, limit) catch |err| return .{ .fail = .{ .cause = err } };
            const result = if (self.options.loader) |loader| settled: {
                if (!self.window_dirty and std.meta.eql(candidate.window, self.plan.window)) return .ok;
                self.loading_window = true;
                defer self.loading_window = false;
                break :settled self.refill(candidate, loader) catch |err| switch (err) {
                    error.Canceled => return error.Canceled,
                    else => return self.windowFailure(err),
                };
            } else self.project(self.source, candidate, self.options.view, self.source.committedVersion()) catch |err|
                return self.windowFailure(err);
            self.plan = candidate;
            self.window_dirty = false;
            self.install(result);
            return .ok;
        }

        fn windowFailure(self: *Self, cause: anyerror) WindowResult {
            const failure: collection.LoadFailed = .{ .cause = cause };
            self.gate.lockUncancelable(self.io);
            defer self.gate.unlock(self.io);
            // Report an initial failure to waiting readers. A failed move
            // leaves the prior result as the current settled publication.
            if (self.latest == null) {
                self.failure = failure;
                self.generation +%= 1;
                self.changed.broadcast(self.io);
            }
            return .{ .fail = failure };
        }

        fn refill(self: *Self, plan: Plan, loader: Loader) !*Buffer {
            const window = plan.window orelse return error.QueryHasNoWindow;
            const order = plan.order orelse return error.WindowNeedsOrder;
            const prefix = if (window.limit == 0) 0 else std.math.add(usize, window.offset, window.limit) catch return error.ResultLimit;
            if (prefix > self.source.limits.rows) return error.ResultLimit;
            if (prefix != 0 and !self.source.acceptsBatch()) return error.Busy;
            const version = self.source.committedVersion();
            var scratch: Arena = .init(self.allocator);
            defer scratch.deinit();
            const temporary = scratch.allocator();
            const raw = if (prefix == 0) &.{} else try loader.load(loader.context, temporary, self.io, .{
                .prefix = prefix,
                .window = window,
                .where = plan.where,
                .order = order,
            });
            try self.io.checkCancel();
            if (self.source.committedVersion() != version) return error.SourceChanged;
            var loaded = switch (try Source.local(self.allocator, self.source.definition, self.source.codec, self.source.limits, raw)) {
                .ok => |source| source,
                .fail => |failed| return failed.cause,
            };
            defer loaded.deinit();
            // Build the complete result from the authoritative prefix before
            // staging writes. Cached rows outside the prefix remain available
            // to other queries and do not enter this result.
            const result = try self.project(&loaded, plan, .committed, version);
            errdefer result.release();
            const rows = try loaded.toArray(temporary);
            var mutations: std.ArrayList(collection.Mutation) = .empty;
            for (rows) |row| {
                const key = self.source.codec.get_key(self.source.codec.context, row);
                const encoded = loaded.rowBytes(key, .committed) orelse return error.InvalidRow;
                if (self.source.rowBytes(key, .committed)) |prior| {
                    if (std.mem.eql(u8, encoded, prior)) continue;
                    try mutations.append(temporary, .{ .update = .{ .key = key, .value = encoded } });
                } else try mutations.append(temporary, .{ .insert = encoded });
            }
            try self.io.checkCancel();
            if (mutations.items.len != 0) {
                switch (try self.source.commitSource(self.io, mutations.items)) {
                    .persisted => {},
                    .failed => |failure| return failure.cause,
                    .refused => |refused| return switch (refused.cause) {
                        .busy => error.Busy,
                        .limit => error.ResultLimit,
                        else => error.MutationRefused,
                    },
                }
            }
            result.source_version = self.source.committedVersion();
            return result;
        }

        /// Serialized with source writes and query window changes.
        pub fn getWindow(self: *const Self) ?query.Window {
            return self.plan.window;
        }

        /// An external settlement invalidates lazy coverage. The serialized
        /// owner can refill it with preload while readers keep the last result.
        pub fn needsRefill(self: *const Self) bool {
            return self.options.loader != null and self.window_dirty;
        }

        pub fn close(self: *Self) error{Busy}!void {
            if (self.loading_window) return error.Busy;
            if (self.registration) |id| {
                _ = try self.source.unsubscribe(id);
                self.registration = null;
            }
            self.gate.lockUncancelable(self.io);
            self.closed = true;
            const held = self.latest;
            self.latest = null;
            self.changed.broadcast(self.io);
            self.gate.unlock(self.io);
            if (held) |buffer| buffer.release();
        }

        /// Close and join readers before destroying the query owner.
        pub fn deinit(self: *Self) error{ Busy, SubscribersActive }!void {
            try self.close();
            self.gate.lockUncancelable(self.io);
            const ready = self.readers == 0;
            self.gate.unlock(self.io);
            if (!ready) return error.SubscribersActive;
            self.allocator.destroy(self);
        }

        fn settled(context: ?*anyopaque, version: u64) void {
            const owner: *Self = @ptrCast(@alignCast(context orelse return));
            owner.refresh(version);
        }

        fn visible(context: ?*anyopaque, _: []const Source.Change) void {
            const owner: *Self = @ptrCast(@alignCast(context orelse return));
            owner.refresh(owner.source.committedVersion());
        }

        fn refresh(self: *Self, version: u64) void {
            if (self.options.loader != null) {
                self.window_dirty = true;
                return;
            }
            const result = self.project(self.source, self.plan, self.options.view, version) catch |err| {
                self.gate.lockUncancelable(self.io);
                defer self.gate.unlock(self.io);
                self.failure = .{ .cause = err };
                self.generation +%= 1;
                self.changed.broadcast(self.io);
                return;
            };
            self.install(result);
        }

        fn project(self: *Self, source: *const Source, plan: Plan, view: collection.View, version: u64) !*Buffer {
            var scratch: Arena = .init(self.allocator);
            defer scratch.deinit();
            const temporary = scratch.allocator();
            const input = try source.rowsForView(temporary, view);
            const output = try plan.runRows(temporary, input);
            var storage: Arena = .init(self.allocator);
            errdefer storage.deinit();
            const memory = storage.allocator();
            const values = try memory.alloc(Row, output.len);
            const encoded = try memory.alloc([]const u8, output.len);
            const codec = source.codec;
            var remaining = self.options.result_bytes;
            for (output, values, encoded) |row, *value, *wire| {
                const key = codec.get_key(codec.context, row);
                const stored = source.rowBytes(key, view) orelse return error.InvalidRow;
                if (stored.len > remaining) return error.ResultLimit;
                remaining -= stored.len;
                wire.* = try memory.dupe(u8, stored);
                value.* = try codec.decode(codec.context, memory, wire.*);
                if (!key.equal(codec.get_key(codec.context, value.*))) return error.InvalidRow;
            }
            const result = try self.allocator.create(Buffer);
            result.* = .{ .allocator = self.allocator, .storage = storage, .values = values, .encoded = encoded, .source_version = version };
            return result;
        }

        fn install(self: *Self, result: *Buffer) void {
            self.gate.lockUncancelable(self.io);
            const old = self.latest;
            const unchanged = self.failure == null and old != null and equalRows(old.?.encoded, result.encoded);
            self.latest = result;
            self.failure = null;
            if (!unchanged) {
                self.generation +%= 1;
                self.changed.broadcast(self.io);
            }
            self.gate.unlock(self.io);
            if (old) |previous| previous.release();
        }

        fn equalRows(left: []const []const u8, right: []const []const u8) bool {
            if (left.len != right.len) return false;
            for (left, right) |before, after| if (!std.mem.eql(u8, before, after)) return false;
            return true;
        }
    };
}
