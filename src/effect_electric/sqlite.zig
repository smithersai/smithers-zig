//! SQLite-backed eager Electric collections with transactional resume receipts.
const std = @import("std");
const db = @import("../database.zig");
const bounded = @import("../bounded_json.zig");
const json = @import("../rpc/json.zig");
const wire = @import("../effect_tanstack_db/sqlite_wire.zig");
const driver = @import("client.zig");
const batch = @import("batch.zig");
const http = @import("http.zig");
const tags = @import("membership.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Json = batch.Json;
pub const Key = @import("../effect_tanstack_db/schema.zig").Key;
pub const TagLimits = tags.Limits;
pub const SchemaError = Allocator.Error || Io.Cancelable || error{InvalidRow};
pub const Error = db.DatabaseError || tags.Error || error{
    InvalidConfiguration,
    SchemaVersionMismatch,
    RevisionExhausted,
    InvalidRow,
    InvalidKey,
    InvalidBatch,
    MissingRow,
    ReceiptTooLarge,
    UnsupportedShape,
};

pub const Validation = enum { columns, row };
/// Schema callbacks may be reevaluated after a busy transaction.
pub const Schema = struct {
    context: ?*const anyopaque = null,
    /// Check the supplied columns or the complete installed row, without mutation.
    readonly: *const fn (?*const anyopaque, Allocator, Io, Json, Validation) SchemaError!void,
    /// Get the collection key from the message's columns and the installed row.
    key: *const fn (?*const anyopaque, Allocator, Io, Json) SchemaError!Key,
};

pub const Limits = struct {
    messages: usize = batch.max_messages,
    batch_bytes: usize = batch.default_body_bytes,
    key_bytes: usize = 4096,
    batch_key_bytes: usize = 1024 * 1024,
    row_bytes: usize = 1024 * 1024,
    collection_rows: usize = 100_000,
    collection_bytes: usize = 256 * 1024 * 1024,
    /// Explicitly admit the eager log’s tagged membership protocol.
    tagged: ?TagLimits = null,
};

pub const Row = struct {
    /// Canonical TanStack scalar key, with the s: or n: prefix.
    key: []const u8,
    wire_key: []const u8,
    json: []const u8,
};

pub const Rows = struct {
    arena: *std.heap.ArenaAllocator,
    snapshot: driver.Snapshot,
    items: []const Row,

    pub fn deinit(rows: *Rows) void {
        http.release(rows.arena);
        rows.* = undefined;
    }
};

/// Borrows the writer, shape identity and schema. The host includes its data
/// and authorization scope in the identity. Use one DurableWriter per connection.
pub const Store = struct {
    writer: *db.DurableWriter,
    id: []const u8,
    schema_version: u32,
    schema: Schema,
    limits: Limits,

    pub fn init(writer: *db.DurableWriter, id: []const u8, schema_version: u32, schema: Schema, limits: Limits) Error!Store {
        if (writer.client.dialect != .sqlite or writer.client.read_only) return error.UnsupportedBackend;
        if (limits.tagged) |tagged| if (!tagged.valid()) return error.InvalidConfiguration;
        if (id.len == 0 or id.len > wire.max_id_bytes or !http.validText(id) or schema_version == 0 or
            limits.messages == 0 or limits.messages > batch.max_messages or
            limits.batch_bytes == 0 or limits.batch_bytes > 64 * 1024 * 1024 or
            limits.key_bytes < 2 or limits.key_bytes > 64 * 1024 or
            limits.batch_key_bytes < limits.key_bytes or limits.batch_key_bytes > limits.batch_bytes or
            limits.row_bytes == 0 or limits.row_bytes > limits.batch_bytes or
            limits.collection_rows == 0 or limits.collection_rows > 1_000_000 or
            limits.collection_bytes < limits.row_bytes or limits.collection_bytes > 1024 * 1024 * 1024)
            return error.InvalidConfiguration;
        return .{ .writer = writer, .id = id, .schema_version = schema_version, .schema = schema, .limits = limits };
    }

    /// Install the catalog, or atomically discard the older schema's rows and
    /// resume state. The revision survives reinitialization and schema upgrades.
    pub fn initialize(self: *const Store, io: Io) Error!void {
        var work = Work{ .store = self, .operation = .initialize };
        try work.run(io);
    }

    pub fn store(self: *const Store) driver.Store {
        return .{ .context = @constCast(self), .load = driverLoad, .commit = driverCommit };
    }

    /// Position strings live in the supplied allocator scope.
    pub fn snapshot(self: *const Store, allocator: Allocator, io: Io) Error!driver.Snapshot {
        var arena: std.heap.ArenaAllocator = .init(self.writer.allocator);
        defer arena.deinit();
        var work = Work{ .store = self, .operation = .{ .read = .{ .arena = &arena } } };
        try work.run(io);
        const current = work.operation.read.state;
        return .{ .revision = @intCast(current.revision), .position = try copyPosition(allocator, current.position) };
    }

    /// Enumerate a coherent, owned rows/cursor snapshot in encoded-key order.
    pub fn loadRows(self: *const Store, allocator: Allocator, io: Io) Error!Rows {
        const arena = try http.own(allocator);
        errdefer http.release(arena);
        var work = Work{ .store = self, .operation = .{ .read = .{ .arena = arena, .include_rows = true } } };
        try work.run(io);
        const result = work.operation.read;
        return .{
            .arena = arena,
            .snapshot = .{ .revision = @intCast(result.state.revision), .position = result.state.position },
            .items = result.rows.items,
        };
    }

    /// A stale revision or a displaced schema returns false before validating
    /// or applying the receipt. Success is observable only after COMMIT.
    pub fn commit(self: *const Store, io: Io, expected: u64, update: driver.Update) Error!bool {
        var work = Work{ .store = self, .operation = .{ .commit = .{ .expected = expected, .update = update } } };
        try work.run(io);
        return work.operation.commit.applied;
    }

    fn driverLoad(context: ?*anyopaque, allocator: Allocator, io: Io) driver.Error!driver.Snapshot {
        const self: *const Store = @ptrCast(@alignCast(context orelse return error.SyncFailed));
        return self.snapshot(allocator, io) catch |err| return driverError(err);
    }

    fn driverCommit(context: ?*anyopaque, io: Io, revision: u64, update: driver.Update) driver.Error!bool {
        const self: *const Store = @ptrCast(@alignCast(context orelse return error.SyncFailed));
        return self.commit(io, revision, update) catch |err| return driverError(err);
    }
};

fn driverError(err: Error) driver.Error {
    return switch (err) {
        error.Canceled, error.OutOfMemory => |host| host,
        else => error.SyncFailed,
    };
}

const Read = struct {
    arena: *std.heap.ArenaAllocator,
    include_rows: bool = false,
    state: State = undefined,
    rows: std.ArrayList(Row) = .empty,
};

const Commit = struct { expected: u64, update: driver.Update, applied: bool = false };

const Work = struct {
    store: *const Store,
    operation: union(enum) { initialize, read: Read, commit: Commit },
    failure: ?Error = null,

    fn run(work: *Work, io: Io) Error!void {
        try io.checkCancel();
        const writer = work.store.writer;
        if (writer.io.userdata != io.userdata or writer.io.vtable != io.vtable)
            return error.InvalidConfiguration;
        writer.write(.{ .context = work, .run = execute }) catch |err| {
            return if (err == error.RollbackFailed) err else work.failure orelse err;
        };
    }

    fn execute(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const work: *Work = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        work.failure = null;
        var scratch: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer scratch.deinit();
        const session: Session = .{ .shape = work.store, .tx = tx, .allocator = scratch.allocator() };
        work.perform(session) catch |err| switch (err) {
            error.InvalidConfiguration,
            error.SchemaVersionMismatch,
            error.RevisionExhausted,
            error.InvalidRow,
            error.InvalidKey,
            error.InvalidBatch,
            error.MissingRow,
            error.ReceiptTooLarge,
            error.UnsupportedShape,
            error.InvalidMembership,
            error.MembershipLimit,
            => {
                work.failure = err;
                return error.InvalidStatement;
            },
            else => |failure| return failure,
        };
    }

    fn perform(work: *Work, session: Session) Error!void {
        switch (work.operation) {
            .initialize => try session.initialize(),
            .read => |*read| {
                _ = read.arena.reset(.free_all);
                read.rows = .empty;
                read.state = (try session.current(read.arena.allocator())) orelse return error.Schema;
                if (read.state.version != session.shape.schema_version) return error.SchemaVersionMismatch;
                if (read.state.tagged and session.shape.limits.tagged == null) return error.UnsupportedShape;
                if (read.include_rows) try session.readRows(read);
            },
            .commit => |*attempt| {
                attempt.applied = false;
                var current = (try session.current(session.allocator)) orelse return error.Schema;
                if (current.version != session.shape.schema_version or @as(u64, @intCast(current.revision)) != attempt.expected) return;
                try ensureRevision(current);
                switch (attempt.update) {
                    .reset => try session.reset(&current),
                    .apply => |receipt| try session.apply(&current, receipt),
                }
                try session.publish(current, current.version);
                attempt.applied = true;
            },
        }
    }
};

const state_table =
    \\CREATE TABLE IF NOT EXISTS smithers_electric_shape (
    \\  id TEXT PRIMARY KEY NOT NULL,
    \\  schema_version INTEGER NOT NULL CHECK(schema_version > 0),
    \\  revision INTEGER NOT NULL CHECK(revision >= 0),
    \\  row_count INTEGER NOT NULL CHECK(row_count >= 0),
    \\  row_bytes INTEGER NOT NULL CHECK(row_bytes >= 0),
    \\  handle TEXT,
    \\  offset TEXT,
    \\  cursor TEXT,
    \\  CHECK((handle IS NULL AND offset IS NULL AND cursor IS NULL) OR
    \\        (handle IS NOT NULL AND offset IS NOT NULL))
    \\) WITHOUT ROWID
;
const row_table =
    \\CREATE TABLE IF NOT EXISTS smithers_electric_row (
    \\  shape_id TEXT NOT NULL,
    \\  row_key TEXT NOT NULL,
    \\  wire_key TEXT NOT NULL,
    \\  row_json TEXT NOT NULL,
    \\  PRIMARY KEY(shape_id,row_key),
    \\  UNIQUE(shape_id,wire_key)
    \\) WITHOUT ROWID
;

const tag_table =
    "CREATE TABLE IF NOT EXISTS smithers_electric_membership (shape_id TEXT PRIMARY KEY NOT NULL,state BLOB NOT NULL) WITHOUT ROWID";

const State = struct {
    tagged: bool,
    version: u32,
    revision: i64,
    rows: usize,
    bytes: usize,
    position: ?driver.Position,

    const ReadRow = struct {
        allocator: Allocator,
        found: ?State = null,

        fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const result: *ReadRow = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            if (result.found != null or fields.len != 8 or fields[0].value != .integer or fields[1].value != .integer or
                fields[2].value != .integer or fields[3].value != .integer or fields[1].value.integer < 0 or
                fields[7].value != .integer or (fields[7].value.integer != 0 and fields[7].value.integer != 1))
                return error.Schema;
            var state: State = .{
                .tagged = fields[7].value.integer == 1,
                .version = std.math.cast(u32, fields[0].value.integer) orelse return error.Schema,
                .revision = fields[1].value.integer,
                .rows = std.math.cast(usize, fields[2].value.integer) orelse return error.Schema,
                .bytes = std.math.cast(usize, fields[3].value.integer) orelse return error.Schema,
                .position = null,
            };
            if (state.version == 0) return error.Schema;
            if (fields[4].value != .null) {
                if (fields[4].value != .text or fields[5].value != .text) return error.Schema;
                state.position = .{
                    .handle = fields[4].value.text,
                    .offset = fields[5].value.text,
                    .cursor = switch (fields[6].value) {
                        .null => null,
                        .text => |text| text,
                        else => return error.Schema,
                    },
                };
                if (!validPosition(state.position.?)) return error.Schema;
                state.position = try copyPosition(result.allocator, state.position);
            } else if (fields[5].value != .null or fields[6].value != .null or state.rows != 0 or state.bytes != 0 or state.tagged) {
                return error.Schema;
            }
            result.found = state;
        }
    };
};

const Session = struct {
    shape: *const Store,
    tx: *db.Transaction,
    allocator: Allocator,

    fn initialize(session: Session) Error!void {
        _ = try session.tx.execute(state_table, &.{}, null);
        _ = try session.tx.execute(row_table, &.{}, null);
        _ = try session.tx.execute(tag_table, &.{}, null);
        var state = (try session.current(session.allocator)) orelse {
            _ = try session.tx.execute(
                "INSERT INTO smithers_electric_shape(id,schema_version,revision,row_count,row_bytes) VALUES(?,?,0,0,0)",
                &.{ session.id(), .{ .integer = session.shape.schema_version } },
                null,
            );
            return;
        };
        if (state.version > session.shape.schema_version) return error.SchemaVersionMismatch;
        if (state.version == session.shape.schema_version) return;
        try ensureRevision(state);
        try session.reset(&state);
        try session.publish(state, session.shape.schema_version);
    }

    fn current(session: Session, allocator: Allocator) Error!?State {
        var result: State.ReadRow = .{ .allocator = allocator };
        _ = try session.tx.execute(
            "SELECT schema_version,revision,row_count,row_bytes,handle,offset,cursor, " ++
                "EXISTS(SELECT 1 FROM smithers_electric_membership WHERE shape_id=s.id) FROM smithers_electric_shape s WHERE id=?",
            &.{session.id()},
            .{ .context = &result, .row = State.ReadRow.accept },
        );
        return result.found;
    }

    fn reset(session: Session, state: *State) Error!void {
        const rows = try session.tx.execute("DELETE FROM smithers_electric_row WHERE shape_id=?", &.{session.id()}, null);
        if (rows != state.rows) return error.Schema;
        if (state.tagged) {
            const removed = try session.tx.execute("DELETE FROM smithers_electric_membership WHERE shape_id=?", &.{session.id()}, null);
            if (removed != 1) return error.Schema;
        }
        state.tagged = false;
        state.rows = 0;
        state.bytes = 0;
        state.position = null;
    }

    fn publish(session: Session, state: State, version: u32) Error!void {
        const position = state.position;
        const rows = try session.tx.execute(
            "UPDATE smithers_electric_shape SET schema_version=?,revision=?,row_count=?,row_bytes=?,handle=?,offset=?,cursor=? " ++
                "WHERE id=? AND schema_version=? AND revision=?",
            &.{
                .{ .integer = version },
                .{ .integer = state.revision + 1 },
                .{ .integer = @intCast(state.rows) },
                .{ .integer = @intCast(state.bytes) },
                optionalText(if (position) |pos| pos.handle else null),
                optionalText(if (position) |pos| pos.offset else null),
                optionalText(if (position) |pos| pos.cursor else null),
                session.id(),
                .{ .integer = state.version },
                .{ .integer = state.revision },
            },
            null,
        );
        if (rows != 1) return error.Schema;
    }

    fn apply(session: Session, state: *State, receipt: @FieldType(driver.Update, "apply")) Error!void {
        const limits = session.shape.limits;
        if (receipt.messages.len > limits.messages or state.rows > limits.collection_rows or state.bytes > limits.collection_bytes)
            return error.ReceiptTooLarge;
        if (!validPosition(receipt.position) or receipt.info.must_refetch or receipt.first != (state.position == null))
            return error.InvalidBatch;

        var membership = try session.loadMembership(state.*);
        var observed: batch.Info = .{};
        var bytes = limits.batch_bytes;
        var key_bytes = limits.batch_key_bytes;
        for (receipt.messages) |message| {
            try session.tx.writer.io.checkCancel();
            var row_arena: std.heap.ArenaAllocator = .init(session.tx.writer.allocator);
            defer row_arena.deinit();
            const memory = row_arena.allocator();
            var admitted = try bounded.admit(memory, message, bound(bytes), .{});
            defer admitted.deinit();
            if (admitted != .ok) return switch (admitted.refused.code) {
                .bytes, .nodes, .depth, .members, .array_length => error.ReceiptTooLarge,
                else => error.InvalidBatch,
            };
            bytes -= admitted.ok.bytes;
            const value = admitted.ok.value;
            const before = observed.changes;
            batch.inspect(&observed, value) catch return error.InvalidBatch;
            const headers = batch.field(value, "headers").?;
            if (observed.must_refetch or observed.subset_end) return error.UnsupportedShape;
            if (batch.field(headers, "event") != null) {
                if (observed.changes != before or batch.field(headers, "control") != null) return error.InvalidBatch;
                const model = if (membership) |*state_| state_ else return error.UnsupportedShape;
                const removed = try model.move(memory, headers);
                for (removed) |key| {
                    var size: RowSize = .{};
                    _ = try session.tx.execute(
                        "SELECT length(CAST(wire_key AS BLOB))+length(CAST(row_json AS BLOB)) FROM smithers_electric_row WHERE shape_id=? AND row_key=?",
                        &.{ session.id(), .{ .text = key } },
                        .{ .context = &size, .row = RowSize.accept },
                    );
                    const row_bytes = std.math.add(usize, size.bytes orelse return error.Schema, key.len) catch return error.Schema;
                    try session.deleteRow(state, key, row_bytes);
                }
                continue;
            }
            if (observed.changes == before) continue;
            if (membership == null) {
                for ([_][]const u8{ "tags", "removed_tags", "active_conditions" }) |name| {
                    if (batch.field(headers, name)) |items| if (items.array.items.len != 0) return error.UnsupportedShape;
                }
            }
            const payload = batch.field(value, "value").?;
            const wire_key = batch.string(value, "key").?;
            if (wire_key.len == 0 or !http.validText(wire_key)) return error.InvalidKey;
            if (wire_key.len > limits.key_bytes or wire_key.len > key_bytes) return error.ReceiptTooLarge;
            key_bytes -= wire_key.len;
            const operation = std.meta.stringToEnum(Operation, batch.string(headers, "operation").?).?;
            try session.shape.schema.readonly(session.shape.schema.context, memory, session.tx.writer.io, payload, .columns);
            const key = try session.encodeKey(memory, payload);
            if (key.len > key_bytes) return error.ReceiptTooLarge;
            key_bytes -= key.len;
            try session.mutate(memory, state, key, wire_key, operation, payload);
            if (membership) |*model| {
                if (operation == .delete) {
                    model.remove(key);
                } else {
                    try model.change(key, headers);
                }
            }
        }
        if (receipt.messages.len == 0) observed.up_to_date = receipt.info.up_to_date;
        if (!std.meta.eql(observed, receipt.info)) return error.InvalidBatch;
        if (membership) |*model| {
            if (model.dirty) try session.publishMembership(model);
        }
        state.position = receipt.position;
    }

    fn loadMembership(session: Session, current_: State) Error!?tags.State {
        const options = session.shape.limits.tagged orelse {
            if (current_.tagged) return error.UnsupportedShape;
            return null;
        };
        if (!current_.tagged) return tags.State.empty(session.allocator, options);
        var row: TagRow = .{ .allocator = session.allocator, .limit = options.state_bytes };
        _ = try session.tx.execute(
            "SELECT state FROM smithers_electric_membership WHERE shape_id=?",
            &.{session.id()},
            .{ .context = &row, .row = TagRow.accept },
        );
        if (row.exceeded) return error.MembershipLimit;
        return try tags.State.decode(session.allocator, options, row.bytes orelse return error.Schema, session.shape.limits.key_bytes);
    }

    fn publishMembership(session: Session, model: *const tags.State) Error!void {
        const bytes = try model.encode();
        defer session.allocator.free(bytes);
        const changed = try session.tx.execute(
            "INSERT INTO smithers_electric_membership(shape_id,state) VALUES(?,?) ON CONFLICT(shape_id) DO UPDATE SET state=excluded.state",
            &.{ session.id(), .{ .blob = bytes } },
            null,
        );
        if (changed != 1) return error.Schema;
    }

    fn encodeKey(session: Session, memory: Allocator, value: Json) Error![]const u8 {
        var projected = try session.shape.schema.key(session.shape.schema.context, memory, session.tx.writer.io, value);
        // JavaScript maps treat -0 and +0 as the same key.
        if (projected == .number and projected.number == 0) projected.number = 0;
        return wire.encodeKey(memory, projected, session.shape.limits.key_bytes) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.CollectionLimit => error.ReceiptTooLarge,
            else => error.InvalidKey,
        };
    }

    fn mutate(session: Session, memory: Allocator, state: *State, key_: []const u8, wire_key: []const u8, operation: Operation, payload: Json) Error!void {
        const limits = session.shape.limits;
        const prior = try session.readPrior(memory, key_);
        const old_bytes = if (prior) |old| old.size(key_) else 0;
        if (old_bytes > state.bytes) return error.Schema;
        if (prior) |old| if (!http.equal(old.wire_key, wire_key)) return error.InvalidKey;
        if (operation == .delete) {
            if (prior != null) try session.deleteRow(state, key_, old_bytes);
            return;
        }
        if (operation == .update and prior == null) return error.MissingRow;

        var result = payload;
        var prior_document: ?std.json.Parsed(Json) = null;
        defer if (prior_document) |*document| document.deinit();
        if (prior) |old| {
            const document = json.parse(memory, old.json, .{ .max_frame = limits.row_bytes, .max_depth = 64 }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Schema,
            };
            prior_document = document;
            if (document.value != .object) return error.Schema;
            result = document.value;
            for (payload.object.keys(), payload.object.values()) |name, value| {
                try result.object.put(document.arena.allocator(), name, value);
            }
        }
        var ready = try bounded.admit(memory, result, bound(limits.row_bytes), .{});
        defer ready.deinit();
        if (ready != .ok) return error.ReceiptTooLarge;
        try session.shape.schema.readonly(session.shape.schema.context, memory, session.tx.writer.io, ready.ok.value, .row);
        if (!http.equal(key_, try session.encodeKey(memory, ready.ok.value))) return error.InvalidKey;
        const bytes = try std.json.Stringify.valueAlloc(memory, ready.ok.value, .{});
        const added = bytes.len + key_.len + wire_key.len;
        if (bytes.len > limits.row_bytes or added > limits.collection_bytes - (state.bytes - old_bytes) or
            (prior == null and state.rows == limits.collection_rows)) return error.ReceiptTooLarge;
        const changed = try session.tx.execute(
            "INSERT INTO smithers_electric_row(shape_id,row_key,wire_key,row_json) VALUES(?,?,?,?) " ++
                "ON CONFLICT(shape_id,row_key) DO UPDATE SET row_json=excluded.row_json",
            &.{ session.id(), .{ .text = key_ }, .{ .text = wire_key }, .{ .text = bytes } },
            null,
        );
        if (changed != 1) return error.Schema;
        state.bytes = state.bytes - old_bytes + added;
        if (prior == null) state.rows += 1;
    }

    fn readPrior(session: Session, memory: Allocator, key_: []const u8) Error!?StoredRow {
        var prior: Prior = .{ .allocator = memory, .limits = session.shape.limits };
        _ = try session.tx.execute(
            "SELECT wire_key,row_json FROM smithers_electric_row WHERE shape_id=? AND row_key=?",
            &.{ session.id(), .{ .text = key_ } },
            .{ .context = &prior, .row = Prior.accept },
        );
        return prior.row;
    }

    fn deleteRow(session: Session, state: *State, key_: []const u8, bytes: usize) Error!void {
        if (state.rows == 0 or bytes > state.bytes) return error.Schema;
        const changed = try session.tx.execute(
            "DELETE FROM smithers_electric_row WHERE shape_id=? AND row_key=?",
            &.{ session.id(), .{ .text = key_ } },
            null,
        );
        if (changed != 1) return error.Schema;
        state.rows -= 1;
        state.bytes -= bytes;
    }

    fn readRows(session: Session, result: *Read) Error!void {
        if (result.state.rows > session.shape.limits.collection_rows or result.state.bytes > session.shape.limits.collection_bytes)
            return error.ReceiptTooLarge;
        var rows: Collect = .{ .result = result, .session = session };
        _ = try session.tx.execute(
            "SELECT row_key,wire_key,row_json FROM smithers_electric_row WHERE shape_id=? ORDER BY row_key COLLATE BINARY",
            &.{session.id()},
            .{ .context = &rows, .row = Collect.accept },
        );
        if (result.rows.items.len != result.state.rows or rows.bytes != result.state.bytes) return error.Schema;
    }

    fn id(session: Session) db.Value {
        return .{ .text = session.shape.id };
    }
};

const RowSize = struct {
    bytes: ?usize = null,

    fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const size: *RowSize = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (size.bytes != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
        size.bytes = std.math.cast(usize, fields[0].value.integer) orelse return error.Schema;
    }
};

const TagRow = struct {
    allocator: Allocator,
    limit: usize,
    exceeded: bool = false,
    bytes: ?[]const u8 = null,

    fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const row: *TagRow = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.bytes != null or row.exceeded or fields.len != 1 or fields[0].value != .blob) return error.Schema;
        if (fields[0].value.blob.len > row.limit) {
            row.exceeded = true;
            return;
        }
        row.bytes = try row.allocator.dupe(u8, fields[0].value.blob);
    }
};

const StoredRow = struct {
    wire_key: []const u8,
    json: []const u8,

    fn size(row: StoredRow, key_: []const u8) usize {
        return row.wire_key.len + row.json.len + key_.len;
    }
};

const Operation = enum { insert, update, delete };

const Prior = struct {
    allocator: Allocator,
    limits: Limits,
    row: ?StoredRow = null,

    fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const result: *Prior = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (result.row != null or fields.len != 2 or fields[0].value != .text or fields[1].value != .text) return error.Schema;
        if (fields[0].value.text.len > result.limits.key_bytes or fields[1].value.text.len > result.limits.row_bytes) return error.Schema;
        result.row = .{
            .wire_key = try result.allocator.dupe(u8, fields[0].value.text),
            .json = try result.allocator.dupe(u8, fields[1].value.text),
        };
    }
};

const Collect = struct {
    result: *Read,
    session: Session,
    bytes: usize = 0,

    fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const output: *Collect = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const read = output.result;
        const session = output.session;
        const limits = session.shape.limits;
        if (read.rows.items.len == read.state.rows or fields.len != 3 or
            fields[0].value != .text or fields[1].value != .text or fields[2].value != .text) return error.Schema;
        const key_ = fields[0].value.text;
        const wire_key = fields[1].value.text;
        const bytes = fields[2].value.text;
        const size = key_.len +| wire_key.len +| bytes.len;
        if (key_.len > limits.key_bytes or wire_key.len > limits.key_bytes or bytes.len > limits.row_bytes or
            size > read.state.bytes - output.bytes) return error.Schema;
        var scratch: std.heap.ArenaAllocator = .init(session.tx.writer.allocator);
        defer scratch.deinit();
        const memory = scratch.allocator();
        var document = json.parse(memory, bytes, .{ .max_frame = limits.row_bytes, .max_depth = 64 }) catch |err|
            return if (err == error.OutOfMemory) error.OutOfMemory else error.Schema;
        defer document.deinit();
        if (document.value != .object or wire_key.len == 0 or !http.validText(wire_key)) return error.Schema;
        const policy = session.shape.schema;
        policy.readonly(policy.context, memory, session.tx.writer.io, document.value, .row) catch |err| return storedRowError(err);
        const encoded_key = session.encodeKey(memory, document.value) catch |err| return storedRowError(err);
        if (!http.equal(key_, encoded_key)) return error.Schema;
        const allocator = read.arena.allocator();
        try read.rows.append(allocator, .{
            .key = try allocator.dupe(u8, key_),
            .wire_key = try allocator.dupe(u8, wire_key),
            .json = try allocator.dupe(u8, bytes),
        });
        output.bytes += size;
    }
};

fn storedRowError(err: Error) db.DatabaseError {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |host| host,
        else => error.Schema,
    };
}

fn bound(bytes: usize) bounded.Limits {
    return .{ .max_bytes = bytes, .max_depth = 64, .max_members = batch.max_messages, .max_total_members = 500_000, .max_nodes = 500_001 };
}

fn ensureRevision(state: State) Error!void {
    if (state.revision == std.math.maxInt(i64)) return error.RevisionExhausted;
}

fn optionalText(value: ?[]const u8) db.Value {
    return if (value) |text| .{ .text = text } else .null;
}

fn validPosition(position: driver.Position) bool {
    if (http.equal(position.offset, "-1")) return false;
    for ([_][]const u8{ position.handle, position.offset, position.cursor orelse "_" }) |field| {
        if (field.len == 0 or field.len > 4096 or !http.validText(field)) return false;
    }
    return true;
}

fn copyPosition(allocator: Allocator, position: ?driver.Position) Allocator.Error!?driver.Position {
    const current = position orelse return null;
    const handle = try allocator.dupe(u8, current.handle);
    errdefer allocator.free(handle);
    const offset = try allocator.dupe(u8, current.offset);
    errdefer allocator.free(offset);
    return .{ .handle = handle, .offset = offset, .cursor = if (current.cursor) |cursor| try allocator.dupe(u8, cursor) else null };
}
