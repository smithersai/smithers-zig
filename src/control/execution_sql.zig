//! Reads Control execution observations from a migrated engine database.
const std = @import("std");
const database = @import("../database.zig");
const crypto = @import("../crypto.zig");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");
const runs = @import("../run_store.zig");
const protocol = @import("protocol.zig");
const execution = @import("execution_list.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const SqlError = database.DatabaseError;
const Value = database.Value;
const text_limit = 1024 * 1024;
const request_limit = 256 * 1024;

pub const SqliteSource = struct {
    writer: *database.DurableWriter,
    digest: crypto.Digest,
    redactor: journal.Redactor,
    max_snapshot_bytes: usize = 16 * 1024 * 1024,

    pub fn service(store: *const SqliteSource) execution.Source {
        return .{ .context = store, .read = read };
    }

    fn read(context: *const anyopaque, allocator: Allocator, io: Io, request: execution.Request) execution.Error!json.Json {
        try io.checkCancel();
        const store: *const SqliteSource = @ptrCast(@alignCast(context));
        if (store.writer.client.dialect != .sqlite or !store.writer.client.read_only or store.max_snapshot_bytes == 0)
            return error.ExecutionSnapshotFailed;
        var batch: Batch = .{ .io = io, .store = store, .request = request, .arena = .init(store.writer.allocator) };
        defer batch.arena.deinit();
        store.writer.readSnapshot(.{ .context = &batch, .run = Batch.observe }) catch |err| return fromSql(err);
        // The response must live past release of the read transaction's arena.
        return protocol.objectFrom(allocator, batch.result orelse return error.ExecutionSnapshotFailed) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.ExecutionSnapshotFailed,
        };
    }
};

const Batch = struct {
    io: Io,
    store: *const SqliteSource,
    request: execution.Request,
    arena: std.heap.ArenaAllocator,
    result: ?json.Json = null,

    fn observe(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const batch: *Batch = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        batch.result = null;
        _ = batch.arena.reset(.free_all);
        var generation: At = .{};
        _ = try tx.execute("SELECT source, revision FROM flows_run_source WHERE singleton = 1", &.{}, .{
            .context = &generation,
            .row = At.read,
        });
        const position = generation.value orelse return error.Schema;
        var schema: Columns = .{};
        _ = try tx.execute("PRAGMA table_info(flows_runs)", &.{}, .{ .context = &schema, .row = Columns.read });
        var budget = batch.store.max_snapshot_bytes;
        const snapshot: Session = .{
            .tx = tx,
            .position = position,
            .has_waiting_request = schema.has_waiting_request,
            .digest = batch.store.digest,
            .remaining = &budget,
        };
        batch.result = execution.project(batch.arena.allocator(), batch.io, .{
            .context = &snapshot,
            .position = position,
            .find = Session.find,
        }, batch.store.redactor, batch.request) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            else => return error.InvalidStatement,
        };
    }
};

const At = struct {
    value: ?execution.Position = null,

    fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const at: *At = @ptrCast(@alignCast(context orelse return error.Schema));
        if (at.value != null or fields.len != 2) return error.Schema;
        const source = try text(fields[0].value);
        if (source.len != 32) return error.Schema;
        const position: execution.Position = .{ .source = source[0..32].*, .revision = try natural(fields[1].value) };
        if (!position.valid()) return error.Schema;
        at.value = position;
    }
};

const Columns = struct {
    has_waiting_request: bool = false,

    fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const columns: *Columns = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len < 2) return error.Schema;
        if (std.mem.eql(u8, try text(fields[1].value), "waiting_request")) columns.has_waiting_request = true;
    }
};

const Session = struct {
    tx: *database.Transaction,
    position: execution.Position,
    has_waiting_request: bool,
    digest: crypto.Digest,
    remaining: *usize,

    fn find(context: *const anyopaque, arena: Allocator, io: Io, id: []const u8) execution.Error!execution.Row {
        const session: *const Session = @ptrCast(@alignCast(context));
        try io.checkCancel();
        const args: []const Value = &.{.{ .text = id }};
        var observation: Observation = .{ .arena = arena, .session = session, .id = id };
        const statement = if (session.has_waiting_request) columns("r.waiting_request") else columns("NULL");
        _ = session.tx.execute(statement, args, .{ .context = &observation, .row = Observation.read }) catch |err| return fromSql(err);
        if (observation.row) |row| return row;
        var tombstone: Tombstone = .{ .max_revision = session.position.revision };
        _ = session.tx.execute("SELECT revision, deleted FROM flows_run_changes WHERE run_id = ?1", args, .{
            .context = &tombstone,
            .row = Tombstone.read,
        }) catch |err| return fromSql(err);
        return .{ .id = id, .revision = tombstone.revision orelse session.position.revision, .data = .{ .missing = tombstone.revision != null } };
    }

    fn columns(comptime request: []const u8) []const u8 {
        return "SELECT r.run_id, r.status, r.created_at_ms, r.started_at_ms, r.finished_at_ms, " ++
            "r.parent_run_id, r.execution_parent_id, r.lineage_id, r.round_ordinal, r.cancel_requested_at_ms, " ++
            "r.owner_host_id, r.owner_pid, r.owner_nonce, r.heartbeat_at_ms, r.cancel_acknowledgement_json, " ++
            "r.waiting_reason, r.waiting_wake_at_ms, r.waiting_token, " ++ request ++ ", " ++
            "CASE WHEN json_type(r.state_json, '$.version') IN ('integer', 'real') AND json_extract(r.state_json, '$.version') = 1 THEN 1 ELSE 0 END, " ++
            "CASE WHEN json_type(r.state_json, '$.flowName') = 'text' THEN json_extract(r.state_json, '$.flowName') END, c.revision, c.deleted, " ++
            "(SELECT parent_id FROM flows_run_parents WHERE child_id = r.run_id ORDER BY seq, parent_id LIMIT 1), " ++
            "(SELECT seq FROM flows_run_parents WHERE child_id = r.run_id ORDER BY seq, parent_id LIMIT 1) " ++
            "FROM flows_runs r LEFT JOIN flows_run_changes c ON c.run_id = r.run_id WHERE r.run_id = ?1";
    }

    fn charge(session: *const Session, value: []const u8) SqlError![]const u8 {
        if (value.len > session.remaining.*) return error.Schema;
        session.remaining.* -= value.len;
        return value;
    }
};

const Observation = struct {
    arena: Allocator,
    session: *const Session,
    id: []const u8,
    row: ?execution.Row = null,

    const Field = enum(usize) {
        id,
        status,
        created,
        started,
        finished,
        parent,
        execution_parent,
        lineage,
        ordinal,
        cancel,
        host,
        pid,
        nonce,
        heartbeat,
        acknowledgement,
        reason,
        wake,
        token,
        request,
        version,
        flow,
        revision,
        deleted,
        spawn_parent,
        spawn_sequence,
    };

    fn value(fields: []const database.Field, field: Field) Value {
        return fields[@backingInt(field)].value;
    }

    fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const self: *Observation = @ptrCast(@alignCast(context orelse return error.Schema));
        if (self.row != null or fields.len != @typeInfo(Field).@"enum".field_names.len) return error.Schema;
        if (!std.mem.eql(u8, self.id, try identifier(value(fields, .id))) or try natural(value(fields, .version)) != 1) return error.Schema;
        const revision = try natural(value(fields, .revision));
        if (revision == 0 or revision > self.session.position.revision or try natural(value(fields, .deleted)) != 0)
            return error.Schema;
        const status = std.meta.stringToEnum(runs.RunStatus, try text(value(fields, .status))) orelse return error.Schema;
        try validateOwner(fields, status);
        const parent = (try optionalIdentifier(value(fields, .parent))) orelse try optionalIdentifier(value(fields, .spawn_parent));
        _ = try optionalNatural(value(fields, .spawn_sequence));
        if (!same(parent, try optionalIdentifier(value(fields, .execution_parent)))) return error.Schema;
        const lineage = try optionalIdentifier(value(fields, .lineage));
        const ordinal = try optionalNatural(value(fields, .ordinal));
        if ((lineage == null) != (ordinal == null)) return error.Schema;
        const cancel_at = try optionalNatural(value(fields, .cancel));
        try self.validateAcknowledgement(value(fields, .acknowledgement), cancel_at != null);
        self.row = .{
            .id = self.id,
            .revision = revision,
            .data = .{ .observed = .{
                .flow = try self.arena.dupe(u8, try self.session.charge(try text(value(fields, .flow)))),
                .status = status,
                .created_at = try natural(value(fields, .created)),
                .started_at = try optionalNatural(value(fields, .started)),
                .finished_at = try optionalNatural(value(fields, .finished)),
                .parent = if (parent) |id| try self.arena.dupe(u8, id) else null,
                .lineage = if (lineage) |id| try self.arena.dupe(u8, id) else self.id,
                .ordinal = ordinal orelse 0,
                .cancel_at = cancel_at,
                .waiting = try self.waiting(fields),
            } },
        };
    }

    fn validateOwner(fields: []const database.Field, status: runs.RunStatus) SqlError!void {
        const set = [_]bool{
            (try optionalIdentifier(value(fields, .host))) != null,
            (try optionalNatural(value(fields, .pid))) != null,
            (try optionalIdentifier(value(fields, .nonce))) != null,
            (try optionalNatural(value(fields, .heartbeat))) != null,
        };
        for (set) |present| if (present != (status == .running)) return error.Schema;
    }

    fn validateAcknowledgement(self: *const Observation, field: Value, requested: bool) SqlError!void {
        if (field == .null) return;
        if (!requested) return error.Schema;
        const decoded = try decodeJson(self.arena, try self.session.charge(try text(field)));
        const entry = json.object(decoded) catch return error.Schema;
        _ = try wireNatural(entry.get("observedAtMs"));
        const owner = json.object(entry.get("owner") orelse return error.Schema) catch return error.Schema;
        _ = try wireNatural(owner.get("pid"));
        for ([_][]const u8{ "hostId", "nonce" }) |key| {
            const id = json.field(owner, key) catch return error.Schema;
            if (!execution.validId(id)) return error.Schema;
        }
    }

    fn waiting(self: *const Observation, fields: []const database.Field) SqlError!?execution.Waiting {
        const reason = value(fields, .reason);
        const wake = try optionalNatural(value(fields, .wake));
        const token = value(fields, .token);
        const request = value(fields, .request);
        if (reason == .null) {
            if (wake != null or token != .null or request != .null) return error.Schema;
            return null;
        }
        const decoded = if (request == .null) @as(json.Json, .null) else try decodeJson(self.arena, try self.session.charge(try text(request)));
        return .{
            .reason = try self.arena.dupe(u8, try self.session.charge(try text(reason))),
            .wake_at = wake,
            .token_digest = if (token == .null) null else self.session.digest.digest(try text(token)) catch return error.Schema,
            .request = if (decoded == .null) null else decoded,
        };
    }
};

const Tombstone = struct {
    max_revision: u64,
    revision: ?u64 = null,

    fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const state: *Tombstone = @ptrCast(@alignCast(context orelse return error.Schema));
        if (state.revision != null or fields.len != 2 or try natural(fields[1].value) != 1) return error.Schema;
        const revision = try natural(fields[0].value);
        if (revision == 0 or revision > state.max_revision) return error.Schema;
        state.revision = revision;
    }
};

fn natural(value: Value) SqlError!u64 {
    if (value != .integer or value.integer < 0 or value.integer > protocol.max_safe_integer) return error.Schema;
    return @intCast(value.integer);
}

fn optionalNatural(value: Value) SqlError!?u64 {
    return if (value == .null) null else try natural(value);
}

fn wireNatural(value: ?json.Json) SqlError!u64 {
    const number = json.integer(value orelse return error.Schema) catch return error.Schema;
    return natural(.{ .integer = number });
}

fn text(value: Value) SqlError![]const u8 {
    if (value != .text or value.text.len == 0 or value.text.len > text_limit or !std.unicode.utf8ValidateSlice(value.text)) return error.Schema;
    return value.text;
}

fn identifier(value: Value) SqlError![]const u8 {
    const id = try text(value);
    if (!execution.validId(id)) return error.Schema;
    return id;
}

fn optionalIdentifier(value: Value) SqlError!?[]const u8 {
    return if (value == .null) null else try identifier(value);
}

fn same(left: ?[]const u8, right: ?[]const u8) bool {
    if (left) |id| return if (right) |other| std.mem.eql(u8, id, other) else false;
    return right == null;
}

fn decodeJson(arena: Allocator, source: []const u8) SqlError!json.Json {
    json.preflight(arena, source, .{ .max_frame = request_limit, .max_depth = 64, .max_tokens = 50_000 }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Schema,
    };
    return std.json.parseFromSliceLeaky(json.Json, arena, source, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Schema,
    };
}

fn fromSql(err: SqlError) execution.Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.ExecutionSnapshotFailed,
    };
}
