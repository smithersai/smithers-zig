//! Bounded run projections over the pinned SQL schema.
const std = @import("std");
const db = @import("../database.zig");
const model = @import("model.zig");
const lineage = @import("lineage.zig");
const allocator = std.mem.Allocator;
const DbError = db.DatabaseError;
const DecodeError = allocator.Error || error{DecodeFailed};

pub const Lifecycle = struct {
    snapshot: model.Snapshot,
    claim: ?model.Claim,
    cancel_requested_at_ms: ?i64,
};

const columns = "r.status,r.owner_host_id,r.owner_pid,r.owner_nonce,r.heartbeat_at_ms,r.claim_host_id,r.claim_pid,r.claim_nonce,r.claimed_at_ms,r.cancel_requested_at_ms";
const select_row = "SELECT " ++ columns ++ ",r.run_id,r.created_at_ms,r.started_at_ms,r.finished_at_ms,r.parent_run_id,r.lineage_id,r.round_ordinal,";
const from_run = " FROM flows_runs r LEFT JOIN flows_run_changes c ON c.run_id=r.run_id LEFT JOIN flows_run_source s ON s.singleton=1 WHERE ";
const ack = "r.cancel_acknowledgement_json";

pub const Mode = enum { single, latest, full_lineage, metadata_lineage };

fn query(comptime p: []const u8, comptime mode: Mode) []const u8 {
    const id = p ++ "1";
    const bytes = if (p[0] == '$') "octet_length(r.state_json)" else "length(CAST(r.state_json AS BLOB))";
    const ack_bytes = if (p[0] == '$') "octet_length(" ++ ack ++ ")" else "length(CAST(" ++ ack ++ " AS BLOB))";
    const order = "COALESCE(r.round_ordinal,0),r.run_id";
    const within_total = if (mode == .full_lineage) " AND SUM(" ++ bytes ++ ") OVER (ORDER BY " ++ order ++ " ROWS UNBOUNDED PRECEDING)<=" ++ p ++ "4" else "";
    const state = if (mode == .metadata_lineage) "NULL" else "CASE WHEN " ++ bytes ++ "<=" ++ p ++ "2" ++ within_total ++ " THEN r.state_json END";
    const tail = switch (mode) {
        .single => "r.run_id=" ++ id,
        .latest => "r.run_id=COALESCE((SELECT run_id FROM flows_runs WHERE lineage_id=" ++ (comptime lineage.resolved(id)) ++
            " ORDER BY round_ordinal DESC LIMIT 1),(SELECT run_id FROM flows_runs WHERE run_id=" ++ id ++ "))",
        .full_lineage, .metadata_lineage => (comptime lineage.member("r.", id)) ++ " ORDER BY " ++ order ++ " LIMIT " ++
            p ++ (if (mode == .metadata_lineage) "2" else "3"),
    };
    return select_row ++ state ++ ",s.source,s.revision,c.revision,c.deleted,CASE WHEN " ++ ack_bytes ++ " > 32768 THEN '!' ELSE " ++ ack ++
        " END" ++ from_run ++ tail;
}

pub const WriteError = db.DatabaseError || error{DecodeFailed};
pub const ReadError = db.DatabaseError || model.Error;

pub fn lifecycle(tx: *db.Transaction, scratch: allocator, id: []const u8) WriteError!?Lifecycle {
    var capture: Current = .{ .allocator = scratch };
    const prefix = "SELECT " ++ columns ++ " FROM flows_runs r WHERE r.run_id=";
    const sql = if (tx.writer.client.dialect == .postgres) prefix ++ "$1" else prefix ++ "?1";
    _ = tx.execute(sql, &.{.{ .text = id }}, .{ .context = &capture, .row = Current.capture }) catch |err| {
        if (err == error.InvalidStatement and capture.bad) return error.DecodeFailed;
        return err;
    };
    return capture.lifecycle;
}

pub fn get(writer: *db.DurableWriter, tx: ?*db.Transaction, owner: allocator, id: []const u8, max_state_bytes: usize, mode: enum { single, latest }) ReadError!model.Read {
    var snapshot = try list(writer, tx, owner, id, if (mode == .single) .single else .latest, max_state_bytes, max_state_bytes, 1);
    errdefer snapshot.deinit();
    if (snapshot.rows.len == 0) return error.NotFoundRow;
    const projection = snapshot.rows[0];
    const row: model.Row = .{
        .run_id = projection.run_id,
        .snapshot = projection.snapshot,
        .claim = projection.claim,
        .created_at_ms = projection.created_at_ms,
        .started_at_ms = projection.started_at_ms,
        .finished_at_ms = projection.finished_at_ms,
        .parent_run_id = projection.parent_run_id,
        .cancel_requested_at_ms = projection.cancel_requested_at_ms,
        .cancel_acknowledgment = projection.cancel_acknowledgment,
        .lineage_id = projection.lineage_id,
        .round_ordinal = projection.round_ordinal,
        .state_json = projection.state_json orelse return error.DecodeFailed,
        .position = projection.position,
    };
    return .{ .arena = snapshot.arena, .row = row };
}

pub fn list(writer: *db.DurableWriter, tx: ?*db.Transaction, owner: allocator, id: []const u8, mode: Mode, max_state_bytes: usize, max_total_bytes: usize, max_rows: usize) ReadError!model.LineageRead {
    var arena: std.heap.ArenaAllocator = .init(owner);
    errdefer arena.deinit();
    var capture: Read = .{
        .scratch = arena.allocator(),
        .validate_allocator = owner,
        .expected = if (mode == .single) id else null,
        .include_state = mode != .metadata_lineage,
        .max_bytes = max_state_bytes,
        .remaining_bytes = max_total_bytes,
        .max_rows = max_rows,
    };
    const sql = switch (mode) {
        inline else => |variant| if (writer.client.dialect == .postgres) query("$", variant) else query("?", variant),
    };
    const limit: db.Value = .{ .integer = @intCast(max_rows + 1) };
    const params = [_]db.Value{
        .{ .text = id },
        if (mode == .metadata_lineage) limit else .{ .integer = @intCast(max_state_bytes) },
        limit,
        .{ .integer = @intCast(max_total_bytes) },
    };
    const args = params[0..if (mode == .full_lineage) 4 else 2];
    const sink: db.RowSink = .{ .context = &capture, .row = Read.capture };
    const result: DbError!void = if (tx) |scope| scoped: {
        _ = scope.execute(sql, args, sink) catch |err| break :scoped err;
        break :scoped {};
    } else writer.query(sql, args, sink);
    result catch |err| {
        if (err == error.InvalidStatement and capture.bad) return error.DecodeFailed;
        return err;
    };
    return .{ .arena = arena, .rows = capture.items.items };
}

const Current = struct {
    allocator: allocator,
    lifecycle: ?Lifecycle = null,
    bad: bool = false,

    fn capture(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const output: *Current = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 10 or output.lifecycle != null) return error.InvalidStatement;
        output.lifecycle = decodeLifecycle(output.allocator, fields) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.DecodeFailed => {
                output.bad = true;
                return error.InvalidStatement;
            },
        };
    }
};

const Read = struct {
    scratch: allocator,
    validate_allocator: allocator,
    expected: ?[]const u8,
    include_state: bool,
    max_bytes: usize,
    remaining_bytes: usize,
    max_rows: usize,
    items: std.ArrayList(model.LineageRow) = .empty,
    bad: bool = false,

    fn capture(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const output: *Read = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 23) return error.InvalidStatement;
        const row = output.decode(fields) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.DecodeFailed => {
                output.bad = true;
                return error.InvalidStatement;
            },
        };
        try output.items.append(output.scratch, row);
    }

    fn decode(output: *Read, fields: []const db.Field) DecodeError!model.LineageRow {
        if (output.items.items.len >= output.max_rows) return error.DecodeFailed;
        const life = try decodeLifecycle(output.scratch, fields);
        const id = text(fields[10].value) orelse return error.DecodeFailed;
        if (!model.identifier(id)) return error.DecodeFailed;
        if (output.expected) |id_expected| {
            if (!std.mem.eql(u8, id, id_expected)) return error.DecodeFailed;
        }
        const state = if (output.include_state) try output.decodeState(fields[17].value) else null;
        const high = try number(fields[19].value);
        const revision = try number(fields[20].value);
        const deleted = try number(fields[21].value);
        if (revision == 0 or revision > high or deleted != 0) return error.DecodeFailed;
        return .{
            .run_id = try output.scratch.dupe(u8, id),
            .snapshot = life.snapshot,
            .claim = life.claim,
            .created_at_ms = try number(fields[11].value),
            .started_at_ms = try optionalNumber(fields[12].value),
            .finished_at_ms = try optionalNumber(fields[13].value),
            .parent_run_id = try optionalId(output.scratch, fields[14].value),
            .cancel_requested_at_ms = life.cancel_requested_at_ms,
            .cancel_acknowledgment = try decodeAcknowledgment(output, life.cancel_requested_at_ms, fields[22].value),
            .lineage_id = try optionalId(output.scratch, fields[15].value),
            .round_ordinal = try optionalNumber(fields[16].value),
            .state_json = state,
            .position = .{ .source = try sourceId(fields[18].value), .revision = revision, .high_water = high },
        };
    }

    fn decodeState(output: *Read, value: db.Value) DecodeError![]const u8 {
        const state = text(value) orelse return error.DecodeFailed;
        if (state.len > output.remaining_bytes or !try model.validState(output.validate_allocator, state, output.max_bytes)) return error.DecodeFailed;
        output.remaining_bytes -= state.len;
        return output.scratch.dupe(u8, state);
    }
};

fn decodeLifecycle(scratch: allocator, fields: []const db.Field) DecodeError!Lifecycle {
    const status = std.meta.stringToEnum(model.RunStatus, text(fields[0].value) orelse return error.DecodeFailed) orelse return error.DecodeFailed;
    const owner = try decodeOwner(scratch, fields[1..4]);
    const heartbeat = try optionalNumber(fields[4].value);
    const claimant = try decodeOwner(scratch, fields[5..8]);
    const grant = try optionalNumber(fields[8].value);
    const snapshot: model.Snapshot = .{ .status = status, .owner = owner, .heartbeatAtMs = heartbeat };
    if (!model.validSnapshot(snapshot) or (claimant == null) != (grant == null)) return error.DecodeFailed;
    const claim: ?model.Claim = if (claimant) |held| .{ .owner = held, .granted_at_ms = grant orelse return error.DecodeFailed } else null;
    return .{ .snapshot = snapshot, .claim = claim, .cancel_requested_at_ms = try optionalNumber(fields[9].value) };
}

fn decodeAcknowledgment(output: *Read, requested: ?i64, value: db.Value) DecodeError!?model.CancellationAcknowledgment {
    if (value == .null) return null;
    if (requested == null) return error.DecodeFailed;
    const Wire = struct {
        observedAtMs: i64,
        owner: struct { hostId: []const u8, pid: u64, nonce: []const u8 },
    };
    const raw = text(value) orelse return error.DecodeFailed;
    const parsed = std.json.parseFromSlice(Wire, output.validate_allocator, raw, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    defer parsed.deinit();
    const wire = parsed.value;
    const actor: model.OwnerId = .{ .host_id = wire.owner.hostId, .pid = wire.owner.pid, .nonce = wire.owner.nonce };
    if (!model.validOwner(actor) or !model.validTime(wire.observedAtMs)) return error.DecodeFailed;
    return .{
        .owner = .{ .host_id = try output.scratch.dupe(u8, actor.host_id), .pid = actor.pid, .nonce = try output.scratch.dupe(u8, actor.nonce) },
        .observed_at_ms = wire.observedAtMs,
    };
}

fn decodeOwner(scratch: allocator, fields: []const db.Field) DecodeError!?model.OwnerId {
    if (fields[0].value == .null and fields[1].value == .null and fields[2].value == .null) return null;
    const host = (try optionalId(scratch, fields[0].value)) orelse return error.DecodeFailed;
    const pid = try number(fields[1].value);
    const nonce = (try optionalId(scratch, fields[2].value)) orelse return error.DecodeFailed;
    return .{ .host_id = host, .pid = @intCast(pid), .nonce = nonce };
}

fn sourceId(value: db.Value) error{DecodeFailed}![32]u8 {
    const data = text(value) orelse return error.DecodeFailed;
    if (data.len != 32) return error.DecodeFailed;
    for (data) |byte| switch (byte) {
        '0'...'9', 'a'...'f' => {},
        else => return error.DecodeFailed,
    };
    return data[0..32].*;
}

fn optionalId(scratch: allocator, value: db.Value) DecodeError!?[]const u8 {
    if (value == .null) return null;
    const id = text(value) orelse return error.DecodeFailed;
    if (!model.identifier(id)) return error.DecodeFailed;
    return try scratch.dupe(u8, id);
}

fn optionalNumber(value: db.Value) error{DecodeFailed}!?i64 {
    if (value == .null) return null;
    return try number(value);
}

fn number(value: db.Value) error{DecodeFailed}!i64 {
    if (value != .integer or !model.validTime(value.integer)) return error.DecodeFailed;
    return value.integer;
}

fn text(value: db.Value) ?[]const u8 {
    return if (value == .text) value.text else null;
}
