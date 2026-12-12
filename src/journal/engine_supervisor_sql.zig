//! Atomically reads the native root and its immediate membership evidence.
const std = @import("std");
const database = @import("../database.zig");
const control = @import("../control/read.zig");
const protocol = @import("../control/protocol.zig");
const bridge = @import("engine_projection.zig");
const supervisor = @import("engine_supervisor.zig");
const model = @import("model.zig");
const run_model = @import("../run_store_upstream/model.zig");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = supervisor.Error;

/// Both the membership probe and projection archive use this engine reader.
pub const Engine = struct {
    reader: bridge.sql.Reader,
    max_state_bytes: usize = run_model.default_state_bytes,

    pub fn catalog(engine: *const Engine) supervisor.NativeCatalog {
        return .{ .context = engine, .find = find };
    }

    pub fn source(engine: *const Engine) bridge.Source {
        return engine.reader.service();
    }

    fn find(context: ?*const anyopaque, allocator: Allocator, io: Io, id: []const u8) Error!?supervisor.NativeRoot {
        const engine: *const Engine = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        try io.checkCancel();
        _ = try model.identifierLength(id);
        if (engine.max_state_bytes == 0 or engine.max_state_bytes > run_model.default_state_bytes)
            return error.InvalidEvent;
        const writer = engine.reader.engine.writer;
        const versioned = engine.reader.generation_mode == .versioned;
        const query = switch (writer.client.dialect) {
            .sqlite => if (versioned) statement(.sqlite, true) else statement(.sqlite, false),
            .postgres => if (versioned) statement(.postgres, true) else statement(.postgres, false),
        };
        var result: Row = .{ .allocator = allocator, .id = id, .limit = engine.max_state_bytes };
        writer.query(query, &.{ .{ .text = id }, .{ .integer = @intCast(engine.max_state_bytes) } }, .{
            .context = &result,
            .row = Row.read,
        }) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |host| return host,
            error.InvalidStatement, error.Schema => return error.DecodeFailed,
            else => return error.ReadFailed,
        };
        return result.found;
    }
};

fn statement(comptime dialect: database.Dialect, comptime versioned: bool) []const u8 {
    const p = if (dialect == .sqlite) "?" else "$";
    const bytes = if (dialect == .sqlite) "length(CAST(r.state_json AS BLOB))" else "octet_length(r.state_json)";
    const generation = if (versioned) "COALESCE(g.generation,0),COALESCE(g.after_seq,-1)," else "0,-1,";
    const join = if (versioned) "LEFT JOIN flows_journal_generations g ON g.run_id=r.run_id " else "";
    return "SELECT r.run_id,r.status,CASE WHEN " ++ bytes ++ "<=" ++ p ++ "2 THEN r.state_json END," ++ generation ++
        "(SELECT MAX(seq) FROM flows_journal_events e WHERE e.run_id=r.run_id)," ++
        "CASE WHEN EXISTS(SELECT 1 FROM flows_run_parents p WHERE p.child_id=r.run_id) THEN 1 ELSE 0 END," ++
        "CASE WHEN EXISTS(SELECT 1 FROM flows_run_parents p WHERE p.parent_id=r.run_id) THEN 1 ELSE 0 END," ++
        "CASE WHEN COALESCE(r.lineage_id,r.run_id)<>r.run_id OR EXISTS(" ++
        "SELECT 1 FROM flows_runs other WHERE other.lineage_id=r.run_id AND other.run_id<>r.run_id" ++
        ") THEN 1 ELSE 0 END FROM flows_runs r " ++ join ++ "WHERE r.run_id=" ++ p ++ "1";
}

const Row = struct {
    allocator: Allocator,
    id: []const u8,
    limit: usize,
    found: ?supervisor.NativeRoot = null,

    fn read(context: ?*anyopaque, columns: []const database.Field) database.DatabaseError!void {
        const row: *Row = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (columns.len != 9 or row.found != null) return error.InvalidStatement;
        const id = try text(columns[0].value);
        if (!std.mem.eql(u8, id, row.id)) return error.InvalidStatement;
        const status = std.meta.stringToEnum(run_model.RunStatus, try text(columns[1].value)) orelse return error.InvalidStatement;
        const plan = try decodePlan(row.allocator, try text(columns[2].value), row.limit);
        const generation: bridge.Generation = .{
            .value = @intCast(try nonnegative(columns[3].value, std.math.maxInt(u53))),
            .after_seq = try integer(columns[4].value),
        };
        generation.validate() catch return error.InvalidStatement;
        const native_tail = columns[5].value;
        const has_parent = try nonnegative(columns[6].value, 1) != 0;
        const has_descendants = try nonnegative(columns[7].value, 1) != 0;
        const has_lineage = try nonnegative(columns[8].value, 1) != 0;
        row.found = .{
            .run_id = row.id,
            .plan_id = plan,
            .generation = generation,
            .status = status,
            .tail = if (native_tail == .null) null else try nonnegative(native_tail, model.max_sequence),
            .has_parent = has_parent,
            .has_descendants = has_descendants,
            .has_lineage = has_lineage,
        };
    }
};

fn decodePlan(allocator: Allocator, body: []const u8, limit: usize) database.DatabaseError![]const u8 {
    const document = json.parse(allocator, body, .{
        .max_frame = limit,
        .max_depth = 256,
        .max_tokens = limit,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidStatement,
    };
    defer document.deinit();
    const state = json.object(document.value) catch return error.InvalidStatement;
    const version = json.require(state, "version") catch return error.InvalidStatement;
    if ((json.integer(version) catch return error.InvalidStatement) != 1) return error.InvalidStatement;
    const name = json.field(state, "flowName") catch return error.InvalidStatement;
    // The runtime's state envelope declares parentExecutionId only on child
    // work. A null field also fails this root proof.
    if (!std.mem.eql(u8, name, "agent/run") or state.contains("parentExecutionId")) return error.InvalidStatement;
    const payload = state.get("payload") orelse return error.InvalidStatement;
    if (payload != .object) return error.InvalidStatement;
    const plan = json.field(payload.object, "planId") catch return error.InvalidStatement;
    _ = model.identifierLength(plan) catch return error.InvalidStatement;
    return allocator.dupe(u8, plan);
}

/// Adapts an exact committed native Control read under the caller's authority.
pub const ControlReader = struct {
    service: control.ReadService,
    access: protocol.Access,

    pub fn catalog(reader: *const ControlReader) supervisor.ControlCatalog {
        return .{ .context = reader, .find = read };
    }

    fn read(context: ?*const anyopaque, allocator: Allocator, io: Io, id: []const u8) Error!?supervisor.ControlRoot {
        const reader: *const ControlReader = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        const selected = try reader.service.list(allocator, io, reader.access, .{
            .filters = .{ .runId = id },
            .limit = 1,
        });
        if (selected != .ok) return error.ReadFailed;
        const summaries = selected.ok.items;
        if (summaries.len == 0) return null;
        if (summaries.len != 1 or !std.mem.eql(u8, id, summaries[0].runId)) return error.DecodeFailed;
        return .{ .run_id = summaries[0].runId, .plan_id = summaries[0].planId };
    }
};

fn text(value: database.Value) database.DatabaseError![]const u8 {
    return if (value == .text) value.text else error.InvalidStatement;
}

fn integer(value: database.Value) database.DatabaseError!i64 {
    return if (value == .integer) value.integer else error.InvalidStatement;
}

fn nonnegative(value: database.Value, maximum: u64) database.DatabaseError!u64 {
    const n = try integer(value);
    if (n < 0 or n > maximum) return error.InvalidStatement;
    return @intCast(n);
}
