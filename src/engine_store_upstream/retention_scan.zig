//! Pinned terminal-run eligibility shared by preview and atomic retention.
const std = @import("std");
const db = @import("../database.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Error = db.DatabaseError;
pub const default_limit = 1000;
pub const max_safe = (1 << 53) - 1;
pub const terminal = "'completed','failed','cancelled'";

pub const Candidate = struct { id: []const u8, depth: i64 };
pub const Held = struct { id: []const u8, for_descendant: bool };

pub const Scope = struct {
    cutoff_ms: i64,
    inclusive: bool,
    limit: u53,
    pins: []const []const u8 = &.{},
};

pub const Tables = std.StringHashMapUnmanaged(void);

pub fn catalog(arena: Allocator, tx: *Tx) Error!Tables {
    const Scan = struct {
        arena: Allocator,
        names: Tables = .empty,

        fn row(ctx: ?*anyopaque, fields: []const db.Field) Error!void {
            const scan: *@This() = @ptrCast(@alignCast(ctx orelse return error.Schema));
            if (fields.len != 1 or fields[0].value != .text) return error.Schema;
            try scan.names.put(scan.arena, try scan.arena.dupe(u8, fields[0].value.text), {});
        }
    };
    var scan: Scan = .{ .arena = arena };
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => "SELECT name FROM sqlite_schema WHERE type='table'",
        .postgres => "SELECT tablename FROM pg_tables WHERE schemaname=current_schema()",
    };
    _ = try tx.execute(sql, &.{}, .{ .context = &scan, .row = Scan.row });
    return scan.names;
}

pub fn candidates(arena: Allocator, tx: *Tx, scope: Scope, has_edges: bool) Error![]const Candidate {
    const Capture = struct {
        arena: Allocator,
        found: std.ArrayList(Candidate) = .empty,

        fn row(ctx: ?*anyopaque, fields: []const db.Field) Error!void {
            const scan: *@This() = @ptrCast(@alignCast(ctx orelse return error.Schema));
            if (fields.len != 2 or fields[0].value != .text or fields[1].value != .integer or fields[1].value.integer < 0)
                return error.Schema;
            const id = try scan.arena.dupe(u8, fields[0].value.text);
            try scan.found.append(scan.arena, .{ .id = id, .depth = fields[1].value.integer });
        }
    };
    var scan: Capture = .{ .arena = arena };
    if (scope.limit == 0) return &.{};
    const pins = try std.json.Stringify.valueAlloc(arena, scope.pins, .{});
    defer arena.free(pins);
    const statement = statements(tx.writer.client.dialect, has_edges, scope.inclusive);
    _ = try tx.execute(statement.candidates, &.{ .{ .integer = scope.cutoff_ms }, .{ .integer = scope.limit }, .{ .text = pins } }, .{ .context = &scan, .row = Capture.row });
    return scan.found.items;
}

pub fn held(arena: Allocator, tx: *Tx, scope: Scope, has_edges: bool) Error![]const Held {
    const Capture = struct {
        arena: Allocator,
        found: std.ArrayList(Held) = .empty,

        fn row(ctx: ?*anyopaque, fields: []const db.Field) Error!void {
            const scan: *@This() = @ptrCast(@alignCast(ctx orelse return error.Schema));
            if (fields.len != 2 or fields[0].value != .text or fields[1].value != .integer) return error.Schema;
            const id = try scan.arena.dupe(u8, fields[0].value.text);
            try scan.found.append(scan.arena, .{ .id = id, .for_descendant = fields[1].value.integer != 0 });
        }
    };
    if (scope.limit == 0) return &.{};
    var scan: Capture = .{ .arena = arena };
    const pins = try std.json.Stringify.valueAlloc(arena, scope.pins, .{});
    defer arena.free(pins);
    const statement = statements(tx.writer.client.dialect, has_edges, scope.inclusive);
    _ = try tx.execute(statement.held, &.{ .{ .integer = scope.cutoff_ms }, .{ .integer = scope.limit }, .{ .text = pins } }, .{ .context = &scan, .row = Capture.row });
    return scan.found.items;
}

const Statements = struct { candidates: []const u8, held: []const u8 };

fn statements(dialect: db.Dialect, has_edges: bool, inclusive: bool) Statements {
    return switch (dialect) {
        inline else => |backend| if (has_edges)
            if (inclusive) comptime build(backend, true, true) else comptime build(backend, true, false)
        else if (inclusive) comptime build(backend, false, true) else comptime build(backend, false, false),
    };
}

fn build(comptime dialect: db.Dialect, comptime has_edges: bool, comptime inclusive: bool) Statements {
    const p = if (dialect == .sqlite) "?" else "$";
    const pins = if (dialect == .sqlite) "SELECT value FROM json_each(?3)" else "SELECT json_array_elements_text($3::json)";
    const link = if (has_edges) "SELECT child_id,parent_id FROM flows_run_parents UNION " else "";
    const compare = if (inclusive) "<=" else "<";
    const prelude = "WITH RECURSIVE link(child_id,parent_id) AS (" ++ link ++
        "SELECT run_id,parent_run_id FROM flows_runs WHERE parent_run_id IS NOT NULL)," ++
        "live(run_id) AS (SELECT run_id FROM flows_runs WHERE status NOT IN (" ++ terminal ++ "))," ++
        "under_live(run_id) AS (SELECT link.child_id FROM link JOIN live ON live.run_id=link.parent_id UNION " ++
        "SELECT link.child_id FROM link JOIN under_live ON under_live.run_id=link.parent_id)," ++
        "over_live(run_id) AS (SELECT link.parent_id FROM link JOIN live ON live.run_id=link.child_id UNION " ++
        "SELECT link.parent_id FROM link JOIN over_live ON over_live.run_id=link.child_id)," ++
        "eligible(run_id) AS (SELECT run_id FROM flows_runs WHERE status IN (" ++ terminal ++ ") " ++
        "AND COALESCE(finished_at_ms,created_at_ms)" ++ compare ++ p ++ "1 " ++
        "AND run_id NOT IN (SELECT run_id FROM under_live) AND run_id NOT IN (SELECT run_id FROM over_live) " ++
        "AND run_id NOT IN (" ++ pins ++ "))," ++
        "blocked(run_id) AS (SELECT run_id FROM flows_runs WHERE run_id NOT IN (SELECT run_id FROM eligible) UNION " ++
        "SELECT r.parent_run_id FROM flows_runs r JOIN blocked ON blocked.run_id=r.run_id WHERE r.parent_run_id IS NOT NULL)";
    return .{
        .candidates = prelude ++ ",depths(run_id,depth) AS (SELECT run_id,0 FROM flows_runs WHERE parent_run_id IS NULL " ++
            "UNION ALL SELECT r.run_id,depths.depth+1 FROM flows_runs r JOIN depths ON r.parent_run_id=depths.run_id)," ++
            "selected AS (SELECT r.run_id,depths.depth,COALESCE(r.finished_at_ms,r.created_at_ms) AS finished " ++
            "FROM flows_runs r JOIN depths ON depths.run_id=r.run_id WHERE r.run_id NOT IN (SELECT run_id FROM blocked) " ++
            "ORDER BY depths.depth DESC,COALESCE(r.finished_at_ms,r.created_at_ms),r.run_id LIMIT " ++ p ++ "2) " ++
            "SELECT run_id,depth FROM selected ORDER BY finished,run_id",
        .held = prelude ++ " SELECT run_id,CASE WHEN run_id IN (SELECT run_id FROM over_live) OR EXISTS (" ++
            "SELECT 1 FROM flows_runs child WHERE child.parent_run_id=flows_runs.run_id AND child.run_id IN (SELECT run_id FROM blocked)" ++
            ") THEN 1 ELSE 0 END FROM flows_runs WHERE status IN (" ++ terminal ++ ") AND COALESCE(finished_at_ms,created_at_ms)" ++
            compare ++ p ++ "1 AND run_id IN (SELECT run_id FROM blocked) ORDER BY COALESCE(finished_at_ms,created_at_ms),run_id LIMIT " ++ p ++ "2",
    };
}
