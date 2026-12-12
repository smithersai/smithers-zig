//! A committed SQLite graph and journal reader on one pinned database handle.
const std = @import("std");
const database = @import("../database.zig");
const bridge = @import("engine_projection.zig");
const graph = @import("engine_projection_graph.zig");
const topology = @import("engine_projection_graph_topology.zig");
const lineage = @import("../run_store_upstream/lineage.zig");
const runs = @import("../run_store.zig");
const journal = @import("model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = graph.Error;

pub const Reader = struct {
    archive: bridge.sql.Reader,

    pub fn catalog(reader: *const Reader) graph.Catalog {
        return .{ .context = reader, .snapshot = snapshot };
    }

    pub fn source(reader: *const Reader) bridge.Source {
        return reader.archive.service();
    }

    fn snapshot(context: ?*const anyopaque, allocator: Allocator, io: Io, id: []const u8, limits: graph.Limits) Error!graph.Snapshot {
        const reader: *const Reader = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        const writer = reader.archive.engine.writer;
        if (writer.client.dialect != .sqlite or !writer.client.read_only) return error.ReadFailed;
        var read: Capture = .{
            .allocator = allocator,
            .io = io,
            .root = id,
            .limits = limits,
            .versioned = reader.archive.generation_mode == .versioned,
        };
        errdefer if (read.result) |*value| value.deinit();
        writer.readSnapshot(.{ .context = &read, .run = Capture.run }) catch |err| {
            if (read.failure) |failure| return failure;
            return databaseFailure(err);
        };
        return read.result orelse error.ReadFailed;
    }
};

const Capture = struct {
    allocator: Allocator,
    io: Io,
    root: []const u8,
    limits: graph.Limits,
    versioned: bool,
    result: ?graph.Snapshot = null,
    failure: ?Error = null,

    fn run(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
        const capture: *Capture = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        if (capture.result) |*old| old.deinit();
        capture.result = null;
        capture.failure = null;
        var view: Scope = .{ .tx = tx, .versioned = capture.versioned };
        capture.result = topology.capture(capture.allocator, capture.io, .{
            .context = &view,
            .member = Scope.member,
            .lineage = Scope.rounds,
            .children = Scope.children,
        }, capture.root, capture.limits) catch |err| {
            capture.failure = err;
            return error.InvalidStatement;
        };
    }
};

const Scope = struct {
    tx: *database.Transaction,
    versioned: bool,

    fn member(context: ?*anyopaque, arena: Allocator, id: []const u8) Error!?graph.Member {
        const scope: *Scope = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        var rows: MemberRows = .{ .arena = arena, .limit = 1 };
        const sql = if (scope.versioned) memberQuery(true, false) else memberQuery(false, false);
        _ = scope.tx.execute(sql, &.{.{ .text = id }}, .{ .context = &rows, .row = MemberRows.read }) catch |err|
            return databaseFailure(err);
        if (rows.members.items.len == 0) return null;
        return rows.members.items[0];
    }

    fn rounds(context: ?*anyopaque, arena: Allocator, id: []const u8, limit: usize) Error![]const graph.Member {
        const scope: *Scope = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        var rows: MemberRows = .{ .arena = arena, .limit = limit };
        const sql = if (scope.versioned) memberQuery(true, true) else memberQuery(false, true);
        _ = scope.tx.execute(sql, &.{ .{ .text = id }, .{ .integer = @intCast(limit) } }, .{
            .context = &rows,
            .row = MemberRows.read,
        }) catch |err| return databaseFailure(err);
        return rows.members.items;
    }

    fn children(context: ?*anyopaque, arena: Allocator, parent: []const u8, limit: usize) Error![]const graph.Edge {
        const scope: *Scope = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        var rows: EdgeRows = .{ .arena = arena, .limit = limit };
        _ = scope.tx.execute(
            "SELECT parent_id,child_id,seq FROM flows_run_parents WHERE parent_id=?1 ORDER BY seq,child_id LIMIT ?2",
            &.{ .{ .text = parent }, .{ .integer = @intCast(limit) } },
            .{ .context = &rows, .row = EdgeRows.read },
        ) catch |err| return databaseFailure(err);
        return rows.edges.items;
    }
};

fn memberQuery(comptime versioned: bool, comptime rounds: bool) []const u8 {
    const generation = if (versioned) "COALESCE(g.generation,0),COALESCE(g.after_seq,-1)," else "0,-1,";
    const join = if (versioned) " LEFT JOIN flows_journal_generations g ON g.run_id=r.run_id" else "";
    const where = if (rounds)
        (comptime lineage.member("r.", "?1")) ++ " ORDER BY COALESCE(r.round_ordinal,0),r.run_id LIMIT ?2"
    else
        "r.run_id=?1";
    return "SELECT r.run_id,r.lineage_id,r.parent_run_id,r.round_ordinal,r.status," ++ generation ++
        "(SELECT MAX(seq) FROM flows_journal_events e WHERE e.run_id=r.run_id)" ++
        " FROM flows_runs r" ++ join ++ " WHERE " ++ where;
}

const MemberRows = struct {
    arena: Allocator,
    limit: usize,
    members: std.ArrayList(graph.Member) = .empty,

    fn read(context: ?*anyopaque, columns: []const database.Field) database.DatabaseError!void {
        const rows: *MemberRows = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (columns.len != 8 or rows.members.items.len == rows.limit) return error.InvalidStatement;
        const status = std.meta.stringToEnum(runs.RunStatus, try text(columns[4].value)) orelse return error.InvalidStatement;
        const item: graph.Member = .{
            .id = try rows.arena.dupe(u8, try text(columns[0].value)),
            .lineage_id = try optionalText(rows.arena, columns[1].value),
            .lineage_parent = try optionalText(rows.arena, columns[2].value),
            .ordinal = try optionalNumber(columns[3].value),
            .status = status,
            .generation = .{ .value = try number(columns[5].value), .after_seq = try integer(columns[6].value) },
            .tail = if (try optionalNumber(columns[7].value)) |tail| tail else null,
        };
        try rows.members.append(rows.arena, item);
    }
};

const EdgeRows = struct {
    arena: Allocator,
    limit: usize,
    edges: std.ArrayList(graph.Edge) = .empty,

    fn read(context: ?*anyopaque, columns: []const database.Field) database.DatabaseError!void {
        const rows: *EdgeRows = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (columns.len != 3 or rows.edges.items.len == rows.limit) return error.InvalidStatement;
        try rows.edges.append(rows.arena, .{
            .parent_id = try rows.arena.dupe(u8, try text(columns[0].value)),
            .child_id = try rows.arena.dupe(u8, try text(columns[1].value)),
            .sequence = try number(columns[2].value),
        });
    }
};

fn text(value: database.Value) database.DatabaseError![]const u8 {
    if (value != .text or value.text.len == 0 or value.text.len > journal.max_identifier_length * 3)
        return error.InvalidStatement;
    return value.text;
}

fn optionalText(arena: Allocator, value: database.Value) database.DatabaseError!?[]const u8 {
    return if (value == .null) null else try arena.dupe(u8, try text(value));
}

fn integer(value: database.Value) database.DatabaseError!i64 {
    return if (value == .integer) value.integer else error.InvalidStatement;
}

fn number(value: database.Value) database.DatabaseError!u53 {
    return std.math.cast(u53, try integer(value)) orelse error.InvalidStatement;
}

fn optionalNumber(value: database.Value) database.DatabaseError!?u53 {
    return if (value == .null) null else try number(value);
}

fn databaseFailure(err: database.DatabaseError) Error {
    return switch (err) {
        error.Canceled, error.OutOfMemory => |host| host,
        error.InvalidStatement, error.Schema => error.DecodeFailed,
        else => error.ReadFailed,
    };
}
