//! Trampoline-round pruning while retaining the anchor and current round.
const std = @import("std");
const db = @import("../database.zig");
const scan = @import("retention_scan.zig");
const chunk_size = @import("retention_delete.zig").chunk_size;

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Error = db.DatabaseError;
const Candidate = scan.Candidate;

const Round = struct { id: []const u8, parent: ?[]const u8, ordinal: i64, completed: bool };
const Query = struct {
    lineage: []const u8,
    pinned: []const u8,
    children: []const u8,
    reparent: []const u8,
};

pub fn prepare(arena: Allocator, tx: *Tx, lineage: []const u8) Error![]const Candidate {
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => comptime queries(.sqlite),
        .postgres => comptime queries(.postgres),
    };
    var rounds: Rounds = .{ .arena = arena };
    _ = try tx.execute(sql.lineage, &.{.{ .text = lineage }}, .{ .context = &rounds, .row = Rounds.record });
    const history = rounds.rows.items;
    if (history.len <= 2 or history[0].ordinal != 0) return &.{};
    const root = history[0];
    const latest = history[history.len - 1];
    const middle = history[1 .. history.len - 1];
    var candidates: std.StringHashMapUnmanaged(Round) = .empty;
    var ids: std.ArrayList([]const u8) = .empty;
    for (middle) |round| {
        if (!round.completed) continue;
        try candidates.put(arena, round.id, round);
        try ids.append(arena, round.id);
    }
    if (ids.items.len == 0) return &.{};
    var ownership: Protected = .{ .arena = arena };
    try readBatch(arena, tx, sql.pinned, ids.items, .{ .context = &ownership, .row = Protected.edges });
    var linked = ownership.ids.keyIterator();
    while (linked.next()) |pinned| _ = candidates.remove(pinned.*);
    if (candidates.count() == 0) return &.{};
    if (latest.parent) |parent| {
        if (candidates.contains(parent)) {
            const changed = try tx.execute(sql.reparent, &.{ .{ .text = root.id }, .{ .text = latest.id }, .{ .text = parent } }, null);
            if (changed != 1) return error.Constraint;
        }
    }
    ids.clearRetainingCapacity();
    var available = candidates.keyIterator();
    while (available.next()) |id| try ids.append(arena, id.*);
    var external: Protected = .{ .arena = arena, .candidates = &candidates };
    try readBatch(arena, tx, sql.children, ids.items, .{ .context = &external, .row = Protected.children });
    var parents = external.ids.keyIterator();
    while (parents.next()) |pinned| {
        var current: ?[]const u8 = pinned.*;
        while (current) |id| {
            const removed = candidates.fetchRemove(id) orelse break;
            current = removed.value.parent;
        }
    }

    var depths: std.StringHashMapUnmanaged(i64) = .empty;
    var result: std.ArrayList(Candidate) = .empty;
    var path: std.ArrayList(Round) = .empty;
    var visiting: std.StringHashMapUnmanaged(void) = .empty;
    for (middle) |round| {
        if (!candidates.contains(round.id)) continue;
        const depth = try computeDepth(arena, candidates, &depths, &path, &visiting, round);
        try result.append(arena, .{ .id = round.id, .depth = depth });
    }
    return result.items;
}

fn computeDepth(
    arena: Allocator,
    candidates: std.StringHashMapUnmanaged(Round),
    depths: *std.StringHashMapUnmanaged(i64),
    path: *std.ArrayList(Round),
    visiting: *std.StringHashMapUnmanaged(void),
    round: Round,
) Error!i64 {
    path.clearRetainingCapacity();
    visiting.clearRetainingCapacity();
    var current: ?Round = round;
    var depth: i64 = -1;
    while (current) |entry| {
        if (depths.get(entry.id)) |saved| {
            depth = saved;
            break;
        }
        if ((try visiting.getOrPut(arena, entry.id)).found_existing) return error.Schema;
        try path.append(arena, entry);
        current = if (entry.parent) |parent| candidates.get(parent) else null;
    }
    while (path.pop()) |entry| {
        depth += 1;
        try depths.put(arena, entry.id, depth);
    }
    return depth;
}

const Rounds = struct {
    arena: Allocator,
    rows: std.ArrayList(Round) = .empty,

    fn record(ctx: ?*anyopaque, fields: []const db.Field) Error!void {
        const history: *Rounds = @ptrCast(@alignCast(ctx orelse return error.Schema));
        if (fields.len != 4 or fields[0].value != .text or fields[2].value != .integer or fields[3].value != .text)
            return error.Schema;
        const parent = switch (fields[1].value) {
            .text => |text| try history.arena.dupe(u8, text),
            .null => null,
            else => return error.Schema,
        };
        const ordinal = fields[2].value.integer;
        if (ordinal < 0) return error.Schema;
        if (history.rows.items.len != 0 and ordinal <= history.rows.items[history.rows.items.len - 1].ordinal)
            return error.Schema;
        try history.rows.append(history.arena, .{
            .id = try history.arena.dupe(u8, fields[0].value.text),
            .parent = parent,
            .ordinal = ordinal,
            .completed = std.mem.eql(u8, "completed", fields[3].value.text),
        });
    }
};

const Protected = struct {
    arena: Allocator,
    candidates: ?*const std.StringHashMapUnmanaged(Round) = null,
    ids: std.StringHashMapUnmanaged(void) = .empty,

    fn edges(ctx: ?*anyopaque, fields: []const db.Field) Error!void {
        const protection: *Protected = @ptrCast(@alignCast(ctx orelse return error.Schema));
        if (fields.len != 2) return error.Schema;
        for (fields) |field| {
            if (field.value != .text) return error.Schema;
            try protection.pin(field.value.text);
        }
    }

    fn children(ctx: ?*anyopaque, fields: []const db.Field) Error!void {
        const protection: *Protected = @ptrCast(@alignCast(ctx orelse return error.Schema));
        if (fields.len != 2 or fields[0].value != .text or fields[1].value != .text) return error.Schema;
        const candidates = protection.candidates orelse return error.Schema;
        if (!candidates.contains(fields[0].value.text)) try protection.pin(fields[1].value.text);
    }

    fn pin(protection: *Protected, id: []const u8) Error!void {
        const slot = try protection.ids.getOrPut(protection.arena, id);
        if (!slot.found_existing) slot.key_ptr.* = try protection.arena.dupe(u8, id);
    }
};

fn readBatch(arena: Allocator, tx: *Tx, query: []const u8, ids: []const []const u8, sink: db.RowSink) Error!void {
    var offset: usize = 0;
    while (offset < ids.len) {
        const end = @min(offset + chunk_size, ids.len);
        const json = try std.json.Stringify.valueAlloc(arena, ids[offset..end], .{});
        defer arena.free(json);
        _ = try tx.execute(query, &.{.{ .text = json }}, sink);
        offset = end;
    }
}

fn queries(comptime dialect: db.Dialect) Query {
    const mark = if (dialect == .sqlite) "?" else "$";
    const ids = if (dialect == .sqlite) "SELECT value FROM json_each(?1)" else "SELECT json_array_elements_text($1::json)";
    return .{
        .lineage = "SELECT run_id,parent_run_id,round_ordinal,status FROM flows_runs WHERE lineage_id=" ++ mark ++ "1 ORDER BY round_ordinal ASC",
        .pinned = "SELECT parent_id,child_id FROM flows_run_parents WHERE parent_id IN (" ++ ids ++ ") OR child_id IN (" ++ ids ++ ")",
        .children = "SELECT run_id,parent_run_id FROM flows_runs WHERE parent_run_id IN (" ++ ids ++ ")",
        .reparent = "UPDATE flows_runs SET parent_run_id=" ++ mark ++ "1 WHERE run_id=" ++ mark ++ "2 AND parent_run_id=" ++ mark ++ "3",
    };
}
