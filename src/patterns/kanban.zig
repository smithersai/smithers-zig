//! Move every item through ordered columns with one concurrency bound inside each column.
const std = @import("std");
const common = @import("common.zig");
const parallel = @import("parallel.zig");
const Json = common.Json;
const Allocator = common.Allocator;

/// `value` is handed to the columns unchanged. `id` keys the board, so it must be unique.
pub const Item = struct { id: []const u8, value: Json };
/// `previous` is the same item's output in the preceding column, and is absent in the first.
pub const Card = struct { item: Json, column: []const u8, previous: ?Json };
pub const Column = struct { name: []const u8, effect: common.Member(Card) };
pub const Complete = struct { items: []const Item, board: Json };
/// Decides from a finished pass whether the board stops before its iteration bound.
pub const Until = struct { context: ?*anyopaque = null, done: *const fn (?*anyopaque, Json) bool };

pub const Options = struct {
    columns: []const Column,
    concurrency: usize,
    /// Passes over the same items. Every pass starts from an empty board. Defaults to one.
    max_iterations: ?usize = null,
    until: ?Until = null,
    /// Runs once after the final pass. Its answer is discarded and its failure is the run's.
    on_complete: ?common.Member(Complete) = null,
};

pub fn run(runtime: common.Runtime, items: []const Item, options: Options) parallel.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, items, options);
    return result;
}

fn execute(arena: Allocator, io: std.Io, items: []const Item, options: Options) parallel.Error!common.Exit {
    if (options.columns.len == 0) return common.refuse(.invalid_decorator, "Kanban requires at least one column");
    if (items.len == 0) return common.refuse(.invalid_decorator, "Kanban requires at least one item");
    if (!common.isPositive(options.concurrency)) {
        return common.refuse(.invalid_decorator, "Kanban concurrency must be a positive safe integer");
    }
    const ids = try arena.alloc([]const u8, items.len);
    for (items, ids) |item, *id| id.* = item.id;
    if (try common.keyOrder(arena, ids) == null) {
        return common.refuse(.invalid_decorator, "Kanban item ids must be unique");
    }
    const names = try arena.alloc([]const u8, options.columns.len);
    for (options.columns, names) |column, *name| name.* = column.name;
    if (try common.keyOrder(arena, names) == null) {
        return common.refuse(.invalid_decorator, "Kanban column names must be unique");
    }
    if (options.until != null and options.max_iterations == null) {
        return common.refuse(.invalid_decorator, "Kanban until requires maxIterations");
    }
    const limit = options.max_iterations orelse 1;
    if (!common.isPositive(limit)) {
        return common.refuse(.invalid_decorator, "Kanban maxIterations must be a positive safe integer");
    }
    var iterations: usize = 1;
    while (true) : (iterations += 1) {
        const settled = try pass(arena, io, items, options);
        if (settled != .success) return settled;
        var board = settled.success;
        try board.object.put(arena, "iterations", .{ .integer = @intCast(iterations) });
        const done = if (options.until) |until| until.done(until.context, board) else false;
        if (!done and iterations < limit) continue;
        if (options.on_complete) |complete| {
            const exit = try complete.call(arena, io, .{ .items = items, .board = board });
            if (exit != .success) return exit;
        }
        return .{ .success = board };
    }
}

const Row = struct {
    columns: std.ArrayList([]const u8) = .empty,
    outputs: std.ArrayList(Json) = .empty,
};

fn pass(arena: Allocator, io: std.Io, items: []const Item, options: Options) parallel.Error!common.Exit {
    const rows = try arena.alloc(Row, items.len);
    @memset(rows, .{});
    const active = try arena.alloc(usize, items.len);
    for (active, 0..) |*slot, index| slot.* = index;
    var remaining = active;
    const calls = try arena.alloc(parallel.Call(Card), items.len);
    const exits = try arena.alloc(common.Exit, items.len);
    var failed = std.json.Array.init(arena);
    for (options.columns) |column| {
        for (remaining, calls[0..remaining.len]) |index, *call| call.* = .{
            .effect = column.effect,
            .input = .{
                .item = items[index].value,
                .column = column.name,
                .previous = rows[index].outputs.getLastOrNull(),
            },
        };
        if (try parallel.join(
            Card,
            arena,
            io,
            calls[0..remaining.len],
            options.concurrency,
            .settle,
            exits[0..remaining.len],
        )) |exit| return exit;
        var kept: usize = 0;
        for (remaining, exits[0..remaining.len]) |index, exit| {
            if (exit == .success) {
                try rows[index].columns.append(arena, column.name);
                try rows[index].outputs.append(arena, exit.success);
                active[kept] = index;
                kept += 1;
            } else try failed.append(try common.object(arena, &.{
                .{ .name = "id", .value = .{ .string = try arena.dupe(u8, items[index].id) } },
                .{ .name = "column", .value = .{ .string = try arena.dupe(u8, column.name) } },
                .{ .name = "error", .value = (try common.typedFailure(exit, arena)).? },
            }));
        }
        remaining = active[0..kept];
    }
    var ids: std.ArrayList([]const u8) = .empty;
    var boards: std.ArrayList(Json) = .empty;
    for (items, rows) |item, row| {
        if (row.outputs.items.len == 0) continue;
        try ids.append(arena, item.id);
        try boards.append(arena, try common.record(arena, row.columns.items, row.outputs.items));
    }
    const completed = try arena.alloc([]const u8, remaining.len);
    for (remaining, completed) |index, *id| id.* = items[index].id;
    return .{ .success = try common.object(arena, &.{
        .{ .name = "board", .value = try common.record(arena, ids.items, boards.items) },
        .{ .name = "completed", .value = try common.strings(arena, completed) },
        .{ .name = "failed", .value = .{ .array = failed } },
    }) };
}
