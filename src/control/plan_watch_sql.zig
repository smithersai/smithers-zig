//! Global Watch inventory for a migrated archive on the same journal store.
const std = @import("std");
const database = @import("../database.zig");
const read = @import("read.zig");
const protocol = @import("protocol.zig");
const watch = @import("watch.zig");

pub fn port(writer: *database.DurableWriter) watch.PlanInventory {
    return .{ .context = writer, .order = .row_id, .page = page };
}

fn page(context: *const anyopaque, arena: std.mem.Allocator, io: std.Io, query: watch.PlanQuery) read.CatalogError!watch.PlanPage {
    const writer: *database.DurableWriter = @ptrCast(@alignCast(@constCast(context)));
    try io.checkCancel();
    if (writer.client.dialect != .sqlite or query.limit == 0 or query.limit > protocol.max_limit) return error.PersistenceFailed;
    const after = if (query.after) |value| try position(value) else 0;
    const through = if (query.through) |value| try position(value) else null;
    var rows: Rows = .{ .arena = arena, .limit = query.limit, .last = after, .through = through };
    writer.query(
        "WITH bound(high) AS (SELECT COALESCE(?2,(SELECT MAX(rowid) FROM control_plans),0)) " ++
            "SELECT plan_id,rowid,high FROM control_plans,bound WHERE rowid > ?1 AND rowid <= high ORDER BY rowid LIMIT ?3",
        &.{
            .{ .integer = after },
            if (through) |limit| .{ .integer = limit } else .null,
            .{ .integer = @intCast(query.limit + 1) },
        },
        .{ .context = &rows, .row = Rows.read },
    ) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.PersistenceFailed,
    };
    return .{
        .ids = rows.ids.items,
        .has_more = rows.more,
        .through = if (rows.through) |limit| try std.fmt.allocPrint(arena, "{d}", .{limit}) else null,
        .next = if (rows.more) try std.fmt.allocPrint(arena, "{d}", .{rows.last}) else null,
    };
}

const Rows = struct {
    arena: std.mem.Allocator,
    limit: usize,
    last: i64,
    through: ?i64,
    ids: std.ArrayList([]const u8) = .empty,
    more: bool = false,

    fn read(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const rows: *Rows = @ptrCast(@alignCast(context orelse return error.Schema));
        if (rows.more or fields.len != 3 or fields[0].value != .text or
            fields[1].value != .integer or fields[2].value != .integer) return error.Schema;
        const id = fields[0].value.text;
        const row = fields[1].value.integer;
        const edge = fields[2].value.integer;
        if (row <= rows.last or edge > protocol.max_safe_integer or row > edge or id.len == 0 or id.len > 4096 or
            !std.unicode.utf8ValidateSlice(id) or std.mem.indexOfScalar(u8, id, 0) != null) return error.Schema;
        if (rows.through) |limit| if (limit != edge) return error.Schema;
        rows.through = edge;
        if (rows.ids.items.len == rows.limit) {
            rows.more = true;
            return;
        }
        rows.last = row;
        try rows.ids.append(rows.arena, try rows.arena.dupe(u8, id));
    }
};

fn position(value: []const u8) read.CatalogError!i64 {
    if (value.len == 0 or value.len > 16) return error.PersistenceFailed;
    for (value) |digit| if (!std.ascii.isDigit(digit)) return error.PersistenceFailed;
    const number = std.fmt.parseInt(i64, value, 10) catch return error.PersistenceFailed;
    if (number > protocol.max_safe_integer) return error.PersistenceFailed;
    return number;
}
