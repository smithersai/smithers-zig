//! Native SQLite engine-run catalog over the same store as `RunStore`.
const std = @import("std");
const crypto = @import("../crypto.zig");
const database = @import("../database.zig");
const run_store = @import("../run_store.zig");
const protocol = @import("protocol.zig");
const read = @import("read.zig");
const watch = @import("watch.zig");
const plan_snapshot = @import("../plan_store/snapshot.zig");

pub const SqlCatalog = struct {
    writer: *database.DurableWriter,
    digest: crypto.Digest,

    pub fn service(catalog: *const SqlCatalog) read.Catalog {
        return .{ .context = catalog, .find = find, .scan = scan };
    }

    pub fn plans(catalog: *const SqlCatalog) watch.PlanInventory {
        return .{ .context = catalog, .page = planPage };
    }

    fn planPage(context: *const anyopaque, arena: std.mem.Allocator, io: std.Io, query: watch.PlanQuery) read.CatalogError!watch.PlanPage {
        const catalog: *const SqlCatalog = @ptrCast(@alignCast(context));
        try io.checkCancel();
        if (catalog.writer.client.dialect != .sqlite or query.limit == 0 or query.limit > protocol.max_limit)
            return error.PersistenceFailed;
        var rows: PlanRows = .{ .arena = arena, .limit = query.limit + 1, .digest = catalog.digest };
        catalog.writer.query(
            "WITH plans(id, plan_id) AS MATERIALIZED (" ++
                "SELECT id, json_extract(json_extract(CAST(payload AS TEXT), '$.plan_json'), '$.planId') " ++
                "FROM smithers_native_state WHERE id >= 'plans/v1/' AND id < 'plans/v10'), " ++
                "boundary(mark) AS (SELECT COALESCE(?2, MAX(plan_id COLLATE BINARY)) FROM plans) " ++
                "SELECT id, plan_id, mark FROM plans, boundary WHERE " ++
                "plan_id IS NULL OR ((?1 IS NULL OR plan_id COLLATE BINARY > ?1) AND plan_id COLLATE BINARY <= mark) " ++
                "ORDER BY plan_id COLLATE BINARY LIMIT ?3",
            &.{
                if (query.after) |id| .{ .text = id } else .null,
                if (query.through) |id| .{ .text = id } else .null,
                .{ .integer = @intCast(query.limit + 1) },
            },
            .{ .context = &rows, .row = PlanRows.collect },
        ) catch |err| return map(err);
        return .{
            .ids = rows.ids.items[0..@min(rows.ids.items.len, query.limit)],
            .has_more = rows.ids.items.len > query.limit,
            .through = rows.through orelse query.through,
        };
    }

    fn find(context: *const anyopaque, arena: std.mem.Allocator, io: std.Io, id: []const u8, launcher: ?protocol.Launcher) read.CatalogError!?read.Entry {
        const catalog: *const SqlCatalog = @ptrCast(@alignCast(context));
        try io.checkCancel();
        if (catalog.writer.client.dialect != .sqlite) return error.PersistenceFailed;
        if (launcher != null) return null;
        const address = run_store.storageKey(catalog.digest, id) catch |err| switch (err) {
            error.InvalidRun => return null,
            else => return error.PersistenceFailed,
        };
        var rows: Rows = .{ .arena = arena, .limit = 1 };
        catalog.writer.query(
            "SELECT json_extract(CAST(payload AS TEXT), '$.runId'), " ++
                "json_extract(CAST(payload AS TEXT), '$.createdAtMs') FROM smithers_native_state WHERE id = ?1",
            &.{.{ .text = &address }},
            .{ .context = &rows, .row = Rows.collect },
        ) catch |err| return map(err);
        if (rows.entries.items.len == 0) return null;
        return rows.entries.items[0];
    }

    fn scan(context: *const anyopaque, arena: std.mem.Allocator, io: std.Io, query: read.Query) read.CatalogError!read.Page {
        const catalog: *const SqlCatalog = @ptrCast(@alignCast(context));
        try io.checkCancel();
        if (catalog.writer.client.dialect != .sqlite or query.limit == 0 or query.limit > protocol.max_limit)
            return error.PersistenceFailed;
        // Native engine rows have no control launch attribution. Only a
        // reader with global visibility can access this backing catalog.
        if (query.launcher != null) return .{ .entries = &.{}, .has_more = false };
        if (query.after) |key| {
            if (!key.valid()) return error.PersistenceFailed;
            if (query.order == null and key.source == 1 and key.sequence != 0)
                return .{ .entries = &.{}, .has_more = false };
        }

        const initial = "WITH runs(run_id, created) AS (" ++
            "SELECT json_extract(CAST(payload AS TEXT), '$.runId'), " ++
            "json_extract(CAST(payload AS TEXT), '$.createdAtMs') FROM smithers_native_state " ++
            "WHERE id >= 'run-store/' AND id < 'run-store0') " ++
            "SELECT run_id, created FROM runs WHERE (?1 IS NULL OR created >= ?1) AND (?2 IS NULL OR created < ?2) ";
        // Cursor tuples differ for an old control-source key at the exact same
        // timestamp. All native keys have (source=1, sequence=0).
        const tie_admitted = if (query.after) |key| key.source == 0 else false;
        const statement = switch (query.order orelse .oldest) {
            .oldest => initial ++ "AND (?3 IS NULL OR created > ?3 OR " ++
                "(created = ?3 AND CASE ?5 WHEN 1 THEN 1 WHEN 2 THEN 0 ELSE run_id COLLATE BINARY > ?4 END)) " ++
                "ORDER BY created ASC, run_id COLLATE BINARY ASC LIMIT ?6",
            .newest => initial ++ "AND (?3 IS NULL OR created < ?3 OR " ++
                "(created = ?3 AND CASE ?5 WHEN 1 THEN 1 WHEN 2 THEN 0 ELSE run_id COLLATE BINARY < ?4 END)) " ++
                "ORDER BY created DESC, run_id COLLATE BINARY DESC LIMIT ?6",
        };
        var boundary: ?protocol.Key = query.after;
        if (query.order == null and tie_admitted) boundary = null;
        const tie_mode: i64 = if (boundary) |key| mode: {
            if (key.source == 1 and key.sequence == 0) break :mode 0;
            const newest = query.order == .newest;
            break :mode if ((key.source == 1) == newest) 1 else 2;
        } else 0;
        const args: []const database.Value = &.{
            if (query.since) |time| .{ .real = time } else .null,
            if (query.until) |time| .{ .real = time } else .null,
            if (boundary) |key| .{ .integer = @intCast(key.createdAt) } else .null,
            if (boundary) |key| .{ .text = key.runId } else .null,
            .{ .integer = tie_mode },
            .{ .integer = @intCast(query.limit + 1) },
        };
        var rows: Rows = .{ .arena = arena, .limit = query.limit + 1 };
        catalog.writer.query(statement, args, .{ .context = &rows, .row = Rows.collect }) catch |err| return map(err);
        return .{
            .entries = rows.entries.items[0..@min(rows.entries.items.len, query.limit)],
            .has_more = rows.entries.items.len > query.limit,
        };
    }
};

const PlanRows = struct {
    arena: std.mem.Allocator,
    limit: usize,
    digest: crypto.Digest,
    ids: std.ArrayList([]const u8) = .empty,
    through: ?[]const u8 = null,

    fn collect(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const rows: *PlanRows = @ptrCast(@alignCast(context.?));
        if (fields.len != 3 or fields[0].value != .text or fields[1].value != .text or fields[2].value != .text or rows.ids.items.len >= rows.limit)
            return error.Schema;
        const id = fields[1].value.text;
        const through = fields[2].value.text;
        if (id.len == 0 or id.len > 4096) return error.Schema;
        if (through.len == 0 or through.len > 4096) return error.Schema;
        if (rows.through) |old| {
            if (!std.mem.eql(u8, old, through)) return error.Schema;
        } else rows.through = try rows.arena.dupe(u8, through);
        const expected = plan_snapshot.storageId(rows.arena, rows.digest, id) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.Schema,
        };
        defer rows.arena.free(expected);
        if (!std.mem.eql(u8, fields[0].value.text, expected)) return error.Schema;
        try rows.ids.append(rows.arena, try rows.arena.dupe(u8, id));
    }
};

const Rows = struct {
    arena: std.mem.Allocator,
    limit: usize,
    entries: std.ArrayList(read.Entry) = .empty,

    fn collect(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const rows: *Rows = @ptrCast(@alignCast(context.?));
        if (fields.len != 2 or fields[0].value != .text or fields[1].value != .integer or rows.entries.items.len >= rows.limit)
            return error.Schema;
        const created = fields[1].value.integer;
        if (created < 0) return error.Schema;
        const id = fields[0].value.text;
        var key: protocol.Key = .{ .source = 1, .sequence = 0, .createdAt = @intCast(created), .runId = id };
        if (!key.valid()) return error.Schema;
        key.runId = try rows.arena.dupe(u8, id);
        try rows.entries.append(rows.arena, .{ .key = key });
    }
};

fn map(err: database.DatabaseError) read.CatalogError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.PersistenceFailed,
    };
}
