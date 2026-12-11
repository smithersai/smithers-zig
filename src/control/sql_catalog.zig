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
        const address = run_store.storageKey(catalog.digest, id) catch |err| switch (err) {
            error.InvalidRun => return null,
            else => return error.PersistenceFailed,
        };
        const scope = launcherArgs(launcher);
        var rows: Rows = .{ .arena = arena, .limit = 1 };
        const statement = "WITH stored(document) AS (SELECT CAST(payload AS TEXT) " ++
            "FROM smithers_native_state WHERE id = ?1), " ++ run_fields ++ values ++
            "WHERE (?2 IS NULL OR actor_id = ?2) AND (?3 IS NULL OR actor_kind = ?3)";
        catalog.writer.query(
            statement,
            &.{ .{ .text = &address }, scope[0], scope[1] },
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
        if (query.after) |key| if (!key.valid()) return error.PersistenceFailed;

        const initial = "WITH stored(document) AS (SELECT CAST(payload AS TEXT) " ++
            "FROM smithers_native_state WHERE id >= 'run-store/' AND id < 'run-store0'), " ++
            run_fields ++ values ++ "WHERE (?1 IS NULL OR created >= ?1) AND (?2 IS NULL OR created < ?2) " ++
            "AND (?3 IS NULL OR actor_id = ?3) AND (?4 IS NULL OR actor_kind = ?4) ";
        const statement = if (query.order) |order| switch (order) {
            .oldest => initial ++ "AND (?5 IS NULL OR (created, source, sequence, run_id COLLATE BINARY) > (?5, ?6, ?7, ?8)) " ++
                "ORDER BY created, source, sequence, run_id COLLATE BINARY LIMIT ?9",
            .newest => initial ++ "AND (?5 IS NULL OR (created, source, sequence, run_id COLLATE BINARY) < (?5, ?6, ?7, ?8)) " ++
                "ORDER BY created DESC, source DESC, sequence DESC, run_id COLLATE BINARY DESC LIMIT ?9",
        } else initial ++ "AND (?5 IS NULL OR (source, sequence, created, run_id COLLATE BINARY) > (?6, ?7, ?5, ?8)) " ++
            "ORDER BY source, sequence, created, run_id COLLATE BINARY LIMIT ?9";
        const scope = launcherArgs(query.launcher);
        const args: []const database.Value = &.{
            if (query.since) |time| .{ .real = time } else .null,
            if (query.until) |time| .{ .real = time } else .null,
            scope[0],
            scope[1],
            if (query.after) |key| .{ .integer = @intCast(key.createdAt) } else .null,
            if (query.after) |key| .{ .integer = key.source } else .null,
            if (query.after) |key| .{ .integer = @intCast(key.sequence) } else .null,
            if (query.after) |key| .{ .text = key.runId } else .null,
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

// Launch identity comes from write-once row metadata. The executor-owned
// stateJson document cannot confer authority, including for legacy rows.
const is_engine_run = "COALESCE(json_type(document, '$.launch'), 'null') = 'null'";
const run_fields = "runs AS (SELECT json_extract(document, '$.runId') AS run_id, " ++
    "json_extract(document, '$.createdAtMs') AS created, CASE WHEN " ++ is_engine_run ++ " THEN 1 ELSE 0 END AS source, " ++
    "CASE WHEN " ++ is_engine_run ++ " THEN 0 WHEN json_type(document, '$.launch.sequence') = 'integer' " ++
    "THEN json_extract(document, '$.launch.sequence') END AS sequence, " ++
    "json_extract(document, '$.launch.actor.id') AS actor_id, json_extract(document, '$.launch.actor.kind') AS actor_kind FROM stored) ";
const values = "SELECT run_id, created, source, sequence, actor_id, actor_kind FROM runs ";

fn launcherArgs(launcher: ?protocol.Launcher) [2]database.Value {
    const scope = launcher orelse return .{ .null, .null };
    return .{ .{ .text = scope.id }, if (scope.kind) |kind| .{ .text = kind } else .null };
}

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
        if (fields.len != 6 or fields[0].value != .text or fields[1].value != .integer or
            fields[2].value != .integer or fields[3].value != .integer or rows.entries.items.len >= rows.limit)
            return error.Schema;
        const created = fields[1].value.integer;
        const source = fields[2].value.integer;
        const sequence = fields[3].value.integer;
        if (created < 0 or source < 0 or source > 1 or sequence < 0) return error.Schema;
        const id = fields[0].value.text;
        var by: ?protocol.Actor = null;
        const actor_id = fields[4].value;
        const actor_kind = fields[5].value;
        if (actor_id != .null or actor_kind != .null) {
            if (source != 0 or actor_id != .text or actor_kind != .text) return error.Schema;
            const actor: protocol.Actor = .{ .id = actor_id.text, .kind = actor_kind.text };
            if (!actor.valid()) return error.Schema;
            by = .{ .id = try rows.arena.dupe(u8, actor.id), .kind = try rows.arena.dupe(u8, actor.kind) };
        }
        var key: protocol.Key = .{ .source = @intCast(source), .sequence = @intCast(sequence), .createdAt = @intCast(created), .runId = id };
        if (!key.valid() or (key.source == 0 and std.mem.startsWith(u8, id, "plan:"))) return error.Schema;
        key.runId = try rows.arena.dupe(u8, id);
        try rows.entries.append(rows.arena, .{ .key = key, .launched_by = by });
    }
};

fn map(err: database.DatabaseError) read.CatalogError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.PersistenceFailed,
    };
}
