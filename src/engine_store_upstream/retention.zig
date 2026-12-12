//! Explicit retention of terminal run histories over the shared SQL ledgers.
const std = @import("std");
const db = @import("../database.zig");
const crypto = @import("../crypto.zig");
const canonical = @import("../canonical.zig");
const runs = @import("../run_store_upstream.zig");
const scan = @import("retention_scan.zig");
const deletion = @import("retention_delete.zig");
const pruning = @import("retention_prune.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const error_tag = "@smthrs/engine-store/RetentionError";
pub const RetentionError = error{ ScanFailed, DeleteFailed };
pub const Error = RetentionError || Allocator.Error || Io.Cancelable || error{CommitUncertain};
pub const default_limit = scan.default_limit;
pub const run_scoped_tables = deletion.run_scoped_tables;
pub const Count = deletion.Count;
pub const testing = @import("retention_conformance.zig");

pub const Options = struct {
    older_than_ms: i64,
    dry_run: bool = false,
    database: []const u8 = "",
    limit: f64 = default_limit,
    pins: []const []const u8 = &.{},
};

pub const RetainOptions = struct {
    older_than_ms: i64,
    dry_run: bool = false,
    limit: f64 = default_limit,
};

pub const Report = struct {
    database: []const u8,
    older_than_ms: i64,
    runs: []const []const u8,
    deleted: []const Count,
    dry_run: bool,
};

pub const RetainReport = struct {
    cutoff_ms: i64,
    run_ids: []const []const u8,
    retained_for_live_descendants: []const []const u8,
    retained_for_live_ancestors: []const []const u8,
    runs: usize,
    attempts: u64,
    clock_deadlines: u64,
    deferred_completions: u64,
    journal_entries: u64,
    journal_checkpoints: u64,
    journal_identities: u64,
    archive_entries: u64,
    time_travel_receipts: u64,
    dry_run: bool,
};

pub const PruneReport = struct {
    lineage_id: []const u8,
    run_ids: []const []const u8,
    deleted: []const Count,
};

pub fn Owned(comptime T: type) type {
    return struct {
        arena: std.heap.ArenaAllocator,
        value: T,

        pub fn deinit(owned: *@This()) void {
            owned.arena.deinit();
            owned.* = undefined;
        }
    };
}

pub fn normalizeLimit(limit: f64) u53 {
    if (!std.math.isFinite(limit) or limit < 0 or limit > scan.max_safe or @trunc(limit) != limit) return 0;
    return @intFromFloat(limit);
}

/// Invalidates host-held journal evidence only once its deleted history
/// commits. The native journal itself reads generations from SQL.
pub const Retirement = struct {
    context: ?*anyopaque,
    forget: *const fn (?*anyopaque, Io, []const []const u8) db.DatabaseError!void,
};

pub const Store = struct {
    writer: *db.DurableWriter,
    digest: crypto.Digest,
    clock: runs.Clock,
    retirement: ?Retirement = null,

    pub fn eligible(store: Store, allocator: Allocator, options: Options) Error!Owned([]const []const u8) {
        const result = try store.pass(allocator, .{
            .scope = .{ .cutoff_ms = options.older_than_ms, .inclusive = false, .limit = normalizeLimit(options.limit), .pins = options.pins },
            .mode = .eligible,
            .dry_run = true,
        });
        return .{ .arena = result.arena, .value = result.run_ids };
    }

    pub fn collect(store: Store, allocator: Allocator, options: Options) Error!Owned(Report) {
        const result = try store.pass(allocator, .{
            .scope = .{ .cutoff_ms = options.older_than_ms, .inclusive = false, .limit = normalizeLimit(options.limit), .pins = options.pins },
            .mode = .collect,
            .dry_run = options.dry_run,
            .database = options.database,
        });
        return .{ .arena = result.arena, .value = .{
            .database = result.database,
            .older_than_ms = options.older_than_ms,
            .runs = result.run_ids,
            .deleted = result.counts,
            .dry_run = options.dry_run,
        } };
    }

    pub fn retain(store: Store, allocator: Allocator, options: RetainOptions) Error!Owned(RetainReport) {
        const now = store.clock.now_ms(store.clock.context, store.writer.io) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |specific| return specific,
            else => return error.ScanFailed,
        };
        const cutoff = std.math.sub(i64, now, @max(options.older_than_ms, 0)) catch std.math.minInt(i64);
        const result = try store.pass(allocator, .{
            .scope = .{ .cutoff_ms = cutoff, .inclusive = true, .limit = normalizeLimit(options.limit) },
            .mode = .retain,
            .dry_run = options.dry_run,
        });
        return .{ .arena = result.arena, .value = .{
            .cutoff_ms = cutoff,
            .run_ids = result.run_ids,
            .retained_for_live_descendants = result.descendants,
            .retained_for_live_ancestors = result.ancestors,
            .runs = result.run_ids.len,
            .attempts = total(result.counts, "flows_attempts"),
            .clock_deadlines = total(result.counts, "flows_clock_deadlines"),
            .deferred_completions = total(result.counts, "flows_deferred_completions"),
            .journal_entries = total(result.counts, "flows_journal_events"),
            .journal_checkpoints = total(result.counts, "flows_journal_checkpoints"),
            .journal_identities = total(result.counts, "flows_journal_dedup"),
            .archive_entries = total(result.counts, "flows_time_travel_archive"),
            .time_travel_receipts = total(result.counts, "flows_time_travel_receipts"),
            .dry_run = options.dry_run,
        } };
    }

    pub fn pruneSupersededRounds(store: Store, allocator: Allocator, lineage_id: []const u8) Error!Owned(PruneReport) {
        const result = try store.pass(allocator, .{
            .scope = .{ .cutoff_ms = 0, .inclusive = true, .limit = 0 },
            .mode = .prune,
            .dry_run = false,
            .lineage_id = lineage_id,
        });
        return .{ .arena = result.arena, .value = .{
            .lineage_id = result.lineage_id,
            .run_ids = result.run_ids,
            .deleted = result.counts,
        } };
    }

    fn pass(store: Store, allocator: Allocator, request: Request) Error!Result {
        var result: Result = .{ .arena = .init(allocator) };
        errdefer result.arena.deinit();
        var operation: Operation = .{ .store = store, .request = request, .result = &result };
        const body: db.Body = .{ .context = &operation, .run = Operation.apply };
        const write = if (store.writer.client.read_only and request.dry_run) store.writer.readSnapshot(body) else store.writer.write(body);
        write catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |specific| return specific,
            error.PublicationFailed, error.RollbackFailed => return error.CommitUncertain,
            else => return operation.phase,
        };
        return result;
    }
};

const Request = struct {
    scope: scan.Scope,
    mode: enum { eligible, collect, retain, prune },
    dry_run: bool,
    database: []const u8 = "",
    lineage_id: []const u8 = "",
};

const Result = struct {
    arena: std.heap.ArenaAllocator,
    database: []const u8 = "",
    lineage_id: []const u8 = "",
    run_ids: []const []const u8 = &.{},
    counts: []const Count = &.{},
    descendants: []const []const u8 = &.{},
    ancestors: []const []const u8 = &.{},
};

const Operation = struct {
    store: Store,
    request: Request,
    result: *Result,
    phase: RetentionError = error.ScanFailed,
    forget_ids: []const []const u8 = &.{},

    fn apply(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        _ = op.result.arena.reset(.retain_capacity);
        op.result.* = .{ .arena = op.result.arena };
        op.phase = error.ScanFailed;
        op.forget_ids = &.{};
        const arena = op.result.arena.allocator();
        op.result.database = try arena.dupe(u8, op.request.database);
        op.result.lineage_id = try arena.dupe(u8, op.request.lineage_id);
        const tables = try scan.catalog(arena, tx);
        const assume_ladder = op.request.mode == .retain or op.request.mode == .prune;
        if (!tables.contains("flows_runs")) {
            if (assume_ladder) return error.Schema;
            return;
        }
        const has_edges = tables.contains("flows_run_parents");
        if (assume_ladder and !has_edges) return error.Schema;
        if (!op.request.dry_run and tx.writer.client.dialect == .postgres) try fenceTables(tx, has_edges);
        const candidates = if (op.request.mode == .prune)
            try pruning.prepare(arena, tx, op.result.lineage_id)
        else
            try scan.candidates(arena, tx, op.request.scope, has_edges);
        const ids = try arena.alloc([]const u8, candidates.len);
        for (candidates, ids) |candidate, *id| id.* = candidate.id;
        op.result.run_ids = ids;
        if (op.request.mode == .eligible) return;

        if (op.request.mode == .retain) try op.explain(arena, tx, has_edges);
        if (op.request.dry_run and !assume_ladder) return;
        op.phase = error.DeleteFailed;
        if (!op.request.dry_run and candidates.len != 0 and tx.writer.client.dialect == .sqlite and tables.contains("flows_plan_input_heads")) {
            var enabled = false;
            _ = try tx.execute("PRAGMA foreign_keys", &.{}, .{ .context = &enabled, .row = foreignKeys });
            if (!enabled) return error.InvalidTransaction;
        }
        if (!op.request.dry_run and op.store.retirement != null and ids.len != 0) {
            const streams = try arena.alloc([]const u8, 2 * ids.len);
            @memcpy(streams[0..ids.len], ids);
            for (ids, streams[ids.len..]) |id, *stream| {
                stream.* = @import("../journal.zig").companionRunId(arena, op.store.digest, "run-store", id) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidStatement,
                };
            }
            op.forget_ids = streams;
            try tx.afterCommit(.{ .context = op, .run = forget });
        }
        op.result.counts = try deletion.apply(arena, tx, op.store.digest, tables, candidates, .{ .dry_run = op.request.dry_run, .assume_ladder = assume_ladder });
    }

    fn explain(op: *Operation, arena: Allocator, tx: *db.Transaction, has_edges: bool) db.DatabaseError!void {
        var above: std.ArrayList([]const u8) = .empty;
        var below: std.ArrayList([]const u8) = .empty;
        for (try scan.held(arena, tx, op.request.scope, has_edges)) |row| {
            const target = if (row.for_descendant) &above else &below;
            try target.append(arena, row.id);
        }
        std.mem.sortUnstable([]const u8, above.items, {}, earlier);
        std.mem.sortUnstable([]const u8, below.items, {}, earlier);
        op.result.descendants = above.items;
        op.result.ancestors = below.items;
    }

    fn forget(context: ?*anyopaque, io: Io) db.DatabaseError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const retirement = op.store.retirement orelse return error.PublicationFailed;
        try retirement.forget(retirement.context, io, op.forget_ids);
    }
};

fn fenceTables(tx: *db.Transaction, has_edges: bool) db.DatabaseError!void {
    _ = try tx.execute("LOCK TABLE flows_runs IN SHARE ROW EXCLUSIVE MODE", &.{}, null);
    if (has_edges) _ = try tx.execute("LOCK TABLE flows_run_parents IN SHARE ROW EXCLUSIVE MODE", &.{}, null);
}

fn foreignKeys(ctx: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const enabled: *bool = @ptrCast(@alignCast(ctx orelse return error.Schema));
    if (fields.len != 1 or fields[0].value != .integer) return error.Schema;
    enabled.* = fields[0].value.integer == 1;
}

fn total(counts: []const Count, name: []const u8) u64 {
    for (counts) |row| if (std.mem.eql(u8, row.table, name)) return row.rows;
    return 0;
}

fn earlier(_: void, left: []const u8, right: []const u8) bool {
    return canonical.utf16LessThan(left, right);
}
