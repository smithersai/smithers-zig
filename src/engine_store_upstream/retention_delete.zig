//! Shared table inventory and child-first deletion for a managed retention write.
const std = @import("std");
const db = @import("../database.zig");
const crypto = @import("../crypto.zig");
const journal = @import("../journal.zig");
const scan = @import("retention_scan.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Error = db.DatabaseError;

pub const chunk_size = 500;
pub const Table = struct { name: []const u8, column: []const u8, ladder: bool, companions: bool = false };
pub const run_scoped_tables: []const Table = &.{
    .{ .name = "flows_deferred_completions", .column = "execution_id", .ladder = true },
    .{ .name = "flows_clock_deadlines", .column = "execution_id", .ladder = true },
    .{ .name = "flows_attempts", .column = "run_id", .ladder = true },
    .{ .name = "flows_journal_events", .column = "run_id", .ladder = true, .companions = true },
    .{ .name = "flows_journal_checkpoints", .column = "run_id", .ladder = true, .companions = true },
    .{ .name = "flows_journal_dedup", .column = "run_id", .ladder = true, .companions = true },
    .{ .name = "flows_journal_generations", .column = "run_id", .ladder = false, .companions = true },
    .{ .name = "flows_consensus_leases", .column = "run_id", .ladder = true },
    .{ .name = "flows_step_cache_recorded", .column = "recorded_run_id", .ladder = true },
    .{ .name = "flows_time_travel_archive", .column = "run_id", .ladder = false },
    .{ .name = "flows_time_travel_snapshots", .column = "run_id", .ladder = false },
    .{ .name = "flows_time_travel_audits", .column = "run_id", .ladder = false },
    .{ .name = "flows_time_travel_edges", .column = "child_run_id", .ladder = false },
    .{ .name = "control_signal_commands", .column = "run_id", .ladder = false },
    .{ .name = "control_tokens", .column = "run_id", .ladder = false },
    .{ .name = "control_run_resumes", .column = "run_id", .ladder = false },
    .{ .name = "control_run_messages", .column = "run_id", .ladder = false },
    .{ .name = "control_runs", .column = "run_id", .ladder = false },
};

pub const Count = struct { table: []const u8, rows: u64 };
pub const Options = struct { dry_run: bool, assume_ladder: bool };

pub fn apply(arena: Allocator, tx: *Tx, digest: crypto.Digest, installed: scan.Tables, candidates: []const scan.Candidate, options: Options) Error![]const Count {
    if (candidates.len == 0) {
        if (options.assume_ladder) for (run_scoped_tables) |table| {
            if (table.ladder and !installed.contains(table.name)) return error.Schema;
        };
        return &.{};
    }
    const ids = try arena.alloc([]const u8, 2 * candidates.len);
    for (candidates, ids[0..candidates.len], ids[candidates.len..]) |candidate, *id, *companion| {
        id.* = candidate.id;
        companion.* = journal.companionRunId(arena, digest, "run-store", candidate.id) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidStatement,
        };
    }
    var affected: std.ArrayList(Count) = .empty;
    if (installed.contains("flows_time_travel_receipts") and installed.contains("flows_time_travel_audits")) {
        const target: Target = .{
            .table = "flows_time_travel_receipts",
            .column = "audit_id",
            .relation = .{ .table = "flows_time_travel_audits", .key = "id", .owner = "run_id" },
        };
        try count(arena, tx, ids[0..candidates.len], target, &affected);
    }
    for (run_scoped_tables) |table| {
        if (!(options.assume_ladder and table.ladder) and !installed.contains(table.name)) continue;
        const addresses = if (table.companions) ids else ids[0..candidates.len];
        try count(arena, tx, addresses, .{ .table = table.name, .column = table.column }, &affected);
    }
    if (!options.dry_run) {
        if (installed.contains("flows_time_travel_receipts") and installed.contains("flows_time_travel_audits")) {
            _ = try execute(arena, tx, ids[0..candidates.len], .{
                .table = "flows_time_travel_receipts",
                .column = "audit_id",
                .relation = .{ .table = "flows_time_travel_audits", .key = "id", .owner = "run_id" },
            }, false);
        }
        for (run_scoped_tables) |table| {
            if (!(options.assume_ladder and table.ladder) and !installed.contains(table.name)) continue;
            const addresses = if (table.companions) ids else ids[0..candidates.len];
            _ = try execute(arena, tx, addresses, .{ .table = table.name, .column = table.column }, false);
        }
        const ordered = try arena.dupe(scan.Candidate, candidates);
        std.mem.sortUnstable(scan.Candidate, ordered, {}, deeper);
        var offset: usize = 0;
        while (offset < ordered.len) {
            var end = offset + 1;
            while (end < ordered.len and ordered[end].depth == ordered[offset].depth) end += 1;
            const group_size = end - offset;
            for (ordered[offset..end], ids[0..group_size]) |candidate, *id| id.* = candidate.id;
            const removed = try execute(arena, tx, ids[0..group_size], .{ .table = "flows_runs", .column = "run_id" }, false);
            if (removed != group_size) return error.Constraint;
            offset = end;
        }
    }
    try affected.append(arena, .{ .table = "flows_runs", .rows = candidates.len });
    return affected.items;
}

const Target = struct {
    table: []const u8,
    column: []const u8,
    relation: ?struct { table: []const u8, key: []const u8, owner: []const u8 } = null,
};

fn count(arena: Allocator, tx: *Tx, ids: []const []const u8, target: Target, affected: *std.ArrayList(Count)) Error!void {
    const rows = try execute(arena, tx, ids, target, true);
    if (rows != 0) try affected.append(arena, .{ .table = target.table, .rows = rows });
}

fn execute(arena: Allocator, tx: *Tx, ids: []const []const u8, target: Target, count_only: bool) Error!u64 {
    const list = switch (tx.writer.client.dialect) {
        .sqlite => "SELECT value FROM json_each(?1)",
        .postgres => "SELECT json_array_elements_text($1::json)",
    };
    const selection = if (target.relation) |relation|
        try std.fmt.allocPrint(arena, "SELECT {s} FROM {s} WHERE {s} IN ({s})", .{ relation.key, relation.table, relation.owner, list })
    else
        list;
    defer if (target.relation != null) arena.free(selection);
    const prefix = if (count_only) "SELECT count(*)" else "DELETE";
    const query = try std.fmt.allocPrint(arena, "{s} FROM {s} WHERE {s} IN ({s})", .{ prefix, target.table, target.column, selection });
    defer arena.free(query);

    var total: u64 = 0;
    var offset: usize = 0;
    // Batches use a JSON array of bound identities so no identifier becomes SQL.
    while (offset < ids.len) {
        const end = @min(offset + chunk_size, ids.len);
        const json = try std.json.Stringify.valueAlloc(arena, ids[offset..end], .{});
        defer arena.free(json);
        var rows: Scalar = .{};
        const affected = try tx.execute(query, &.{.{ .text = json }}, if (count_only) .{ .context = &rows, .row = Scalar.row } else null);
        const value = if (count_only) rows.value orelse return error.Schema else affected;
        total = std.math.add(u64, total, value) catch return error.Schema;
        offset = end;
    }
    return total;
}

const Scalar = struct {
    value: ?u64 = null,

    fn row(ctx: ?*anyopaque, fields: []const db.Field) Error!void {
        const found: *Scalar = @ptrCast(@alignCast(ctx orelse return error.Schema));
        if (found.value != null or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer < 0)
            return error.Schema;
        found.value = @intCast(fields[0].value.integer);
    }
};

fn deeper(_: void, left: scan.Candidate, right: scan.Candidate) bool {
    return left.depth > right.depth;
}
