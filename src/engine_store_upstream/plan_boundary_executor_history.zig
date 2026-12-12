//! Source-shaped cache conflict evidence and durable workspace failure guards.
const std = @import("std");
const db = @import("../database.zig");
const attempts = @import("action_attempt.zig");
const scheduler = @import("plan_scheduler.zig");
const publisher = @import("step_cache_publish.zig");
const sql = @import("step_cache_replay_sql.zig");
const barrier = @import("step_cache_fold_sql.zig");
const generation = @import("step_cache_publish_sql.zig").generation;
const provenance = @import("provenance.zig");

const Allocator = std.mem.Allocator;
const JSON = std.json.Value;
const Tx = db.Transaction;
const DbError = db.DatabaseError;
const Error = scheduler.Error;

pub const Conflict = struct {
    fence: publisher.Fence,
    key: [64]u8,
    attempted_seq: u64,
    finished_at_ms: i64,
    nondeterministic: bool,
};

/// Persistence has already reported a conflicting first writer. This
/// transaction records the scoped policy verdict before returning it.
pub fn recordConflict(store: publisher.Publisher, allocator: Allocator, conflict: Conflict) Error!void {
    var operation: Operation = .{ .store = store, .allocator = allocator, .conflict = conflict };
    store.journal_store.writer.write(.{ .context = &operation, .run = Operation.run }) catch |err| return switch (err) {
        error.OutOfMemory, error.Canceled => |failure| failure,
        else => error.DispatchFailed,
    };
}

const Operation = struct {
    store: publisher.Publisher,
    allocator: Allocator,
    conflict: Conflict,

    fn run(context: ?*anyopaque, tx: *Tx) DbError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const scope = op.conflict.fence.scope;
        const strategy = op.store.consensus;
        if (!try scope.matches(tx) or !try strategy.vtable.guard(strategy.context, tx, scope.execution, scope.owner)) return error.Canceled;
        try barrier.holdSnapshot(tx);
        if (try generation(tx, scope.execution) != op.conflict.fence.generation) return error.Canceled;

        var arena: std.heap.ArenaAllocator = .init(op.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const head = try sql.head(tx, scratch, &op.conflict.key);
        const existing = if (head == .ready) head.ready.row else null;
        const lineage = try provenance.journalLineage(scratch, scope.execution);
        const meta = try provenance.object(scratch, &.{.{ "lineageId", text(lineage) }});
        const Event = struct { source_id: []const u8, source_seq: ?u64, kind: []const u8, payload: JSON };
        const details: Event = if (op.conflict.nondeterministic) blk: {
            const recorded_run: JSON = if (existing) |row| text(row.recorded_by.run_id) else .null;
            const recorded_seq: JSON = if (existing) |row| .{ .integer = @intCast(row.recorded_by.event_seq) } else .null;
            const source = if (existing) |row|
                try std.fmt.allocPrint(scratch, "cache:{s}:conflict_first_writer:{s}:{d}", .{ &op.conflict.key, row.recorded_by.run_id, row.recorded_by.event_seq })
            else
                try std.fmt.allocPrint(scratch, "cache:{s}:conflict_first_writer", .{&op.conflict.key});
            break :blk .{
                .source_id = source,
                .source_seq = @as(?u64, 0),
                .kind = @as([]const u8, "flows.engine.cache-provenance"),
                .payload = try provenance.object(scratch, &.{
                    .{ "keyDigest", text(&op.conflict.key) },
                    .{ "action", text("conflict_first_writer") },
                    .{ "recordedRunId", recorded_run },
                    .{ "recordedEventSeq", recorded_seq },
                }),
            };
        } else .{
            .source_id = "flows/engine-store/inconsistency",
            .source_seq = @as(?u64, null),
            .kind = @as([]const u8, "flows.engine.cache-conflict"),
            .payload = try provenance.object(scratch, &.{
                .{ "cacheKey", text(&op.conflict.key) },
                .{ "verdict", text("fail") },
                .{ "existing", if (existing) |row|
                    try coordinate(scratch, row.recorded_by.run_id, row.recorded_by.event_seq, @intCast(row.created_at_ms))
                else
                    .null },
                .{ "attempted", try coordinate(scratch, scope.execution, op.conflict.attempted_seq, op.conflict.finished_at_ms) },
            }),
        };
        _ = op.store.journal_store.appendInTransaction(tx, scratch, .{
            .run_id = scope.execution,
            .source_id = details.source_id,
            .source_seq = details.source_seq,
            .event_type = details.kind,
            .payload = details.payload,
            .meta = meta,
        }, .{ .owned = scope.owner }, op.store.journal_services) catch |err| {
            return switch (err) {
                error.OutOfMemory, error.Canceled => |failure| failure,
                error.FenceLost => error.Canceled,
                else => error.InvalidStatement,
            };
        };
    }
};

fn coordinate(allocator: Allocator, run: []const u8, seq: u64, created_at: i64) Allocator.Error!JSON {
    return provenance.object(allocator, &.{
        .{ "recordedRunId", text(run) },
        .{ "recordedEventSeq", .{ .integer = @intCast(seq) } },
        .{ "createdAtMs", .{ .integer = created_at } },
    });
}

/// Mirrors WorkspaceSandbox.isMaterializationConflict for inert Cause JSON.
/// Interruption takes precedence even when the Cause also contains a fault.
pub fn classifyFailure(allocator: Allocator, raw: []const u8) Error!enum { failed, conflicted } {
    var cause = attempts.cause.Owned.parse(allocator, raw, .recorded) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSettlement,
    };
    defer cause.deinit();
    var conflicted = false;
    for (cause.reasons) |reason| switch (reason.cause) {
        .interrupt => return error.Canceled,
        .fail => |value| conflicted = conflicted or isMaterializationConflict(value),
        .die => {},
    };
    return if (conflicted) .conflicted else .failed;
}

fn isMaterializationConflict(value: JSON) bool {
    if (value != .object or value.object.count() != 3) return false;
    const fields = value.object;
    const tag = fields.get("_tag") orelse return false;
    if (tag != .string or !std.mem.eql(u8, tag.string, "@smthrs/engine-store/MaterializationConflict")) return false;
    const message = fields.get("message") orelse return false;
    const paths = fields.get("paths") orelse return false;
    if (!validText(message, 16_384) or paths != .array or paths.array.items.len > 1024) return false;
    for (paths.array.items) |path| if (!validText(path, 4096)) return false;
    return true;
}

fn validText(value: JSON, max_units: usize) bool {
    if (value != .string or value.string.len == 0) return false;
    var cursor = (std.unicode.Wtf8View.init(value.string) catch return false).iterator();
    var units: usize = 0;
    while (cursor.nextCodepoint()) |point| {
        units += if (point <= 0xffff) @as(usize, 1) else 2;
        if (units > max_units) return false;
    }
    return true;
}

fn text(value: []const u8) JSON {
    return .{ .string = value };
}
