const std = @import("std");
const attempt = @import("../attempt_store.zig");
const database = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const backend = @import("../engine_store_sql.zig");
const runs = @import("../run_store.zig");
const wire = @import("wire.zig");

test "attempt identity and opaque state pass the bounded JSON admission" {
    var buffer: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer buffer.deinit();
    const arena = buffer.allocator();
    var value: attempt.Attempt = .{
        .id = .{ .run_id = "test🧪", .step_key_digest = "step", .attempt = 0 },
        .state = "running",
        .started_at_ms = 10,
        .checkpoint = .{ .string = "synthetic-key-receipt" },
        .meta = .null,
    };
    try std.testing.expectError(error.InvalidAttempt, wire.Row.prepare(arena, value, 12));
    value.checkpoint = .null;
    const explicit_null = try wire.Row.prepare(arena, value, 12);
    try std.testing.expectEqualStrings("null", explicit_null.fields.checkpoint.?);
    value.checkpoint = null;
    const missing = try wire.Row.prepare(arena, value, 12);
    try std.testing.expect(missing.fields.checkpoint == null);
    try std.testing.expect(!(try explicit_null.sameContent(missing, arena)));
    value.id.run_id = "test\x00invalid";
    try std.testing.expectError(error.InvalidAttempt, wire.Row.prepare(arena, value, 12));
}

test "PostgreSQL placeholders preserve the same field ordering as SQLite" {
    try std.testing.expectEqualStrings("WHERE run_id = $1 AND attempt = $3", wire.sql("WHERE run_id = ?1 AND attempt = ?3", .postgres));
    try std.testing.expectEqualStrings("WHERE run_id = ?1 AND attempt = ?3", wire.sql("WHERE run_id = ?1 AND attempt = ?3", .sqlite));
}

/// Called by the libc-linked SQLite suite with its selected trusted library.
pub fn sqliteConformance(allocator: std.mem.Allocator, io: std.Io, path: []const u8) !void {
    const Support = struct {
        fn clock(_: ?*anyopaque, _: std.Io) i64 {
            return 100;
        }
        fn observe(_: ?*anyopaque, _: database.WriteObserver.Event, _: database.DatabaseError) void {}
    };
    var library = try sqlite.Library.open(path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("SQLite test connection close failed: {t}", .{err});
    var writer: database.DurableWriter = .{
        .client = connection.service(),
        .io = io,
        .allocator = allocator,
        .observer = .{ .context = null, .event = Support.observe },
    };
    const sql: backend.SqlStore = .{ .writer = &writer };
    try sql.initialize();
    const run: runs.RunStore = .{
        .allocator = allocator,
        .io = io,
        .backend = sql.service(),
        .digest = .standard,
        .clock = .{ .context = null, .now_ms = Support.clock },
    };
    const fence: attempt.NativeRunFence = .{ .digest = .standard };
    var store = try attempt.AttemptStore.init(&writer, fence.service(), .{ .max_checkpoint_bytes = 24 });
    defer store.deinit();
    try store.initialize();
    try exerciseLifecycle(allocator, run, &store);
    try exerciseUpsertAndRollback(allocator, run, &writer, fence.service());
}

fn exerciseLifecycle(allocator: std.mem.Allocator, run: runs.RunStore, store: *attempt.AttemptStore) !void {
    const first: attempt.OwnerId = .{ .host_id = "machine", .pid = 4, .nonce = "first" };
    const next: attempt.OwnerId = .{ .host_id = "machine", .pid = 5, .nonce = "second" };
    var item: attempt.Attempt = .{
        .id = .{ .run_id = "run", .step_key_digest = "z", .attempt = 0 },
        .state = "running",
        .started_at_ms = 100,
        .meta = .{ .string = "initial metadata" },
    };
    try std.testing.expectEqual(attempt.PutResult.run_not_found, try store.put(item, first));
    try std.testing.expectEqual(attempt.PatchResult.not_found, try store.patch(item.id, .{}, first));
    try run.create("run", "null");
    try std.testing.expectEqual(attempt.PutResult.fence_lost, try store.put(item, first));
    try std.testing.expectEqual(runs.ClaimOutcome.activated, try run.claimAndOwn("run", .{}, first, 100, null));
    try std.testing.expectEqual(attempt.PutResult.inserted, try store.put(item, first));
    try std.testing.expectEqual(attempt.PutResult.existing_same, try store.put(item, first));
    item.meta = .{ .integer = 2 };
    try std.testing.expectEqual(attempt.PutResult.conflict, try store.put(item, first));
    try std.testing.expectEqual(attempt.HeartbeatResult.updated, try store.heartbeat(item.id, first, 120, .{ .integer = 5 }));
    try std.testing.expectEqual(attempt.HeartbeatResult.updated, try store.heartbeat(item.id, first, 110, .null));
    var saved = (try store.get(allocator, item.id)).?;
    defer saved.deinit();
    try std.testing.expectEqual(@as(?u64, 120), saved.value.heartbeat_at_ms);
    try std.testing.expect(saved.value.checkpoint.? == .null);
    try std.testing.expectError(error.InvalidAttempt, store.heartbeat(item.id, first, 130, .{
        .string = "this synthetic checkpoint is larger than the configured limit",
    }));

    var active_run = try run.get("run");
    defer active_run.deinit();
    try std.testing.expectEqual(runs.ClaimOutcome.activated, try run.claimAndOwn("run", active_run.row().snapshot, next, 101, .{
        .expected_owner = first,
        .checked_at_ms = 101,
        .kind = .@"same-host-pid-dead",
    }));
    const finish: attempt.FinishAttempt = .{ .id = item.id, .state = "succeeded", .finished_at_ms = 140 };
    try std.testing.expectEqual(attempt.FinishResult.fence_lost, try store.finish(finish, first));
    try std.testing.expectEqual(attempt.PatchResult.fence_lost, try store.patch(item.id, .{ .outcome = .null }, first));
    try std.testing.expectEqual(attempt.PatchResult.patched, try store.patch(item.id, .{ .outcome = .{ .integer = 9 } }, next));
    try std.testing.expectEqual(attempt.FinishResult.finished, try store.finish(finish, next));
    try std.testing.expectEqual(attempt.FinishResult.state_changed, try store.finish(finish, next));
    try std.testing.expectEqual(attempt.HeartbeatResult.state_changed, try store.heartbeat(item.id, next, 150, null));
    var final = (try store.get(allocator, item.id)).?;
    defer final.deinit();
    try std.testing.expectEqual(@as(i64, 9), final.value.outcome.?.integer);
    try std.testing.expectEqualStrings("initial metadata", final.value.meta.string);

    item.id.step_key_digest = "a";
    item.id.attempt = 2;
    _ = try store.put(item, next);
    item.id.attempt = 1;
    _ = try store.put(item, next);
    var page = try store.listRun(allocator, "run", .{ .limit = 1, .after = .{ .step_key_digest = "a", .attempt = 1 } });
    defer page.deinit();
    try std.testing.expectEqual(@as(usize, 1), page.rows.len);
    try std.testing.expectEqual(@as(u64, 2), page.rows[0].id.attempt);
    var all = try store.listRun(allocator, "run", null);
    defer all.deinit();
    try std.testing.expectEqual(@as(usize, 3), all.rows.len);
    try std.testing.expectEqualStrings("z", all.rows[2].id.step_key_digest);
    try std.testing.expectEqual(runs.TransitionOutcome.transitioned, try run.transitionOwned("run", next, .completed, null, .any));
    try std.testing.expectEqual(attempt.PatchResult.fence_lost, try store.patch(item.id, .{ .outcome = .null }, next));
}

fn exerciseUpsertAndRollback(allocator: std.mem.Allocator, run: runs.RunStore, writer: *database.DurableWriter, fence: attempt.RunFence) !void {
    var store = try attempt.AttemptStore.init(writer, fence, .{
        .put_mode = .upsert,
        .in_progress_states = &.{ "running", "waiting" },
    });
    defer store.deinit();
    const owner: attempt.OwnerId = .{ .host_id = "machine", .pid = 6, .nonce = "upsert" };
    var item: attempt.Attempt = .{
        .id = .{ .run_id = "upsert", .step_key_digest = "step", .attempt = 1 },
        .state = "waiting",
        .started_at_ms = 100,
        .meta = .null,
    };
    try run.create(item.id.run_id, "null");
    try std.testing.expectEqual(runs.ClaimOutcome.activated, try run.claimAndOwn(item.id.run_id, .{}, owner, 100, null));
    try std.testing.expectEqual(attempt.PutResult.inserted, try store.put(item, owner));
    try std.testing.expectEqual(attempt.PutResult.upserted, try store.put(item, owner));
    item.meta = .{ .integer = 7 };
    try std.testing.expectEqual(attempt.PutResult.upserted, try store.put(item, owner));

    const Rollback = struct {
        store: *attempt.AttemptStore,
        id: attempt.AttemptId,
        owner: attempt.OwnerId,
        attempted: bool = false,

        fn write(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            const result = self.store.patchIn(tx, self.id, .{ .meta = .{ .integer = 99 } }, self.owner) catch return error.InvalidStatement;
            if (result != .patched) return error.InvalidStatement;
            self.attempted = true;
            return error.Constraint;
        }
    };
    var rollback: Rollback = .{ .store = &store, .id = item.id, .owner = owner };
    try std.testing.expectError(error.Constraint, writer.write(.{ .context = &rollback, .run = Rollback.write }));
    try std.testing.expect(rollback.attempted);

    var saved = (try store.get(allocator, item.id)).?;
    defer saved.deinit();
    try std.testing.expectEqual(@as(i64, 7), saved.value.meta.integer);
    try std.testing.expectError(error.InvalidAttempt, store.finish(.{ .id = item.id, .state = "running", .finished_at_ms = 140 }, owner));
    try std.testing.expectEqual(attempt.FinishResult.finished, try store.finish(.{ .id = item.id, .state = "failed", .finished_at_ms = 140 }, owner));
    try std.testing.expectEqual(attempt.PutResult.conflict, try store.put(item, owner));
    try std.testing.expectEqual(attempt.PatchResult.patched, try store.patch(item.id, .{ .meta = .null }, owner));
}
