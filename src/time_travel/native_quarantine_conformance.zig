const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const engine = @import("../engine_store_sql.zig");
const runs = @import("../run_store.zig");
const travel = @import("../time_travel.zig");
const rewind = @import("rewind_store.zig");

const Support = struct {
    fn clock(_: ?*anyopaque, _: std.Io) i64 {
        return 100;
    }

    fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
};

const frame: travel.Frame = .{ .lineage_id = "root", .seq = 1 };
const first_owner: runs.OwnerId = .{ .host_id = "machine", .pid = 1, .nonce = "first" };
const retry_owner: runs.OwnerId = .{ .host_id = "machine", .pid = 2, .nonce = "recovery" };

pub fn sqliteNativeQuarantineConformance(allocator: std.mem.Allocator, io: std.Io, lib_path: []const u8) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &path);
    const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/quarantine.sqlite", .{path[0..len]}, 0);
    defer allocator.free(filename);
    var library = try sqlite.Library.open(lib_path);
    defer library.close();
    var first = try sqlite.Connection.open(&library, io, filename, .{});
    defer first.close() catch |err| std.log.err("closing first quarantine test SQLite connection: {t}", .{err});
    var second = try sqlite.Connection.open(&library, io, filename, .{});
    defer second.close() catch |err| std.log.err("closing second quarantine test SQLite connection: {t}", .{err});
    const observer: db.WriteObserver = .{ .context = null, .event = Support.observe };
    var writer_a: db.DurableWriter = .{ .client = first.service(), .io = io, .allocator = allocator, .observer = observer };
    var writer_b: db.DurableWriter = .{ .client = second.service(), .io = io, .allocator = allocator, .observer = observer };
    const sql_a: engine.SqlStore = .{ .writer = &writer_a };
    const sql_b: engine.SqlStore = .{ .writer = &writer_b };
    try sql_a.initialize();
    const quarantine: travel.NativeRunQuarantine = .{ .store = &sql_a, .digest = .standard };
    const audit_store: rewind.SqlRewindStore = .{ .writer = &writer_a, .quarantine = quarantine.service() };
    try audit_store.initialize();
    const run_store: runs.RunStore = .{
        .allocator = allocator,
        .io = io,
        .backend = sql_b.service(),
        .digest = .standard,
        .clock = .{ .context = null, .now_ms = Support.clock },
    };
    try exerciseWaitAndClaim(run_store, audit_store, allocator);
    try exerciseRecoveryFence(run_store, audit_store);
    try exerciseRollback(run_store, audit_store, allocator);
}

fn exerciseWaitAndClaim(store: runs.RunStore, audits: rewind.SqlRewindStore, allocator: std.mem.Allocator) !void {
    const id = "parked";
    const initial: rewind.Audit = .{ .id = "begin", .run_id = id, .frame = frame, .status = .in_progress };
    const next: rewind.Audit = .{ .id = "second", .run_id = id, .frame = frame, .status = .in_progress };
    const key = try store.key(id);
    _ = try store.backend.commit(allocator, store.io, &key, null, "{\"runId\":\"parked\",\"createdAtMs\":100,\"stateJson\":\"null\"}");
    var legacy = try store.get(id);
    defer legacy.deinit();
    try std.testing.expect(legacy.row().waiting == null and legacy.row().rewindAuditId == null);
    try std.testing.expectEqual(runs.ClaimOutcome.activated, try store.claimAndOwn(id, legacy.row().snapshot, first_owner, 100, null));

    const prior: runs.Waiting = .{ .reason = "timer", .wakeAt = 400, .token = "timer-token", .request = "{\"step\":1}" };
    try std.testing.expectEqual(runs.TransitionOutcome.transitioned, try store.parkOwned(id, first_owner, null, .any, prior));
    var suspended = try store.get(id);
    defer suspended.deinit();
    var before = (try store.backend.load(allocator, store.io, &key)).?;
    defer before.deinit(allocator);

    try audits.writeAudit(initial);
    try std.testing.expectError(error.RevisionConflict, store.backend.commit(allocator, store.io, &key, before.revision, before.bytes));
    var frozen = try store.get(id);
    defer frozen.deinit();
    try std.testing.expectEqualStrings(initial.id, frozen.row().rewindAuditId.?);
    try std.testing.expectEqual(before.revision + 1, frozen.revision);
    try std.testing.expectEqual(runs.ClaimOutcome.quarantined, try store.claim(id, suspended.row().snapshot, first_owner, 100));
    try std.testing.expectEqual(runs.ClaimOutcome.quarantined, try store.claimAndOwn(id, suspended.row().snapshot, first_owner, 100, null));
    try std.testing.expectEqual(runs.ActivateOutcome.quarantined, try store.activate(id, first_owner, 100, suspended.row().snapshot));
    try std.testing.expectEqual(runs.ClaimOutcome.quarantined, try store.claimAndOwnForRewind(id, suspended.row().snapshot, retry_owner, 100, null, "other"));
    try std.testing.expectEqual(runs.ClaimOutcome.activated, try store.claimAndOwnForRewind(id, suspended.row().snapshot, retry_owner, 100, null, initial.id));
    try std.testing.expectEqual(runs.TransitionOutcome.guard_failed, try store.parkOwned(id, retry_owner, null, .any, .{ .reason = "replacement" }));
    try std.testing.expectEqual(runs.TransitionOutcome.transitioned, try store.transitionOwned(id, retry_owner, .suspended, null, .any));
    try audits.updateAudit(initial.id, .{ .status = .failed });
    var restored = try store.get(id);
    defer restored.deinit();
    try std.testing.expect(restored.row().rewindAuditId == null);
    try std.testing.expectEqualDeep(prior, restored.row().waiting.?);

    const granted = try store.claim(id, restored.row().snapshot, first_owner, 100);
    try std.testing.expectEqual(@as(i64, 100), granted.claimed);
    try std.testing.expectError(error.Busy, audits.writeAudit(next));
    try std.testing.expectEqual(runs.ActivateOutcome.activated, try store.activate(id, first_owner, granted.claimed, restored.row().snapshot));
    try audits.writeAudit(next);
    try std.testing.expectError(error.Busy, audits.updateAudit(initial.id, .{ .status = .in_progress }));
    try audits.updateAudit(initial.id, .{ .status = .completed });
    var newer = try store.get(id);
    defer newer.deinit();
    try std.testing.expectEqualStrings(next.id, newer.row().rewindAuditId.?);
    try audits.updateAudit(next.id, .{ .status = .completed });
    var cleared = try store.get(id);
    defer cleared.deinit();
    try std.testing.expect(cleared.row().rewindAuditId == null and cleared.row().waiting == null);
    try std.testing.expectEqualStrings("null", cleared.row().stateJson);

    try audits.updateAudit(next.id, .{ .status = .in_progress });
    try std.testing.expectEqual(runs.ClaimOutcome.quarantined, try store.claimAndOwn(id, cleared.row().snapshot, first_owner, 100, null));
    try audits.updateAudit(next.id, .{ .status = .failed });
}

fn exerciseRecoveryFence(store: runs.RunStore, audits: rewind.SqlRewindStore) !void {
    const id = "owned";
    const audit: rewind.Audit = .{ .id = "reclaim", .run_id = id, .frame = frame, .status = .in_progress };
    try store.create(id, "{}");
    try std.testing.expectEqual(runs.ClaimOutcome.activated, try store.claimAndOwn(id, .{}, first_owner, 100, null));
    var active = try store.get(id);
    defer active.deinit();
    try audits.writeAudit(audit);
    const snapshot = active.row().snapshot;
    try std.testing.expectEqual(runs.ClaimOutcome.heartbeat_fresh, try store.claimAndOwnForRewind(id, snapshot, retry_owner, 101, null, audit.id));
    const evidence: runs.ownership.LivenessEvidence = .{ .expected_owner = first_owner, .checked_at_ms = 101, .kind = .@"same-host-pid-dead" };
    try std.testing.expectEqual(runs.ClaimOutcome.quarantined, try store.claimAndOwn(id, snapshot, retry_owner, 101, evidence));
    try std.testing.expectEqual(runs.ClaimOutcome.activated, try store.claimAndOwnForRewind(id, snapshot, retry_owner, 101, evidence, audit.id));
    try std.testing.expectEqual(runs.HeartbeatOutcome.fence_lost, try store.heartbeat(id, first_owner, 101, false));
    try std.testing.expectEqual(runs.HeartbeatOutcome.updated, try store.heartbeat(id, retry_owner, 102, false));
    try audits.updateAudit(audit.id, .{ .status = .completed });
    var settled = try store.get(id);
    defer settled.deinit();
    try std.testing.expectEqual(runs.ClaimOutcome.quarantined, try store.claimAndOwnForRewind(id, settled.row().snapshot, retry_owner, 102, null, audit.id));
}

fn exerciseRollback(store: runs.RunStore, audits: rewind.SqlRewindStore, allocator: std.mem.Allocator) !void {
    const Rollback = struct {
        audit_store: rewind.SqlRewindStore,
        staged: bool = false,

        fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            state.audit_store.writeAuditIn(tx, .{ .id = "aborted", .run_id = "rollback", .frame = frame, .status = .in_progress }) catch return error.InvalidStatement;
            state.staged = true;
            return error.Constraint;
        }
    };
    try store.create("rollback", "{}");
    var change: Rollback = .{ .audit_store = audits };
    try std.testing.expectError(error.Constraint, audits.writer.write(.{ .context = &change, .run = Rollback.run }));
    try std.testing.expect(change.staged);
    try std.testing.expectError(error.Unknown, audits.writeAudit(.{ .id = "unknown", .run_id = "missing", .frame = frame, .status = .in_progress }));
    var pending = try audits.pendingAudits(allocator);
    defer pending.deinit();
    try std.testing.expectEqual(@as(usize, 0), pending.items.len);
    try std.testing.expectEqual(runs.ClaimOutcome.activated, try store.claimAndOwn("rollback", .{}, first_owner, 100, null));
}
