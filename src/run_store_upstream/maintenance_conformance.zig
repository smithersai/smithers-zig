//! Claim recovery, durable cancellation and guarded state writes across both engines.
const std = @import("std");
const db = @import("../database.zig");
const live_journal = @import("../journal_upstream_store.zig");
const journal = @import("../journal.zig");
const native = @import("../run_store_upstream.zig");

const Allocator = std.mem.Allocator;
const Error = db.DatabaseError;
const Tx = db.Transaction;
const testing = std.testing;
const owner: native.OwnerId = .{ .host_id = "fixture-owner", .pid = 43, .nonce = "owner" };
const peer: native.OwnerId = .{ .host_id = "fixture-peer", .pid = 31, .nonce = "successor" };
const initial: native.Snapshot = .{};
const original = "{ \"x\": true }";
const updated = "[2, { \"state\": \"verbatim\" }]";

pub fn run(allocator: Allocator, store: native.Store, journal_store: live_journal.Store, time: *i64) !void {
    try recovery(allocator, store, journal_store, time);
    try cancellation(allocator, store, journal_store, time);
    try lineage(allocator, store);
    try rollback(allocator, store, journal_store, time);
}

fn recovery(allocator: Allocator, store: native.Store, journal_store: live_journal.Store, time: *i64) !void {
    time.* = 500;
    const id = "recover-pending";
    try expect(store, id, .{ .create = original }, .created);
    try expect(store, id, .{ .claim = .{ .claimant = peer, .expected = initial, .now_ms = time.* } }, .{ .claim = .{ .claimed = 500 } });
    time.* += 30_000;
    var input: native.RecoverRequest = .{
        .claim = .{ .claimant = peer, .claimed_at_ms = 500 },
        .observer = owner,
        .now_ms = time.*,
        .evidence = .{ .expected_owner = peer, .checked_at_ms = time.*, .kind = .@"lease-expired" },
    };
    try expect(store, "missing recovery", .{ .recover_claim = input }, .{ .recover_claim = .not_found });
    try expect(store, id, .{ .recover_claim = input }, .{ .recover_claim = .claim_fresh });
    input.claim.claimed_at_ms = 501;
    try expect(store, id, .{ .recover_claim = input }, .{ .recover_claim = .claim_changed });
    input.claim.claimed_at_ms = 500;
    input.now_ms += 1;
    try expect(store, id, .{ .recover_claim = input }, .{ .recover_claim = .liveness_unconfirmed });
    input.evidence.checked_at_ms = input.now_ms;
    input.evidence.kind = .@"same-host-pid-dead";
    try expect(store, id, .{ .recover_claim = input }, .{ .recover_claim = .liveness_unconfirmed });
    input.evidence.kind = .@"cross-host-unreachable-stale";
    var unavailable = store;
    var vtable = unavailable.consensus.vtable.*;
    vtable.recover = null;
    unavailable.consensus.vtable = &vtable;
    try testing.expectError(error.PersistenceFailed, unavailable.apply(id, .{ .recover_claim = input }));
    try expect(store, id, .{ .recover_claim = input }, .{ .recover_claim = .recovered });
    try expect(store, id, .{ .recover_claim = input }, .{ .recover_claim = .claim_changed });
    var open = try store.get(allocator, id);
    defer open.deinit();
    try testing.expectEqualDeep(initial, open.row.snapshot);
    try testing.expectEqual(@as(?@import("model.zig").Claim, null), open.row.claim);
    try expectFacts(allocator, journal_store, id, &.{ "claimed", "expired" });

    const running_id = "recover-takeover";
    try expect(store, running_id, .{ .create = "{}" }, .created);
    try expect(store, running_id, .{ .claim_and_own = .{ .claim = .{ .claimant = owner, .expected = initial, .now_ms = time.* } } }, .{ .claim_and_own = .activated });
    var before = try store.get(allocator, running_id);
    defer before.deinit();
    time.* += 30_001;
    const stamp = time.*;
    try expect(store, running_id, .{ .steal = .{
        .claim = .{ .expected = before.row.snapshot, .claimant = peer, .now_ms = stamp },
        .evidence = .{ .expected_owner = owner, .checked_at_ms = stamp, .kind = .@"lease-expired" },
    } }, .{ .steal = .{ .claimed = stamp } });
    time.* += 30_001;
    input.claim.claimed_at_ms = stamp;
    input.now_ms = time.*;
    input.evidence.checked_at_ms = time.*;
    try expect(store, running_id, .{ .recover_claim = input }, .{ .recover_claim = .recovered });
    try expect(store, running_id, .{ .reconfirm = .{ .owner = owner, .now_ms = time.* } }, .{ .reconfirm = .updated });
    var restored = try store.get(allocator, running_id);
    defer restored.deinit();
    try testing.expect(restored.row.snapshot.owner.?.eql(owner));
    try testing.expectEqual(@as(?i64, time.*), restored.row.snapshot.heartbeatAtMs);
    try testing.expectEqual(@as(?@import("model.zig").Claim, null), restored.row.claim);
    try expectFacts(allocator, journal_store, running_id, &.{ "claimed", "activated", "stolen", "expired" });
}

fn cancellation(allocator: Allocator, store: native.Store, journal_store: live_journal.Store, time: *i64) !void {
    const id = "cancel-round";
    time.* = 300;
    try expect(store, id, .{ .create = original }, .created);
    try expect(store, "missing cancellation", .{ .request_cancel = 70_000 }, .{ .request_cancel = .not_found });
    try expect(store, id, .{ .acknowledge_cancel = .{ .owner = owner, .now_ms = 20 } }, .{ .acknowledge_cancel = false });
    try expect(store, id, .{ .request_cancel = 70_000 }, .{ .request_cancel = .{ .requested = 70_000 } });
    try expect(store, id, .{ .request_cancel = 80 }, .{ .request_cancel = .{ .already_requested = 70_000 } });
    try expect(store, id, .{ .claim_and_own = .{ .claim = .{ .claimant = owner, .expected = initial, .now_ms = time.* } } }, .{ .claim_and_own = .activated });
    try expect(store, id, .{ .acknowledge_cancel = .{ .owner = peer, .now_ms = 20 } }, .{ .acknowledge_cancel = false });
    try expect(store, id, .{ .acknowledge_cancel = .{ .owner = owner, .now_ms = 20 } }, .{ .acknowledge_cancel = true });
    try expect(store, id, .{ .acknowledge_cancel = .{ .owner = owner, .now_ms = 80_000 } }, .{ .acknowledge_cancel = true });
    try expect(store, id, .{ .transition_owned = .{ .owner = owner, .to = .running, .state_json = updated, .guard = .{ .cancel_requested = .absent } } }, .{ .transition_owned = .guard_failed });
    try expect(store, id, .{ .transition_owned = .{ .owner = peer, .to = .running, .state_json = updated } }, .{ .transition_owned = .fence_lost });
    try testing.expectError(error.InvalidRun, store.apply(id, .{ .transition_owned = .{ .owner = owner, .to = .running, .state_json = "invalid" } }));
    try expect(store, id, .{ .transition_owned = .{ .owner = owner, .to = .running, .state_json = updated, .guard = .{ .cancel_requested = .present } } }, .{ .transition_owned = .transitioned });
    var running = try store.get(allocator, id);
    defer running.deinit();
    try testing.expectEqual(@as(?i64, 70_000), running.row.cancel_requested_at_ms);
    try testing.expectEqual(@as(i64, 20), running.row.cancel_acknowledgment.?.observed_at_ms);
    try testing.expect(running.row.cancel_acknowledgment.?.owner.eql(owner));
    try testing.expectEqualStrings(updated, running.row.state_json);
    try expectFacts(allocator, journal_store, id, &.{ "claimed", "activated" });

    try testing.expectError(error.InvalidRun, store.apply(id, .{ .transition_owned = .{ .owner = owner, .to = .pending } }));
    try expect(store, id, .{ .transition_owned = .{ .owner = owner, .to = .pending, .state_json = "[2,{\"state\":\"verbatim\"}]", .guard = .{ .restore_pending = true } } }, .{ .transition_owned = .guard_failed });
    try expect(store, id, .{ .transition_owned = .{ .owner = owner, .to = .pending, .state_json = updated, .guard = .{ .restore_pending = true } } }, .{ .transition_owned = .transitioned });
    try expect(store, id, .{ .heartbeat = .{ .owner = owner, .now_ms = time.* } }, .{ .heartbeat = .fence_lost });
    try expect(store, id, .{ .claim_and_own = .{ .claim = .{ .claimant = peer, .expected = initial, .now_ms = time.* } } }, .{ .claim_and_own = .activated });
    try expect(store, id, .{ .transition_owned = .{ .owner = peer, .to = .cancelled, .state_json = original, .guard = .{ .cancel_requested = .present } } }, .{ .transition_owned = .transitioned });
    try expect(store, id, .{ .request_cancel = 90_000 }, .{ .request_cancel = .{ .terminal = .cancelled } });
    try expect(store, id, .{ .acknowledge_cancel = .{ .owner = peer, .now_ms = time.* } }, .{ .acknowledge_cancel = false });
    var terminal = try store.get(allocator, id);
    defer terminal.deinit();
    try testing.expectEqualStrings(original, terminal.row.state_json);
    try testing.expectEqual(@as(?i64, time.*), terminal.row.finished_at_ms);
    try testing.expectEqualDeep(native.Snapshot{ .status = .cancelled }, terminal.row.snapshot);
    try testing.expect(terminal.row.cancel_acknowledgment.?.owner.eql(owner));
    try testing.expectEqual(@as(i64, 20), terminal.row.cancel_acknowledgment.?.observed_at_ms);
    try expectFacts(allocator, journal_store, id, &.{ "claimed", "activated", "released", "claimed", "activated", "released" });
}

fn lineage(allocator: Allocator, store: native.Store) !void {
    try store.writer.write(.{ .context = null, .run = seedLineage });
    try expect(store, "missing-lineage", .{ .request_cancel_lineage = 600 }, .{ .request_cancel_lineage = .not_found });
    try expect(store, "early-round", .{ .request_cancel = 601 }, .{ .request_cancel = .{ .requested = 601 } });
    try expect(store, "late-round", .{ .request_cancel_lineage = 602 }, .{ .request_cancel_lineage = .{ .requested = 602 } });
    try expect(store, "root-round", .{ .request_cancel_lineage = 603 }, .{ .request_cancel_lineage = .{ .already_requested = 602 } });
    var unrelated = try store.get(allocator, "parent-only");
    defer unrelated.deinit();
    try testing.expectEqual(@as(?i64, null), unrelated.row.cancel_requested_at_ms);
    var root = try store.get(allocator, "root-round");
    defer root.deinit();
    try testing.expectEqual(@as(?i64, null), root.row.cancel_requested_at_ms);
    try store.writer.write(.{ .context = null, .run = settleLineage });
    try expect(store, "early-round", .{ .request_cancel_lineage = 604 }, .{ .request_cancel_lineage = .{ .terminal = .failed } });
}

fn rollback(allocator: Allocator, store: native.Store, journal_store: live_journal.Store, time: *i64) !void {
    const id = "rolled-back-cancel";
    time.* = 800;
    try expect(store, id, .{ .create = original }, .created);
    try expect(store, id, .{ .claim_and_own = .{ .claim = .{ .claimant = owner, .expected = initial, .now_ms = time.* } } }, .{ .claim_and_own = .activated });
    var scope: Rollback = .{ .store = store, .allocator = allocator };
    var before = try store.get(allocator, id);
    defer before.deinit();
    try testing.expectError(error.Canceled, store.writer.write(.{ .context = &scope, .run = Rollback.apply }));
    var after = try store.get(allocator, id);
    defer after.deinit();
    try testing.expectEqualDeep(before.row.position, after.row.position);
    try testing.expectEqual(@as(?i64, null), after.row.cancel_requested_at_ms);
    try testing.expectEqual(@as(?native.CancellationAcknowledgment, null), after.row.cancel_acknowledgment);
    try testing.expectEqualStrings(original, after.row.state_json);
    try expect(store, id, .{ .heartbeat = .{ .owner = owner, .now_ms = time.* } }, .{ .heartbeat = .updated });
    try expectFacts(allocator, journal_store, id, &.{ "claimed", "activated" });
}

const Rollback = struct {
    store: native.Store,
    allocator: Allocator,

    fn apply(context: ?*anyopaque, tx: *Tx) Error!void {
        const fixture: *Rollback = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const id = "rolled-back-cancel";
        const requested = fixture.store.applyInTransaction(tx, id, .{ .request_cancel = 800 }) catch return error.Schema;
        if (requested != .request_cancel or requested.request_cancel != .requested) return error.Schema;
        const accepted = fixture.store.applyInTransaction(tx, id, .{ .acknowledge_cancel = .{ .owner = owner, .now_ms = 800 } }) catch return error.Schema;
        if (accepted != .acknowledge_cancel or !accepted.acknowledge_cancel) return error.Schema;
        const finished = fixture.store.applyInTransaction(tx, id, .{ .transition_owned = .{ .owner = owner, .to = .cancelled, .state_json = updated, .guard = .{ .cancel_requested = .present } } }) catch return error.Schema;
        if (finished != .transition_owned or finished.transition_owned != .transitioned) return error.Schema;
        var staged = fixture.store.getInTransaction(tx, fixture.allocator, id) catch return error.Schema;
        defer staged.deinit();
        if (staged.row.cancel_acknowledgment == null or staged.row.snapshot.status != .cancelled) return error.Schema;
        return error.Canceled;
    }
};

fn seedLineage(_: ?*anyopaque, tx: *Tx) Error!void {
    _ = try tx.execute("INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES ('root-round','completed',1,'{}')", &.{}, null);
    _ = try tx.execute("INSERT INTO flows_runs (run_id,status,created_at_ms,parent_run_id,lineage_id,round_ordinal,state_json) VALUES " ++
        "('early-round','pending',2,'root-round','root-round',1,'{}'),('late-round','suspended',3,'early-round','root-round',2,'{}'),('parent-only','pending',4,'root-round',NULL,NULL,'{}')", &.{}, null);
}

fn settleLineage(_: ?*anyopaque, tx: *Tx) Error!void {
    _ = try tx.execute("UPDATE flows_runs SET status=CASE WHEN run_id='late-round' THEN 'failed' ELSE 'cancelled' END WHERE lineage_id='root-round'", &.{}, null);
}

fn expect(store: native.Store, id: []const u8, command: native.Command, expected: native.Outcome) !void {
    try testing.expectEqualDeep(expected, try store.apply(id, command));
}

fn expectFacts(allocator: Allocator, store: live_journal.Store, id: []const u8, kinds: []const []const u8) !void {
    const companion = try journal.companionRunId(allocator, .standard, "run-store", id);
    defer allocator.free(companion);
    var page = try store.entries(allocator, .{ .run_id = companion, .limit = 32 }, null);
    defer page.deinit();
    try testing.expectEqual(kinds.len, page.entries.len);
    for (kinds, page.entries) |kind, entry| {
        const prefix = "flows.consensus.";
        try testing.expect(std.mem.startsWith(u8, entry.event_type, prefix));
        try testing.expectEqualStrings(kind, entry.event_type[prefix.len..]);
    }
}
