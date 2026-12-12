//! Physical SQL conformance for durable stop-merge intent and completion.
const std = @import("std");
const db = @import("../database.zig");
const plan = @import("../plan.zig");
const plans = @import("../plan_store.zig").sql;
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const inputs = @import("plan_inputs.zig");
const merges = @import("plan_merge_store.zig");

const testing = std.testing;
const Tx = db.Transaction;
const actor: runs.OwnerId = .{ .host_id = "merge-fixture", .pid = 12, .nonce = "merge-owner" };
const id = "native-plan-merge-fixture";

pub fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const runs_store: runs.Store = .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = now },
        .consensus = .sql,
        .transitions = .{ .context = null, .record = lease },
    };
    try testing.expectEqual(.created, try runs_store.apply(id, .{ .create = "{\"version\":1,\"flowName\":\"MergeFixture\",\"payload\":null}" }));
    var run = try runs_store.get(allocator, id);
    defer run.deinit();
    const claim = try runs_store.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = run.row.snapshot, .claimant = actor, .now_ms = 70 } } });
    try testing.expect(claim.claim_and_own == .activated);

    const plan_store: plans.Store = .{ .writer = writer, .digest = .standard };
    const input_store: inputs.Store = .{ .writer = writer, .digest = .standard };
    const merge_store: merges.Store = .{ .writer = writer, .digest = .standard };
    var base = try plan.compile(allocator, .standard, .{
        .plan_id = id,
        .flow = "MergeFixture",
        .nodes = &.{
            .{ .id = "b-stopped", .material = .{ .body = .null } },
            .{ .id = "winner", .material = .{ .body = .{ .string = "result" } } },
        },
    });
    defer base.deinit();
    const base_key = base.base_digest.text();
    const identity: merges.Identity = .{ .run_id = id, .plan_id = base.plan_id, .base_digest = &base_key, .environment_digest = "environment" };
    const address: inputs.Address = .{
        .run_id = id,
        .plan_id = base.plan_id,
        .base_digest = &base_key,
        .environment_digest = "environment",
        .generation = 0,
    };
    const node_key = base.nodes[0].key.text();
    const intent: merges.Intent = .{
        .version = 1,
        .nodeId = "b-stopped",
        .nodeKey = &node_key,
        .dispatchKey = "dispatch",
        .attempts = 1,
        .rebases = 0,
        .peers = &.{"winner"},
    };
    var empty = try merge_store.list(allocator, null, identity, actor);
    defer empty.deinit();
    try testing.expectEqual(@as(usize, 0), empty.value.len);
    try testing.expectError(error.CorruptState, merge_store.intend(allocator, null, identity, actor, intent));
    try testing.expectEqual(.recorded, try plan_store.record(allocator, base, 70));
    var frozen = try input_store.record(allocator, address, actor, .{ .version = 1, .generation = 0, .nodes = &.{}, .pins = &.{} });
    defer frozen.deinit();

    var incompatible = identity;
    incompatible.environment_digest = "different";
    try testing.expectError(error.IncompatibleState, merge_store.list(allocator, null, incompatible, actor));
    var foreign_owner = actor;
    foreign_owner.nonce = "foreign-owner";
    try testing.expectError(error.FenceLost, merge_store.intend(allocator, null, identity, foreign_owner, intent));
    var invalid = intent;
    invalid.peers = &.{intent.nodeId};
    try testing.expectError(error.InvalidInput, merge_store.intend(allocator, null, identity, actor, invalid));
    var admitted = try merge_store.intend(allocator, null, identity, actor, intent);
    defer admitted.deinit();
    var modified = intent;
    modified.peers = &.{"other"};
    var first = try merge_store.intend(allocator, null, identity, actor, modified);
    defer first.deinit();
    try testing.expectEqualStrings("winner", first.value.peers[0]);
    var sibling = intent;
    sibling.nodeId = "a-stopped";
    var admitted_sibling = try merge_store.intend(allocator, null, identity, actor, sibling);
    defer admitted_sibling.deinit();

    var above = try plan.append(base, allocator, .standard, &.{.{
        .id = "merged",
        .kind = .merge,
        .material = .{ .body = .{ .string = "merge fixture" }, .inputs = &.{.{ .pending = "winner" }} },
    }});
    defer above.deinit();
    const extended_key = above.digest.text();
    const merge_key = above.nodes[2].key.text();
    const completion: merges.Completion = .{
        .version = 1,
        .generation = 1,
        .parentDigest = &base_key,
        .planDigest = &extended_key,
        .mergeId = "merged",
        .mergeKey = &merge_key,
        .winners = &.{"winner"},
    };
    try testing.expectError(error.TransactionRequired, merge_store.complete(allocator, null, identity, actor, intent.nodeId, completion));
    var next = address;
    next.generation = 1;
    var action: Fixture = .{
        .plan_store = plan_store,
        .input_store = input_store,
        .merge_store = merge_store,
        .identity = identity,
        .address = next,
        .grown = above,
        .completion = completion,
        .node_id = intent.nodeId,
    };
    try writer.write(.{ .context = &action, .run = Fixture.refuse });
    try testing.expectError(error.Constraint, writer.write(.{ .context = &action, .run = Fixture.stage }));
    var after_rollback = try merge_store.list(allocator, null, identity, actor);
    defer after_rollback.deinit();
    try testing.expectEqual(@as(usize, 2), after_rollback.value.len);
    try testing.expectEqualStrings("a-stopped", after_rollback.value[0].intent.nodeId);
    try testing.expect(after_rollback.value[1].completion == null);
    try testing.expect((try input_store.get(allocator, null, next, actor)) == null);
    var old = (try plan_store.get(allocator, id)) orelse return error.TestUnexpectedResult;
    defer old.deinit();
    try testing.expectEqual(base.digest, old.digest);
    action.rollback = false;
    try writer.write(.{ .context = &action, .run = Fixture.stage });
    try writer.write(.{ .context = &action, .run = Fixture.verifyReplay });
    var recovered = try merge_store.list(allocator, null, identity, actor);
    defer recovered.deinit();
    try testing.expect(completion.eql(recovered.value[1].completion.?));
    try testing.expectError(error.Constraint, writer.client.execute(allocator, writer.io, "UPDATE flows_plan_merge_intents SET intent_json='{}' WHERE run_id='native-plan-merge-fixture'", &.{}, null));

    // Well-formed JSON with an invalid checksum is durable corruption.
    _ = try writer.client.execute(allocator, writer.io, "INSERT INTO flows_plan_merge_intents VALUES ('native-plan-merge-fixture','bad','{}','" ++
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')", &.{}, null);
    try testing.expectError(error.CorruptState, merge_store.list(allocator, null, identity, actor));
    _ = try runs_store.apply(id, .{ .request_cancel = 71 });
    try testing.expectError(error.FenceLost, merge_store.list(allocator, null, identity, actor));
}

const Fixture = struct {
    plan_store: plans.Store,
    input_store: inputs.Store,
    merge_store: merges.Store,
    identity: merges.Identity,
    address: inputs.Address,
    grown: plan.Plan,
    completion: merges.Completion,
    node_id: []const u8,
    rollback: bool = true,

    fn refuse(context: ?*anyopaque, tx: *Tx) db.DatabaseError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const allocator = tx.writer.allocator;
        testing.expectError(error.TransactionOpen, fixture.merge_store.list(allocator, tx, fixture.identity, actor)) catch return error.Schema;
        var bad = fixture.completion;
        bad.winners = &.{"outside"};
        testing.expectError(error.InvalidInput, fixture.merge_store.complete(allocator, tx, fixture.identity, actor, fixture.node_id, bad)) catch return error.Schema;
        testing.expectError(error.CorruptState, fixture.merge_store.complete(allocator, tx, fixture.identity, actor, fixture.node_id, fixture.completion)) catch return error.Schema;
    }

    fn stage(context: ?*anyopaque, tx: *Tx) db.DatabaseError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const allocator = tx.writer.allocator;
        fixture.plan_store.appendInTransaction(allocator, tx, fixture.grown) catch |err| return report(err);
        testing.expectError(error.CorruptState, fixture.merge_store.complete(allocator, tx, fixture.identity, actor, fixture.node_id, fixture.completion)) catch return error.Schema;
        var prepared = fixture.input_store.recordInTransaction(allocator, tx, fixture.address, actor, .{
            .version = 1,
            .generation = 1,
            .nodes = &.{},
            .pins = &.{},
        }) catch |err| return report(err);
        defer prepared.deinit();
        var complete = fixture.merge_store.complete(allocator, tx, fixture.identity, actor, fixture.node_id, fixture.completion) catch |err| return report(err);
        defer complete.deinit();
        if (!complete.value.eql(fixture.completion)) return error.Schema;
        if (fixture.rollback) return error.Constraint;
    }

    fn verifyReplay(context: ?*anyopaque, tx: *Tx) db.DatabaseError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const allocator = tx.writer.allocator;
        var complete = fixture.merge_store.complete(allocator, tx, fixture.identity, actor, fixture.node_id, fixture.completion) catch |err| return report(err);
        defer complete.deinit();
        var changed = fixture.completion;
        changed.winners = &.{};
        testing.expectError(error.IncompatibleState, fixture.merge_store.complete(allocator, tx, fixture.identity, actor, fixture.node_id, changed)) catch return error.Schema;
    }
};

fn report(err: anyerror) db.DatabaseError {
    std.log.err("plan merge fixture: {t}", .{err});
    return error.Schema;
}

fn now(_: ?*anyopaque, _: std.Io) runs.RunStoreError!i64 {
    return 70;
}

fn lease(_: ?*anyopaque, _: *Tx, _: []const u8, _: run_model.Fact, _: runs.OwnerId, _: ?i64) db.DatabaseError!void {}
