const std = @import("std");
const canonical = @import("../canonical.zig");
const plan = @import("../plan.zig");
const graph = @import("plan_merge_graph.zig");

const allocator = std.testing.allocator;
const Json = std.json.Value;

const Oracle = struct {
    source: []const u8,
    effect: []const u8,
    base: Json,
    intent: graph.Intent,
    grown: Growth,
    intervening: Json,
    grownAfterIntervening: Growth,
    multi: Json,
    multiIntent: graph.Intent,
    ordered: Growth,
    recordedOrder: Growth,

    const Growth = struct { completion: graph.Completion, node: Json };

    fn load(arena: std.mem.Allocator) !Oracle {
        return std.json.parseFromSliceLeaky(Oracle, arena, @embedFile("plan_merge_graph_oracle.json"), .{});
    }
};

const History = struct {
    delay: bool = false,
    failed_all: bool = false,

    fn state(context: ?*const anyopaque, id: []const u8) graph.PeerState {
        const self: *const History = @ptrCast(@alignCast(context.?));
        if (std.mem.eql(u8, id, "stop+merge")) return .pending;
        if (self.failed_all or std.mem.eql(u8, id, "failed")) return .settled_without_result;
        if (self.delay and std.mem.eql(u8, id, "win-z")) return .running;
        return .settled_with_result;
    }

    fn service(self: *const History) graph.History {
        return .{ .context = self, .state = state };
    }
};

fn expectGrowth(grown: plan.Plan, expected: Oracle.Growth) !void {
    try std.testing.expectEqual(@as(u53, grown.generation), expected.completion.generation);
    try std.testing.expectEqualStrings(expected.completion.planDigest, &grown.digest.text());
    try std.testing.expectEqualStrings(expected.completion.parentDigest, &(try plan.prefixDigest(allocator, .standard, grown)).text());
    const added = grown.nodes[plan.generationStart(grown)..];
    try std.testing.expectEqual(@as(usize, 1), added.len);
    try std.testing.expectEqualStrings(expected.completion.mergeId, added[0].id);
    try std.testing.expectEqualStrings(expected.completion.mergeKey, &added[0].key.text());
    const actual = try plan.encodeNode(allocator, added[0]);
    defer allocator.free(actual);
    const expected_wire = try canonical.serialize(allocator, expected.node);
    defer allocator.free(expected_wire);
    try std.testing.expectEqualStrings(expected_wire, actual);
}

test "stop-merge appends and recovers the exact pinned compiler output" {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const oracle = try Oracle.load(arena);
    try std.testing.expectEqualStrings("22e35152356d", oracle.source);
    try std.testing.expectEqualStrings("4.1.1", oracle.effect);
    var base = try plan.decodeValue(allocator, arena, .standard, oracle.base);
    defer base.deinit();
    const history: History = .{};
    var generated = (try graph.prepare(allocator, .standard, base, oracle.intent, history.service())).?;
    defer generated.deinit();
    try std.testing.expect(generated.completion.eql(oracle.grown.completion));
    try expectGrowth(generated.grown, oracle.grown);

    var pending = try graph.recover(allocator, .standard, base, &.{.{ .intent = oracle.intent }});
    defer pending.deinit();
    try std.testing.expectEqualDeep(base.digest, pending.digest);
    for ([_]plan.Plan{ base, generated.grown }) |candidate| {
        var rebuilt = try graph.recover(allocator, .standard, candidate, &.{.{ .intent = oracle.intent, .completion = oracle.grown.completion }});
        defer rebuilt.deinit();
        try expectGrowth(rebuilt, oracle.grown);
    }
}

test "stop-merge waits only for admitted peers and preserves fresh and recorded winner order" {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const oracle = try Oracle.load(arena);
    var base = try plan.decodeValue(allocator, arena, .standard, oracle.multi);
    defer base.deinit();
    const stopped = try graph.validateIntent(allocator, base, oracle.multiIntent);
    var history: History = .{ .delay = true };
    const peers = try graph.capturePeers(arena, stopped.*, history.service());
    try std.testing.expectEqual(@as(usize, 2), peers.len);
    var index: usize = 0;
    for (stopped.conflicts) |annotation| {
        if (std.mem.eql(u8, annotation.with, "failed")) continue;
        if (index == peers.len) return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings(annotation.with, peers[index]);
        index += 1;
    }
    try std.testing.expectEqual(peers.len, index);
    try std.testing.expectEqual(null, try graph.prepare(allocator, .standard, base, oracle.multiIntent, history.service()));

    history.delay = false;
    var fresh = (try graph.prepare(allocator, .standard, base, oracle.multiIntent, history.service())).?;
    defer fresh.deinit();
    try std.testing.expect(fresh.completion.eql(oracle.ordered.completion));
    try std.testing.expectEqualStrings("stop+merge#2", fresh.completion.mergeId);
    try expectGrowth(fresh.grown, oracle.ordered);

    var saved = try graph.recover(allocator, .standard, base, &.{.{
        .intent = oracle.multiIntent,
        .completion = oracle.recordedOrder.completion,
    }});
    defer saved.deinit();
    try expectGrowth(saved, oracle.recordedOrder);
    try std.testing.expect(!std.mem.eql(u8, &fresh.grown.digest.hash, &saved.digest.hash));

    history.failed_all = true;
    var no_result = (try graph.prepare(allocator, .standard, base, oracle.multiIntent, history.service())).?;
    defer no_result.deinit();
    try std.testing.expectEqual(@as(usize, 0), no_result.completion.winners.len);
    try std.testing.expectEqual(@as(usize, 0), no_result.grown.nodes[plan.generationStart(no_result.grown)].material.inputs.len);
}

test "stop-merge recovery preserves approved intervening generations and refuses missing history" {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const oracle = try Oracle.load(arena);
    var base = try plan.decodeValue(allocator, arena, .standard, oracle.base);
    defer base.deinit();
    var intervening = try plan.decodeValue(allocator, arena, .standard, oracle.intervening);
    defer intervening.deinit();
    const decisions: []const graph.Decision = &.{.{ .intent = oracle.intent, .completion = oracle.grownAfterIntervening.completion }};
    try std.testing.expectError(error.CorruptState, graph.recover(allocator, .standard, base, decisions));

    var rebuilt = try graph.recover(allocator, .standard, intervening, decisions);
    defer rebuilt.deinit();
    try expectGrowth(rebuilt, oracle.grownAfterIntervening);
    const approved = rebuilt.nodes[plan.generationStart(intervening)];
    try std.testing.expectEqualStrings("approved-extra", approved.id);
    try std.testing.expectEqual(@as(i64, 7), approved.priority);
    try std.testing.expectEqual(@as(u32, 1), approved.generation);
    var loaded = try graph.recover(allocator, .standard, rebuilt, decisions);
    defer loaded.deinit();
    try expectGrowth(loaded, oracle.grownAfterIntervening);

    const initial: []const graph.Decision = &.{.{ .intent = oracle.intent, .completion = oracle.grown.completion }};
    var initial_merge = try graph.recover(allocator, .standard, base, initial);
    defer initial_merge.deinit();
    var extended = try plan.append(initial_merge, allocator, .standard, &.{intervening.nodes[plan.generationStart(intervening)].declaration()});
    defer extended.deinit();
    var retained = try graph.recover(allocator, .standard, extended, initial);
    defer retained.deinit();
    try std.testing.expectEqualDeep(extended.digest, retained.digest);
    try std.testing.expectEqualStrings("approved-extra", retained.nodes[plan.generationStart(retained)].id);
}

test "stop-merge rejects corrupt intent, completion, tier and approval evidence" {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const oracle = try Oracle.load(arena);
    var base = try plan.decodeValue(allocator, arena, .standard, oracle.base);
    defer base.deinit();

    var intent = oracle.intent;
    intent.nodeKey = "wrong";
    try std.testing.expectError(error.CorruptState, graph.validateIntent(allocator, base, intent));
    intent = oracle.intent;
    intent.peers = &.{"outsider"};
    try std.testing.expectError(error.CorruptState, graph.validateIntent(allocator, base, intent));
    intent.peers = &.{ "a", "a" };
    try std.testing.expectError(error.CorruptState, graph.validateIntent(allocator, base, intent));
    intent.peers = &.{"b"};
    try std.testing.expectError(error.CorruptState, graph.validateIntent(allocator, base, intent));

    const stopped = try graph.validateIntent(allocator, base, oracle.intent);
    var malformed = [_]plan.PlanNode{stopped.*};
    var view = base;
    view.nodes = &malformed;
    malformed[0].material.kind = .irreversible;
    try std.testing.expectError(error.CorruptState, graph.validateIntent(allocator, view, oracle.intent));
    malformed[0] = stopped.*;
    malformed[0].runtime = .@"delay-rebase";
    _ = try graph.validateIntent(allocator, view, oracle.intent);
    malformed[0].conflicts = &.{};
    intent.peers = &.{};
    try std.testing.expectError(error.CorruptState, graph.validateIntent(allocator, view, intent));

    const original = oracle.grown.completion;
    var bad: [7]graph.Completion = @splat(original);
    bad[0].parentDigest = "bad";
    bad[1].planDigest = "bad";
    bad[2].mergeKey = "bad";
    bad[3].mergeId = "a";
    bad[4].generation = 10_001;
    bad[5].winners = &.{"outsider"};
    bad[6].winners = &.{ "a", "a" };
    for (bad) |completion| {
        try std.testing.expectError(error.CorruptState, graph.recover(allocator, .standard, base, &.{.{ .intent = oracle.intent, .completion = completion }}));
    }
    const duplicate: graph.Decision = .{ .intent = oracle.intent, .completion = original };
    try std.testing.expectError(error.CorruptState, graph.recover(allocator, .standard, base, &.{ duplicate, duplicate }));
    var invalid_base = base;
    invalid_base.base_digest = .{ .hash = @splat('1') };
    try std.testing.expectError(error.CorruptState, graph.recover(allocator, .standard, invalid_base, &.{duplicate}));

    var changed = try graph.draft(arena, stopped.*, original.mergeId, original.winners);
    changed.material.body = .{ .string = "an unrelated authored merge" };
    var unrelated = try plan.append(base, allocator, .standard, &.{changed});
    defer unrelated.deinit();
    const wrong_key = unrelated.nodes[plan.generationStart(unrelated)].key.text();
    const wrong_digest = unrelated.digest.text();
    var forged = original;
    forged.mergeKey = &wrong_key;
    forged.planDigest = &wrong_digest;
    try std.testing.expectError(error.CorruptState, graph.recover(allocator, .standard, unrelated, &.{.{ .intent = oracle.intent, .completion = forged }}));
}
