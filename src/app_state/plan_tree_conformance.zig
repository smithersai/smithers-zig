//! Differential replay against the pinned Lean 4.36.0 detailed receipts.
const std = @import("std");
const codec = @import("codec.zig");
const tree = @import("plan_tree.zig");
const json = @import("../rpc/json.zig");
const canonical = @import("../canonical.zig");

// Generated from revision 22e35152356d4d1a9f46e8e93a26be620af7a1a6.
// The pinned DifferentialFuzz.test.ts regenerates the inputs and checks the
// recorded input FNVs. Plan submits that reached decide are paired by source
// operation with Lean's refusal or final hub log events. Shard-level stale
// epochs, duplicates and idempotency conflicts never enter the plan reducer.
const fixtures = @embedFile("fixtures/plan_lean_receipts.jsonl");

test "plan replay agrees with every detailed Lean decision and final tree" {
    const allocator = std.testing.allocator;
    var lines = std.mem.tokenizeScalar(u8, fixtures, '\n');
    var checked: usize = 0;
    var decisions: usize = 0;
    while (lines.next()) |line| {
        const document = try json.parse(allocator, line, .{});
        defer document.deinit();
        const parsed = document.arena.allocator();
        const trace = try json.object(document.value);
        checked += 1;
        const seed = try json.natur(trace, "seed");
        try std.testing.expectEqual(@as(u64, checked * 25), seed);
        const steps = try json.require(trace, "steps");
        try std.testing.expect(steps == .array);
        var plan: tree.Tree = .init(allocator);
        defer plan.deinit();
        for (steps.array.items) |step| {
            decisions += 1;
            const record = try json.object(step);
            const command = try codec.read(tree.Command, parsed, try json.require(record, "command"));
            const expected = try canonical.serialize(allocator, try json.require(record, "decision"));
            defer allocator.free(expected);
            const result = try plan.apply(command);
            const wire_decision = try std.json.Stringify.valueAlloc(allocator, result, .{});
            defer allocator.free(wire_decision);
            const raw = try json.parse(allocator, wire_decision, .{});
            defer raw.deinit();
            const actual = try canonical.serialize(allocator, raw.value);
            defer allocator.free(actual);
            try std.testing.expectEqualStrings(expected, actual);
        }
        const final = try canonical.serialize(allocator, try json.require(trace, "final"));
        defer allocator.free(final);
        const actual = try plan.canonicalJson(allocator);
        defer allocator.free(actual);
        try std.testing.expectEqualStrings(final, actual);
        var restored = try tree.Tree.decode(allocator, final, .{});
        defer restored.deinit();
        try std.testing.expectEqual(try plan.canonicalHash(allocator, .standard), try restored.canonicalHash(allocator, .standard));
    }
    try std.testing.expectEqual(@as(usize, 20), checked);
    try std.testing.expectEqual(@as(usize, 187), decisions);
}

test "plan walks report dangling pointers and apply refusal checks in revision order" {
    const allocator = std.testing.allocator;
    var plan: tree.Tree = .init(allocator);
    defer plan.deinit();
    try plan.evolve(.{ .PlanNodeCreated = .{
        .id = "a",
        .parent = null,
        .title = "anchor",
        .milestone = .M0,
        .sources = &.{},
        .assumptions = &.{},
        .dodFast = "",
        .order = 0,
    } });
    try plan.evolve(.{ .PlanNodeCreated = .{
        .id = "orphan",
        .parent = "missing",
        .title = "legacy",
        .milestone = .M1,
        .sources = &.{},
        .assumptions = &.{},
        .dodFast = "",
        .order = 0,
    } });
    try std.testing.expect(plan.walk("a", 5, "orphan") == null);
    try std.testing.expect(plan.walk("a", 0, "a") == null);
    var move: tree.Command = .{ .MovePlanNode = .{ .id = "a", .newParent = "orphan", .order = 0, .expectedRevision = 3 } };
    try std.testing.expectEqual(.revision_mismatch, plan.decide(move).Refused);
    move.MovePlanNode.expectedRevision = 2;
    try std.testing.expectEqual(.unrooted, plan.decide(move).Refused);
    try plan.evolve(.{ .NodeStatusSet = .{ .id = "absent", .status = .done } });
    try std.testing.expectEqual(@as(i64, 3), plan.revision);
    try std.testing.expect(plan.findNode("absent") == null);
}

test "plan projections sort equal siblings by UTF-16 and preserve nullable roots" {
    const allocator = std.testing.allocator;
    var plan: tree.Tree = .init(allocator);
    defer plan.deinit();
    for ([_][]const u8{ "root", "\u{e000}", "\u{10000}", "z" }, 0..) |id, index| {
        try plan.evolve(.{ .PlanNodeCreated = .{
            .id = id,
            .parent = if (index == 0) null else "root",
            .title = id,
            .milestone = .M2,
            .sources = &.{},
            .assumptions = &.{},
            .dodFast = "test",
            .order = if (index == 3) 1 else 0,
        } });
    }
    const ids = try plan.childrenOf(allocator, "root");
    defer allocator.free(ids);
    try std.testing.expectEqualStrings("\u{10000}", ids[0]);
    try std.testing.expectEqualStrings("\u{e000}", ids[1]);
    try std.testing.expectEqualStrings("z", ids[2]);
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const projection = try plan.toPlanNodes(&arena);
    try std.testing.expectEqualStrings("root", projection[0].id);
    try std.testing.expectEqualStrings("\u{10000}", projection[0].children[0]);
    try std.testing.expect(projection[0].parent == null);
    try std.testing.expectEqualStrings("test", projection[0].dodCommands.fast);
}

test "plan rejects numeric strings, negative order, and absent revision on the wire" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidPayload, tree.Command.decode(allocator, "{\"_tag\":\"MovePlanNode\",\"id\":\"n\",\"newParent\":null,\"order\":-1,\"expectedRevision\":null}", .{}));
    try std.testing.expectError(error.InvalidPayload, tree.Command.decode(allocator, "{\"_tag\":\"MovePlanNode\",\"id\":\"n\",\"newParent\":null,\"order\":\"1\",\"expectedRevision\":null}", .{}));
    try std.testing.expectError(error.InvalidPayload, tree.Command.decode(allocator, "{\"_tag\":\"MovePlanNode\",\"id\":\"n\",\"newParent\":null,\"order\":1}", .{}));
    var admitted = try tree.Command.decode(allocator, "{\"_tag\":\"MovePlanNode\",\"id\":\"n\",\"newParent\":null,\"order\":1.0,\"expectedRevision\":null}", .{});
    defer admitted.deinit();
    try std.testing.expect(admitted.value.MovePlanNode.newParent == null);
}

test "allocation failure keeps the previous plan node and revision" {
    var failing: std.testing.FailingAllocator = .init(std.testing.allocator, .{});
    var plan: tree.Tree = .init(failing.allocator());
    defer plan.deinit();
    const allocator = std.testing.allocator;
    const event = try tree.Event.decode(allocator, "{\"_tag\":\"PlanNodeCreated\",\"id\":\"a\",\"parent\":null,\"title\":\"previous\",\"milestone\":\"M0\",\"sources\":[],\"assumptions\":[],\"dodFast\":\"test\",\"order\":0}", .{});
    defer event.deinit();
    try plan.evolve(event.value);
    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, plan.evolve(.{ .NodeStatusSet = .{ .id = "a", .status = .done } }));
    try std.testing.expectEqual(@as(i64, 1), plan.revision);
    try std.testing.expectEqual(.pending, plan.findNode("a").?.status);
    try std.testing.expectEqualStrings("previous", plan.findNode("a").?.title);
}

test "optimistic plan snapshots retain verification only for unchanged text at the same position" {
    const allocator = std.testing.allocator;
    var confirmed: tree.Tree = .init(allocator);
    defer confirmed.deinit();
    const create: tree.Command = .{ .UpsertPlanNode = .{
        .id = "plan",
        .parent = null,
        .title = "base",
        .milestone = .M0,
        .sources = &.{},
        .assumptions = &.{ "stays", "replaced" },
        .dodFast = "test",
        .order = 4,
        .expectedRevision = 0,
    } };
    _ = try confirmed.apply(create);
    _ = try confirmed.apply(.{ .ToggleAssumption = .{ .nodeId = "plan", .index = 0, .expectedRevision = 1 } });
    _ = try confirmed.apply(.{ .ToggleAssumption = .{ .nodeId = "plan", .index = 1, .expectedRevision = 2 } });
    _ = try confirmed.apply(.{ .AttachArtifact = .{ .nodeId = "plan", .artifactId = "receipt", .expectedRevision = 3 } });
    var optimistic = try confirmed.clone(allocator);
    defer optimistic.deinit();
    var edit = create;
    edit.UpsertPlanNode.title = "draft";
    edit.UpsertPlanNode.order = 1;
    edit.UpsertPlanNode.expectedRevision = 4;
    edit.UpsertPlanNode.assumptions = &.{ "stays", "new" };
    const result = try optimistic.apply(edit);
    try std.testing.expectEqual(.PlanNodeUpdated, std.meta.activeTag(result.Accepted.?));
    const node = optimistic.findNode("plan").?;
    try std.testing.expect(node.assumptions[0].verified);
    try std.testing.expect(!node.assumptions[1].verified);
    try std.testing.expectEqual(@as(u64, 4), node.order);
    try std.testing.expect(confirmed.findNode("plan").?.assumptions[1].verified);
    try std.testing.expectEqualStrings("base", confirmed.findNode("plan").?.title);
    const duplicate = try optimistic.apply(.{ .AttachArtifact = .{ .nodeId = "plan", .artifactId = "receipt", .expectedRevision = 5 } });
    try std.testing.expect(duplicate.Accepted == null);
    try std.testing.expectEqual(@as(i64, 5), optimistic.revision);
}
