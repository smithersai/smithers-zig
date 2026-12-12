const std = @import("std");
const selection = @import("plan_selection.zig");
const plan = @import("../plan.zig");
const runtime = @import("runtime_graph.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const edge: selection.Edge = .{ .scope = "src/**", .affects = "lint", .confidence = 0.03, .validFromMs = 100, .evidence = &.{"original"} };
const edge_json = "{\"scope\":\"src/**\",\"affects\":\"lint\",\"confidence\":0.03,\"validFromMs\":1e2,\"evidence\":[\"original\"]}";

test "plan selection projects pinned evidence, timestamp and verdict JSON" {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const wire = selection.wire;
    const decoded = try wire.decode(selection.Edge, arena, edge_json);
    try std.testing.expectEqualDeep(edge, decoded);
    const snapshot = try wire.decode(selection.Snapshot, arena, "{\"pinnedAtMs\":9007199254740991,\"edges\":[" ++ edge_json ++ "]}");
    try std.testing.expectEqual(std.math.maxInt(u53), snapshot.pinnedAtMs);
    const verdict = try wire.decode(selection.Verdict, arena, "{\"_tag\":\"Defer\",\"likelihood\":0.03,\"edge\":" ++ edge_json ++ "}");
    try std.testing.expectEqualDeep(edge, verdict.defer_node.edge);
    const encoded = try wire.encode(arena, verdict);
    try std.testing.expectEqualDeep(verdict, try wire.decode(selection.Verdict, arena, encoded));

    try std.testing.expectError(error.InvalidSelection, wire.decode(selection.Snapshot, arena, "{\"edges\":[]}"));
    try std.testing.expectError(error.InvalidSelection, wire.decode(selection.Snapshot, arena, "{\"pinnedAtMs\":9007199254740992,\"edges\":[]}"));
    try std.testing.expectError(error.InvalidSelection, wire.decode(selection.Snapshot, arena, "{\"pinnedAtMs\":\"100\",\"edges\":[]}"));
    try std.testing.expectError(error.InvalidSelection, wire.decode(selection.Edge, arena, "{\"scope\":\"a\",\"affects\":\"b\",\"confidence\":\"0.5\",\"validFromMs\":-1,\"evidence\":[]}"));
    try std.testing.expect((try wire.decode(selection.Verdict, arena, "{\"_tag\":\"Admit\",\"unexpected\":0}")) == .admit);
    try std.testing.expectError(error.InvalidSelection, wire.decode(selection.Verdict, arena, "{\"_tag\":\"Defer\",\"likelihood\":1.01,\"edge\":" ++ edge_json ++ "}"));
    try std.testing.expect((try wire.decode(selection.Verdict, arena, "{\"_tag\":\"Propose\",\"_tag\":\"Admit\"}")) == .admit);
    try std.testing.expectError(error.InvalidSelection, wire.decode(wire.Training, arena, "{\"scope\":\"src/**\",\"affects\":\"lint\",\"outcome\":0}"));
    try std.testing.expectError(error.InvalidSelection, wire.decodeEvidence(arena, "[10]"));
    var excessive = edge;
    excessive.scope = "**a**a**a**a**a**a**a**a*";
    try std.testing.expectEqual(@as(usize, 9), wire.wildcardCount(excessive.scope));
    try std.testing.expect(!excessive.valid());
}

test "plan selection scopes match slash and Unicode code point semantics with bounded work" {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    var work: selection.scope.Work = .{};
    var matcher: selection.scope.Matcher = .{ .arena = scratch.allocator(), .work = &work };
    const cases = [_]struct { scope: []const u8, path: []const u8, expected: bool }{
        .{ .scope = "src/**", .path = "src/nested/a.ts", .expected = true },
        .{ .scope = "src/**", .path = "x/src/nested/a.ts", .expected = false },
        .{ .scope = "src/*.ts", .path = "src/nested/a.ts", .expected = false },
        .{ .scope = "src/*.ts", .path = "src/a.ts", .expected = true },
        .{ .scope = "src/?.ts", .path = "src/𐀀.ts", .expected = true },
        .{ .scope = "src/?.ts", .path = "src//.ts", .expected = false },
        .{ .scope = "src/a[1]+(x).ts", .path = "src/a[1]+(x).ts", .expected = true },
        .{ .scope = "src/**/b.ts", .path = "src/b.ts", .expected = false },
        .{ .scope = "src/**/b.ts", .path = "src/x/y/b.ts", .expected = true },
        .{ .scope = "src/***.ts", .path = "src/a/b.ts", .expected = true },
        .{ .scope = "src/*/*", .path = "src//b", .expected = true },
    };
    for (cases) |case| try std.testing.expectEqual(case.expected, try matcher.match(case.scope, case.path));
    try std.testing.expectEqual(@as(usize, 7), work.compilations);
    const before = work.steps;
    const many = "**a**a**a**a**a**a**a**a**a**a**b";
    const path = "aaaaaaaaaaaaaaaaaaaaaaaaab";
    try std.testing.expect(try matcher.match(many, path));
    try std.testing.expect(work.steps - before <= 22 * (1 + 2 * path.len));
}

test "plan selection heuristic preserves confidence ties, strict threshold and proposal order" {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const key = try @import("../keys.zig").deriveKey(allocator, .standard, .null);
    var equal = edge;
    equal.scope = "src/*.ts";
    var promoted = edge;
    promoted.confidence = 0.5;
    promoted.affects = "flaky";
    var first_proposal = edge;
    first_proposal.affects = "outside-z";
    var later_proposal = first_proposal;
    later_proposal.confidence = 0.7;
    var second_proposal = edge;
    second_proposal.affects = "outside-a";
    var future = edge;
    future.validFromMs = 101;
    future.confidence = 0.9;
    const beliefs = [_]selection.Edge{ edge, equal, promoted, first_proposal, second_proposal, later_proposal, future };
    const candidates: []const selection.Candidate = &.{
        .{ .node_id = "lint", .plan_key = key },
        .{ .node_id = "flaky", .plan_key = key, .stats = .{ .failures = 3, .runs = 4 } },
        .{ .node_id = "unmatched", .plan_key = key, .stats = .{ .failures = 0, .runs = 3 } },
    };
    var work: selection.scope.Work = .{};
    const selector = selection.Selector.heuristic(&work);
    var input: selection.Input = .{
        .changed = &.{"src/a.ts"},
        .sinks = candidates,
        .present = &.{ "lint", "flaky", "unmatched", "run" },
        .beliefs = .{ .pinnedAtMs = 100, .edges = &beliefs },
        .policy = .{ .defer_below = 0.55 },
    };
    const selected = try selector.select(selector.context, arena, io, input);
    try std.testing.expectEqual(@as(usize, 5), selected.len);
    try std.testing.expectEqualDeep(edge, selected[0].verdict.defer_node.edge);
    try std.testing.expectEqual(.admit, std.meta.activeTag(selected[1].verdict));
    try std.testing.expectEqual(.admit, std.meta.activeTag(selected[2].verdict));
    try std.testing.expectEqualStrings("outside-z", selected[3].verdict.propose.flow);
    try std.testing.expectEqual(@as(f64, 0.7), selected[3].verdict.propose.confidence);
    try std.testing.expectEqualStrings("outside-a", selected[4].verdict.propose.flow);
    try std.testing.expectEqual(@as(usize, 2), work.compilations);

    input.policy.defer_below = edge.confidence;
    const exact = try selector.select(selector.context, arena, io, input);
    try std.testing.expectEqual(.admit, std.meta.activeTag(exact[0].verdict));
}

test "plan selection only marks sinks and passively skips blocked cones before debts" {
    const Provider = struct {
        var calls: usize = 0;
        fn select(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, input: selection.Input) selection.Error![]const selection.Selected {
            calls += 1;
            if (input.sinks.len != 2 or !std.mem.eql(u8, input.sinks[0].node_id, "lint") or
                !std.mem.eql(u8, input.sinks[1].node_id, "approved-leaf"))
                return error.InvalidSelection;
            const debt: selection.Verdict = .{ .defer_node = .{ .edge = edge, .likelihood = 0.03 } };
            return &.{
                .{ .node_id = "build", .verdict = debt },
                .{ .node_id = "lint", .verdict = debt },
                .{ .node_id = "approved-leaf", .verdict = debt },
                .{ .node_id = "example/Flow", .verdict = .{ .propose = .{ .flow = "example/Flow", .edge = edge, .confidence = 0.03 } } },
                .{ .node_id = "external", .verdict = .{ .propose = .{ .flow = "external", .edge = edge, .confidence = 0.03 } } },
            };
        }
    };
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "selection-passive-fixture",
        .flow = "example/Flow",
        .nodes = &.{
            .{ .id = "build", .material = .{ .body = .null } },
            .{ .id = "lint", .material = .{ .body = .null, .inputs = &.{.{ .pending = "build" }} } },
            .{ .id = "approved-leaf", .material = .{ .body = .null } },
        },
    });
    defer compiled.deinit();
    Provider.calls = 0;
    const selector: selection.Selector = .{ .select = Provider.select };
    var override = try selection.consult(allocator, io, compiled, selector, .{ .full = true });
    defer override.deinit();
    try std.testing.expectEqual(@as(usize, 0), Provider.calls);
    try std.testing.expectEqual(.overridden, std.meta.activeTag(override.observations[0]));

    var consulted = try selection.consult(allocator, io, compiled, selector, .{});
    defer consulted.deinit();
    try std.testing.expectEqual(@as(usize, 1), Provider.calls);
    try std.testing.expectEqual(@as(usize, 3), consulted.observations.len);
    try std.testing.expectEqual(.@"not-a-deferrable-sink", consulted.observations[0].inconsistent.reason);
    try std.testing.expectEqual(.@"proposes-a-present-node", consulted.observations[1].inconsistent.reason);
    try std.testing.expectEqual(@as(usize, 4), consulted.observations[2].proposed.index);
    try std.testing.expectEqual(null, consulted.deferral(compiled.nodes[0]));

    var scheduler = runtime.Graph.init(allocator);
    defer scheduler.deinit();
    try scheduler.append(io, compiled.nodes, &.{});
    try scheduler.stage("build", .failed);
    scheduler.reconcile();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const skipped = (try consulted.nextPassive(arena, &scheduler)).skip;
    try std.testing.expectEqual(@as(usize, 1), skipped.len);
    try std.testing.expectEqualStrings("lint", scheduler.nodeAt(skipped[0]).?.id);
    try scheduler.stage("lint", .skipped);
    scheduler.reconcile();
    const deferred = (try consulted.nextPassive(arena, &scheduler)).defer_nodes;
    try std.testing.expectEqual(@as(usize, 1), deferred.len);
    const node = scheduler.nodeAt(deferred[0].index).?;
    try std.testing.expectEqualStrings("approved-leaf", node.id);
    try std.testing.expectEqualDeep(node.key, deferred[0].deferral.plan_key);
    try scheduler.stage(node.id, .deferred);
    scheduler.reconcile();
    try std.testing.expectEqual(@as(usize, 0), (try consulted.nextPassive(arena, &scheduler)).dispatch.len);
    try std.testing.expectEqual(@as(u32, 0), scheduler.state(node.id).?.attempts);
}
