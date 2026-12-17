//! Pure assertions for built plans and their persistent test snapshots.
const std = @import("std");
const view = @import("plan_view.zig");
const structural = @import("structural.zig");

const Allocator = std.mem.Allocator;
pub const PlacementExpectation = struct { tag: []const u8, options: ?std.json.ObjectMap = null };
pub const KeyExpectation = struct { id: []const u8, key: []const u8 };

pub const PlanAssertionError = union(enum) {
    node_count_mismatch: Difference(usize),
    missing_node: []const u8,
    missing_edge: view.Edge,
    unexpected_edge: view.Edge,
    key_mismatch: struct { id: []const u8, values: Difference([]const u8) },
    placement_mismatch: struct { id: []const u8, expected: ?PlacementExpectation, actual: ?view.Placement },
    declared_effect_mismatch: struct {
        id: []const u8,
        field: union(enum) {
            effects: Difference([]const []const u8),
            mode: Difference(?[]const u8),
            tier: Difference([]const u8),
        },
    },
    envelope_mismatch: Difference(?std.json.ObjectMap),
    snapshot_mismatch: SnapshotMismatch,
    key_golden_mismatch: struct { id: []const u8, expected: []const u8, actual: ?[]const u8 },
    coverage_mismatch: []const u8,

    pub fn deinit(failure: *PlanAssertionError, allocator: Allocator) void {
        if (failure.* == .snapshot_mismatch) allocator.free(failure.snapshot_mismatch.actual);
        failure.* = undefined;
    }
};

fn Difference(comptime T: type) type {
    return struct { expected: T, actual: T };
}

pub const SnapshotMismatch = struct {
    expected: []const u8,
    actual: []u8,

    pub fn diff(snapshot: SnapshotMismatch, allocator: Allocator) (Allocator.Error || std.Io.Writer.Error)![]u8 {
        var output: std.Io.Writer.Allocating = .init(allocator);
        defer output.deinit();
        var left = std.mem.splitScalar(u8, snapshot.expected, '\n');
        var right = std.mem.splitScalar(u8, snapshot.actual, '\n');
        while (true) {
            const want = left.next();
            const got = right.next();
            if (want == null and got == null) break;
            if (optionalTextEqual(want, got)) {
                try diffLine(&output, "  ", want.?);
                continue;
            }
            if (want) |line| try diffLine(&output, "- ", line);
            if (got) |line| try diffLine(&output, "+ ", line);
        }
        return output.toOwnedSlice();
    }

    fn diffLine(output: *std.Io.Writer.Allocating, prefix: []const u8, line: []const u8) std.Io.Writer.Error!void {
        if (output.written().len != 0) try output.writer.writeByte('\n');
        try output.writer.writeAll(prefix);
        try output.writer.writeAll(line);
    }
};

pub const PlanAssertions = struct {
    plan: view.PlanLike,

    pub fn nodeCount(assertions: PlanAssertions, expected: usize) ?PlanAssertionError {
        const actual = assertions.plan.nodes.len;
        return if (expected == actual) null else .{ .node_count_mismatch = .{ .expected = expected, .actual = actual } };
    }

    pub fn contains(assertions: PlanAssertions, id: []const u8) ?PlanAssertionError {
        return if (assertions.plan.node(id) != null) null else .{ .missing_node = id };
    }

    pub fn node(assertions: PlanAssertions, id: []const u8) NodeAssertions {
        return .{ .id = id, .actual = assertions.plan.node(id) };
    }

    pub fn keys(assertions: PlanAssertions, expected: []const KeyExpectation) ?PlanAssertionError {
        for (expected) |item| if (assertions.node(item.id).key(item.key)) |failure| return failure;
        return null;
    }

    pub fn edges(assertions: PlanAssertions, allocator: Allocator, expected: []const view.Edge, exact: bool) Allocator.Error!?PlanAssertionError {
        var actual: EdgeSet = .empty;
        defer actual.deinit(allocator);
        for (assertions.plan.edges) |item| try actual.put(allocator, item, {});
        for (expected) |item| if (!actual.contains(item)) return .{ .missing_edge = item };
        if (exact) {
            var allowed: EdgeSet = .empty;
            defer allowed.deinit(allocator);
            for (expected) |item| try allowed.put(allocator, item, {});
            for (assertions.plan.edges) |item| if (!allowed.contains(item)) return .{ .unexpected_edge = item };
        }
        return null;
    }

    pub fn envelope(assertions: PlanAssertions, expected: ?std.json.ObjectMap) ?PlanAssertionError {
        const actual = assertions.plan.envelope;
        const left: ?std.json.Value = if (expected) |value| .{ .object = value } else null;
        const right: ?std.json.Value = if (actual) |value| .{ .object = value } else null;
        return if (structural.same(left, right)) null else .{ .envelope_mismatch = .{ .expected = expected, .actual = actual } };
    }

    pub fn matchesSnapshot(assertions: PlanAssertions, allocator: Allocator, expected: []const u8) view.RenderError!?PlanAssertionError {
        const actual = try assertions.plan.render(allocator);
        if (!std.mem.eql(u8, expected, actual)) return .{ .snapshot_mismatch = .{ .expected = expected, .actual = actual } };
        allocator.free(actual);
        return null;
    }
};

const EdgeSet = std.HashMapUnmanaged(view.Edge, void, EdgeContext, std.hash_map.default_max_load_percentage);
const EdgeContext = struct {
    pub fn hash(_: EdgeContext, edge: view.Edge) u64 {
        const from = std.hash.Wyhash.hash(0, edge.from);
        return std.hash.Wyhash.hash(from, edge.to);
    }

    pub fn eql(_: EdgeContext, left: view.Edge, right: view.Edge) bool {
        return std.mem.eql(u8, left.from, right.from) and std.mem.eql(u8, left.to, right.to);
    }
};

pub const NodeAssertions = struct {
    id: []const u8,
    actual: ?view.Node,

    pub fn key(assertions: NodeAssertions, expected: []const u8) ?PlanAssertionError {
        const found = assertions.actual orelse return .{ .missing_node = assertions.id };
        if (std.mem.eql(u8, expected, found.key)) return null;
        return .{ .key_mismatch = .{ .id = assertions.id, .values = .{ .expected = expected, .actual = found.key } } };
    }

    pub fn placement(assertions: NodeAssertions, expected: ?PlacementExpectation) ?PlanAssertionError {
        const found = assertions.actual orelse return .{ .missing_node = assertions.id };
        if (placementMatches(expected, found.placement)) return null;
        return .{ .placement_mismatch = .{ .id = assertions.id, .expected = expected, .actual = found.placement } };
    }

    pub fn mode(assertions: NodeAssertions, expected: ?[]const u8) ?PlanAssertionError {
        const found = assertions.actual orelse return .{ .missing_node = assertions.id };
        if (optionalTextEqual(expected, found.mode)) return null;
        return .{ .declared_effect_mismatch = .{ .id = assertions.id, .field = .{ .mode = .{ .expected = expected, .actual = found.mode } } } };
    }

    pub fn tier(assertions: NodeAssertions, expected: []const u8) ?PlanAssertionError {
        const found = assertions.actual orelse return .{ .missing_node = assertions.id };
        if (std.mem.eql(u8, expected, found.tier)) return null;
        return .{ .declared_effect_mismatch = .{ .id = assertions.id, .field = .{ .tier = .{ .expected = expected, .actual = found.tier } } } };
    }

    pub fn declaresEffects(assertions: NodeAssertions, allocator: Allocator, expected: []const []const u8) Allocator.Error!?PlanAssertionError {
        const found = assertions.actual orelse return .{ .missing_node = assertions.id };
        if (expected.len == found.effects.len) {
            const left = try allocator.dupe([]const u8, expected);
            defer allocator.free(left);
            const right = try allocator.dupe([]const u8, found.effects);
            defer allocator.free(right);
            std.mem.sort([]const u8, left, {}, view.textLessThan);
            std.mem.sort([]const u8, right, {}, view.textLessThan);
            for (left, right) |wanted, actual| {
                if (!std.mem.eql(u8, wanted, actual)) break;
            } else return null;
        }
        return .{ .declared_effect_mismatch = .{ .id = assertions.id, .field = .{ .effects = .{ .expected = expected, .actual = found.effects } } } };
    }
};

fn placementMatches(expected: ?PlacementExpectation, actual: ?view.Placement) bool {
    const left = expected orelse return actual == null;
    const right = actual orelse return false;
    if (!std.mem.eql(u8, left.tag, right.tag)) return false;
    const options = left.options orelse return true;
    return structural.same(.{ .object = options }, .{ .object = right.options });
}

fn optionalTextEqual(left: ?[]const u8, right: ?[]const u8) bool {
    return std.mem.eql(u8, left orelse return right == null, right orelse return false);
}

pub fn expectKeyGoldens(allocator: Allocator, actual: []const KeyExpectation, expected: []const KeyExpectation) Allocator.Error!?PlanAssertionError {
    var values: std.StringHashMapUnmanaged([]const u8) = .empty;
    defer values.deinit(allocator);
    for (actual) |item| try values.put(allocator, item.id, item.key);
    for (expected) |item| {
        const found = values.get(item.id);
        if (!optionalTextEqual(item.key, found)) return .{ .key_golden_mismatch = .{ .id = item.id, .expected = item.key, .actual = found } };
    }
    return null;
}

pub fn covers(allocator: Allocator, suite: []const view.PlanLike, expected: []const []const u8, allow_unreached: []const []const u8) Allocator.Error!?PlanAssertionError {
    var reached: std.StringHashMapUnmanaged(void) = .empty;
    defer reached.deinit(allocator);
    for (suite) |plan| for (plan.nodes) |item| try reached.put(allocator, item.id, {});
    for (expected) |id| {
        if (reached.contains(id)) continue;
        for (allow_unreached) |pattern| {
            if (glob(id, pattern)) break;
        } else return .{ .coverage_mismatch = id };
    }
    return null;
}

fn glob(id: []const u8, pattern: []const u8) bool {
    const first = std.mem.indexOfScalar(u8, pattern, '*') orelse return std.mem.eql(u8, id, pattern);
    const last = std.mem.lastIndexOfScalar(u8, pattern, '*').?;
    const suffix = pattern[last + 1 ..];
    if (first + suffix.len > id.len or !std.mem.startsWith(u8, id, pattern[0..first]) or !std.mem.endsWith(u8, id, suffix)) return false;
    if (first == last) return true;
    var rest = id[first .. id.len - suffix.len];
    var parts = std.mem.tokenizeScalar(u8, pattern[first + 1 .. last], '*');
    while (parts.next()) |part| {
        const offset = std.mem.indexOf(u8, rest, part) orelse return false;
        rest = rest[offset + part.len ..];
    }
    return true;
}

test "plan assertions distinguish edge pairs with the same display label" {
    const testing = std.testing;
    const expected: view.Edge = .{ .from = "a -> b", .to = "c" };
    const different: view.Edge = .{ .from = "a", .to = "b -> c" };
    const assertions: PlanAssertions = .{ .plan = .{ .nodes = &.{}, .edges = &.{ expected, different } } };
    try testing.expectEqual(null, try assertions.edges(testing.allocator, &.{expected}, false));
    const failure = (try assertions.edges(testing.allocator, &.{expected}, true)).?;
    try testing.expectEqualStrings(different.to, failure.unexpected_edge.to);
    const other: PlanAssertions = .{ .plan = .{ .nodes = &.{}, .edges = &.{different} } };
    try testing.expectEqualStrings(expected.from, (try other.edges(testing.allocator, &.{expected}, true)).?.missing_edge.from);
}

test "plan assertions preserve optional placement, effects, coverage and readable snapshot differences" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const node: view.Node = .{
        .id = "test/unit",
        .key = "fixture",
        .kind = "step",
        .placement = .{ .tag = "host" },
        .effects = &.{ "write:out", "read:in", "read:in" },
        .mode = "hard",
        .tier = "sealed",
        .sealed = true,
    };
    const plan: view.PlanLike = .{ .nodes = &.{node} };
    const assertions: PlanAssertions = .{ .plan = plan };
    try testing.expectEqual(null, assertions.nodeCount(1));
    try testing.expectEqual(null, assertions.node("test/unit").placement(.{ .tag = "host" }));
    try testing.expectEqualStrings("test/unit", assertions.node("test/unit").placement(null).?.placement_mismatch.id);
    try testing.expectEqual(null, try assertions.node("test/unit").declaresEffects(allocator, &.{ "read:in", "read:in", "write:out" }));
    try testing.expect((try assertions.node("test/unit").declaresEffects(allocator, &.{ "read:in", "write:out" })).?.declared_effect_mismatch.field == .effects);
    try testing.expectEqual(null, try covers(allocator, &.{plan}, &.{ "test/unit", "test/linux/integration" }, &.{"test/*/integ*ion"}));
    try testing.expectEqualStrings("test/missing", (try covers(allocator, &.{plan}, &.{"test/missing"}, &.{"test/*/integration"})).?.coverage_mismatch);
    var mismatch = (try assertions.matchesSnapshot(allocator, "obsolete snapshot")).?;
    defer mismatch.deinit(allocator);
    const diff = try mismatch.snapshot_mismatch.diff(allocator);
    defer allocator.free(diff);
    try testing.expect(std.mem.startsWith(u8, diff, "- obsolete snapshot\n+ node test/unit"));
    try testing.expectEqual(null, try assertions.matchesSnapshot(allocator, mismatch.snapshot_mismatch.actual));
}
