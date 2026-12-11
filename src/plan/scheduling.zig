//! Priority and aging for ready work, with explicit step and agent capacity.
const std = @import("std");
const model = @import("model.zig");

const max = @min(model.max_safe_integer, std.math.maxInt(usize));
pub const Error = std.mem.Allocator.Error || error{ InvalidConcurrency, InvalidUsage, InvalidCandidate };

pub const Usage = struct { steps: usize = 0, agents: usize = 0 };

pub const Schedulable = struct { id: []const u8, kind: model.NodeKind, priority: i64 };

pub const Candidate = struct { node: Schedulable, order: usize, waited: usize = 0 };

pub const Admission = struct {
    admitted: []const Candidate,
    deferred: []const Candidate,
    agents: usize,
    storage: []Candidate,

    pub fn deinit(result: Admission, allocator: std.mem.Allocator) void {
        allocator.free(result.storage);
    }
};

pub const Policy = struct {
    limits: Usage,

    pub fn make(steps: ?usize, agents: ?usize) Error!Policy {
        const limits: Usage = .{ .steps = steps orelse max, .agents = agents orelse max };
        if (limits.steps == 0 or limits.agents == 0 or limits.steps > max or limits.agents > max) {
            return error.InvalidConcurrency;
        }
        return .{ .limits = limits };
    }

    pub fn admit(
        policy: Policy,
        allocator: std.mem.Allocator,
        ready: []const Candidate,
        active: Usage,
    ) Error!Admission {
        if (active.steps > max or active.agents > max or active.agents > active.steps) return error.InvalidUsage;
        try validate(allocator, ready);
        const ranked = try allocator.dupe(Candidate, ready);
        defer allocator.free(ranked);
        std.mem.sortUnstable(Candidate, ranked, {}, rank);
        const storage = try allocator.alloc(Candidate, ready.len);
        const step_limit = policy.limits.steps -| active.steps;
        const agent_limit = policy.limits.agents -| active.agents;
        var slots: usize = 0;
        var agents: usize = 0;
        var back = storage.len;
        for (ranked) |candidate| {
            const is_agent = candidate.node.kind == .agent;
            if (slots < step_limit and (!is_agent or agents < agent_limit)) {
                storage[slots] = candidate;
                slots += 1;
                agents += @intFromBool(is_agent);
            } else {
                back -= 1;
                storage[back] = candidate;
                storage[back].waited = @min(candidate.waited +| 1, max);
            }
        }
        std.mem.reverse(Candidate, storage[back..]);
        return .{ .admitted = storage[0..slots], .deferred = storage[back..], .agents = agents, .storage = storage };
    }
};

fn rank(_: void, a: Candidate, b: Candidate) bool {
    const left = @as(i128, a.node.priority) + a.waited;
    const right = @as(i128, b.node.priority) + b.waited;
    return if (left == right) a.order < b.order else left > right;
}

fn validate(allocator: std.mem.Allocator, ready: []const Candidate) Error!void {
    var ids: std.StringHashMapUnmanaged(void) = .empty;
    defer ids.deinit(allocator);
    var positions: std.AutoHashMapUnmanaged(usize, void) = .empty;
    defer positions.deinit(allocator);
    for (ready) |candidate| {
        if (candidate.node.id.len == 0 or @abs(candidate.node.priority) > model.max_safe_integer or
            candidate.order > max or candidate.waited > max) return error.InvalidCandidate;
        const id = try ids.getOrPut(allocator, candidate.node.id);
        const position = try positions.getOrPut(allocator, candidate.order);
        if (id.found_existing or position.found_existing) return error.InvalidCandidate;
    }
}

test "admit orders by age then plan order and skips blocked agent capacity" {
    const allocator = std.testing.allocator;
    const policy = try Policy.make(3, 1);
    const ready = [_]Candidate{
        .{ .node = .{ .id = "agent", .kind = .agent, .priority = max }, .order = 0, .waited = max },
        .{ .node = .{ .id = "late", .kind = .step, .priority = 2 }, .order = 3, .waited = 1 },
        .{ .node = .{ .id = "first", .kind = .merge, .priority = 3 }, .order = 1 },
        .{ .node = .{ .id = "low", .kind = .step, .priority = 0 }, .order = 2 },
    };
    const admission = try policy.admit(allocator, &ready, .{ .steps = 1, .agents = 1 });
    defer admission.deinit(allocator);
    try std.testing.expectEqualStrings("first", admission.admitted[0].node.id);
    try std.testing.expectEqualStrings("late", admission.admitted[1].node.id);
    try std.testing.expectEqualStrings("agent", admission.deferred[0].node.id);
    try std.testing.expectEqual(@as(usize, max), admission.deferred[0].waited);
    try std.testing.expectEqualStrings("low", admission.deferred[1].node.id);
    try std.testing.expectEqual(@as(usize, 1), admission.deferred[1].waited);
    try std.testing.expectEqual(@as(usize, 0), admission.agents);
}
