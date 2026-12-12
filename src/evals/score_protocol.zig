//! Correlation checks for injected, caller-scoped scorer batches.
const std = @import("std");
const common = @import("common.zig");
const scorers = @import("../scorers.zig");

const Allocator = common.Allocator;
const Observation = scorers.ScoreStore.Observation;
pub const Request = struct {
    identity: []const u8,
    case_name: []const u8,
    scorer_name: ?[]const u8 = null,
    target_step_key: []const u8,
    scorer_key: []const u8,
};
pub const BatchResult = struct {
    identity: ?[]const u8,
    observation: ?Observation,
    recorded: ?scorers.Scoring.Recorded = null,
};

pub const Protocol = enum {
    order,
    correlated,

    fn name(protocol: Protocol) []const u8 {
        return switch (protocol) {
            .order => "runBatch",
            .correlated => "runBatchCorrelated",
        };
    }
};

/// Position-only adapters may only run when the step-and-scorer pair
/// identifies one request within the batch.
pub fn beforeOrderOnly(arena: Allocator, requests: []const Request) Allocator.Error!?common.EvalError {
    var pairs: std.StringHashMapUnmanaged(usize) = .empty;
    defer pairs.deinit(arena);
    for (requests, 0..) |request, index| {
        const key = try common.tupleKey(arena, &.{ request.target_step_key, request.scorer_key });
        const previous = try pairs.getOrPut(arena, key);
        if (previous.found_existing) {
            const step = try common.flatten(arena, request.target_step_key);
            const label = try common.label(arena, request.scorer_key, request.scorer_name);
            const message = try std.fmt.allocPrint(
                arena,
                "Cannot attribute score jobs for cases '{s}' and '{s}': both use step key '{s}' and scorer {s}. " ++
                    "Give each case its own step key, or provide a batch runner that implements runBatchCorrelated",
                .{ requests[previous.value_ptr.*].case_name, request.case_name, step, label },
            );
            return common.errorAt(.ambiguous_score_job, message, "runBatch");
        }
        previous.value_ptr.* = index;
    }
    return null;
}

/// Validates and reorders borrowed records by durable job identity. The
/// result slice is allocated in the caller's arena.
pub fn alignCorrelated(arena: Allocator, requests: []const Request, received: []const BatchResult) Allocator.Error!common.Result([]const Observation) {
    if (received.len != requests.len) return .{ .refused = try wrongCount(arena, .correlated, requests.len, received.len) };
    var by_identity: std.StringHashMapUnmanaged(usize) = .empty;
    defer by_identity.deinit(arena);
    const count = std.math.cast(u32, requests.len) orelse return .{ .refused = common.errorAt(.scorer_protocol, "Scorer batch exceeds the addressable job count", "runBatchCorrelated") };
    try by_identity.ensureTotalCapacity(arena, count);
    for (requests, 0..) |request, index| {
        const entry = by_identity.getOrPutAssumeCapacity(request.identity);
        if (entry.found_existing) return .{ .refused = common.errorAt(.scorer_protocol, "Scorer job identities must be unique", "runBatchCorrelated") };
        entry.value_ptr.* = index;
    }
    const indexes = try arena.alloc(?usize, requests.len);
    defer arena.free(indexes);
    @memset(indexes, null);
    var unknown: ?usize = null;
    for (received, 0..) |row, index| {
        const identity = row.identity orelse return .{ .refused = try atResult(arena, .scorer_protocol, .correlated, index, "Correlated scorer result must contain a string identity") };
        if (row.recorded == .failed) return .{ .refused = try atResult(arena, .scorer_unavailable, .correlated, index, "Scorer observation could not be persisted") };
        const target = by_identity.get(identity) orelse {
            unknown = index;
            continue;
        };
        if (indexes[target] != null) {
            const message = try std.fmt.allocPrint(
                arena,
                "Correlated scorer batch returned duplicate identity '{s}' for job {d} at result index {d}",
                .{ identity, target, index },
            );
            return .{ .refused = try atResult(arena, .scorer_protocol, .correlated, index, try common.flatten(arena, message)) };
        }
        indexes[target] = index;
    }
    if (unknown) |index| {
        const missing = std.mem.findScalar(?usize, indexes, null) orelse {
            return .{ .refused = common.errorAt(.scorer_protocol, "Correlated scorer batch contains an unexpected identity", "runBatchCorrelated") };
        };
        const message = try std.fmt.allocPrint(
            arena,
            "Correlated scorer batch returned unknown identity '{s}' at result index {d}; job {d} identity '{s}' is absent",
            .{ received[index].identity.?, index, missing, requests[missing].identity },
        );
        return .{ .refused = try atResult(arena, .scorer_protocol, .correlated, index, try common.flatten(arena, message)) };
    }
    const aligned = try arena.alloc(Observation, requests.len);
    for (requests, indexes, aligned, 0..) |request, index, *output, job| {
        const row = if (index) |slot| received[slot].observation else null;
        const result = try check(arena, .correlated, request, row, job);
        switch (result) {
            .ok => |value| output.* = value,
            .refused => |failure| return .{ .refused = failure },
        }
    }
    return .{ .ok = aligned };
}

pub fn alignOrderOnly(arena: Allocator, requests: []const Request, received: []const ?Observation) Allocator.Error!common.Result([]const Observation) {
    if (received.len != requests.len) return .{ .refused = try wrongCount(arena, .order, requests.len, received.len) };
    const aligned = try arena.alloc(Observation, requests.len);
    for (requests, received, aligned, 0..) |request, row, *output, job| {
        const result = try check(arena, .order, request, row, job);
        switch (result) {
            .ok => |value| output.* = value,
            .refused => |failure| return .{ .refused = failure },
        }
    }
    return .{ .ok = aligned };
}

fn check(arena: Allocator, protocol: Protocol, request: Request, observed: ?Observation, job: usize) Allocator.Error!common.Result(Observation) {
    const actual = observed orelse return .{ .refused = try atResult(arena, .scorer_protocol, protocol, job, try std.fmt.allocPrint(arena, "Scorer batch returned a missing observation for job {d}", .{job})) };
    if (std.mem.eql(u8, actual.target_step_key, request.target_step_key) and std.mem.eql(u8, actual.scorer_key, request.scorer_key)) {
        return .{ .ok = actual };
    }
    const message = switch (protocol) {
        .correlated => try std.fmt.allocPrint(
            arena,
            "Correlated scorer batch identity '{s}' returned step '{s}' and scorer '{s}' where job {d} asked for scorer '{s}' at step '{s}'",
            .{ request.identity, actual.target_step_key, actual.scorer_key, job, request.scorer_key, request.target_step_key },
        ),
        .order => try std.fmt.allocPrint(
            arena,
            "Scorer batch returned an observation for '{s}' at step '{s}' where job {d} asked for '{s}' at step '{s}'; " ++
                "results must stay aligned with their jobs",
            .{ actual.scorer_key, actual.target_step_key, job, request.scorer_key, request.target_step_key },
        ),
    };
    return .{ .refused = try atResult(arena, .scorer_protocol, protocol, job, try common.flatten(arena, message)) };
}

fn wrongCount(arena: Allocator, protocol: Protocol, requests: usize, results: usize) Allocator.Error!common.EvalError {
    const message = switch (protocol) {
        .correlated => try std.fmt.allocPrint(arena, "Correlated scorer batch returned {d} results for {d} jobs; " ++
            "a batch runner must return exactly one result per job identity", .{ results, requests }),
        .order => try std.fmt.allocPrint(arena, "Scorer batch returned {d} observations for {d} jobs; " ++
            "a batch runner must return exactly one observation per job, in order", .{ results, requests }),
    };
    return common.errorAt(.scorer_protocol, message, protocol.name());
}

fn atResult(arena: Allocator, comptime code: common.Code, protocol: Protocol, index: usize, message: []const u8) Allocator.Error!common.EvalError {
    return common.errorAt(code, message, try std.fmt.allocPrint(arena, "{s}[{d}]", .{ protocol.name(), index }));
}

test "eval scorer protocol aligns out-of-order duplicate-step jobs by their identities" {
    var scratch: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const requests: []const Request = &.{
        .{ .identity = "job-a", .case_name = "case-a", .target_step_key = "step", .scorer_key = "judge" },
        .{ .identity = "job-b", .case_name = "case-b", .target_step_key = "step", .scorer_key = "judge" },
    };
    const check_order = (try beforeOrderOnly(arena, requests)).?;
    try std.testing.expectEqual(.ambiguous_score_job, check_order.code);
    try std.testing.expectEqualStrings("runBatch", check_order.path.?);
    const observed: []const BatchResult = &.{
        .{ .identity = "job-b", .observation = .{ .target_step_key = "step", .scorer_key = "judge", .at = 0, .value = .{ .score = .{ .score = 0.75 } } }, .recorded = .duplicate },
        .{ .identity = "job-a", .observation = .{ .target_step_key = "step", .scorer_key = "judge", .at = 0, .value = .{ .score = .{ .score = 0.25 } } }, .recorded = .persisted },
    };
    const aligned = (try alignCorrelated(arena, requests, observed)).ok;
    try std.testing.expectEqual(@as(f64, 0.25), aligned[0].value.score.score);
    try std.testing.expectEqual(@as(f64, 0.75), aligned[1].value.score.score);
}

test "eval scorer protocol classifies unavailable writes and malformed receipts" {
    var scratch: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const requests: []const Request = &.{
        .{ .identity = "job-a", .case_name = "case-a", .target_step_key = "step-a", .scorer_key = "judge" },
        .{ .identity = "job-b", .case_name = "case-b", .target_step_key = "step-b", .scorer_key = "judge" },
    };
    const first: Observation = .{ .target_step_key = "step-a", .scorer_key = "judge", .at = 0, .value = .{ .score = .{ .score = 1 } } };
    const second: Observation = .{ .target_step_key = "step-b", .scorer_key = "judge", .at = 0, .value = .{ .score = .{ .score = 1 } } };
    const unavailable = (try alignCorrelated(arena, requests, &.{
        .{ .identity = "job-a", .observation = first }, .{ .identity = "job-b", .observation = second, .recorded = .failed },
    })).refused;
    try std.testing.expectEqual(.scorer_unavailable, unavailable.code);
    try std.testing.expectEqualStrings("runBatchCorrelated[1]", unavailable.path.?);
    const duplicate = (try alignCorrelated(arena, requests, &.{
        .{ .identity = "job-a", .observation = first }, .{ .identity = "job-a", .observation = first },
    })).refused;
    try std.testing.expectEqual(.scorer_protocol, duplicate.code);
    try std.testing.expectEqualStrings("Correlated scorer batch returned duplicate identity 'job-a' for job 0 at result index 1", duplicate.message);
    const unknown = (try alignCorrelated(arena, requests, &.{
        .{ .identity = "bad\nid", .observation = first }, .{ .identity = "job-b", .observation = second },
    })).refused;
    try std.testing.expectEqualStrings("Correlated scorer batch returned unknown identity 'bad id' at result index 0; job 0 identity 'job-a' is absent", unknown.message);
    try std.testing.expectEqualStrings("runBatchCorrelated[0]", unknown.path.?);
    const wrong_order = (try alignOrderOnly(arena, requests, &.{ second, first })).refused;
    try std.testing.expectEqual(.scorer_protocol, wrong_order.code);
    try std.testing.expectEqualStrings("runBatch[0]", wrong_order.path.?);
    const missing = (try alignOrderOnly(arena, requests, &.{ first, null })).refused;
    try std.testing.expectEqualStrings("Scorer batch returned a missing observation for job 1", missing.message);
}
