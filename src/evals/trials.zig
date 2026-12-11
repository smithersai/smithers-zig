//! Repeated-run pass estimators over fixed cases.
const std = @import("std");
const common = @import("common.zig");

pub const Summary = struct {
    n: usize,
    passes: usize,
    rate: f64,
    pass_at_1: f64,
    pass_at_k: f64,
    pass_hat_k: f64,
    stderr: f64,
};

pub const Case = struct { name: []const u8, outcomes: []const bool };
pub const CaseSummary = struct { name: []const u8, summary: Summary };
pub const Aggregate = struct {
    cases: usize,
    pass_at_1: f64,
    pass_at_k: f64,
    pass_hat_k: f64,
    all_pass: f64,
    per_case: []const CaseSummary,
};

pub const Error = error{InvalidTrials};

fn valid(n: usize, passed: usize, k: usize) bool {
    return n > 0 and passed <= n and k > 0 and k <= n;
}

pub fn passAtK(n: usize, passed: usize, k: usize) Error!f64 {
    if (!valid(n, passed, k)) return error.InvalidTrials;
    if (n - passed < k) return 1;
    var none: f64 = 1;
    for (n - passed..n) |i| none *= 1 - float(k) / float(i + 1);
    return 1 - none;
}

pub fn passHatK(n: usize, passed: usize, k: usize) Error!f64 {
    if (!valid(n, passed, k)) return error.InvalidTrials;
    if (passed < k) return 0;
    var all: f64 = 1;
    for (0..k) |i| all *= float(passed - i) / float(n - i);
    return all;
}

pub fn summarize(outcomes: []const bool, k: usize) Error!Summary {
    const n = outcomes.len;
    if (n == 0 or k == 0 or k > n) return error.InvalidTrials;
    var passed: usize = 0;
    for (outcomes) |outcome| passed += @intFromBool(outcome);
    const rate = float(passed) / float(n);
    return .{
        .n = n,
        .passes = passed,
        .rate = rate,
        .pass_at_1 = rate,
        .pass_at_k = try passAtK(n, passed, k),
        .pass_hat_k = try passHatK(n, passed, k),
        .stderr = if (n == 1) 0 else @sqrt(rate * (1 - rate) / float(n)),
    };
}

pub fn aggregate(
    arena: common.Allocator,
    cases: []const Case,
    k: usize,
) common.Allocator.Error!common.Result(Aggregate) {
    if (k == 0) return .{ .refused = common.errorAt(.invalid_trials, "k must be a positive integer", "k") };
    const per_case = try arena.alloc(CaseSummary, cases.len);
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(arena);
    var at_1: f64 = 0;
    var at_k: f64 = 0;
    var hat_k: f64 = 0;
    var full: usize = 0;
    for (cases, per_case) |case, *out| {
        const slot = try seen.getOrPut(arena, case.name);
        if (slot.found_existing) {
            const at = try std.fmt.allocPrint(arena, "cases['{s}']", .{case.name});
            return .{ .refused = common.errorAt(.invalid_trials, "A named case must occur once", at) };
        }
        const summary = summarize(case.outcomes, @min(k, case.outcomes.len)) catch {
            const at = try std.fmt.allocPrint(arena, "cases['{s}']", .{case.name});
            const reason = try std.fmt.allocPrint(arena, "Case '{s}' has no runs", .{case.name});
            return .{ .refused = common.errorAt(.invalid_trials, reason, at) };
        };
        out.* = .{ .name = case.name, .summary = summary };
        at_1 += summary.pass_at_1;
        at_k += summary.pass_at_k;
        hat_k += summary.pass_hat_k;
        full += @intFromBool(summary.n == summary.passes);
    }
    const dividing = float(@max(cases.len, 1));
    return .{ .ok = .{
        .cases = cases.len,
        .pass_at_1 = at_1 / dividing,
        .pass_at_k = at_k / dividing,
        .pass_hat_k = hat_k / dividing,
        .all_pass = float(full) / dividing,
        .per_case = per_case,
    } };
}

fn float(n: usize) f64 {
    return @floatFromInt(n);
}

test "pass-at estimators draw without replacement and short cases clamp k" {
    try std.testing.expectApproxEqAbs(@as(f64, 5.0 / 6.0), try passAtK(4, 2, 2), 1e-12);
    try std.testing.expectApproxEqAbs(@as(f64, 1.0 / 6.0), try passHatK(4, 2, 2), 1e-12);
    try std.testing.expectEqual(@as(f64, 0), try passHatK(4, 1, 2));
    try std.testing.expectError(error.InvalidTrials, passAtK(2, 1, 3));

    var storage = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer storage.deinit();
    const summary = (try aggregate(storage.allocator(), &.{
        .{ .name = "__proto__", .outcomes = &.{true} },
        .{ .name = "pair", .outcomes = &.{ true, false } },
    }, 3)).ok;
    try std.testing.expectEqual(@as(usize, 2), summary.cases);
    try std.testing.expectEqual(@as(f64, 0.75), summary.pass_at_1);
    try std.testing.expectEqual(@as(f64, 1), summary.pass_at_k);
    try std.testing.expectEqual(@as(f64, 0.5), summary.pass_hat_k);
    try std.testing.expectEqualStrings("__proto__", summary.per_case[0].name);
}
