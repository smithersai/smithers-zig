//! Scan for issues, fix a bounded prefix, and confirm the final outcome.
const std = @import("std");
const common = @import("common.zig");
const parallel = @import("parallel.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const Scan = struct { input: Json, iteration: usize };
pub const Fix = struct { issue: Json, index: usize, iteration: usize };
pub const Verify = struct { input: Json, issues: []const Json, fixes: []const Json, iteration: usize };

pub const Options = struct {
    scan: common.Member(Scan),
    fix: common.Member(Fix),
    verify: common.Member(Verify),
    max_retries: usize,
    max_issues: ?usize = null,
    concurrency: usize,
};

pub fn run(runtime: common.Runtime, input: Json, options: Options) parallel.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, input, options);
    return result;
}

pub fn resolved(verdict: Json) bool {
    return common.isBool(verdict, true) or common.isBool(common.get(verdict, "resolved") orelse .null, true);
}

fn execute(arena: Allocator, io: std.Io, input: Json, options: Options) parallel.Error!common.Exit {
    if (!common.isPositive(options.max_retries) or !common.isPositive(options.concurrency) or
        !common.isPositive(options.max_issues orelse 1)) return common.refuse(
        .invalid_decorator,
        "ScanFixVerify maxRetries, maxIssues, and concurrency must be positive safe integers",
    );
    var verifications = std.json.Array.init(arena);
    var iteration: usize = 1;
    while (true) : (iteration += 1) {
        const scan = try options.scan.call(arena, io, .{ .input = input, .iteration = iteration });
        if (scan != .success) return scan;
        if (scan.success != .array) return common.refuse(.invalid_input, try std.fmt.allocPrint(
            arena,
            "ScanFixVerify scan at iteration {d} must return an array",
            .{iteration},
        ));
        const issues = scan.success.array.items;
        if (issues.len == 0 or iteration > options.max_retries) {
            return finish(arena, @min(iteration, options.max_retries), scan.success.array, verifications);
        }
        const count = @min(issues.len, options.max_issues orelse issues.len);
        const fixes = try arena.alloc(Json, count);
        const work: Work = .{
            .effect = options.fix,
            .iteration = iteration,
            .issues = issues[0..count],
            .fixes = fixes,
        };
        if (try parallel.collect(Work, work, arena, io, count, @min(count, options.concurrency))) |exit| return exit;
        const verdict = try options.verify.call(arena, io, .{
            .input = input,
            .issues = issues,
            .fixes = fixes,
            .iteration = iteration,
        });
        if (verdict != .success) return verdict;
        try verifications.append(verdict.success);
        if (resolved(verdict.success)) return finish(arena, iteration, .init(arena), verifications);
    }
}

const Work = struct {
    effect: common.Member(Fix),
    iteration: usize,
    issues: []const Json,
    fixes: []Json,

    pub fn run(work: Work, arena: Allocator, io: std.Io, index: usize) Allocator.Error!common.Exit {
        const fix: Fix = .{ .issue = work.issues[index], .index = index, .iteration = work.iteration };
        return work.effect.call(arena, io, fix);
    }

    pub fn collect(work: Work, _: Allocator, index: usize, exit: common.Exit) Allocator.Error!?common.Exit {
        if (exit != .success) return exit;
        work.fixes[index] = exit.success;
        return null;
    }
};

fn finish(
    arena: Allocator,
    iterations: usize,
    remaining: std.json.Array,
    verifications: std.json.Array,
) Allocator.Error!common.Exit {
    return .{ .success = try common.object(arena, &.{
        .{ .name = "iterations", .value = .{ .integer = @intCast(iterations) } },
        .{ .name = "remaining", .value = .{ .array = remaining } },
        .{ .name = "resolved", .value = .{ .bool = remaining.items.len == 0 } },
        .{ .name = "verifications", .value = .{ .array = verifications } },
    }) };
}

test "exhaustion confirms remaining issues and caps fixes without truncating the verification input" {
    const Case = struct {
        fn scan(_: ?*anyopaque, arena: Allocator, _: std.Io, req: Scan) common.MemberError!common.Exit {
            var issues = std.json.Array.init(arena);
            try issues.append(.{ .integer = @intCast(req.iteration) });
            if (req.iteration == 1) try issues.append(.{ .integer = 7 });
            return .{ .success = .{ .array = issues } };
        }
        fn fix(_: ?*anyopaque, _: Allocator, _: std.Io, req: Fix) common.MemberError!common.Exit {
            return if (req.index == 0) .{ .success = req.issue } else .{ .defect = .null };
        }
        fn verify(_: ?*anyopaque, _: Allocator, _: std.Io, req: Verify) common.MemberError!common.Exit {
            if (req.issues.len != 2 or req.fixes.len != 1) return .{ .defect = .null };
            return .{ .success = .{ .integer = req.fixes[0].integer } };
        }
    };
    const runtime: common.Runtime = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    var result = try run(runtime, .null, .{
        .scan = .{ .run = Case.scan },
        .fix = .{ .run = Case.fix },
        .verify = .{ .run = Case.verify },
        .max_retries = 1,
        .max_issues = 1,
        .concurrency = 2,
    });
    defer result.deinit();
    const settled = result.exit.success.object;
    try std.testing.expect(!settled.get("resolved").?.bool);
    try std.testing.expectEqual(@as(i64, 1), settled.get("iterations").?.integer);
    try std.testing.expectEqual(@as(i64, 1), settled.get("verifications").?.array.items[0].integer);
    try std.testing.expectEqual(@as(i64, 2), settled.get("remaining").?.array.items[0].integer);
}
