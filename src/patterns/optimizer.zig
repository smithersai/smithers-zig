//! Generate, evaluate, and improve until a candidate reaches the target or the bound is spent.
const std = @import("std");
const common = @import("common.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const OnMaxReached = enum { fail, @"return-last" };
/// `feedback` is absent when the evaluator returned none.
pub const Attempt = struct {
    candidate: Json,
    score: f64,
    feedback: ?Json = null,
    iteration: usize,

    pub fn toValue(attempt: Attempt, arena: Allocator) Allocator.Error!Json {
        var value = try common.object(arena, &.{
            .{ .name = "candidate", .value = attempt.candidate },
            .{ .name = "score", .value = common.numeric(attempt.score) },
        });
        if (attempt.feedback) |feedback| try value.object.put(arena, "feedback", feedback);
        try value.object.put(arena, "iteration", .{ .integer = @intCast(attempt.iteration) });
        return value;
    }
};
/// `previous` is the preceding attempt, which is not always the best one.
pub const Generate = struct { input: Json, previous: ?Attempt, iteration: usize };
pub const Evaluate = struct { value: Json, iteration: usize };

pub const Options = struct {
    generate: common.Member(Generate),
    /// Returns `{ score, feedback? }`. A score that is not finite ends the search.
    evaluate: common.Member(Evaluate),
    target_score: ?f64 = null,
    max_iterations: usize,
    on_max_reached: OnMaxReached = .@"return-last",
};

/// Each declared iteration nests three calls inside the plan builder's limit of 1000 levels.
const max_declared_iterations = (1000 - 1) / 3 - 1;

pub fn run(runtime: common.Runtime, input: Json, options: Options) Allocator.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, input, options);
    return result;
}

fn refusal(arena: Allocator, options: Options) Allocator.Error!?common.Exit {
    if (options.target_score) |target| if (!std.math.isFinite(target)) {
        return common.refuse(.invalid_decorator, "Optimizer targetScore must be a finite number");
    };
    if (options.target_score == null and options.on_max_reached == .fail) {
        return common.refuse(.invalid_decorator, "Optimizer onMaxReached 'fail' requires a targetScore to fall short of");
    }
    if (!common.isPositive(options.max_iterations)) {
        return common.refuse(.invalid_decorator, "Optimizer maxIterations must be a positive safe integer");
    }
    if (options.max_iterations > max_declared_iterations) return common.refuse(.invalid_decorator, try std.fmt.allocPrint(
        arena,
        "Optimizer maxIterations must be at most {d} to stay inside the plan depth limit, received {d}",
        .{ max_declared_iterations, options.max_iterations },
    ));
    return null;
}

fn execute(arena: Allocator, io: std.Io, input: Json, options: Options) Allocator.Error!common.Exit {
    if (try refusal(arena, options)) |exit| return exit;
    var attempts: std.ArrayList(Attempt) = .empty;
    var best: usize = 0;
    var iteration: usize = 1;
    while (true) : (iteration += 1) {
        const generated = try options.generate.call(arena, io, .{
            .input = input,
            .previous = attempts.getLastOrNull(),
            .iteration = iteration,
        });
        if (generated != .success) return generated;
        const evaluated = try options.evaluate.call(arena, io, .{ .value = generated.success, .iteration = iteration });
        if (evaluated != .success) return evaluated;
        if (evaluated.success == .null) return .{ .defect = .{ .string = "Optimizer evaluator returned no evaluation" } };
        const raw = common.get(evaluated.success, "score");
        const score = common.number(raw orelse .null) orelse std.math.nan(f64);
        if (!std.math.isFinite(score)) return common.refuse(.invalid_input, try std.fmt.allocPrint(
            arena,
            "Optimizer evaluation score at iteration {d} must be a finite number, received {s}",
            .{ iteration, try common.text(arena, raw) },
        ));
        try attempts.append(arena, .{
            .candidate = generated.success,
            .score = score,
            .feedback = common.get(evaluated.success, "feedback"),
            .iteration = iteration,
        });
        // Equal scores keep the earliest attempt.
        if (score > attempts.items[best].score) best = attempts.items.len - 1;
        if (options.target_score) |target| if (score >= target) return settle(arena, "Converged", attempts.items, best);
        if (iteration == options.max_iterations) {
            if (options.on_max_reached == .@"return-last") return settle(arena, "Exhausted", attempts.items, best);
            return common.refuse(.exhausted, try std.fmt.allocPrint(
                arena,
                "Optimizer reached its bound of {d} iterations below {s}",
                .{ iteration, try common.text(arena, .{ .float = options.target_score.? }) },
            ));
        }
    }
}

fn settle(arena: Allocator, tag: []const u8, attempts: []const Attempt, best: usize) Allocator.Error!common.Exit {
    const history = try arena.alloc(Json, attempts.len);
    for (attempts, history) |attempt, *value| value.* = try attempt.toValue(arena);
    return .{ .success = try common.object(arena, &.{
        .{ .name = "_tag", .value = .{ .string = tag } },
        .{ .name = "best", .value = history[best] },
        .{ .name = "attempts", .value = try common.array(arena, history) },
    }) };
}
