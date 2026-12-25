//! Plan once, delegate to bounded workers, and re-delegate only what each review calls retriable.
const std = @import("std");
const common = @import("common.zig");
const parallel = @import("parallel.zig");
const stall = @import("stall.zig");
const Json = common.Json;
const Allocator = common.Allocator;
const invalid_stall = "Supervisor stall rounds must be a safe integer of at least 2";

pub const Task = struct { id: []const u8, worker_type: []const u8 };

/// One task's latest attempt. A typed worker failure is an outcome for the review to judge.
pub const Outcome = struct {
    task: Task,
    round: usize,
    exit: common.Exit,

    pub fn toValue(outcome: Outcome, arena: Allocator) Allocator.Error!Json {
        const done = outcome.exit == .success;
        return common.object(arena, &.{
            .{ .name = "_tag", .value = .{ .string = if (done) "Done" else "Failed" } },
            .{ .name = "id", .value = .{ .string = outcome.task.id } },
            .{ .name = "workerType", .value = .{ .string = outcome.task.worker_type } },
            .{ .name = "round", .value = .{ .integer = @intCast(outcome.round) } },
            if (done)
                .{ .name = "output", .value = outcome.exit.success }
            else
                .{ .name = "error", .value = (try common.typedFailure(outcome.exit, arena)).? },
        });
    }
};

/// From round two a worker also sees the review that sent its task back and the ids it named.
pub const Work = struct {
    task: Task,
    plan: Json,
    round: usize,
    input: Json,
    review: ?Json = null,
    retriable: ?[]const []const u8 = null,
};
/// `results` holds the latest outcome of every planned task in plan order, borrowed for the call.
pub const Review = struct { plan: Json, results: []const Outcome, round: usize, input: Json };
pub const Finalize = struct { plan: Json, results: []const Outcome, review: Json, rounds: usize, input: Json };

/// Without `signals`, a round is compared by its outcomes with the round numbers left out.
pub const StallOptions = struct {
    policy: stall.Policy,
    context: ?*anyopaque = null,
    signals: ?*const fn (?*anyopaque, Allocator, []const Outcome) Allocator.Error!stall.Observation = null,
};

pub const Options = struct {
    plan: common.Member(Json),
    worker: common.Member(Work),
    review: common.Member(Review),
    finalize: common.Member(Finalize),
    max_rounds: usize,
    /// A longer plan is refused before any worker runs.
    max_tasks: usize,
    concurrency: usize,
    stall: ?StallOptions = null,
};

pub fn run(
    runtime: common.Runtime,
    fingerprint: stall.Fingerprint,
    input: Json,
    options: Options,
) parallel.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, fingerprint, input, options);
    return result;
}

fn execute(
    arena: Allocator,
    io: std.Io,
    fingerprint: stall.Fingerprint,
    input: Json,
    options: Options,
) parallel.Error!common.Exit {
    if (!common.isPositive(options.max_rounds) or !common.isPositive(options.max_tasks) or
        !common.isPositive(options.concurrency)) return common.refuse(
        .invalid_decorator,
        "Supervisor maxRounds, maxTasks and concurrency must be positive safe integers",
    );
    if (options.stall) |config| if (!stall.valid(config.policy)) {
        return common.refuse(.invalid_decorator, invalid_stall);
    };
    const planned = try options.plan.call(arena, io, input);
    if (planned != .success) return planned;
    const plan = planned.success;
    const tasks = switch (try admit(arena, plan, options.max_tasks)) {
        .tasks => |tasks| tasks,
        .refused => |message| return common.refuse(.invalid_input, message),
    };

    const latest = try arena.alloc(Outcome, tasks.len);
    const pending = try arena.alloc(usize, tasks.len);
    for (pending, 0..) |*slot, index| slot.* = index;
    var active = pending;
    const calls = try arena.alloc(parallel.Call(Work), tasks.len);
    const exits = try arena.alloc(common.Exit, tasks.len);
    var state: stall.State = .{};
    var prior: struct { review: ?Json = null, retriable: ?[]const []const u8 = null } = .{};
    var round: usize = 1;
    while (true) : (round += 1) {
        for (active, calls[0..active.len]) |index, *call| call.* = .{ .effect = options.worker, .input = .{
            .task = tasks[index],
            .plan = plan,
            .round = round,
            .input = input,
            .review = prior.review,
            .retriable = prior.retriable,
        } };
        if (try parallel.join(
            Work,
            arena,
            io,
            calls[0..active.len],
            options.concurrency,
            .settle,
            exits[0..active.len],
        )) |exit| return exit;
        for (active, exits[0..active.len]) |index, exit| {
            latest[index] = .{ .task = tasks[index], .round = round, .exit = exit };
        }
        const reviewed = try options.review.call(arena, io, .{
            .plan = plan,
            .results = latest,
            .round = round,
            .input = input,
        });
        if (reviewed != .success) return reviewed;
        const review = reviewed.success;
        if (common.isBool(review, true) or common.isBool(common.get(review, "allDone") orelse .null, true)) {
            const final = try options.finalize.call(arena, io, .{
                .plan = plan,
                .results = latest,
                .review = review,
                .rounds = round,
                .input = input,
            });
            if (final != .success) return final;
            return .{ .success = try common.object(arena, &.{
                .{ .name = "exhausted", .value = .{ .bool = false } },
                .{ .name = "rounds", .value = .{ .integer = @intCast(round) } },
                .{ .name = "final", .value = final.success },
            }) };
        }
        if (round == options.max_rounds) return exhausted(arena, round, review, null);
        if (options.stall) |config| {
            const signals: stall.Observation = if (config.signals) |read|
                try read(config.context, arena, latest)
            else
                .{ .output = try unrounded(arena, latest) };
            const next = stall.observe(arena, fingerprint, config.policy, state, signals) catch |err| switch (err) {
                error.InvalidStallPolicy => return common.refuse(.invalid_decorator, invalid_stall),
                error.OutOfMemory => return error.OutOfMemory,
            };
            state = next.state;
            if (next.stalled) |verdict| {
                if (verdict.on == .escalate) return common.refuse(.stalled, try std.fmt.allocPrint(
                    arena,
                    "Supervisor stalled: the same result for {d} rounds in a row",
                    .{verdict.rounds},
                ));
                return exhausted(arena, round, review, try verdict.toValue(arena));
            }
        }
        const again = try retriable(arena, review);
        var kept: usize = 0;
        for (tasks, 0..) |task, index| {
            for (again) |id| if (std.mem.eql(u8, id, task.id)) {
                pending[kept] = index;
                kept += 1;
                break;
            };
        }
        if (kept == 0) return exhausted(arena, round, review, null);
        active = pending[0..kept];
        prior = .{ .review = review, .retriable = again };
    }
}

const Admission = union(enum) { tasks: []const Task, refused: []const u8 };

fn admit(arena: Allocator, plan: Json, max_tasks: usize) Allocator.Error!Admission {
    const declared = common.get(plan, "tasks") orelse .null;
    if (declared != .array) return .{ .refused = "Supervisor input must contain a tasks array" };
    const items = declared.array.items;
    if (items.len == 0) return .{ .refused = "Supervisor input must contain at least one task" };
    if (items.len > max_tasks) return .{ .refused = try std.fmt.allocPrint(
        arena,
        "Supervisor plan names {d} tasks, more than maxTasks {d}",
        .{ items.len, max_tasks },
    ) };
    const tasks = try arena.alloc(Task, items.len);
    const ids = try arena.alloc([]const u8, items.len);
    for (items, tasks, ids) |item, *task, *id| {
        const name = common.get(item, "id") orelse .null;
        const worker_type = common.get(item, "workerType") orelse .null;
        if (name != .string or worker_type != .string) {
            return .{ .refused = "Supervisor tasks must each carry a string id and a string workerType" };
        }
        id.* = try arena.dupe(u8, name.string);
        task.* = .{ .id = id.*, .worker_type = try arena.dupe(u8, worker_type.string) };
    }
    if (try common.keyOrder(arena, ids) == null) return .{ .refused = "Supervisor task ids must be unique" };
    return .{ .tasks = tasks };
}

fn retriable(arena: Allocator, review: Json) Allocator.Error![]const []const u8 {
    const named = common.get(review, "retriable") orelse .null;
    if (named != .array) return &.{};
    var ids: std.ArrayList([]const u8) = .empty;
    for (named.array.items) |id| if (id == .string) try ids.append(arena, id.string);
    return ids.items;
}

fn unrounded(arena: Allocator, results: []const Outcome) Allocator.Error!Json {
    const signals = try arena.alloc(Json, results.len);
    for (results, signals) |outcome, *signal| {
        var value = try outcome.toValue(arena);
        _ = value.object.orderedRemove("round");
        // An error object is compared by name and message, so a changing cause still repeats.
        if (outcome.exit == .pattern_error) try value.object.put(arena, "error", .{
            .string = try std.fmt.allocPrint(arena, "{s}: {s}", .{
                common.PatternError.tag, outcome.exit.pattern_error.message,
            }),
        });
        signal.* = value;
    }
    return common.array(arena, signals);
}

fn exhausted(arena: Allocator, round: usize, review: Json, verdict: ?Json) Allocator.Error!common.Exit {
    var outcome = try common.object(arena, &.{
        .{ .name = "exhausted", .value = .{ .bool = true } },
        .{ .name = "rounds", .value = .{ .integer = @intCast(round) } },
        .{ .name = "review", .value = review },
    });
    if (verdict) |stalled| try outcome.object.put(arena, "stalled", stalled);
    return .{ .success = outcome };
}
