//! Deterministic case generation, execution, and replay for injected native test properties.
const std = @import("std");
const tape = @import("tape.zig");
const replay = @import("replay.zig");
const simulation = @import("simulation.zig");
const Allocator = std.mem.Allocator;

pub const FuzzError = Allocator.Error || std.Io.Cancelable || error{
    Configuration,
    Corpus,
    Generation,
    Feedback,
    Execution,
    Codec,
};

pub const CaseGenerator = struct {
    rng: tape.Rng,
    size: u64,
    index: u64 = 0,

    pub fn init(seed: tape.Seed, maximum_size: u64) FuzzError!CaseGenerator {
        if (maximum_size > tape.max_safe_integer) return error.Configuration;
        return .{ .rng = tape.Rng.init(seed) catch return error.Configuration, .size = maximum_size };
    }

    /// Fresh-case order and header fields match the pinned coordinator.
    pub fn next(generator: *CaseGenerator) replay.Case {
        const index = generator.index;
        generator.index +|= 1;
        const size = if (index < 32) blk: {
            const maximum: f64 = @floatFromInt(generator.size);
            const selection: f64 = @floatFromInt(index);
            break :blk @as(u64, @intFromFloat(@round(selection * maximum / 31.0)));
        } else generator.rng.below(generator.size + 1);
        return .{
            .size = size,
            .bias = @intCast(2 + generator.rng.below(5)),
            .null_prototype = generator.rng.below(8) == 0,
            .generation = .{ .key = generator.rng.next() },
            .schedule = .{ .key = generator.rng.next() },
        };
    }
};

pub const Outcome = union(enum) {
    passed,
    returned_false,
    property_error: []const u8,
    died: []const u8,
    deadlock,
    limited,

    pub fn fromSimulation(outcome: simulation.Outcome, passed: bool) Outcome {
        return switch (outcome) {
            .completed => if (passed) .passed else .returned_false,
            .deadlock => .deadlock,
            .limited => .limited,
        };
    }

    pub fn failureSignature(outcome: Outcome, allocator: Allocator) FuzzError!?[]u8 {
        return switch (outcome) {
            .passed, .limited => null,
            .returned_false => try allocator.dupe(u8, "ReturnedFalse"),
            .deadlock => try allocator.dupe(u8, "Deadlock"),
            .property_error, .died => |tag| blk: {
                if (!std.unicode.utf8ValidateSlice(tag)) return error.Execution;
                const name = if (tag.len > 0) tag else "Object";
                const prefix = if (outcome == .died) "Died" else "PropertyError";
                break :blk try std.fmt.allocPrint(allocator, "{s}:{s}", .{ prefix, name });
            },
        };
    }

    pub fn copy(outcome: Outcome, allocator: Allocator) Allocator.Error!Outcome {
        return switch (outcome) {
            .property_error => |tag| .{ .property_error = try allocator.dupe(u8, tag) },
            .died => |tag| .{ .died = try allocator.dupe(u8, tag) },
            else => outcome,
        };
    }
};

pub const Generation = struct {
    size: u64,
    bias: u8,
    null_prototype: bool,
    remaining: u64,
    random: tape.Cursor,
    /// A deterministic generator may prepare its indexed children for this pass.
    shrinks: bool = false,

    /// Debits structural work. A caller can discard the sample when it cannot pay.
    pub fn spend(state: *Generation, cost: u64) bool {
        if (cost > state.remaining) return false;
        state.remaining -= cost;
        return true;
    }
};

/// One position in a sample's list of shrink candidates.
pub fn ShrinkAttempt(comptime Value: type) type {
    return union(enum) { exhausted, discarded, generated: Value };
}

/// The generation and property services own their injected contexts.
/// Results borrow from those contexts or the per-case arena supplied to them.
/// Each shrink callback addresses an indexed generated child of its input.
pub fn Target(comptime Value: type) type {
    return struct {
        generator_context: ?*anyopaque = null,
        property_context: ?*anyopaque = null,
        min_cost: u64 = 0,
        generate: *const fn (?*anyopaque, Allocator, std.Io, *Generation) anyerror!?Value,
        shrink: ?*const fn (?*anyopaque, Allocator, std.Io, Value, u64) anyerror!?Value = null,
        /// Replaces shrink for a generator that can discard a candidate. The
        /// position counts every candidate. As in the pinned walk, a discarded
        /// one spends shrink budget but takes no index in the replay path.
        shrink_attempt: ?*const fn (?*anyopaque, Allocator, std.Io, Value, u64) anyerror!ShrinkAttempt(Value) = null,
        property: *const fn (?*anyopaque, Allocator, std.Io, Value, *tape.Cursor) anyerror!Outcome,
    };
}

pub const Confirmation = union(enum) { unchecked, confirmed, flaky: Outcome };
pub const ShrinkOptions = struct { max_shrinks: usize = 1000 };

const Retained = struct {
    arena: std.heap.ArenaAllocator,
    next: ?*Retained = null,

    fn create(allocator: Allocator) Allocator.Error!*Retained {
        const retained = try allocator.create(Retained);
        retained.* = .{ .arena = .init(allocator) };
        return retained;
    }

    fn destroy(retained: *Retained) void {
        const allocator = retained.arena.child_allocator;
        retained.arena.deinit();
        allocator.destroy(retained);
    }
};

pub fn Report(comptime Value: type) type {
    return struct {
        arena: std.heap.ArenaAllocator,
        result: union(enum) { discarded, replay_mismatch, evaluated: Evaluation },
        retained: ?*Retained = null,
        const Self = @This();

        pub const Evaluation = struct {
            initial: Value,
            value: Value,
            outcome: Outcome,
            replay: ?[]const u8,
            signature: ?[]const u8 = null,
            shrinks: usize = 0,
            confirmation: Confirmation = .unchecked,
            captured: ?replay.Case = null,
        };

        pub fn deinit(report: *Self) void {
            while (report.retained) |retained| {
                report.retained = retained.next;
                retained.destroy();
            }
            report.arena.deinit();
            report.* = undefined;
        }
    };
}

/// Evaluates one case and materializes only those tape words it used.
pub fn runCase(
    comptime Value: type,
    allocator: Allocator,
    io: std.Io,
    target: Target(Value),
    input: replay.Case,
    limits: replay.Limits,
) FuzzError!Report(Value) {
    return evaluate(Value, allocator, io, target, input, &.{}, null, false, false, limits);
}

/// Retains the actual generator and schedule prefixes for campaign feedback.
pub fn measureCase(
    comptime Value: type,
    allocator: Allocator,
    io: std.Io,
    target: Target(Value),
    input: replay.Case,
    limits: replay.Limits,
) FuzzError!Report(Value) {
    return evaluate(Value, allocator, io, target, input, &.{}, null, false, true, limits);
}

/// Replays the stored shrink path and schedule against the current target.
pub fn replayCase(
    comptime Value: type,
    allocator: Allocator,
    io: std.Io,
    target: Target(Value),
    token: []const u8,
    limits: replay.Limits,
) FuzzError!Report(Value) {
    return replayWithConfirmation(Value, allocator, io, target, token, false, limits);
}

/// Confirms the current failure during replay, even when its signature differs
/// from the signature in the original replay token.
pub fn confirmReplayCase(
    comptime Value: type,
    allocator: Allocator,
    io: std.Io,
    target: Target(Value),
    token: []const u8,
    limits: replay.Limits,
) FuzzError!Report(Value) {
    return replayWithConfirmation(Value, allocator, io, target, token, true, limits);
}

fn replayWithConfirmation(
    comptime Value: type,
    allocator: Allocator,
    io: std.Io,
    target: Target(Value),
    token: []const u8,
    confirm_failure: bool,
    limits: replay.Limits,
) FuzzError!Report(Value) {
    var decoded = replay.decode(allocator, token, limits) catch |err| return mapError(err, error.Configuration);
    defer decoded.deinit();
    return evaluate(Value, allocator, io, target, decoded.data.case, decoded.data.path, token, confirm_failure, false, limits);
}

fn evaluate(
    comptime Value: type,
    allocator: Allocator,
    io: std.Io,
    target: Target(Value),
    input: replay.Case,
    path: []const u64,
    token: ?[]const u8,
    confirm_failure: bool,
    capture: bool,
    limits: replay.Limits,
) FuzzError!Report(Value) {
    const budget = try caseBudget(Value, io, target, input, limits);
    const ReportType = Report(Value);
    var report: ReportType = .{
        .arena = .init(allocator),
        .result = if (token == null) .discarded else .replay_mismatch,
    };
    errdefer report.deinit();
    const scratch = report.arena.allocator();
    var generation_used: tape.Used = .{};
    const initial = (try generate(Value, scratch, io, target, input, budget, limits, &generation_used, token != null)) orelse return report;
    var value = initial;
    for (path) |index| {
        try io.checkCancel();
        if (target.shrink_attempt == null) {
            const shrink = target.shrink orelse return report;
            value = (shrink(target.generator_context, scratch, io, value, index) catch |err|
                return mapError(err, error.Generation)) orelse return report;
            continue;
        }
        var skipped: u64 = 0;
        var position: u64 = 0;
        while (true) : (position += 1) {
            try io.checkCancel();
            const trial = try Retained.create(allocator);
            var keep = false;
            defer if (!keep) trial.destroy();
            switch (try nextCandidate(Value, trial.arena.allocator(), io, target, value, position)) {
                .exhausted => return report,
                .discarded => {},
                .generated => |candidate| {
                    if (skipped == index) {
                        value = candidate;
                        trial.next = report.retained;
                        report.retained = trial;
                        keep = true;
                        break;
                    }
                    skipped += 1;
                },
            }
        }
    }
    const measured = try measure(Value, scratch, io, target, value, input.schedule, limits.max_words);
    const outcome = if (confirm_failure) try measured.outcome.copy(scratch) else measured.outcome;
    if (token != null and outcome == .limited) return error.Execution;
    const signature = try outcome.failureSignature(scratch);
    const captured = if (capture or (signature != null and token == null)) blk: {
        var recorded = input;
        recorded.generation.words = try input.generation.materialize(scratch, generation_used.max);
        recorded.schedule.words = try input.schedule.materialize(scratch, measured.words_read);
        break :blk recorded;
    } else null;
    const reproducible = if (signature) |expected| blk: {
        if (token) |existing| break :blk try scratch.dupe(u8, existing);
        const recorded = captured orelse return error.Execution;
        break :blk replay.encode(scratch, .{ .case = recorded, .path = path, .signature = expected }, limits) catch |err|
            return mapError(err, error.Execution);
    } else null;
    report.result = .{ .evaluated = .{
        .initial = initial,
        .value = value,
        .outcome = outcome,
        .replay = reproducible,
        .signature = signature,
        .shrinks = path.len,
        .captured = if (capture) captured else null,
        .confirmation = if (confirm_failure and signature != null)
            try confirm(Value, allocator, scratch, io, target, value, input.schedule, limits, signature.?)
        else
            .unchecked,
    } };
    return report;
}

/// Recheck a stored codec value without invoking the current generator.
/// The caller keeps the value alive while consuming the report.
pub fn confirmValue(
    comptime Value: type,
    allocator: Allocator,
    io: std.Io,
    target: Target(Value),
    value: Value,
    input: replay.Case,
    limits: replay.Limits,
) FuzzError!Report(Value) {
    _ = try caseBudget(Value, io, target, input, limits);
    var report: Report(Value) = .{ .arena = .init(allocator), .result = .discarded };
    errdefer report.deinit();
    const owner = report.arena.allocator();
    const measured = try measure(Value, owner, io, target, value, input.schedule, limits.max_words);
    if (measured.outcome == .limited) return error.Execution;
    const outcome = try measured.outcome.copy(owner);
    const signature = try outcome.failureSignature(owner);
    report.result = .{ .evaluated = .{
        .initial = value,
        .value = value,
        .outcome = outcome,
        .replay = null,
        .signature = signature,
        .confirmation = if (signature) |expected|
            try confirm(Value, allocator, owner, io, target, value, input.schedule, limits, expected)
        else
            .unchecked,
    } };
    return report;
}

/// Reduces one generated failure and confirms the final input once. Existing
/// single-evaluation callers can continue to use runCase.
pub fn shrinkCase(
    comptime Value: type,
    allocator: Allocator,
    io: std.Io,
    target: Target(Value),
    input: replay.Case,
    limits: replay.Limits,
    options: ShrinkOptions,
) FuzzError!Report(Value) {
    return shrinkObserved(Value, allocator, io, target, input, limits, options, null);
}

/// Reduce an already observed failure without replaying the initial property
/// call. A pass on the next execution is recorded as a flaky recheck.
pub fn shrinkObservedCase(
    comptime Value: type,
    allocator: Allocator,
    io: std.Io,
    target: Target(Value),
    recorded: replay.Case,
    outcome: Outcome,
    limits: replay.Limits,
    options: ShrinkOptions,
) FuzzError!Report(Value) {
    return shrinkObserved(Value, allocator, io, target, recorded, limits, options, outcome);
}

fn shrinkObserved(
    comptime Value: type,
    allocator: Allocator,
    io: std.Io,
    target: Target(Value),
    input: replay.Case,
    limits: replay.Limits,
    options: ShrinkOptions,
    observed: ?Outcome,
) FuzzError!Report(Value) {
    const budget = try caseBudget(Value, io, target, input, limits);
    var report: Report(Value) = .{ .arena = .init(allocator), .result = .discarded };
    errdefer report.deinit();
    const owner = report.arena.allocator();
    var generation_used: tape.Used = .{};
    const generated: ?Value = if (observed == null)
        (try generate(Value, owner, io, target, input, budget, limits, &generation_used, false)) orelse return report
    else
        null;
    const first: Measurement = if (observed) |outcome| .{
        .outcome = try outcome.copy(owner),
        .words_read = input.schedule.words.len,
    } else blk: {
        var attempt = std.heap.ArenaAllocator.init(allocator);
        defer attempt.deinit();
        const measured = try measure(Value, attempt.allocator(), io, target, generated.?, input.schedule, limits.max_words);
        break :blk .{ .outcome = try measured.outcome.copy(owner), .words_read = measured.words_read };
    };
    var outcome = first.outcome;
    const signature = (try outcome.failureSignature(owner)) orelse {
        const sample = generated orelse return error.Execution;
        report.result = .{ .evaluated = .{ .initial = sample, .value = sample, .outcome = outcome, .replay = null } };
        return report;
    };

    var recorded = input;
    if (observed == null) recorded.generation.words = try input.generation.materialize(owner, generation_used.max);
    var schedule = try input.schedule.materialize(allocator, first.words_read);
    defer allocator.free(schedule);
    recorded.schedule.words = schedule;
    const initial = (try generate(Value, owner, io, target, recorded, budget, limits, &generation_used, true)) orelse
        return error.Generation;
    var value = initial;
    var path = std.ArrayList(u64).empty;
    defer path.deinit(allocator);
    var remaining = options.max_shrinks;

    if (target.shrink != null or target.shrink_attempt != null) {
        walk: while (path.items.len < limits.max_path) {
            var index: u64 = 0;
            var position: u64 = 0;
            while (remaining != 0 and position <= tape.max_safe_integer) : (position += 1) {
                try io.checkCancel();
                const trial = try Retained.create(allocator);
                var keep = false;
                defer if (!keep) trial.destroy();
                const scratch = trial.arena.allocator();
                const attempted = try nextCandidate(Value, scratch, io, target, value, position);
                if (attempted == .exhausted) break :walk;
                remaining -= 1;
                if (attempted == .discarded) continue;
                const candidate = attempted.generated;
                var attempt = std.heap.ArenaAllocator.init(allocator);
                defer attempt.deinit();
                const evaluation = attempt.allocator();
                const measured = try measure(Value, evaluation, io, target, candidate, recorded.schedule, limits.max_words);
                if (!try hasSignature(evaluation, measured.outcome, signature)) {
                    index += 1;
                    continue;
                }
                try path.append(allocator, index);
                value = candidate;
                outcome = try measured.outcome.copy(scratch);
                trial.next = report.retained;
                report.retained = trial;
                keep = true;
                continue :walk;
            }
            break;
        }
    }

    var zeroed: usize = 0;
    var block = std.math.floorPowerOfTwo(usize, @max(schedule.len, 1));
    while (block > 0 and schedule.len > 0 and remaining != 0) : (block >>= 1) {
        var start: usize = 0;
        while (start < schedule.len and remaining != 0) : (start += block) {
            const end = start + @min(block, schedule.len - start);
            if (std.mem.allEqual(u32, schedule[start..end], 0)) continue;
            var attempt = std.heap.ArenaAllocator.init(allocator);
            defer attempt.deinit();
            const scratch = attempt.allocator();
            const words = try scratch.dupe(u32, schedule);
            @memset(words[start..end], 0);
            const candidate: tape.Tape = .{ .key = recorded.schedule.key, .words = words };
            remaining -= 1;
            const measured = try measure(Value, scratch, io, target, value, candidate, limits.max_words);
            if (!try hasSignature(scratch, measured.outcome, signature)) continue;
            const next_schedule = try candidate.materialize(allocator, measured.words_read);
            allocator.free(schedule);
            schedule = next_schedule;
            outcome = try measured.outcome.copy(owner);
            zeroed += 1;
        }
    }
    recorded.schedule.words = schedule;
    const confirmation = try confirm(Value, allocator, owner, io, target, value, recorded.schedule, limits, signature);
    const token = replay.encode(owner, .{ .case = recorded, .path = path.items, .signature = signature }, limits) catch |err|
        return mapError(err, error.Execution);
    report.result = .{ .evaluated = .{
        .initial = initial,
        .value = value,
        .outcome = outcome,
        .replay = token,
        .signature = signature,
        .shrinks = path.items.len + zeroed,
        .confirmation = confirmation,
    } };
    return report;
}

fn caseBudget(comptime Value: type, io: std.Io, target: Target(Value), input: replay.Case, limits: replay.Limits) FuzzError!u64 {
    try io.checkCancel();
    if (!input.valid() or input.generation.words.len > limits.max_words or
        input.schedule.words.len > limits.max_words) return error.Configuration;
    return std.math.add(u64, target.min_cost, input.size) catch return error.Configuration;
}

fn generate(comptime Value: type, allocator: Allocator, io: std.Io, target: Target(Value), input: replay.Case, budget: u64, limits: replay.Limits, used: *tape.Used, shrinks: bool) FuzzError!?Value {
    try io.checkCancel();
    var generation: Generation = .{
        .size = input.size,
        .bias = input.bias,
        .null_prototype = input.null_prototype,
        .remaining = budget,
        .random = .{ .tape = input.generation, .used = used, .limit = limits.max_words },
        .shrinks = shrinks,
    };
    const value = target.generate(target.generator_context, allocator, io, &generation) catch |err| return mapError(err, error.Generation);
    try io.checkCancel();
    return value;
}

fn nextCandidate(comptime Value: type, allocator: Allocator, io: std.Io, target: Target(Value), value: Value, position: u64) FuzzError!ShrinkAttempt(Value) {
    if (target.shrink_attempt) |attempt|
        return attempt(target.generator_context, allocator, io, value, position) catch |err| return mapError(err, error.Generation);
    const shrink = target.shrink orelse return .exhausted;
    const candidate = shrink(target.generator_context, allocator, io, value, position) catch |err| return mapError(err, error.Generation);
    return if (candidate) |sample| .{ .generated = sample } else .exhausted;
}

const Measurement = struct { outcome: Outcome, words_read: usize };

fn measure(comptime Value: type, allocator: Allocator, io: std.Io, target: Target(Value), value: Value, input: tape.Tape, max_words: usize) FuzzError!Measurement {
    try io.checkCancel();
    var schedule_used: tape.Used = .{};
    var schedule: tape.Cursor = .{ .tape = input, .used = &schedule_used, .limit = max_words };
    const outcome = target.property(target.property_context, allocator, io, value, &schedule) catch |err| return mapError(err, error.Execution);
    try io.checkCancel();
    return .{ .outcome = outcome, .words_read = schedule_used.max };
}

fn hasSignature(allocator: Allocator, outcome: Outcome, signature: []const u8) FuzzError!bool {
    const actual = (try outcome.failureSignature(allocator)) orelse return false;
    defer allocator.free(actual);
    return std.mem.eql(u8, actual, signature);
}

fn confirm(comptime Value: type, allocator: Allocator, owner: Allocator, io: std.Io, target: Target(Value), value: Value, schedule: tape.Tape, limits: replay.Limits, signature: []const u8) FuzzError!Confirmation {
    var attempt = std.heap.ArenaAllocator.init(allocator);
    defer attempt.deinit();
    const scratch = attempt.allocator();
    const recheck = try measure(Value, scratch, io, target, value, schedule, limits.max_words);
    if (try hasSignature(scratch, recheck.outcome, signature)) return .confirmed;
    return .{ .flaky = try recheck.outcome.copy(owner) };
}

fn mapError(err: anyerror, fallback: FuzzError) FuzzError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => fallback,
    };
}
