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
};

pub const Generation = struct {
    size: u64,
    bias: u8,
    null_prototype: bool,
    remaining: u64,
    random: tape.Cursor,

    /// Debits structural work. A caller can discard the sample when it cannot pay.
    pub fn spend(state: *Generation, cost: u64) bool {
        if (cost > state.remaining) return false;
        state.remaining -= cost;
        return true;
    }
};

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
        property: *const fn (?*anyopaque, Allocator, std.Io, Value, *tape.Cursor) anyerror!Outcome,
    };
}

pub fn Report(comptime Value: type) type {
    return struct {
        arena: std.heap.ArenaAllocator,
        result: union(enum) { discarded, replay_mismatch, evaluated: Evaluation },
        const Self = @This();

        pub const Evaluation = struct {
            initial: Value,
            value: Value,
            outcome: Outcome,
            replay: ?[]const u8,
        };

        pub fn deinit(report: *Self) void {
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
    return evaluate(Value, allocator, io, target, input, &.{}, null, limits);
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
    var decoded = replay.decode(allocator, token, limits) catch |err| return mapError(err, error.Configuration);
    defer decoded.deinit();
    return evaluate(Value, allocator, io, target, decoded.data.case, decoded.data.path, token, limits);
}

fn evaluate(
    comptime Value: type,
    allocator: Allocator,
    io: std.Io,
    target: Target(Value),
    input: replay.Case,
    path: []const u64,
    token: ?[]const u8,
    limits: replay.Limits,
) FuzzError!Report(Value) {
    try io.checkCancel();
    if (!input.valid() or input.generation.words.len > limits.max_words or
        input.schedule.words.len > limits.max_words) return error.Configuration;
    const budget = std.math.add(u64, target.min_cost, input.size) catch return error.Configuration;
    const ReportType = Report(Value);
    var report: ReportType = .{
        .arena = .init(allocator),
        .result = if (token == null) .discarded else .replay_mismatch,
    };
    errdefer report.deinit();
    const scratch = report.arena.allocator();
    var generation_used: tape.Used = .{};
    var generation: Generation = .{
        .size = input.size,
        .bias = input.bias,
        .null_prototype = input.null_prototype,
        .remaining = budget,
        .random = .{ .tape = input.generation, .used = &generation_used, .limit = limits.max_words },
    };
    const initial = (target.generate(target.generator_context, scratch, io, &generation) catch |err|
        return mapError(err, error.Generation)) orelse return report;
    var value = initial;
    for (path) |index| {
        try io.checkCancel();
        const shrink = target.shrink orelse return report;
        value = (shrink(target.generator_context, scratch, io, value, index) catch |err|
            return mapError(err, error.Generation)) orelse return report;
    }
    var schedule_used: tape.Used = .{};
    var schedule: tape.Cursor = .{ .tape = input.schedule, .used = &schedule_used, .limit = limits.max_words };
    const outcome = target.property(target.property_context, scratch, io, value, &schedule) catch |err|
        return mapError(err, error.Execution);
    try io.checkCancel();
    if (token != null and outcome == .limited) return error.Execution;
    const reproducible = if (try outcome.failureSignature(scratch)) |signature| blk: {
        if (token) |existing| break :blk try scratch.dupe(u8, existing);
        var recorded = input;
        recorded.generation.words = try input.generation.materialize(scratch, generation_used.max);
        recorded.schedule.words = try input.schedule.materialize(scratch, schedule_used.max);
        break :blk replay.encode(scratch, .{ .case = recorded, .path = path, .signature = signature }, limits) catch |err|
            return mapError(err, error.Execution);
    } else null;
    report.result = .{ .evaluated = .{ .initial = initial, .value = value, .outcome = outcome, .replay = reproducible } };
    return report;
}

fn mapError(err: anyerror, fallback: FuzzError) FuzzError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => fallback,
    };
}
