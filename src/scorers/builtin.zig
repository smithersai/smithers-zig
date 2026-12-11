//! Built-in scorers over JSON data and explicitly injected evaluators.
const std = @import("std");
const common = @import("common.zig");
const text = @import("text.zig");
const diff = @import("diff.zig");
const Allocator = common.Allocator;
const Json = common.Json;

pub const LatencyOptions = struct { max_ms: f64, warn_ms: ?f64 = null };
pub const Latency = struct { max_ms: f64, warn_ms: f64 };
pub const DiffOptions = struct { max: u64 };

pub const SchemaChecker = struct {
    context: ?*anyopaque = null,
    /// Returns an issue that names failed expectations without retaining the output value.
    check: *const fn (?*anyopaque, Allocator, std.Io, Json) common.EvalError!?[]const u8,
};

pub const SchemaOptions = struct {
    checker: SchemaChecker,
    encoded: Json,
    decoded: Json,
    id: ?[]const u8 = null,
    name: ?[]const u8 = null,
    version: ?[]const u8 = null,
};

pub const Command = struct {
    context: ?*anyopaque = null,
    /// The acquired sandbox enforces the deadline across execution and both output drains.
    /// Cancellation releases the scoped process. Invalid exit information returns a negative code.
    run: *const fn (?*anyopaque, Allocator, std.Io, Request) RunError!i64,

    pub const RunError = common.EvalError || error{ Unavailable, Transport, TimedOut };
    pub const Request = struct { command: []const u8, timeout: std.Io.Timeout };
};

pub const TestsOptions = struct { command: []const u8, sandbox: Command, timeout_ms: u64 = 60_000 };

pub const Evaluator = union(enum) {
    custom: common.Custom,
    exact,
    contains,
    latency: Latency,
    diff_size: DiffOptions,
    touched_files: DiffOptions,
    schema: SchemaChecker,
    tests_pass: TestsOptions,

    pub fn score(
        evaluator: Evaluator,
        arena: Allocator,
        io: std.Io,
        input: common.Input,
    ) common.EvalError!common.Outcome {
        return switch (evaluator) {
            .custom => |custom| custom.score(custom.context, arena, io, input),
            .exact => compare(input, true),
            .contains => compare(input, false),
            .latency => |policy| scoreLatency(arena, input.context, policy),
            .diff_size => |policy| scoreDiff(arena, input.output, policy, .diff_size),
            .touched_files => |policy| scoreDiff(arena, input.output, policy, .touched_files),
            .schema => |checker| scoreSchema(arena, io, input.output, checker),
            .tests_pass => |options| scoreCommand(arena, io, options),
        };
    }
};

fn compare(input: common.Input, exact: bool) common.Outcome {
    const output = common.asText(input.output) orelse return common.failed(.inconclusive, "Scorer requires text");
    const truth = input.ground_truth orelse return common.failed(.inconclusive, "Scorer requires text");
    const expected = common.asText(truth) orelse return common.failed(.inconclusive, "Scorer requires text");
    if (!exact) return .{ .scored = .{ .score = if (std.mem.indexOf(u8, output, expected) != null) 1 else 0 } };
    const matches = normalizedEqual(output, expected);
    return .{ .scored = .{
        .score = if (matches) 1 else 0,
        .reason = if (matches) "Text matches" else "Text differs",
    } };
}

fn normalizedEqual(left: []const u8, right: []const u8) bool {
    var first = text.Tokens.init(left) orelse return false;
    var second = text.Tokens.init(right) orelse return false;
    while (first.next()) |word| {
        const other = second.next() orelse return false;
        if (!std.mem.eql(u8, word, other)) return false;
    }
    return second.next() == null;
}

fn scoreLatency(arena: Allocator, context: ?Json, policy: Latency) Allocator.Error!common.Outcome {
    const value = context orelse .null;
    const raw = if (value == .object) value.object.get("latencyMs") orelse .null else value;
    const message = "Latency context must supply a finite nonnegative number in milliseconds";
    const latency = common.number(raw) orelse return common.failed(.inconclusive, message);
    if (latency < 0) return common.failed(.inconclusive, message);
    const meta = try common.object(arena, &.{
        .{ .key = "latencyMs", .value = .{ .float = latency } },
        .{ .key = "maxMs", .value = .{ .float = policy.max_ms } },
    });
    if (latency <= policy.warn_ms) {
        const reason = try std.fmt.allocPrint(
            arena,
            "Latency {d} ms is within the {d} ms threshold",
            .{ latency, policy.warn_ms },
        );
        return .{ .scored = .{ .score = 1, .reason = reason, .meta = meta } };
    }
    if (latency > policy.max_ms) {
        const reason = try std.fmt.allocPrint(
            arena,
            "Latency {d} ms exceeds the {d} ms maximum",
            .{ latency, policy.max_ms },
        );
        return .{ .scored = .{ .score = 0, .reason = reason, .meta = meta } };
    }
    const reason = try std.fmt.allocPrint(
        arena,
        "Latency {d} ms is above the {d} ms warning threshold (maximum {d} ms)",
        .{ latency, policy.warn_ms, policy.max_ms },
    );
    const score = (policy.max_ms - latency) / (policy.max_ms - policy.warn_ms);
    return .{ .scored = .{ .score = score, .reason = reason, .meta = meta } };
}

const Metric = enum { diff_size, touched_files };

fn scoreDiff(arena: Allocator, output: Json, policy: DiffOptions, metric: Metric) Allocator.Error!common.Outcome {
    const source = common.asText(output) orelse return common.failed(.inconclusive, "Scorer requires text");
    const counts = diff.count(arena, source) catch |err| switch (err) {
        error.InvalidDiff => return common.failed(.inconclusive, "Scorer requires a complete text unified diff"),
        error.OutOfMemory => return error.OutOfMemory,
    };
    const name = if (metric == .diff_size) "diffSize" else "touchedFiles";
    const size = if (metric == .diff_size) counts.added + counts.removed else counts.files;
    const reason = try std.fmt.allocPrint(
        arena,
        "{d} added, {d} removed, {d} files; {s} {d}/{d}",
        .{ counts.added, counts.removed, counts.files, name, size, policy.max },
    );
    const meta = try common.object(arena, &.{
        .{ .key = "added", .value = .{ .integer = @intCast(counts.added) } },
        .{ .key = "removed", .value = .{ .integer = @intCast(counts.removed) } },
        .{ .key = "files", .value = .{ .integer = @intCast(counts.files) } },
        .{ .key = "count", .value = .{ .integer = @intCast(size) } },
        .{ .key = "max", .value = .{ .integer = @intCast(policy.max) } },
    });
    return .{ .scored = .{ .score = if (size <= policy.max) 1 else 0, .reason = reason, .meta = meta } };
}

fn scoreSchema(arena: Allocator, io: std.Io, output: Json, checker: SchemaChecker) common.EvalError!common.Outcome {
    const issue = (try checker.check(checker.context, arena, io, output)) orelse
        return .{ .scored = .{ .score = 1, .reason = "Output matches schema" } };
    const prefix = "Output does not match schema";
    var reason: std.ArrayList(u8) = .empty;
    try reason.appendSlice(arena, prefix);
    if (text.Tokens.init(issue)) |tokens| {
        try reason.appendSlice(arena, ": ");
        var cursor = tokens.iter;
        var collapse = false;
        while (true) {
            const from = cursor.i;
            const point = cursor.nextCodepoint() orelse break;
            if (point == '\n') {
                if (!collapse) try reason.append(arena, ' ');
                collapse = true;
            } else {
                if (collapse and text.whitespace(point)) continue;
                collapse = false;
                const slice = issue[from..cursor.i];
                if (reason.items.len + slice.len > 256) break;
                try reason.appendSlice(arena, slice);
            }
            if (reason.items.len >= 256) break;
        }
    }
    return .{ .scored = .{ .score = 0, .reason = try reason.toOwnedSlice(arena) } };
}

fn scoreCommand(arena: Allocator, io: std.Io, options: TestsOptions) common.EvalError!common.Outcome {
    const timeout: std.Io.Timeout = .{
        .duration = .{ .clock = .awake, .raw = .fromMilliseconds(@intCast(options.timeout_ms)) },
    };
    const request: Command.Request = .{ .command = options.command, .timeout = timeout };
    const exit = options.sandbox.run(options.sandbox.context, arena, io, request) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.OutOfMemory => return error.OutOfMemory,
        error.Unavailable, error.Transport, error.TimedOut => {
            return common.failed(.inconclusive, "Sandbox test command could not complete");
        },
    };
    if (exit < 0 or exit > common.max_safe_integer) {
        return common.failed(.inconclusive, "Sandbox test command could not complete");
    }
    const reason = try std.fmt.allocPrint(arena, "Command exited {d}", .{exit});
    const meta = try common.object(arena, &.{.{ .key = "exitCode", .value = .{ .integer = exit } }});
    return .{ .scored = .{ .score = if (exit == 0) 1 else 0, .reason = reason, .meta = meta } };
}
