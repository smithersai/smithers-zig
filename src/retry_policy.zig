//! Persisted attempt-based backoff from @smthrs/flow/RetryPolicy.
//! Schedule is its in-memory adapter for work scoped to a single caller.
const std = @import("std");

const max_safe_integer = (1 << 53) - 1;

pub const default_policy: RetryPolicy = .{ .initial_ms = 200, .factor = 1.5, .max_ms = 30_000 };
pub const transient: RetryPolicy = .{
    .initial_ms = 5_000,
    .factor = 2,
    .max_ms = 300_000,
    .expiration_ms = 7_200_000,
};
pub const default_non_retryable = [_][]const u8{
    "@smthrs/engine-store/CacheCorruptionDetected",
    "@smthrs/engine-store/AttemptEvidenceQuarantined",
};

pub const RetryPolicyError = error{
    InvalidInitialMs,
    InvalidFactor,
    InvalidMaxMs,
    InvalidMaxAttempts,
    InvalidExpirationMs,
    InvalidJitterRatio,
    InvalidRetryableFailure,
};

/// Historical wire errors. Live dispatch retains the attempt's original failure.
pub const RetryPolicyExpired = struct {
    pub const tag = "@smthrs/flow/RetryPolicyExpired";
    pub const code = "retry_policy_expired";
    action_name: []const u8,
    attempt: u64,
    expiration_ms: f64,
    last_error: ?std.json.Value = null,
};

pub const RetryAttemptsExhausted = struct {
    pub const tag = "@smthrs/flow/RetryAttemptsExhausted";
    pub const code = "retry_attempts_exhausted";
    action_name: []const u8,
    attempt: u64,
    max_attempts: u64,
    last_error: ?std.json.Value = null,
};

pub const RetryableFailure = struct {
    tag: []const u8,
    code: ?[]const u8 = null,
};

/// Stable failure metadata. Strings borrowed from a decoded value remain live
/// only as long as the value does.
pub const Failure = struct {
    tag: ?[]const u8 = null,
    code: ?[]const u8 = null,
    retry_after_ms: ?f64 = null,

    pub fn fromJson(value: std.json.Value) Failure {
        if (value != .object) return .{};
        const object = value.object;
        return .{
            .tag = stringField(object, "_tag") orelse stringField(object, "name"),
            .code = stringField(object, "code"),
            .retry_after_ms = if (object.get("retryAfterMillis")) |hint| numberValue(hint) else null,
        };
    }

    pub fn failureType(failure: Failure) []const u8 {
        return failure.tag orelse "unknown";
    }

    fn stringField(object: std.json.ObjectMap, key: []const u8) ?[]const u8 {
        const field = object.get(key) orelse return null;
        return if (field == .string) field.string else null;
    }

    fn numberValue(value: std.json.Value) ?f64 {
        return switch (value) {
            .integer => |n| @floatFromInt(n),
            .float => |n| n,
            .number_string => |n| std.fmt.parseFloat(f64, n) catch return null,
            else => null,
        };
    }
};

pub const RetryDecision = union(enum) {
    retry_after: f64,
    give_up: GiveUp,

    pub const GiveUp = enum { non_retryable, exhausted, expired };
};

pub const Timing = struct {
    elapsed_ms: ?f64 = null,
    random: ?f64 = null,
};

/// Borrowed policy values are cheap to copy. Use `make` to snapshot caller-owned
/// filters for an action whose policy outlives its declaration input.
pub const RetryPolicy = struct {
    initial_ms: f64,
    factor: f64,
    max_ms: f64,
    max_attempts: ?u64 = null,
    expiration_ms: ?f64 = null,
    jitter_ratio: ?f64 = null,
    non_retryable: []const []const u8 = &.{},
    retryable: ?[]const RetryableFailure = null,

    pub fn validate(policy: RetryPolicy) RetryPolicyError!void {
        if (!positiveFinite(policy.initial_ms)) return error.InvalidInitialMs;
        if (!positiveFinite(policy.factor)) return error.InvalidFactor;
        if (!std.math.isFinite(policy.max_ms) or policy.max_ms < policy.initial_ms) return error.InvalidMaxMs;
        if (policy.max_attempts) |attempts| {
            if (!validAttempt(attempts)) return error.InvalidMaxAttempts;
        }
        if (policy.expiration_ms) |expiration| {
            if (!positiveFinite(expiration)) return error.InvalidExpirationMs;
        }
        if (policy.jitter_ratio) |ratio| {
            if (!(ratio >= 0 and ratio <= 1)) return error.InvalidJitterRatio;
        }
        for (policy.retryable orelse &.{}) |filter| {
            if (filter.tag.len == 0) return error.InvalidRetryableFailure;
            if (filter.code) |code| {
                if (code.len == 0) return error.InvalidRetryableFailure;
            }
        }
    }

    /// Returns the delay after the given 1-based failed attempt.
    pub fn nextDelay(policy: RetryPolicy, attempt: u64, timing: Timing) ?f64 {
        policy.validate() catch return null;
        if (!validAttempt(attempt)) return null;
        if (timing.elapsed_ms) |elapsed| {
            if (!validElapsed(elapsed)) return null;
        }
        if (policy.max_attempts) |max| {
            if (attempt >= max) return null;
        }

        const raw = policy.initial_ms * std.math.pow(f64, policy.factor, @floatFromInt(attempt - 1));
        if (!(raw > 0)) return null;
        const delay = @min(raw, policy.remainingCap(timing.elapsed_ms));
        if (delay < @min(raw, policy.initial_ms)) return null;

        const ratio = policy.jitter_ratio orelse return delay;
        if (ratio == 0) return delay;
        const draw = timing.random orelse 1;
        if (!(draw >= 0 and draw <= 1)) return null;
        return @min(delay, delay * (1 - ratio) + draw * delay * ratio);
    }

    pub fn nextDelayWithRandom(policy: RetryPolicy, attempt: u64, elapsed_ms: ?f64, random: std.Random) ?f64 {
        return policy.nextDelay(attempt, .{ .elapsed_ms = elapsed_ms, .random = policy.sample(random) });
    }

    pub fn isNonRetryable(policy: RetryPolicy, failure: Failure) bool {
        if (failure.tag) |tag| {
            if (containsTag(&default_non_retryable, tag) or containsTag(policy.non_retryable, tag)) return true;
        }
        const filters = policy.retryable orelse return false;
        const tag = failure.tag orelse return true;
        for (filters) |filter| {
            if (!std.mem.eql(u8, filter.tag, tag)) continue;
            const expected = filter.code orelse return false;
            const actual = failure.code orelse continue;
            if (std.mem.eql(u8, expected, actual)) return false;
        }
        return true;
    }

    pub fn decide(policy: RetryPolicy, attempt: u64, failure: Failure, timing: Timing) RetryDecision {
        if (policy.isNonRetryable(failure)) return .{ .give_up = .non_retryable };
        if (policy.nextDelay(attempt, timing)) |delay| {
            const hint = failure.retry_after_ms orelse return .{ .retry_after = delay };
            if (!validElapsed(hint)) return .{ .retry_after = delay };
            return .{ .retry_after = @min(@max(hint, delay), policy.remainingCap(timing.elapsed_ms)) };
        }
        if (policy.expiration_ms != null) {
            if (timing.elapsed_ms) |elapsed| {
                if (validElapsed(elapsed) and policy.nextDelay(attempt, .{ .random = timing.random }) != null) {
                    return .{ .give_up = .expired };
                }
            }
        }
        return .{ .give_up = .exhausted };
    }

    pub fn decideWithRandom(
        policy: RetryPolicy,
        attempt: u64,
        failure: Failure,
        elapsed_ms: ?f64,
        random: std.Random,
    ) RetryDecision {
        return policy.decide(attempt, failure, .{ .elapsed_ms = elapsed_ms, .random = policy.sample(random) });
    }

    fn sample(policy: RetryPolicy, random: std.Random) ?f64 {
        const ratio = policy.jitter_ratio orelse return null;
        return if (ratio <= 0) null else random.float(f64);
    }

    fn remainingCap(policy: RetryPolicy, elapsed_ms: ?f64) f64 {
        const expiration = policy.expiration_ms orelse return policy.max_ms;
        const elapsed = elapsed_ms orelse return policy.max_ms;
        return @min(policy.max_ms, @max(0, expiration - elapsed));
    }
};

pub const OwnedRetryPolicy = struct {
    arena: std.heap.ArenaAllocator,
    value: RetryPolicy,

    pub fn deinit(policy: *OwnedRetryPolicy) void {
        policy.arena.deinit();
    }
};

/// Validates and copies the policy, including all failure tag and code bytes.
pub fn make(
    allocator: std.mem.Allocator,
    options: RetryPolicy,
) (RetryPolicyError || std.mem.Allocator.Error)!OwnedRetryPolicy {
    try options.validate();
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    var value = options;
    const tags = try scratch.alloc([]const u8, options.non_retryable.len);
    for (tags, options.non_retryable) |*tag, input| tag.* = try scratch.dupe(u8, input);
    value.non_retryable = tags;
    if (options.retryable) |input| {
        const filters = try scratch.alloc(RetryableFailure, input.len);
        for (filters, input) |*filter, entry| {
            filter.* = .{
                .tag = try scratch.dupe(u8, entry.tag),
                .code = if (entry.code) |code| try scratch.dupe(u8, code) else null,
            };
        }
        value.retryable = filters;
    }
    return .{ .arena = arena, .value = value };
}

/// An Effect Schedule-style driver. The caller supplies monotonic milliseconds
/// and performs any requested wait using its I/O service.
pub const Schedule = struct {
    policy: RetryPolicy,
    attempt: u64 = 0,
    start_ms: ?f64 = null,
    stopped: bool = false,

    pub const Step = struct { attempt: u64, decision: RetryDecision };

    pub fn step(driver: *Schedule, now_ms: f64, failure: Failure, random: std.Random) ?Step {
        return driver.stepUsing(now_ms, failure, .{ .service = random });
    }

    pub fn stepWithSample(driver: *Schedule, now_ms: f64, failure: Failure, random: ?f64) ?Step {
        return driver.stepUsing(now_ms, failure, .{ .sample = random });
    }

    fn stepUsing(driver: *Schedule, now_ms: f64, failure: Failure, random: union(enum) { service: std.Random, sample: ?f64 }) ?Step {
        if (driver.stopped) return null;
        const start = driver.start_ms orelse now_ms;
        driver.start_ms = start;
        driver.attempt += 1;
        const draw = switch (random) {
            .service => |service| driver.policy.sample(service),
            .sample => |sample| sample,
        };
        const decision = driver.policy.decide(driver.attempt, failure, .{ .elapsed_ms = now_ms - start, .random = draw });
        driver.stopped = decision == .give_up;
        return .{ .attempt = driver.attempt, .decision = decision };
    }

    pub fn reset(driver: *Schedule) void {
        driver.* = .{ .policy = driver.policy };
    }
};

fn positiveFinite(n: f64) bool {
    return std.math.isFinite(n) and n > 0;
}

fn validAttempt(attempt: u64) bool {
    return attempt > 0 and attempt <= max_safe_integer;
}

fn validElapsed(elapsed: f64) bool {
    return std.math.isFinite(elapsed) and elapsed >= 0;
}

fn containsTag(tags: []const []const u8, expect: []const u8) bool {
    for (tags) |tag| {
        if (std.mem.eql(u8, tag, expect)) return true;
    }
    return false;
}

test "validate and snapshot declared retry policy" {
    var tag = "Fatal".*;
    var code = "busy".*;
    var policy = default_policy;
    policy.non_retryable = &.{&tag};
    policy.retryable = &.{.{ .tag = "ModelError", .code = &code }};
    var owned = try make(std.testing.allocator, policy);
    defer owned.deinit();
    tag[0] = 'x';
    code[0] = 'x';
    try std.testing.expect(owned.value.isNonRetryable(.{ .tag = "Fatal" }));
    try std.testing.expect(!owned.value.isNonRetryable(.{ .tag = "ModelError", .code = "busy" }));
    try std.testing.expect(owned.value.isNonRetryable(.{ .tag = "ModelError", .code = "unavailable" }));

    policy.max_attempts = max_safe_integer + 1;
    try std.testing.expectError(error.InvalidMaxAttempts, make(std.testing.allocator, policy));
    policy.max_attempts = null;
    policy.jitter_ratio = std.math.nan(f64);
    try std.testing.expectError(error.InvalidJitterRatio, make(std.testing.allocator, policy));
    try std.testing.expectEqual(null, policy.nextDelay(1, .{}));
}

test "backoff survives persisted attempts and floating point bounds" {
    var policy = default_policy;
    try std.testing.expectEqual(@as(?f64, 200), policy.nextDelay(1, .{}));
    try std.testing.expectEqual(@as(?f64, 450), policy.nextDelay(3, .{}));
    try std.testing.expectEqual(@as(?f64, 30_000), policy.nextDelay(max_safe_integer, .{}));
    try std.testing.expectEqual(null, policy.nextDelay(max_safe_integer + 1, .{}));
    policy.factor = 0.5;
    try std.testing.expectEqual(@as(?f64, 50), policy.nextDelay(3, .{}));
    try std.testing.expectEqual(null, policy.nextDelay(max_safe_integer, .{}));
    policy.max_attempts = 2;
    try std.testing.expectEqual(null, policy.nextDelay(2, .{}));
}

test "expiration, jitter and retry hints share one effective cap" {
    var policy = default_policy;
    policy.expiration_ms = 500;
    policy.jitter_ratio = 1;
    try std.testing.expectEqual(@as(?f64, 0), policy.nextDelay(1, .{ .random = 0 }));
    try std.testing.expectEqual(null, policy.nextDelay(1, .{ .random = -0.1 }));
    try std.testing.expectEqual(@as(?f64, 125), policy.nextDelay(3, .{ .elapsed_ms = 250, .random = 0.5 }));
    try std.testing.expectEqual(
        RetryDecision{ .retry_after = 250 },
        policy.decide(3, .{ .retry_after_ms = 350 }, .{ .elapsed_ms = 250, .random = 0.5 }),
    );
    try std.testing.expectEqual(RetryDecision{ .retry_after = 200 }, policy.decide(1, .{ .retry_after_ms = 0 }, .{}));
    try std.testing.expectEqual(RetryDecision{ .give_up = .expired }, policy.decide(2, .{}, .{ .elapsed_ms = 301 }));
    try std.testing.expectEqual(RetryDecision{ .give_up = .exhausted }, policy.decide(2, .{}, .{ .elapsed_ms = -1 }));
    try std.testing.expectEqual(RetryDecision{ .give_up = .non_retryable }, policy.decide(2, .{
        .tag = default_non_retryable[0],
    }, .{ .elapsed_ms = 600 }));
}

test "encoded failure tags keep classification and safe diagnostic type" {
    const json =
        \\{"name":"Error","_tag":"ModelError","code":"busy","retryAfterMillis":900}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, json, .{});
    defer parsed.deinit();
    const failure = Failure.fromJson(parsed.value);
    try std.testing.expectEqualStrings("ModelError", failure.failureType());
    try std.testing.expectEqualStrings("busy", failure.code.?);
    try std.testing.expectEqual(RetryDecision{ .retry_after = 900 }, default_policy.decide(1, failure, .{}));
}

test "schedule starts at first failure, stops and resets without sampling disabled jitter" {
    const Counter = struct {
        n: usize = 0,

        fn fill(counter: *@This(), buf: []u8) void {
            counter.n += 1;
            @memset(buf, 0x80);
        }
    };
    var counter: Counter = .{};
    const random = std.Random.init(&counter, Counter.fill);
    var policy = default_policy;
    policy.expiration_ms = 400;
    var driver: Schedule = .{ .policy = policy };
    const first = driver.step(5_000, .{}, random).?;
    try std.testing.expectEqual(@as(u64, 1), first.attempt);
    try std.testing.expectEqual(RetryDecision{ .retry_after = 200 }, first.decision);
    const terminal = driver.step(5_250, .{}, random).?;
    try std.testing.expectEqual(@as(u64, 2), terminal.attempt);
    try std.testing.expectEqual(RetryDecision{ .give_up = .expired }, terminal.decision);
    try std.testing.expectEqual(null, driver.step(5_500, .{}, random));
    try std.testing.expectEqual(@as(usize, 0), counter.n);
    driver.reset();
    driver.policy.jitter_ratio = 0.5;
    const reset = driver.step(5_750, .{}, random).?;
    try std.testing.expectEqual(@as(u64, 1), reset.attempt);
    try std.testing.expect(counter.n > 0);
    try std.testing.expect(reset.decision.retry_after >= 100 and reset.decision.retry_after <= 200);
}
