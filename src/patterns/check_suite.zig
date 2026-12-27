//! Run independent checks under one bound and reduce their rows to a verdict.
const std = @import("std");
const common = @import("common.zig");
const fanout = @import("fanout.zig");
const parallel = @import("parallel.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const Strategy = enum { @"all-pass", majority, @"any-pass" };
/// What a discovered suite without checks decides.
pub const OnEmpty = enum { pass, fail };
pub const Check = struct { id: []const u8, effect: common.Member(Json) };
pub const Discovered = struct { check: []const u8, input: Json };

pub const Options = struct {
    checks: []const Check,
    strategy: Strategy,
    concurrency: usize,
    /// Tolerates a typed check failure. A defect fails the suite either way.
    continue_on_fail: bool,
};

pub const DiscoveredOptions = struct {
    check: common.Member(Discovered),
    strategy: Strategy,
    concurrency: usize,
    continue_on_fail: bool,
    on_empty: OnEmpty,
};

/// `failure` is absent when there was no error. A tolerated `null` error is present.
pub const CheckResult = struct { id: []const u8, passed: bool, failure: ?Json = null };

pub const Verdict = struct {
    passed: []const []const u8,
    failed: []const []const u8,
    /// Keyed by check id. It never affects the decision.
    errors: Json,
    strategy: Strategy,
    verdict: bool,

    pub fn toValue(decided: Verdict, arena: Allocator) Allocator.Error!Json {
        return common.object(arena, &.{
            .{ .name = "passed", .value = try common.strings(arena, decided.passed) },
            .{ .name = "failed", .value = try common.strings(arena, decided.failed) },
            .{ .name = "errors", .value = decided.errors },
            .{ .name = "strategy", .value = .{ .string = @tagName(decided.strategy) } },
            .{ .name = "verdict", .value = .{ .bool = decided.verdict } },
        });
    }
};

pub fn run(runtime: common.Runtime, input: Json, options: Options) parallel.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, input, options);
    return result;
}

/// Runs one check for every id an earlier step discovered, in the order the ids came in.
pub fn runDiscovered(
    runtime: common.Runtime,
    checks: Json,
    input: Json,
    options: DiscoveredOptions,
) parallel.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try executeDiscovered(result.allocator(), runtime.io, checks, input, options);
    return result;
}

/// A missing row is a failure. Only an object row can report one.
pub fn passed(row: Json) bool {
    if (row == .null) return false;
    if (row != .object) return true;
    return !common.isBool(row.object.get("passed") orelse .null, false) and
        !common.isBool(row.object.get("ok") orelse .null, false) and
        !common.isBool(row.object.get("failed") orelse .null, true) and rowError(row) == null;
}

fn rowError(row: Json) ?Json {
    const failure = common.get(row, "error") orelse return null;
    return if (failure == .null or common.isBool(failure, false)) null else failure;
}

fn classify(id: []const u8, row: Json) CheckResult {
    return .{ .id = id, .passed = passed(row), .failure = rowError(row) };
}

/// Classifies a joined record in `ids` order. `quarantined` unwraps the envelopes of a tolerant
/// `Quarantine` join, so a plain row there is a failure.
pub fn rows(arena: Allocator, values: Json, ids: []const []const u8, quarantined: bool) Allocator.Error![]CheckResult {
    const results = try arena.alloc(CheckResult, ids.len);
    for (ids, results) |id, *result| {
        result.* = .{ .id = id, .passed = false };
        const row = common.get(values, id) orelse continue;
        if (!quarantined) {
            result.* = classify(id, row);
        } else if (fanout.Quarantine.isSucceeded(row)) {
            result.* = classify(id, row.object.get("value").?);
        } else if (fanout.Quarantine.isQuarantined(row)) {
            result.failure = row.object.get("error").?;
        }
    }
    return results;
}

/// An empty suite never passes under any strategy.
pub fn verdict(arena: Allocator, results: []const CheckResult, strategy: Strategy) Allocator.Error!Verdict {
    var passing: std.ArrayList([]const u8) = .empty;
    var failing: std.ArrayList([]const u8) = .empty;
    var positions: std.StringHashMapUnmanaged(usize) = .empty;
    var names: std.ArrayList([]const u8) = .empty;
    var errors: std.ArrayList(Json) = .empty;
    for (results) |result| {
        try (if (result.passed) &passing else &failing).append(arena, result.id);
        const failure = result.failure orelse continue;
        const slot = try positions.getOrPut(arena, result.id);
        if (slot.found_existing) {
            errors.items[slot.value_ptr.*] = failure;
            continue;
        }
        slot.value_ptr.* = names.items.len;
        try names.append(arena, result.id);
        try errors.append(arena, failure);
    }
    return .{
        .passed = passing.items,
        .failed = failing.items,
        .errors = try common.record(arena, names.items, errors.items),
        .strategy = strategy,
        .verdict = switch (strategy) {
            .@"any-pass" => passing.items.len > 0,
            .majority => passing.items.len > failing.items.len,
            .@"all-pass" => results.len > 0 and failing.items.len == 0,
        },
    };
}

fn execute(arena: Allocator, io: std.Io, input: Json, options: Options) parallel.Error!common.Exit {
    const count = options.checks.len;
    if (count == 0) return common.refuse(.invalid_decorator, "CheckSuite requires at least one check");
    if (!common.isPositive(options.concurrency)) return refuseWidth();
    const declared = try arena.alloc([]const u8, count);
    for (options.checks, declared) |check, *id| {
        if (check.id.len == 0) return common.refuse(.invalid_decorator, "CheckSuite check ids must not be empty");
        id.* = check.id;
    }
    const order = (try common.keyOrder(arena, declared)) orelse
        return common.refuse(.invalid_decorator, "CheckSuite check ids must be unique");
    const ids = try arena.alloc([]const u8, count);
    const calls = try arena.alloc(parallel.Call(Json), count);
    for (order, ids, calls) |index, *id, *call| {
        id.* = declared[index];
        call.* = .{ .effect = options.checks[index].effect, .input = input };
    }
    return settle(Json, arena, io, ids, calls, options.concurrency, options.continue_on_fail, options.strategy);
}

fn executeDiscovered(
    arena: Allocator,
    io: std.Io,
    checks: Json,
    input: Json,
    options: DiscoveredOptions,
) parallel.Error!common.Exit {
    if (!common.isPositive(options.concurrency)) return refuseWidth();
    const invalid = "CheckSuite discovered checks must be an array of ids";
    if (checks != .array) return common.refuse(.invalid_input, invalid);
    const ids = try arena.alloc([]const u8, checks.array.items.len);
    for (checks.array.items, ids) |check, *id| {
        if (check != .string) return common.refuse(.invalid_input, invalid);
        id.* = check.string;
    }
    for (ids) |id| if (id.len == 0) return common.refuse(.invalid_input, "CheckSuite check ids must not be empty");
    if (try common.keyOrder(arena, ids) == null) {
        return common.refuse(.invalid_input, "CheckSuite discovered check ids must be unique");
    }
    if (ids.len == 0) {
        var empty = try verdict(arena, &.{}, options.strategy);
        empty.verdict = options.on_empty == .pass;
        return .{ .success = try empty.toValue(arena) };
    }
    const calls = try arena.alloc(parallel.Call(Discovered), ids.len);
    for (ids, calls) |id, *call| call.* = .{ .effect = options.check, .input = .{ .check = id, .input = input } };
    return settle(Discovered, arena, io, ids, calls, options.concurrency, options.continue_on_fail, options.strategy);
}

fn refuseWidth() common.Exit {
    return common.refuse(.invalid_decorator, "CheckSuite concurrency must be a positive safe integer");
}

fn settle(
    comptime Input: type,
    arena: Allocator,
    io: std.Io,
    ids: []const []const u8,
    calls: []const parallel.Call(Input),
    concurrency: usize,
    continue_on_fail: bool,
    strategy: Strategy,
) parallel.Error!common.Exit {
    const exits = try arena.alloc(common.Exit, calls.len);
    const policy: parallel.Policy = if (continue_on_fail) .settle else .halt;
    if (try parallel.join(Input, arena, io, calls, concurrency, policy, exits)) |exit| return exit;
    const results = try arena.alloc(CheckResult, calls.len);
    for (ids, exits, results) |id, exit, *result| {
        result.* = if (exit == .success)
            classify(id, exit.success)
        else
            .{ .id = id, .passed = false, .failure = try common.typedFailure(exit, arena) };
    }
    return .{ .success = try (try verdict(arena, results, strategy)).toValue(arena) };
}
