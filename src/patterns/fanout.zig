//! Bounded and quarantined fan-out over named injected members.
const std = @import("std");
const common = @import("common.zig");
const parallel = @import("parallel.zig");
const Allocator = common.Allocator;
const Json = common.Json;

pub const Member = struct { name: []const u8, effect: common.Member(void) };
pub const Priority = struct { name: []const u8, rank: i64 };
pub const BoundedOptions = struct { concurrency: usize, priority: i64 = 0, priorities: []const Priority = &.{} };
pub const Policy = enum { halt, quarantine };
pub const QuarantineOptions = struct { policy: Policy, concurrency: ?usize = null };
pub const RuntimeError = parallel.Error;

pub const Bounded = struct {
    pub const Options = BoundedOptions;

    pub fn run(runtime: common.Runtime, members: []const Member, options: Options) RuntimeError!common.Run {
        return runWith(runtime, members, "Bounded", options, .halt);
    }
};

pub const Quarantine = struct {
    pub const Options = QuarantineOptions;
    pub const settle = settleResults;
    pub const isQuarantined = hasQuarantinedEnvelope;
    pub const isSucceeded = hasSucceededEnvelope;

    pub fn run(runtime: common.Runtime, members: []const Member, options: Options) RuntimeError!common.Run {
        const concurrency = options.concurrency orelse @max(1, members.len);
        return runWith(runtime, members, "Quarantine", .{ .concurrency = concurrency }, options.policy);
    }
};

const Ranked = struct { name: []const u8, index: usize, rank: i64 };

fn runWith(
    runtime: common.Runtime,
    members: []const Member,
    comptime pattern: []const u8,
    options: BoundedOptions,
    policy: Policy,
) RuntimeError!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, members, pattern, options, policy);
    return result;
}

fn execute(
    arena: Allocator,
    io: std.Io,
    members: []const Member,
    comptime pattern: []const u8,
    options: BoundedOptions,
    policy: Policy,
) RuntimeError!common.Exit {
    if (std.mem.eql(u8, pattern, "Quarantine") and members.len == 0) return noMembers(pattern);
    if (!common.isPositive(options.concurrency)) return common.refuse(.invalid_decorator, try std.fmt.allocPrint(
        arena,
        pattern ++ " concurrency must be a positive safe integer, received {d}",
        .{options.concurrency},
    ));
    if (members.len == 0) return noMembers(pattern);
    if (members.len > std.math.maxInt(u32)) {
        return common.refuse(.invalid_decorator, pattern ++ " has too many members");
    }
    const order = try arena.alloc(Ranked, members.len);
    var names: std.StringHashMapUnmanaged(usize) = .empty;
    try names.ensureTotalCapacity(arena, @intCast(members.len));
    for (members, order, 0..) |member, *entry, index| {
        const slot = names.getOrPutAssumeCapacity(member.name);
        if (slot.found_existing) return common.refuse(.invalid_decorator, pattern ++ " member names must be unique");
        slot.value_ptr.* = index;
        entry.* = .{ .name = member.name, .index = index, .rank = options.priority };
    }
    for (options.priorities) |override| {
        const index = names.get(override.name) orelse return common.refuse(.invalid_decorator, try std.fmt.allocPrint(
            arena,
            "Bounded declares a priority for the unknown member \"{s}\"",
            .{override.name},
        ));
        order[index].rank = override.rank;
    }
    std.mem.sortUnstable(Ranked, order, {}, recordOrder);
    for (order) |entry| {
        if (@abs(entry.rank) > common.max_safe_integer) return common.refuse(.invalid_decorator, try std.fmt.allocPrint(
            arena,
            "Bounded priority for member \"{s}\" must be a safe integer, received {d}",
            .{ entry.name, entry.rank },
        ));
    }
    std.mem.sortUnstable(Ranked, order, {}, priorityOrder);
    return collect(arena, io, members, order, @min(members.len, options.concurrency), policy);
}

test "bounded ranks numeric keys before tied declarations and stops admission on failure" {
    const Case = struct {
        seen: *std.ArrayList(u8),
        id: u8,
        fail: bool = false,

        fn run(ptr: ?*anyopaque, arena: Allocator, _: std.Io, _: void) common.MemberError!common.Exit {
            const case: *@This() = @ptrCast(@alignCast(ptr.?));
            try case.seen.append(std.testing.allocator, case.id);
            if (case.fail) return .{ .failure = .{ .integer = case.id } };
            const bytes = try arena.alloc(u8, 1);
            bytes[0] = case.id;
            return .{ .success = .{ .string = bytes } };
        }
    };
    const runtime: common.Runtime = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    var seen: std.ArrayList(u8) = .empty;
    defer seen.deinit(std.testing.allocator);
    var declared: Case = .{ .seen = &seen, .id = 'a' };
    var numeric: Case = .{ .seen = &seen, .id = 'n', .fail = true };
    var priority: Case = .{ .seen = &seen, .id = 'p' };
    const members: [3]Member = .{
        .{ .name = "ordinary", .effect = .{ .context = &declared, .run = Case.run } },
        .{ .name = "2", .effect = .{ .context = &numeric, .run = Case.run } },
        .{ .name = "priority", .effect = .{ .context = &priority, .run = Case.run } },
    };
    var result = try Bounded.run(runtime, &members, .{
        .concurrency = 1,
        .priorities = &.{.{ .name = "priority", .rank = 5 }},
    });
    defer result.deinit();
    try std.testing.expectEqualStrings("pn", seen.items);
    try std.testing.expectEqual(@as(i64, 'n'), result.exit.failure.integer);
}

test "quarantine isolates typed failures and settles prototype-shaped names safely" {
    const Case = struct {
        fn failure(_: ?*anyopaque, _: Allocator, _: std.Io, _: void) common.MemberError!common.Exit {
            return .{ .failure = .{ .string = "refused" } };
        }
        fn success(_: ?*anyopaque, arena: Allocator, _: std.Io, _: void) common.MemberError!common.Exit {
            const value = try envelope(arena, "opaque", .{ .tag = "Quarantined", .key = "error", .value = .null });
            return .{ .success = value };
        }
        fn defect(_: ?*anyopaque, _: Allocator, _: std.Io, _: void) common.MemberError!common.Exit {
            return .{ .defect = .{ .string = "bad invariant" } };
        }
    };
    const runtime: common.Runtime = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    var result = try Quarantine.run(runtime, &.{
        .{ .name = "__proto__", .effect = .{ .run = Case.success } },
        .{ .name = "z", .effect = .{ .run = Case.failure } },
        .{ .name = "a", .effect = .{ .run = Case.failure } },
    }, .{ .policy = .quarantine, .concurrency = 2 });
    defer result.deinit();
    const value = result.exit.success.object.get("__proto__").?;
    try std.testing.expect(Quarantine.isSucceeded(value));
    try std.testing.expect(Quarantine.isQuarantined(value.object.get("value").?));
    var settled = try Quarantine.settle(runtime, result.exit.success);
    defer settled.deinit();
    try std.testing.expectEqual(common.PatternErrorCode.quarantined, settled.exit.pattern_error.code);
    try std.testing.expectEqualStrings("Quarantined members: a, z", settled.exit.pattern_error.message);
    try std.testing.expectEqual(@as(usize, 2), settled.exit.pattern_error.cause.?.array.items.len);

    var defect = try Quarantine.run(runtime, &.{
        .{ .name = "one", .effect = .{ .run = Case.defect } },
        .{ .name = "two", .effect = .{ .run = Case.success } },
    }, .{ .policy = .quarantine });
    defer defect.deinit();
    try std.testing.expectEqualStrings("bad invariant", defect.exit.defect.string);
}

test "halt interrupts workers already in flight before it returns" {
    const Case = struct {
        started: std.Io.Event = .unset,
        released: std.Io.Event = .unset,
        interrupted: std.atomic.Value(bool) = .init(false),
        const timeout: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(2) } };

        fn fail(ptr: ?*anyopaque, _: Allocator, io: std.Io, _: void) common.MemberError!common.Exit {
            const state: *@This() = @ptrCast(@alignCast(ptr.?));
            state.started.waitTimeout(io, timeout) catch |err| switch (err) {
                error.Timeout => return .{ .defect = .{ .string = "worker did not start" } },
                error.Canceled => return error.Canceled,
            };
            return .{ .failure = .{ .string = "stop" } };
        }

        fn wait(ptr: ?*anyopaque, _: Allocator, io: std.Io, _: void) common.MemberError!common.Exit {
            const state: *@This() = @ptrCast(@alignCast(ptr.?));
            state.started.set(io);
            state.released.waitTimeout(io, timeout) catch |err| switch (err) {
                error.Timeout => return .{ .defect = .{ .string = "worker did not get canceled" } },
                error.Canceled => {
                    state.interrupted.store(true, .release);
                    return error.Canceled;
                },
            };
            return .{ .success = .null };
        }
    };
    var state: Case = .{};
    const runtime: common.Runtime = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    var result = try Bounded.run(runtime, &.{
        .{ .name = "failure", .effect = .{ .context = &state, .run = Case.fail } },
        .{ .name = "waiting", .effect = .{ .context = &state, .run = Case.wait } },
    }, .{ .concurrency = 2 });
    defer result.deinit();
    try std.testing.expectEqualStrings("stop", result.exit.failure.string);
    try std.testing.expect(state.interrupted.load(.acquire));
}

fn noMembers(comptime pattern: []const u8) common.Exit {
    return common.refuse(.invalid_decorator, pattern ++ " requires at least one member");
}

fn recordOrder(_: void, left: Ranked, right: Ranked) bool {
    const a = common.keyIndex(left.name) orelse std.math.maxInt(u32);
    const b = common.keyIndex(right.name) orelse std.math.maxInt(u32);
    return if (a != b) a < b else left.index < right.index;
}

fn priorityOrder(context: void, left: Ranked, right: Ranked) bool {
    return if (left.rank != right.rank) left.rank > right.rank else recordOrder(context, left, right);
}

const Collect = struct {
    members: []const Member,
    order: []const Ranked,
    values: []Json,
    policy: Policy,

    pub fn run(ctx: Collect, arena: Allocator, io: std.Io, index: usize) Allocator.Error!common.Exit {
        const member = ctx.members[ctx.order[index].index];
        return member.effect.call(arena, io, {});
    }

    pub fn collect(ctx: Collect, arena: Allocator, index: usize, exit: common.Exit) Allocator.Error!?common.Exit {
        return collectOne(arena, ctx.order[index].name, exit, ctx.policy, &ctx.values[index]);
    }
};

fn collect(
    arena: Allocator,
    io: std.Io,
    members: []const Member,
    order: []const Ranked,
    width: usize,
    policy: Policy,
) RuntimeError!common.Exit {
    const values = try arena.alloc(Json, order.len);
    const ctx: Collect = .{ .members = members, .order = order, .values = values, .policy = policy };
    if (try parallel.collect(Collect, ctx, arena, io, order.len, width)) |exit| return exit;
    var object: std.json.ObjectMap = .empty;
    try object.ensureTotalCapacity(arena, order.len);
    for (order, values) |member, value| object.putAssumeCapacity(try arena.dupe(u8, member.name), value);
    return .{ .success = .{ .object = object } };
}

fn collectOne(
    arena: Allocator,
    name: []const u8,
    exit: common.Exit,
    policy: Policy,
    value: *Json,
) Allocator.Error!?common.Exit {
    if (policy == .halt) {
        if (exit != .success) return exit;
        value.* = exit.success;
        return null;
    }
    if (exit == .success) {
        value.* = try envelope(arena, name, .{ .tag = "Succeeded", .key = "value", .value = exit.success });
        return null;
    }
    const failure = (try common.typedFailure(exit, arena)) orelse return exit;
    value.* = try envelope(arena, name, .{ .tag = "Quarantined", .key = "error", .value = failure });
    return null;
}

const Envelope = struct { tag: []const u8, key: []const u8, value: Json };

fn envelope(arena: Allocator, name: []const u8, field: Envelope) Allocator.Error!Json {
    return common.object(arena, &.{
        .{ .name = "_tag", .value = .{ .string = field.tag } },
        .{ .name = "member", .value = .{ .string = try arena.dupe(u8, name) } },
        .{ .name = field.key, .value = field.value },
    });
}

fn hasQuarantinedEnvelope(value: Json) bool {
    return hasEnvelope(value, "Quarantined", "error");
}

fn hasSucceededEnvelope(value: Json) bool {
    return hasEnvelope(value, "Succeeded", "value");
}

fn hasEnvelope(value: Json, tag: []const u8, payload: []const u8) bool {
    if (value != .object or value.object.count() != 3) return false;
    const member = value.object.get("member") orelse return false;
    const actual = value.object.get("_tag") orelse return false;
    return member == .string and value.object.contains(payload) and common.isString(actual, tag);
}

fn settleResults(runtime: common.Runtime, result: Json) Allocator.Error!common.Run {
    var settled = try common.Run.init(runtime);
    errdefer settled.deinit();
    settled.exit = try settle(settled.allocator(), result);
    return settled;
}

fn settle(arena: Allocator, result: Json) Allocator.Error!common.Exit {
    if (result != .object) return common.refuse(.invalid_input, "Invalid quarantine outcomes");
    var invalid: std.ArrayList([]const u8) = .empty;
    var failures: std.ArrayList([]const u8) = .empty;
    var success: std.json.ObjectMap = .empty;
    try success.ensureTotalCapacity(arena, result.object.count());
    for (result.object.keys(), result.object.values()) |name, value| {
        if (hasSucceededEnvelope(value)) {
            success.putAssumeCapacity(try arena.dupe(u8, name), value.object.get("value").?);
        } else if (hasQuarantinedEnvelope(value)) {
            try failures.append(arena, name);
        } else {
            try invalid.append(arena, name);
        }
    }
    if (invalid.items.len > 0) {
        std.mem.sortUnstable([]const u8, invalid.items, {}, common.utf16Less);
        const names = try std.mem.join(arena, ", ", invalid.items);
        const message = try std.fmt.allocPrint(arena, "Invalid quarantine outcomes: {s}", .{names});
        return common.refuse(.invalid_input, message);
    }
    if (failures.items.len == 0) return .{ .success = .{ .object = success } };
    std.mem.sortUnstable([]const u8, failures.items, {}, common.utf16Less);
    var errors = std.json.Array.init(arena);
    try errors.ensureTotalCapacity(failures.items.len);
    for (failures.items) |name| errors.appendAssumeCapacity(try common.object(arena, &.{
        .{ .name = "member", .value = .{ .string = try arena.dupe(u8, name) } },
        .{ .name = "error", .value = result.object.get(name).?.object.get("error").? },
    }));
    const names = try std.mem.join(arena, ", ", failures.items);
    return .{ .pattern_error = .{
        .code = .quarantined,
        .message = try std.fmt.allocPrint(arena, "Quarantined members: {s}", .{names}),
        .cause = .{ .array = errors },
    } };
}
