//! Commit ordered actions and unwind committed compensations in reverse.
const std = @import("std");
const common = @import("common.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const Policy = enum { compensate, @"compensate-and-fail", fail };
pub const Committed = struct { id: []const u8, value: Json };
pub const Action = struct { input: Json, completed: []const Committed };
pub const Compensation = struct { id: []const u8, input: Json, value: Json };
pub const Step = struct {
    id: []const u8,
    action: common.Member(Action),
    compensation: common.Member(Compensation),
    uninterruptible: bool = false,
};

pub const Reporter = struct {
    context: ?*anyopaque = null,
    /// Receives only sorted ids whose compensation failed.
    interrupted: *const fn (?*anyopaque, std.Io, []const []const u8) void,
};

pub const Options = struct { steps: []const Step, on_failure: Policy = .compensate, reporter: ?Reporter = null };

pub fn run(runtime: common.Runtime, input: Json, options: Options) Allocator.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, input, options);
    return result;
}

const Residue = struct { id: []const u8, failure: common.Exit };

fn execute(arena: Allocator, io: std.Io, input: Json, options: Options) Allocator.Error!common.Exit {
    if (options.steps.len == 0) return common.refuse(.invalid_decorator, "Saga requires at least one step");
    var values: std.json.ObjectMap = .empty;
    try values.ensureTotalCapacity(arena, options.steps.len);
    const names = try arena.alloc([]const u8, options.steps.len);
    for (options.steps, names) |step, *name| {
        if (values.contains(step.id)) return common.refuse(.invalid_decorator, "Saga step ids must be unique");
        name.* = try arena.dupe(u8, step.id);
        values.putAssumeCapacity(name.*, .null);
    }
    var completed = try common.object(arena, &.{
        .{ .name = "_tag", .value = .{ .string = "Completed" } },
        .{ .name = "values", .value = .null },
    });
    const committed = try arena.alloc(Committed, options.steps.len);
    const residue = try arena.alloc(Residue, options.steps.len);
    const dirty_ids = try arena.alloc([]const u8, options.steps.len);
    var count: usize = 0;
    for (options.steps, names) |step, name| {
        const next = perform(arena, io, step, .{ .input = input, .completed = committed[0..count] }) catch |err| {
            return settleFailure(arena, io, options, input, committed[0..count], residue, dirty_ids, err);
        };
        if (next != .success) {
            return settleFailure(arena, io, options, input, committed[0..count], residue, dirty_ids, next);
        }
        committed[count] = .{ .id = name, .value = next.success };
        values.values()[count] = next.success;
        count += 1;
        io.checkCancel() catch {
            return settleFailure(arena, io, options, input, committed[0..count], residue, dirty_ids, .interrupted);
        };
    }
    completed.object.getPtr("values").?.* = .{ .object = values };
    return .{ .success = completed };
}

fn perform(arena: Allocator, io: std.Io, step: Step, input: Action) Allocator.Error!common.Exit {
    if (!step.uninterruptible) return step.action.call(arena, io, input);
    const prior = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(prior);
    return step.action.call(arena, io, input);
}

fn settleFailure(
    arena: Allocator,
    io: std.Io,
    options: Options,
    input: Json,
    committed: []const Committed,
    residue: []Residue,
    dirty_ids: [][]const u8,
    original: Allocator.Error!common.Exit,
) Allocator.Error!common.Exit {
    if (options.on_failure == .fail) return original;
    const dirty = unwind(arena, io, input, options.steps, committed, residue);
    const exit = original catch |err| {
        if (dirty.len > 0) return dirtyFailure(arena, dirty, null, dirty_ids);
        return err;
    };
    if (exit == .interrupted) {
        if (dirty.len > 0) if (options.reporter) |reporter| {
            for (dirty, dirty_ids[0..dirty.len]) |entry, *name| name.* = entry.id;
            const old = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(old);
            reporter.interrupted(reporter.context, io, dirty_ids[0..dirty.len]);
        };
        return exit;
    }
    const failure = try common.typedFailure(exit, arena);
    if (dirty.len > 0) return dirtyFailure(arena, dirty, failure, dirty_ids);
    if (options.on_failure == .compensate) if (failure) |value| {
        return .{ .success = try common.object(arena, &.{
            .{ .name = "_tag", .value = .{ .string = "Compensated" } },
            .{ .name = "failure", .value = value },
        }) };
    };
    return exit;
}

fn unwind(
    arena: Allocator,
    io: std.Io,
    input: Json,
    steps: []const Step,
    committed: []const Committed,
    residue: []Residue,
) []Residue {
    const old = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(old);
    var count: usize = 0;
    var depth = committed.len;
    while (depth > 0) {
        depth -= 1;
        const entry = committed[depth];
        const undone: common.Exit = steps[depth].compensation.call(arena, io, .{
            .id = entry.id,
            .input = input,
            .value = entry.value,
        }) catch .{ .defect = .{ .string = "OutOfMemory" } };
        if (undone == .success) continue;
        residue[count] = .{ .id = entry.id, .failure = undone };
        count += 1;
    }
    std.mem.sortUnstable(Residue, residue[0..count], {}, sortResidue);
    return residue[0..count];
}

fn sortResidue(_: void, left: Residue, right: Residue) bool {
    return common.utf16Less({}, left.id, right.id);
}

fn dirtyFailure(
    arena: Allocator,
    dirty: []const Residue,
    prior: ?Json,
    names: [][]const u8,
) Allocator.Error!common.Exit {
    var details = std.json.Array.init(arena);
    try details.ensureTotalCapacity(dirty.len);
    for (dirty, names[0..dirty.len]) |entry, *name| {
        const evidence: Json = switch (entry.failure) {
            .defect => |value| value,
            .interrupted => .{ .string = "Interrupted" },
            else => (try common.typedFailure(entry.failure, arena)) orelse .null,
        };
        details.appendAssumeCapacity(try common.object(arena, &.{
            .{ .name = "id", .value = .{ .string = entry.id } },
            .{ .name = "error", .value = evidence },
        }));
        name.* = entry.id;
    }
    var cause = try common.object(arena, &.{.{ .name = "residue", .value = .{ .array = details } }});
    if (prior) |failure| try cause.object.put(arena, "failure", failure);
    const joined = try std.mem.join(arena, ", ", names[0..dirty.len]);
    return .{ .pattern_error = .{
        .code = .compensation_failed,
        .message = try std.fmt.allocPrint(arena, "Saga compensation failed for: {s}", .{joined}),
        .cause = cause,
    } };
}

test "saga unwinds all committed steps in reverse and orders the residual evidence by id" {
    const Case = struct {
        events: *std.ArrayList(u8),
        id: u8,
        fail: bool = false,

        fn act(ptr: ?*anyopaque, arena: Allocator, _: std.Io, req: Action) common.MemberError!common.Exit {
            const case: *@This() = @ptrCast(@alignCast(ptr.?));
            try case.events.append(std.testing.allocator, case.id);
            if (case.fail) return .{ .failure = .{ .string = "forward" } };
            return .{ .success = try common.object(arena, &.{
                .{ .name = "prior", .value = .{ .integer = @intCast(req.completed.len) } },
            }) };
        }
        fn undo(ptr: ?*anyopaque, _: Allocator, _: std.Io, req: Compensation) common.MemberError!common.Exit {
            const case: *@This() = @ptrCast(@alignCast(ptr.?));
            try case.events.append(std.testing.allocator, std.ascii.toUpper(case.id));
            return if (req.value.object.get("prior").?.integer == 0)
                .{ .defect = .{ .string = "defect" } }
            else
                .{ .failure = .{ .string = "failed" } };
        }
    };
    var events: std.ArrayList(u8) = .empty;
    defer events.deinit(std.testing.allocator);
    var first: Case = .{ .events = &events, .id = 'x' };
    var second: Case = .{ .events = &events, .id = 'a' };
    var third: Case = .{ .events = &events, .id = 'z', .fail = true };
    const steps: [3]Step = .{
        .{
            .id = "x",
            .action = .{ .context = &first, .run = Case.act },
            .compensation = .{ .context = &first, .run = Case.undo },
        },
        .{
            .id = "a",
            .action = .{ .context = &second, .run = Case.act },
            .compensation = .{ .context = &second, .run = Case.undo },
        },
        .{
            .id = "z",
            .action = .{ .context = &third, .run = Case.act },
            .compensation = .{ .context = &third, .run = Case.undo },
        },
    };
    const runtime: common.Runtime = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    var result = try run(runtime, .null, .{ .steps = &steps });
    defer result.deinit();
    try std.testing.expectEqualStrings("xazAX", events.items);
    const failure = result.exit.pattern_error;
    try std.testing.expectEqual(common.PatternErrorCode.compensation_failed, failure.code);
    try std.testing.expectEqualStrings("Saga compensation failed for: a, x", failure.message);
    try std.testing.expectEqualStrings("forward", failure.cause.?.object.get("failure").?.string);
    const residue = failure.cause.?.object.get("residue").?.array.items;
    try std.testing.expectEqualStrings("a", residue[0].object.get("id").?.string);
    try std.testing.expectEqualStrings("defect", residue[1].object.get("error").?.string);
}

test "an interruption retains its outcome and reports only dirty compensation ids" {
    const Case = struct {
        reported: bool = false,
        undone: bool = false,

        fn action(_: ?*anyopaque, _: Allocator, _: std.Io, _: Action) common.MemberError!common.Exit {
            return .{ .success = .{ .string = "committed" } };
        }
        fn stop(_: ?*anyopaque, _: Allocator, _: std.Io, _: Action) common.MemberError!common.Exit {
            return .interrupted;
        }
        fn undo(ptr: ?*anyopaque, _: Allocator, _: std.Io, req: Compensation) common.MemberError!common.Exit {
            const case: *@This() = @ptrCast(@alignCast(ptr.?));
            case.undone = common.isString(req.value, "committed");
            return .{ .failure = .{ .string = "private evidence" } };
        }
        fn report(ptr: ?*anyopaque, _: std.Io, ids: []const []const u8) void {
            const case: *@This() = @ptrCast(@alignCast(ptr.?));
            case.reported = ids.len == 1 and std.mem.eql(u8, ids[0], "first");
        }
    };
    var case: Case = .{};
    const steps: [2]Step = .{
        .{
            .id = "first",
            .action = .{ .run = Case.action },
            .compensation = .{ .context = &case, .run = Case.undo },
            .uninterruptible = true,
        },
        .{
            .id = "second",
            .action = .{ .run = Case.stop },
            .compensation = .{ .context = &case, .run = Case.undo },
        },
    };
    const runtime: common.Runtime = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    var result = try run(runtime, .null, .{
        .steps = &steps,
        .reporter = .{ .context = &case, .interrupted = Case.report },
    });
    defer result.deinit();
    try std.testing.expect(result.exit == .interrupted);
    try std.testing.expect(case.undone and case.reported);
}
