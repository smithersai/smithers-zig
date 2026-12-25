//! Synthetic first-failing-child, schedule, and confirmation fixtures.
const std = @import("std");
const fuzz = @import("case_runner.zig");
const replay = @import("replay.zig");
const simulation = @import("simulation.zig");
const tape = @import("tape.zig");
const Allocator = std.mem.Allocator;
const testing = std.testing;

const input: replay.Case = .{
    .size = 0,
    .bias = 2,
    .null_prototype = false,
    .generation = .{ .key = 17, .words = &.{ 10, 99 } },
    .schedule = .{ .key = 32, .words = &.{ 11, 22, 33, 44, 55 } },
};

const Reduction = struct {
    const Sample = struct { current: u32, predecessor: ?*const u32, ancestor: ?*const u32 = null };
    generation_calls: usize = 0,
    property_calls: usize = 0,

    fn generate(context: ?*anyopaque, allocator: Allocator, _: std.Io, state: *fuzz.Generation) !?Sample {
        const fixture: *Reduction = @ptrCast(@alignCast(context.?));
        fixture.generation_calls += 1;
        const word = try state.random.next();
        if (!state.shrinks) return .{ .current = word, .predecessor = null };
        const stored = try allocator.create(u32);
        stored.* = word;
        return .{ .current = word, .predecessor = stored };
    }

    fn shrink(_: ?*anyopaque, allocator: Allocator, _: std.Io, parent: Sample, index: u64) !?Sample {
        const current: u32 = switch (parent.current) {
            10 => switch (index) {
                0 => 2,
                1 => 8,
                2 => 7,
                else => return null,
            },
            7 => if (index == 0) 5 else return null,
            5 => if (index == 0) 3 else return null,
            else => return null,
        };
        const predecessor = try allocator.create(u32);
        predecessor.* = parent.current;
        return .{ .current = current, .predecessor = predecessor, .ancestor = parent.predecessor };
    }

    fn property(context: ?*anyopaque, allocator: Allocator, _: std.Io, value: Sample, schedule: *tape.Cursor) !fuzz.Outcome {
        const fixture: *Reduction = @ptrCast(@alignCast(context.?));
        fixture.property_calls += 1;
        _ = try schedule.next();
        const required = try schedule.next();
        _ = try schedule.next();
        _ = try schedule.next();
        if (value.current < 5 or required == 0) return .passed;
        const reason = if (value.current == 8) "Alternate" else "Fixture";
        return .{ .property_error = try allocator.dupe(u8, reason) };
    }

    fn target(fixture: *Reduction) fuzz.Target(Sample) {
        return .{ .generator_context = fixture, .property_context = fixture, .generate = generate, .shrink = shrink, .property = property };
    }
};

test "fuzz takes the first same-signature child, then zeroes schedule blocks largest first" {
    const allocator = testing.allocator;
    var fixture: Reduction = .{};
    var result = try fuzz.shrinkCase(Reduction.Sample, allocator, testing.io, fixture.target(), input, .{}, .{});
    defer result.deinit();
    const finding = result.result.evaluated;
    try testing.expectEqual(@as(u32, 10), finding.initial.current);
    try testing.expectEqual(@as(u32, 10), finding.initial.predecessor.?.*);
    try testing.expectEqual(@as(u32, 5), finding.value.current);
    try testing.expectEqual(@as(u32, 7), finding.value.predecessor.?.*);
    try testing.expectEqual(@as(u32, 10), finding.value.ancestor.?.*);
    try testing.expectEqualStrings("Fixture", finding.outcome.property_error);
    try testing.expectEqualStrings("PropertyError:Fixture", finding.signature.?);
    try testing.expectEqual(.confirmed, finding.confirmation);
    try testing.expectEqual(@as(usize, 4), finding.shrinks);
    try testing.expectEqual(@as(usize, 2), fixture.generation_calls);
    try testing.expectEqual(@as(usize, 12), fixture.property_calls);
    var stored = try replay.decode(allocator, finding.replay.?, .{});
    defer stored.deinit();
    try testing.expectEqualSlices(u64, &.{ 2, 0 }, stored.data.path);
    try testing.expectEqualSlices(u32, &.{10}, stored.data.case.generation.words);
    try testing.expectEqualSlices(u32, &.{ 0, 22, 0, 0 }, stored.data.case.schedule.words);

    var rerun = try fuzz.confirmReplayCase(Reduction.Sample, allocator, testing.io, fixture.target(), finding.replay.?, .{});
    defer rerun.deinit();
    try testing.expectEqual(@as(u32, 5), rerun.result.evaluated.value.current);
    try testing.expectEqual(.confirmed, rerun.result.evaluated.confirmation);
    try testing.expectEqualStrings(finding.replay.?, rerun.result.evaluated.replay.?);
}

test "fuzz uses one budget for inspected input children and schedule candidates" {
    const allocator = testing.allocator;
    var fixture: Reduction = .{};
    var limited = try fuzz.shrinkCase(Reduction.Sample, allocator, testing.io, fixture.target(), input, .{}, .{ .max_shrinks = 3 });
    defer limited.deinit();
    const finding = limited.result.evaluated;
    try testing.expectEqual(@as(u32, 7), finding.value.current);
    try testing.expectEqual(@as(usize, 1), finding.shrinks);
    try testing.expectEqual(.confirmed, finding.confirmation);
    try testing.expectEqual(@as(usize, 5), fixture.property_calls);
    var token = try replay.decode(allocator, finding.replay.?, .{});
    defer token.deinit();
    try testing.expectEqualSlices(u32, &.{ 11, 22, 33, 44 }, token.data.case.schedule.words);
    try testing.expectEqualSlices(u64, &.{2}, token.data.path);
    fixture = .{};
    var unchanged = try fuzz.shrinkCase(Reduction.Sample, allocator, testing.io, fixture.target(), input, .{}, .{ .max_shrinks = 0 });
    defer unchanged.deinit();
    try testing.expectEqual(@as(u32, 10), unchanged.result.evaluated.value.current);
    try testing.expectEqual(@as(usize, 0), unchanged.result.evaluated.shrinks);
    try testing.expectEqual(.confirmed, unchanged.result.evaluated.confirmation);
    try testing.expectEqual(@as(usize, 2), fixture.property_calls);
}

const ConfirmationFixture = struct {
    calls: usize = 0,
    tag: [5]u8 = undefined,
    mode: enum { confirmed, passed, limited, changed, initial_limited, initial_passed, discard },

    fn generate(context: ?*anyopaque, _: Allocator, _: std.Io, state: *fuzz.Generation) !?u32 {
        const fixture: *ConfirmationFixture = @ptrCast(@alignCast(context.?));
        if (fixture.mode == .discard and state.shrinks) return null;
        return try state.random.next();
    }

    fn property(context: ?*anyopaque, _: Allocator, _: std.Io, _: u32, cursor: *tape.Cursor) !fuzz.Outcome {
        const fixture: *ConfirmationFixture = @ptrCast(@alignCast(context.?));
        if (try cursor.next() != 11) return error.FixtureUnexpectedTape;
        fixture.calls += 1;
        if (fixture.calls == 1) {
            switch (fixture.mode) {
                .initial_limited => return .limited,
                .initial_passed => return .passed,
                else => {},
            }
        } else switch (fixture.mode) {
            .passed => return .passed,
            .limited => return .limited,
            .changed => {
                fixture.tag = "Later".*;
                return .{ .property_error = &fixture.tag };
            },
            else => {},
        }
        fixture.tag = "First".*;
        return .{ .died = &fixture.tag };
    }

    fn target(fixture: *ConfirmationFixture) fuzz.Target(u32) {
        return .{ .generator_context = fixture, .property_context = fixture, .generate = generate, .property = property };
    }
};

test "fuzz confirms the current signature on the original replay token and retains each distinct recheck" {
    const allocator = testing.allocator;
    const token = try replay.encode(allocator, .{ .case = input, .signature = "ReturnedFalse" }, .{});
    defer allocator.free(token);
    for ([_]ConfirmationFixture{ .{ .mode = .passed }, .{ .mode = .limited }, .{ .mode = .changed } }, [_]std.meta.Tag(fuzz.Outcome){ .passed, .limited, .property_error }) |seed, tag| {
        var fixture = seed;
        var checked = try fuzz.confirmReplayCase(u32, allocator, testing.io, fixture.target(), token, .{});
        defer checked.deinit();
        const finding = checked.result.evaluated;
        try testing.expectEqual(@as(usize, 2), fixture.calls);
        try testing.expectEqualStrings("First", finding.outcome.died);
        try testing.expectEqualStrings("Died:First", finding.signature.?);
        try testing.expectEqual(tag, std.meta.activeTag(finding.confirmation.flaky));
        try testing.expectEqualStrings(token, finding.replay.?);
        if (tag == .property_error) try testing.expectEqualStrings("Later", finding.confirmation.flaky.property_error);
    }
    var fixture: ConfirmationFixture = .{ .mode = .confirmed };
    var checked = try fuzz.confirmReplayCase(u32, allocator, testing.io, fixture.target(), token, .{});
    defer checked.deinit();
    try testing.expectEqual(.confirmed, checked.result.evaluated.confirmation);
    try testing.expectEqual(@as(usize, 2), fixture.calls);
    fixture = .{ .mode = .initial_passed };
    var passing = try fuzz.confirmReplayCase(u32, allocator, testing.io, fixture.target(), token, .{});
    defer passing.deinit();
    try testing.expectEqual(.passed, passing.result.evaluated.outcome);
    try testing.expectEqual(.unchecked, passing.result.evaluated.confirmation);
    try testing.expect(passing.result.evaluated.replay == null);
    try testing.expectEqual(@as(usize, 1), fixture.calls);
    fixture = .{ .mode = .initial_limited };
    try testing.expectError(error.Execution, fuzz.confirmReplayCase(u32, allocator, testing.io, fixture.target(), token, .{}));
    fixture = .{ .mode = .discard };
    try testing.expectError(error.Generation, fuzz.shrinkCase(u32, allocator, testing.io, fixture.target(), input, .{}, .{}));
}

test "fuzz reduces and confirms a harmless simulated timer on a fresh world each time" {
    const Fixture = struct {
        fn generate(_: ?*anyopaque, _: Allocator, _: std.Io, _: *fuzz.Generation) !?void {
            return {};
        }

        fn step(context: ?*anyopaque, world: *simulation.World, _: simulation.TaskId) simulation.Error!simulation.Step {
            const sleeping: *bool = @ptrCast(@alignCast(context.?));
            if (sleeping.*) return if (world.nowNanos() == 40) .complete else error.InvalidConfiguration;
            sleeping.* = true;
            return .{ .sleep = 40 };
        }

        fn property(_: ?*anyopaque, allocator: Allocator, io: std.Io, _: void, cursor: *tape.Cursor) !fuzz.Outcome {
            var world = try simulation.World.init(allocator, io, cursor.*, .{});
            defer world.deinit();
            var sleeping = false;
            const root = try world.spawn(.{ .context = &sleeping, .step = step });
            return fuzz.Outcome.fromSimulation(try world.run(root), false);
        }
    };
    const allocator = testing.allocator;
    const target: fuzz.Target(void) = .{ .generate = Fixture.generate, .property = Fixture.property };
    var result = try fuzz.shrinkCase(void, allocator, testing.io, target, input, .{}, .{});
    defer result.deinit();
    const finding = result.result.evaluated;
    try testing.expectEqual(.returned_false, finding.outcome);
    try testing.expectEqual(.confirmed, finding.confirmation);
    try testing.expect(finding.shrinks > 0);
    var token = try replay.decode(allocator, finding.replay.?, .{});
    defer token.deinit();
    try testing.expect(token.data.case.schedule.words.len > 0);
    try testing.expect(std.mem.allEqual(u32, token.data.case.schedule.words, 0));
}

test "fuzz releases detached candidates and accepted ancestors when allocation fails" {
    const Check = struct {
        fn run(allocator: Allocator) !void {
            var fixture: Reduction = .{};
            var report = try fuzz.shrinkCase(Reduction.Sample, allocator, testing.io, fixture.target(), input, .{}, .{});
            defer report.deinit();
            try testing.expectEqual(.confirmed, report.result.evaluated.confirmation);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Check.run, .{});
}

const Discarding = struct {
    calls: std.ArrayList(u8) = .empty,

    const children = [_]struct { u8, []const ?u8 }{
        .{ 10, &.{ null, 9, null, 8, 7 } },
        .{ 7, &.{ null, null, 6, 5 } },
        .{ 5, &.{ null, 3, null } },
    };

    fn generate(_: ?*anyopaque, _: Allocator, _: std.Io, state: *fuzz.Generation) !?u8 {
        _ = try state.random.next();
        return 10;
    }

    fn shrink(_: ?*anyopaque, _: Allocator, _: std.Io, value: u8, position: u64) !fuzz.ShrinkAttempt(u8) {
        for (children) |entry| if (entry[0] == value and position < entry[1].len)
            return if (entry[1][@intCast(position)]) |child| .{ .generated = child } else .discarded;
        return .exhausted;
    }

    fn property(context: ?*anyopaque, _: Allocator, _: std.Io, value: u8, _: *tape.Cursor) !fuzz.Outcome {
        const fixture: *Discarding = @ptrCast(@alignCast(context.?));
        try fixture.calls.append(testing.allocator, value);
        return if (value == 10 or value == 7 or value == 5) .returned_false else .passed;
    }
};

// Values, paths and evaluation order come from Fuzz.runTarget of @smthrs/fuzz
// at 22e35152356d4d1a9f46e8e93a26be620af7a1a6 over the same tree of samples.
test "fuzz discarded shrink candidates spend budget but take no path index" {
    const cases = [_]struct { usize, u8, []const u64, []const u8 }{
        .{ 0, 10, &.{}, &.{ 10, 10 } },
        .{ 4, 10, &.{}, &.{ 10, 9, 8, 10 } },
        .{ 5, 7, &.{2}, &.{ 10, 9, 8, 7, 7 } },
        .{ 8, 7, &.{2}, &.{ 10, 9, 8, 7, 6, 7 } },
        .{ 9, 5, &.{ 2, 1 }, &.{ 10, 9, 8, 7, 6, 5, 5 } },
        .{ 1000, 5, &.{ 2, 1 }, &.{ 10, 9, 8, 7, 6, 5, 3, 5 } },
    };
    const allocator = testing.allocator;
    var fixture: Discarding = .{};
    defer fixture.calls.deinit(allocator);
    const target: fuzz.Target(u8) = .{ .property_context = &fixture, .generate = Discarding.generate, .shrink_attempt = Discarding.shrink, .property = Discarding.property };
    const case: replay.Case = .{ .size = 0, .bias = 5, .null_prototype = false, .generation = .{ .key = 1 }, .schedule = .{ .key = 2 } };
    for (cases) |expected| {
        const budget, const value, const path, const calls = expected;
        fixture.calls.clearRetainingCapacity();
        var result = try fuzz.shrinkCase(u8, allocator, testing.io, target, case, .{}, .{ .max_shrinks = budget });
        defer result.deinit();
        const finding = result.result.evaluated;
        try testing.expectEqual(value, finding.value);
        try testing.expectEqualSlices(u8, calls, fixture.calls.items);
        var decoded = try replay.decode(allocator, finding.replay.?, .{});
        defer decoded.deinit();
        try testing.expectEqualSlices(u64, path, decoded.data.path);
        var again = try fuzz.replayCase(u8, allocator, testing.io, target, finding.replay.?, .{});
        defer again.deinit();
        try testing.expectEqual(value, again.result.evaluated.value);
    }
    const missing = try replay.encode(allocator, .{ .case = case, .path = &.{3}, .signature = "ReturnedFalse" }, .{});
    defer allocator.free(missing);
    var stale = try fuzz.replayCase(u8, allocator, testing.io, target, missing, .{});
    defer stale.deinit();
    try testing.expect(stale.result != .evaluated);
    try testing.checkAllAllocationFailures(allocator, struct {
        fn check(owner: Allocator, checked: fuzz.Target(u8), start: replay.Case) !void {
            var reduced = try fuzz.shrinkCase(u8, owner, testing.io, checked, start, .{}, .{});
            defer reduced.deinit();
            var replayed = try fuzz.replayCase(u8, owner, testing.io, checked, reduced.result.evaluated.replay.?, .{});
            defer replayed.deinit();
            try testing.expectEqual(@as(u8, 5), replayed.result.evaluated.value);
        }
    }.check, .{ target, case });
}
