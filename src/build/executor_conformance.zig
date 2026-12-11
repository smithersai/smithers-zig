const std = @import("std");
const exec = @import("executor.zig");
const targets = @import("../targets.zig");
const scope = @import("../scope.zig");

test "target executor settles gates and data separately and leaves key-only targets inert" {
    const Fixture = struct {
        const Self = @This();
        mutex: std.Io.Mutex = .init,
        overlapping: std.Io.Event = .unset,
        active: usize = 0,
        peak: usize = 0,
        released: bool = false,

        fn run(context: ?*anyopaque, _: std.mem.Allocator, io: std.Io, lifetime: *scope.Scope, request: exec.Invocation) !exec.Decision {
            const fixture: *Self = @ptrCast(@alignCast(context orelse return error.FixtureMissing));
            try fixture.mutex.lock(io);
            fixture.active += 1;
            fixture.peak = @max(fixture.peak, fixture.active);
            const active = fixture.active;
            const released = fixture.released;
            fixture.mutex.unlock(io);
            lifetime.addFinalizerExit(.{ .context = fixture, .run = release }) catch |err| {
                try release(fixture, io, .success);
                return err;
            };
            if (active == 2) fixture.overlapping.set(io);
            if (std.mem.eql(u8, request.target.name, "solo")) {
                try std.testing.expectEqual(@as(usize, 1), active);
                try std.testing.expect(released);
                return .{ .ran = null };
            }
            try fixture.overlapping.wait(io);
            if (std.mem.eql(u8, request.target.name, "fail")) {
                return .{ .failed = .{ .cause = error.CompileFailed } };
            }
            try std.testing.expectEqualStrings("first", request.target.name);
            try std.testing.expectEqual(.key_only, request.dependencies[0].kind);
            try std.testing.expect(request.dependencies[0].report == null);
            return .{ .hit = @splat('0') };
        }

        fn release(context: ?*anyopaque, io: std.Io, _: scope.Exit) !void {
            const fixture: *Self = @ptrCast(@alignCast(context orelse return error.FixtureMissing));
            fixture.mutex.lockUncancelable(io);
            defer fixture.mutex.unlock(io);
            fixture.active -= 1;
            fixture.released = true;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var index = try targets.PackageIndex.init(allocator, &.{.{ .path = "app", .targets = &.{
        .{ .name = "key", .manual = true },
        .{ .name = "first", .dependencies = &.{.{ .pattern = ":key", .kind = .key_only }} },
        .{ .name = "fail" },
        .{ .name = "solo", .exclusive = true, .dependencies = &.{.{ .pattern = ":first" }} },
        .{ .name = "blocked", .dependencies = &.{.{ .pattern = ":fail" }} },
        .{ .name = "gated", .dependencies = &.{.{ .pattern = ":fail", .kind = .gates }} },
    } }});
    defer index.deinit();
    var plan = try index.plan(allocator, &.{ "//app:solo", "//app:blocked", "//app:gated" }, .{ .platform = "linux" }, null);
    defer plan.deinit();
    var fixture: Fixture = .{};
    const executor: exec.Executor = .{ .driver = .{ .context = &fixture, .run = Fixture.run }, .clock = .monotonic };
    var summary = try executor.execute(allocator, io, plan, .{ .jobs = 2 });
    defer summary.deinit();
    try std.testing.expectEqual(@as(usize, 2), fixture.peak);
    try std.testing.expectEqual(@as(usize, 0), fixture.active);
    try std.testing.expectEqualSlices(exec.Status, &.{ .hit, .ran, .failed, .skipped, .failed }, &.{
        summary.results[0].status, summary.results[1].status, summary.results[2].status, summary.results[3].status, summary.results[4].status,
    });
    try std.testing.expectEqualStrings("//app:fail", summary.results[3].blockedBy.?);
    try std.testing.expectEqual(error.GateNotGreen, summary.results[4].failure.?);
    try std.testing.expectEqual(exec.Counts{ .hit = 1, .ran = 1, .failed = 2, .skipped = 1 }, summary.counts);
    try std.testing.expect(!summary.ok);
}

test "target executor joins fail-fast cleanup and rejects malformed plans before dispatch" {
    const Fixture = struct {
        started: std.Io.Event = .unset,
        cleaned: bool = false,

        fn run(context: ?*anyopaque, _: std.mem.Allocator, io: std.Io, lifetime: *scope.Scope, request: exec.Invocation) !exec.Decision {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.FixtureMissing));
            if (std.mem.eql(u8, request.target.name, "bad")) {
                try fixture.started.wait(io);
                return .{ .failed = .{ .cause = error.TestFailed } };
            }
            try std.testing.expectEqualStrings("long", request.target.name);
            try lifetime.addFinalizerExit(.{ .context = context, .run = release });
            fixture.started.set(io);
            try io.sleep(.fromSeconds(10), .awake);
            return error.ExpectedCancellation;
        }

        fn release(context: ?*anyopaque, _: std.Io, exit: scope.Exit) !void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.FixtureMissing));
            try std.testing.expect(exit == .interrupted);
            fixture.cleaned = true;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var index = try targets.PackageIndex.init(allocator, &.{.{ .path = "app", .targets = &.{
        .{ .name = "bad" }, .{ .name = "long" }, .{ .name = "after", .dependencies = &.{.{ .pattern = ":long" }} },
    } }});
    defer index.deinit();
    var plan = try index.plan(allocator, &.{ "//app:bad", "//app:after" }, .{ .platform = "linux" }, null);
    defer plan.deinit();
    var fixture: Fixture = .{};
    const executor: exec.Executor = .{ .driver = .{ .context = &fixture, .run = Fixture.run }, .clock = .monotonic };
    var duplicate = plan;
    duplicate.nodes = &.{ plan.nodes[0], plan.nodes[0], plan.nodes[1], plan.nodes[2] };
    try std.testing.expectError(error.InvalidWorkList, executor.execute(allocator, io, duplicate, .{ .jobs = 2 }));
    try std.testing.expect(!fixture.started.isSet());
    var summary = try executor.execute(allocator, io, plan, .{ .jobs = 2, .keep_going = false });
    defer summary.deinit();
    try std.testing.expectEqual(exec.Counts{ .failed = 1, .cancelled = 2 }, summary.counts);
    try std.testing.expect(fixture.cleaned);
}
