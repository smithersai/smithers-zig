const std = @import("std");
const worker = @import("execution_object.zig");
const durable = @import("../engine_store.zig");

test "execution intent survives failed admission and repeats reporting without re-driving" {
    const builtin = @import("builtin");
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const Fixture = struct {
        now_ms: i64 = 100,
        object: ?*worker.ExecutionObject = null,
        admit_fails: bool = true,
        report_fails: bool = true,
        mode: enum { fails, parks, settles, continues } = .fails,
        admissions: usize = 0,
        drives: usize = 0,
        reports: usize = 0,
        starts: usize = 0,
        wakes: usize = 0,

        fn now(context: ?*anyopaque, _: std.Io) i64 {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return -1));
            return fixture.now_ms;
        }

        fn admit(context: ?*anyopaque, _: std.Io, intent: worker.Intent) (std.mem.Allocator.Error || std.Io.Cancelable || error{AdmissionFailed})!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.AdmissionFailed));
            if (!std.mem.eql(u8, intent.executionId, "round-1")) return error.AdmissionFailed;
            fixture.admissions += 1;
            if (fixture.admit_fails) return error.AdmissionFailed;
        }

        fn run(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: worker.DriveRequest) worker.DriveError!worker.Drive {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.DriveFailed));
            if (request.budget_ms != 900 or request.attempt == 0) return error.InvalidIntent;
            fixture.drives += 1;
            switch (fixture.mode) {
                .fails => return error.BuildFailed,
                .parks => {
                    const object = fixture.object orelse return error.DriveFailed;
                    _ = object.wake() catch return error.DriveFailed;
                    return .{ .next = .{ .parked = null } };
                },
                .settles => {
                    if (!request.cancellation_requested) return error.InvalidIntent;
                    return .{ .next = .settled, .wakes = &.{"parent"} };
                },
                .continues => return .{
                    .next = .settled,
                    .starts = &.{.{ .flow = "child", .executionId = "child", .payload = .null }},
                    .wakes = &.{"parent"},
                    .continue_here = .{ .flow = "fixture", .executionId = "round-2", .payload = .{ .integer = 1 } },
                },
            }
        }

        fn start(context: ?*anyopaque, _: std.Io, intent: worker.Intent) worker.DriveError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.RouteFailed));
            if (!std.mem.eql(u8, intent.executionId, "child")) return error.RouteFailed;
            fixture.starts += 1;
        }

        fn wake(context: ?*anyopaque, _: std.Io, id: []const u8) worker.DriveError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.RouteFailed));
            if (!std.mem.eql(u8, id, "parent")) return error.RouteFailed;
            fixture.wakes += 1;
        }

        fn report(context: ?*anyopaque, _: std.Io, id: []const u8) worker.DriveError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.ReportFailed));
            if (!std.mem.eql(u8, id, "round-1")) return error.ReportFailed;
            fixture.reports += 1;
            if (fixture.report_fails) return error.ReportFailed;
        }
    };

    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const storage: durable.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var fixture: Fixture = .{};
    var object: worker.ExecutionObject = .{
        .allocator = allocator,
        .io = io,
        .store = storage.service(),
        .digest = .standard,
        .key = "one-object",
        .clock = .{ .context = &fixture, .now_ms = Fixture.now },
        .runtime = .{ .context = &fixture, .drive = Fixture.run },
        .router = .{ .context = &fixture, .start = Fixture.start, .wake = Fixture.wake },
        .admission = .{ .context = &fixture, .accept = Fixture.admit },
        .settlement = .{ .context = &fixture, .report = Fixture.report },
        .drive_budget_ms = 900,
        .retention_ms = 250,
    };
    fixture.object = &object;
    const intent: worker.Intent = .{ .flow = "fixture", .executionId = "round-1", .payload = .{ .integer = 0 } };
    try std.testing.expect(!try object.wake());
    try std.testing.expectError(error.AdmissionFailed, object.start(intent));
    try std.testing.expectEqual(@as(?i64, 5100), (try object.inspect()).alarm_at);
    fixture.admit_fails = false;
    var duplicate = intent;
    duplicate.origin = .{ .door = "cli", .actor = "agent" };
    duplicate.requestedAtMs = 101;
    try std.testing.expectEqual(worker.Start.duplicate, try object.start(duplicate));
    duplicate.payload = .{ .integer = 1 };
    try std.testing.expectError(error.IntentConflict, object.start(duplicate));
    try std.testing.expectEqual(@as(usize, 2), fixture.admissions);

    var retry = try object.alarm();
    defer retry.deinit(allocator);
    try std.testing.expectEqual(worker.Failure.build_failed, retry.outcome.Retrying.failure);
    try std.testing.expectEqual(@as(i64, 1100), retry.outcome.Retrying.retryAtMs);
    fixture.now_ms = 1100;
    fixture.mode = .parks;
    var parked = try object.alarm();
    defer parked.deinit(allocator);
    try std.testing.expectEqual(@as(?i64, 1100), parked.outcome.Parked.wakeAtMs);
    try object.cancel();
    fixture.mode = .settles;
    var reporting = try object.alarm();
    defer reporting.deinit(allocator);
    try std.testing.expectEqual(worker.Failure.report_failed, reporting.outcome.Retrying.failure);
    try std.testing.expectEqual(@as(usize, 3), fixture.drives);

    var reopened = object;
    reopened.drives = .init;
    fixture.report_fails = false;
    fixture.now_ms = 2100;
    var settled = try reopened.alarm();
    defer settled.deinit(allocator);
    try std.testing.expectEqual(@as(i64, 2350), settled.outcome.Settled.forgetAtMs);
    try std.testing.expectEqual(@as(usize, 3), fixture.drives);
    try std.testing.expectEqual(@as(usize, 2), fixture.reports);
    fixture.now_ms = 2350;
    var forgotten = try reopened.alarm();
    defer forgotten.deinit(allocator);
    try std.testing.expect(forgotten.outcome == .Forgotten);
    const status = try reopened.inspect();
    try std.testing.expect(status.cancellations and !status.has_intent and status.alarm_at == null);
    try std.testing.expectEqual(worker.Start.cancelled, try reopened.start(intent));

    fixture.mode = .continues;
    reopened.key = "continuing-object";
    try std.testing.expectEqual(worker.Start.accepted, try reopened.start(intent));
    var old = (try reopened.observeIntent(allocator)).?;
    defer old.deinit(allocator);
    var continued = try reopened.alarm();
    defer continued.deinit(allocator);
    try std.testing.expectEqualStrings("round-2", continued.outcome.Continued.executionId);
    const old_alarm = (try reopened.inspect()).alarm_at;
    fixture.now_ms += 1;
    try std.testing.expect(!try reopened.wakeObserved(old.identity));
    try std.testing.expectEqual(old_alarm, (try reopened.inspect()).alarm_at);
    var current = (try reopened.observeIntent(allocator)).?;
    defer current.deinit(allocator);
    try std.testing.expect(try reopened.wakeObserved(current.identity));
    try std.testing.expectEqual(@as(?i64, fixture.now_ms), (try reopened.inspect()).alarm_at);
    try std.testing.expectEqual(@as(usize, 1), fixture.starts);
    try std.testing.expectEqual(@as(usize, 2), fixture.wakes);
    try std.testing.expectError(error.IntentConflict, reopened.start(intent));
}
