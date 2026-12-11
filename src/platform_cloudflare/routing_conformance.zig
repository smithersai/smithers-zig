const std = @import("std");
const routing = @import("routing.zig");

test "routing starts due successor and child objects and wakes parents only at final lineage settlement" {
    const Fixture = struct {
        const Self = @This();
        var early: routing.Round = .{ .id = "earlier", .status = .completed, .state_json = "unused" };
        var end: routing.Round = .{
            .id = "last",
            .status = .cancelled,
            .state_json = "{\"flowName\":\"flow\",\"payload\":null,\"parentExecutionId\":\"direct-parent\",\"cancellation\":{\"run\":\"cancel-lineage\"}}",
        };
        const pending_state = "{\"flowName\":\"fixture\",\"payload\":{\"value\":7}}";
        opens: usize = 0,
        closes: usize = 0,
        active: bool = false,
        at: i64 = 1,
        pending: bool = true,
        queried_parents: usize = 0,

        fn open(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io) routing.Error!routing.Snapshot {
            const fixture: *Self = @ptrCast(@alignCast(context orelse return error.RouteFailed));
            if (fixture.active) return error.RouteFailed;
            fixture.active = true;
            fixture.opens += 1;
            return .{ .context = fixture, .lineage = lineage, .links = links, .latest = latest, .next_wake = wakeTime, .close = close };
        }

        fn close(context: ?*anyopaque, _: std.Io) void {
            const fixture: *Self = @ptrCast(@alignCast(context orelse return));
            fixture.active = false;
            fixture.closes += 1;
        }

        fn lineage(context: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io, _: []const u8) routing.Error![]const routing.Round {
            const fixture: *Self = @ptrCast(@alignCast(context orelse return error.RouteFailed));
            if (!fixture.active) return error.RouteFailed;
            return allocator.dupe(routing.Round, &.{ early, if (fixture.pending)
                .{ .id = "last", .status = .pending, .state_json = pending_state }
            else
                end });
        }

        fn links(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, id: []const u8, kind: routing.Links) routing.Error![]const []const u8 {
            const fixture: *Self = @ptrCast(@alignCast(context orelse return error.RouteFailed));
            if (!fixture.active) return error.RouteFailed;
            const earlier = std.mem.eql(u8, id, "earlier");
            if (kind == .children) return if (earlier)
                &.{ "old-lineage", "unknown-lineage" }
            else
                &.{ "old-lineage", "linked-current", "future-lineage" };
            fixture.queried_parents += 1;
            return if (earlier) &.{ "direct-parent", "edge-parent" } else &.{"future-parent"};
        }

        fn latest(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, id: []const u8) routing.Error!?routing.Round {
            const fixture: *Self = @ptrCast(@alignCast(context orelse return error.RouteFailed));
            if (!fixture.active) return error.RouteFailed;
            if (std.mem.eql(u8, id, "old-lineage")) return .{ .id = "old-latest", .status = .pending, .state_json = pending_state };
            if (std.mem.eql(u8, id, "linked-current")) return .{ .id = "linked-current", .status = .suspended, .state_json = "unused" };
            if (std.mem.eql(u8, id, "future-lineage")) return .{ .id = "future-child", .status = .pending, .state_json = "unused" };
            if (std.mem.eql(u8, id, "cancel-lineage")) return .{ .id = "cancel-latest", .status = .pending, .state_json = pending_state };
            return null;
        }

        fn wakeTime(context: ?*anyopaque, _: std.Io, id: []const u8) routing.Error!?i64 {
            const fixture: *Self = @ptrCast(@alignCast(context orelse return error.RouteFailed));
            if (!fixture.active) return error.RouteFailed;
            fixture.at = 2;
            return if (std.mem.startsWith(u8, id, "future")) 3 else 2;
        }

        fn now(context: ?*anyopaque, _: std.Io) i64 {
            const fixture: *Self = @ptrCast(@alignCast(context orelse return 0));
            return fixture.at;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    const service: routing.Service = .{ .store = .{ .context = &fixture, .open = Fixture.open }, .clock = .{ .context = &fixture, .now_ms = Fixture.now } };
    var handoff = try service.routes(allocator, io, "earlier");
    defer handoff.deinit();
    try std.testing.expectEqual(@as(usize, 2), handoff.starts.len);
    try std.testing.expectEqualStrings("last", handoff.starts[0].executionId);
    try std.testing.expectEqualStrings("old-latest", handoff.starts[1].executionId);
    try std.testing.expectEqual(@as(usize, 0), handoff.wakes.len);
    try std.testing.expectEqual(@as(usize, 0), fixture.queried_parents);
    try std.testing.expect(!fixture.active);

    fixture.pending = false;
    fixture.at = 1;
    var settled = try service.routes(allocator, io, "last");
    defer settled.deinit();
    try std.testing.expectEqual(@as(usize, 2), settled.starts.len);
    try std.testing.expectEqualStrings("old-latest", settled.starts[0].executionId);
    try std.testing.expectEqualStrings("cancel-latest", settled.starts[1].executionId);
    try std.testing.expectEqual(@as(i64, 7), settled.starts[1].payload.object.get("value").?.integer);
    try std.testing.expectEqual(@as(usize, 3), settled.wakes.len);
    try std.testing.expectEqualStrings("linked-current", settled.wakes[0]);
    try std.testing.expectEqualStrings("direct-parent", settled.wakes[1]);
    try std.testing.expectEqualStrings("edge-parent", settled.wakes[2]);
    try std.testing.expect(!fixture.active);
    try std.testing.expectError(error.ExecutionNotFound, service.routes(allocator, io, "absent"));
    try std.testing.expectEqual(@as(usize, 3), fixture.opens);
    try std.testing.expectEqual(fixture.opens, fixture.closes);
}
