const std = @import("std");
const layers = @import("test_layers.zig");
const scope_api = @import("../scope.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;

const Synthetic = struct {
    order: [10]Phase = undefined,
    seen: usize = 0,
    body_failure: ?anyerror = null,
    acquire_failure: bool = false,
    cleanup_failure: bool = false,
    random_draws: [2][4]u8 = undefined,
    drawn: usize = 0,

    const Phase = enum {
        acquire,
        body_failure,
        body_success,
        body_interrupted,
        layer_success,
        layer_failure,
    };
    const Service = struct { generation: usize = 0 };

    fn layer(context: ?*anyopaque, fixture: layers.Fixture, scope: *scope_api.Scope) !Service {
        const self: *Synthetic = @ptrCast(@alignCast(context.?));
        self.record(.acquire);
        try testing.expect(!try fixture.host.fs.exists("/tmp/previous-case"));
        try scope.addFinalizerExit(.{ .context = self, .run = releaseLayer });
        if (self.acquire_failure) return error.SyntheticAcquireFailure;
        return .{};
    }

    fn body(context: ?*anyopaque, fixture: layers.Fixture, service: Service, scope: *scope_api.Scope) !u32 {
        const self: *Synthetic = @ptrCast(@alignCast(context.?));
        try testing.expectEqual(@as(usize, 0), service.generation);
        try testing.expectEqual(@as(i64, 0), fixture.host.clock().read().wall_ms);
        fixture.host.clock().random().bytes(&self.random_draws[self.drawn]);
        self.drawn += 1;
        try fixture.host.fs.writeFile("/tmp/previous-case", "fixture", .truncate);
        try scope.addFinalizerExit(.{ .context = self, .run = releaseBody });
        if (self.body_failure) |failure| return failure;
        return 7;
    }

    fn record(self: *Synthetic, phase: Phase) void {
        self.order[self.seen] = phase;
        self.seen += 1;
    }

    fn releaseLayer(context: ?*anyopaque, _: std.Io, exit: scope_api.Exit) !void {
        const self: *Synthetic = @ptrCast(@alignCast(context.?));
        switch (exit) {
            .success => self.record(.layer_success),
            .failure => self.record(.layer_failure),
            else => return error.UnexpectedLayerExit,
        }
    }

    fn releaseBody(context: ?*anyopaque, _: std.Io, exit: scope_api.Exit) !void {
        const self: *Synthetic = @ptrCast(@alignCast(context.?));
        switch (exit) {
            .success => self.record(.body_success),
            .failure => self.record(.body_failure),
            .interrupted => self.record(.body_interrupted),
            else => return error.UnexpectedBodyExit,
        }
        if (self.cleanup_failure) return error.SyntheticCleanupFailure;
    }
};

test "test layers isolate each run and dispose body and runtime scopes in pinned order" {
    var synthetic: Synthetic = .{ .body_failure = error.SyntheticBodyFailure, .cleanup_failure = true };
    const layer: layers.Layer(Synthetic.Service) = .{ .context = &synthetic, .acquire = Synthetic.layer };
    const body: layers.Body(Synthetic.Service, u32) = .{ .context = &synthetic, .run = Synthetic.body };
    var first = try layers.run(Synthetic.Service, u32, allocator, io, layer, body, .{});
    defer first.deinit();
    try testing.expectEqual(error.SyntheticBodyFailure, first.outcome.body_failure);
    var cursor: usize = 0;
    try testing.expectEqual(error.SyntheticCleanupFailure, first.body_cleanup.nextFailure(&cursor).?);
    cursor = 0;
    try testing.expectEqual(@as(?anyerror, null), first.layer_cleanup.nextFailure(&cursor));

    synthetic.body_failure = null;
    synthetic.cleanup_failure = false;
    var second = try layers.run(Synthetic.Service, u32, allocator, io, layer, body, .{});
    defer second.deinit();
    try testing.expectEqual(@as(u32, 7), second.outcome.success);
    try testing.expectEqualSlices(u8, &synthetic.random_draws[0], &synthetic.random_draws[1]);
    synthetic.acquire_failure = true;
    var partial = try layers.run(Synthetic.Service, u32, allocator, io, layer, body, .{});
    defer partial.deinit();
    try testing.expectEqual(error.SyntheticAcquireFailure, partial.outcome.acquisition_failure);
    try testing.expectEqualSlices(Synthetic.Phase, &.{
        .acquire, .body_failure,  .layer_success,
        .acquire, .body_success,  .layer_success,
        .acquire, .layer_failure,
    }, synthetic.order[0..synthetic.seen]);
}

test "test layer body cancellation is visible to scoped cleanup without replacing runtime disposal" {
    var synthetic: Synthetic = .{ .body_failure = error.Canceled };
    var result = try layers.run(Synthetic.Service, u32, allocator, io, .{
        .context = &synthetic,
        .acquire = Synthetic.layer,
    }, .{
        .context = &synthetic,
        .run = Synthetic.body,
    }, .{});
    defer result.deinit();
    try testing.expectEqual(error.Canceled, result.outcome.body_failure);
    try testing.expectEqualSlices(Synthetic.Phase, &.{ .acquire, .body_interrupted, .layer_success }, synthetic.order[0..synthetic.seen]);
}
