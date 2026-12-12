//! Wire and lifetime checks against the pinned Effect duration format.
const std = @import("std");
const ordering = @import("engine_supervisor_ordering.zig");
const graph = @import("engine_supervisor_graph.zig");
const bridge = @import("engine_projection.zig");
const journal = @import("model.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const fixture_run = "run-fixture";

test "engine supervisor terminal ordering gap matches pinned producer bytes" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const no_generation = try ordering.input(allocator, .standard, fixture_run, null, ordering.default_grace);
    try std.testing.expectEqualStrings("engine-observation:99f4a2ad8908f8cde57c0b9989fa214dcfb362ba77c58ea406a6cc57c8612401", no_generation.source_id);
    try std.testing.expectEqualStrings("control.engine.projection-gap", no_generation.event_type);
    try std.testing.expectEqual(
        @as(?journal.Seq, 0),
        no_generation.source_seq,
    );
    try std.testing.expect(no_generation.payload.object.get("generation").? == .null);
    try std.testing.expectEqualStrings(
        "No control.engine.projection-settled within 30s",
        no_generation.payload.object.get("detail").?.string,
    );

    const generation = try ordering.input(allocator, .standard, fixture_run, 7, .fromNanoseconds(92_022_000_000_007));
    try std.testing.expectEqualStrings("engine-observation:eef47b35b77e3cb0f1e3d7d1796051f529ce6c931740c836d4bc4ac0a2dc157a", generation.source_id);
    try std.testing.expectEqualStrings("No control.engine.projection-settled within 1d 1h 33m 42s 7ns", generation.payload.object.get("detail").?.string);
}

test "engine supervisor terminal ordering lets ready and transaction reads through with no publication" {
    const io = std.testing.io;
    var fixture: Fixture = .{};
    fixture.ready.set(io);
    const result = try fixture.service().wait(std.testing.allocator, io, fixture_run, .outside, fixture.port());
    try std.testing.expectEqual(@as(u53, 7), result.observed.ready.generation.value);
    try std.testing.expectEqual(@as(usize, 0), fixture.appended);
    const bypass = try fixture.service().wait(std.testing.allocator, io, fixture_run, .control_transaction, fixture.port());
    try std.testing.expectEqual(.bypassed, std.meta.activeTag(bypass.observed));
    try std.testing.expectEqual(@as(usize, 0), fixture.appended);
}

test "engine supervisor terminal ordering records one gap per generation and can time out a stalled gap write" {
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var bounded = fixture.service();
    bounded.grace = .fromMilliseconds(15);
    bounded.timer = .{ .context = &fixture, .sleep = Fixture.expire };
    const first = try bounded.wait(std.testing.allocator, io, fixture_run, .outside, fixture.port());
    try std.testing.expectEqual(.timeout, std.meta.activeTag(first));
    try std.testing.expectEqual(.recorded, std.meta.activeTag(first.timeout));
    try std.testing.expectEqual(@as(journal.Seq, 42), first.timeout.recorded);
    const again = try bounded.wait(std.testing.allocator, io, fixture_run, .outside, fixture.port());
    try std.testing.expectEqual(.timeout, std.meta.activeTag(again));
    try std.testing.expectEqual(.recorded, std.meta.activeTag(again.timeout));
    try std.testing.expectEqual(@as(journal.Seq, 42), again.timeout.recorded);
    try std.testing.expectEqual(@as(usize, 2), fixture.appended);
    fixture.permit = false;
    const refused = try bounded.wait(std.testing.allocator, io, fixture_run, .outside, fixture.port());
    try std.testing.expectEqual(.timeout, std.meta.activeTag(refused));
    try std.testing.expectEqual(.write_failed, std.meta.activeTag(refused.timeout));
    try std.testing.expectEqual(error.FenceLost, refused.timeout.write_failed);
    try std.testing.expectEqual(@as(usize, 2), fixture.appended);
    fixture.permit = true;
    fixture.block_append = true;
    const wedged = try bounded.wait(std.testing.allocator, io, fixture_run, .outside, fixture.port());
    try std.testing.expectEqual(.timeout, std.meta.activeTag(wedged));
    try std.testing.expectEqual(.write_timed_out, std.meta.activeTag(wedged.timeout));
    try std.testing.expectEqual(@as(usize, 2), fixture.appended);
}

const Fixture = struct {
    ready: Io.Event = .unset,
    append_wait: Io.Event = .unset,
    append_entered: Io.Event = .unset,
    permit: bool = true,
    block_append: bool = false,
    appended: usize = 0,
    producer: [83]u8 = undefined,

    fn port(fixture: *Fixture) ordering.Readiness {
        return .{ .context = fixture, .wait = awaitReady, .generation = generation };
    }

    fn service(fixture: *Fixture) ordering.Ordering {
        return .{
            .custody = .{ .context = fixture, .verify = verify },
            .destination = .{ .context = fixture, .append = append },
            .digest = .standard,
        };
    }

    fn awaitReady(context: ?*const anyopaque, io: Io) graph.Error!graph.Wait {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context orelse return error.ReadFailed)));
        try fixture.ready.wait(io);
        return .{ .ready = .{ .generation = .{ .value = 7, .after_seq = -1 }, .through = 0 } };
    }

    fn generation(_: ?*const anyopaque, io: Io) Io.Cancelable!?u53 {
        try io.checkCancel();
        return 7;
    }

    fn expire(context: ?*anyopaque, io: Io, phase: ordering.Timer.Phase, _: Io.Timeout) Io.Cancelable!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        if (phase == .observation) return io.checkCancel();
        // Permit the deadline to win only after the stalled writer reached its wait.
        if (fixture.block_append) return fixture.append_entered.wait(io);
        return fixture.append_wait.wait(io);
    }

    fn verify(context: ?*const anyopaque, _: Allocator, io: Io, binding: bridge.Binding) bridge.Error!bool {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.FenceLost));
        try io.checkCancel();
        return fixture.permit and same(binding.control_run_id, fixture_run) and same(binding.execution_id, fixture_run);
    }

    fn append(context: ?*const anyopaque, _: Allocator, io: Io, input: journal.Input) bridge.Error!journal.DurableReceipt {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context orelse return error.SinkFailed)));
        if (fixture.block_append) {
            fixture.append_entered.set(io);
            try fixture.append_wait.wait(io);
        }
        if (!same(input.run_id, fixture_run) or !same(input.event_type, bridge.gap_event) or
            input.payload.object.get("generation").?.integer != 7 or input.source_id.len != fixture.producer.len)
            return error.InvalidEvent;
        fixture.appended += 1;
        if (fixture.appended == 1) {
            @memcpy(&fixture.producer, input.source_id);
            return .{ .accepted = .{ .seq = 42, .source_seq = 0 } };
        }
        if (!same(&fixture.producer, input.source_id)) return error.ProjectionFailed;
        return .{ .duplicate = .{ .seq = 42, .source_seq = 0, .status = .committed } };
    }
};

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
