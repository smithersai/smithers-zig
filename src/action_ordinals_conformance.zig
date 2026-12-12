const std = @import("std");
const ordinals = @import("action_ordinals.zig");
const identity = @import("step_identity.zig");

const Probe = struct {
    calls: u64 = 0,
    unavailable: bool = false,

    fn port(probe: *Probe) identity.Ordinals {
        return .{ .context = probe, .next = next };
    }

    fn next(pointer: ?*anyopaque, _: std.mem.Allocator, _: []const u8) identity.IdentityError!u64 {
        const probe: *Probe = @ptrCast(@alignCast(pointer.?));
        if (probe.unavailable) return error.InvalidIdentity;
        probe.calls += 1;
        return probe.calls;
    }
};

test "ordinal retries pin an ordered sequence per scope and replay internal step keys" {
    const allocator = std.testing.allocator;
    var probe: Probe = .{};
    var sequence = ordinals.Sequence.init(allocator, std.testing.io, probe.port());
    defer sequence.deinit() catch |err| std.log.err("closing retry ordinal sequence: {t}", .{err});
    var root = try ordinals.OrdinalSlot.init(&sequence, null);
    defer root.finish() catch |err| std.log.err("closing retry ordinal slot: {t}", .{err});
    try std.testing.expectEqual(1, try root.beginAttempt());
    try std.testing.expectEqual(1, try root.nextOrdinal(allocator, "charge"));
    try std.testing.expectEqual(2, try root.nextOrdinal(allocator, "email"));
    try std.testing.expectEqual(3, try root.nextOrdinal(allocator, "charge"));
    const invocation: identity.InternalInvocation = .{ .run_id = "retry-fixture", .name = "Sleep" };
    const first = try identity.internalKey(allocator, .standard, root.ordinals(), invocation);
    const second = try identity.internalKey(allocator, .standard, root.ordinals(), invocation);
    try std.testing.expect(!std.mem.eql(u8, &first.hash, &second.hash));

    try std.testing.expectEqual(2, try root.beginAttempt());
    try std.testing.expectEqual(2, try root.nextOrdinal(allocator, "email"));
    try std.testing.expectEqual(1, try root.nextOrdinal(allocator, "charge"));
    try std.testing.expectEqual(3, try root.nextOrdinal(allocator, "charge"));
    try std.testing.expectEqual(first, try identity.internalKey(allocator, .standard, root.ordinals(), invocation));
    try std.testing.expectEqual(second, try identity.internalKey(allocator, .standard, root.ordinals(), invocation));
    try std.testing.expectEqual(5, probe.calls);
}

test "inner ordinal attempts rewind to block entry and a losing sibling cannot rewind its parent" {
    const allocator = std.testing.allocator;
    var probe: Probe = .{};
    var sequence = ordinals.Sequence.init(allocator, std.testing.io, probe.port());
    defer sequence.deinit() catch |err| std.log.err("closing nested ordinal sequence: {t}", .{err});
    var outer = try ordinals.OrdinalSlot.init(&sequence, null);
    defer outer.finish() catch |err| std.log.err("closing outer ordinal slot: {t}", .{err});
    try std.testing.expectEqual(1, try outer.beginAttempt());
    try std.testing.expectEqual(1, try outer.nextOrdinal(allocator, "charge"));

    {
        var first = try ordinals.OrdinalSlot.init(&sequence, &outer);
        var first_finished = false;
        defer if (!first_finished) first.finish() catch |err| std.log.err("closing first sibling ordinal slot: {t}", .{err});
        var second = try ordinals.OrdinalSlot.init(&sequence, &outer);
        var second_finished = false;
        defer if (!second_finished) second.finish() catch |err| std.log.err("closing second sibling ordinal slot: {t}", .{err});
        try std.testing.expectEqual(1, try first.beginAttempt());
        try std.testing.expectEqual(1, try second.beginAttempt());
        try std.testing.expectError(error.InvalidIdentity, outer.beginAttempt());
        try std.testing.expectEqual(2, try first.nextOrdinal(allocator, "charge"));
        try std.testing.expectEqual(3, try second.nextOrdinal(allocator, "email"));
        try std.testing.expectEqual(4, try first.nextOrdinal(allocator, "charge"));
        try std.testing.expectEqual(2, try second.beginAttempt());
        try std.testing.expectEqual(3, try second.nextOrdinal(allocator, "email"));
        try std.testing.expectEqual(5, try first.nextOrdinal(allocator, "charge"));
        try first.finish();
        first_finished = true;
        try std.testing.expectEqual(2, try second.nextOrdinal(allocator, "charge"));
        try second.finish();
        second_finished = true;
    }
    try std.testing.expectEqual(6, try outer.nextOrdinal(allocator, "charge"));
    try std.testing.expectEqual(7, try outer.nextOrdinal(allocator, "email"));

    try std.testing.expectEqual(2, try outer.beginAttempt());
    try std.testing.expectEqual(1, try outer.nextOrdinal(allocator, "charge"));
    {
        var inner = try ordinals.OrdinalSlot.init(&sequence, &outer);
        defer inner.finish() catch |err| std.log.err("closing replayed inner ordinal slot: {t}", .{err});
        try std.testing.expectEqual(1, try inner.beginAttempt());
        try std.testing.expectEqual(2, try inner.nextOrdinal(allocator, "charge"));
        try std.testing.expectEqual(4, try inner.nextOrdinal(allocator, "charge"));
        try std.testing.expectEqual(2, try inner.beginAttempt());
        try std.testing.expectEqual(2, try inner.nextOrdinal(allocator, "charge"));
    }
    try std.testing.expectEqual(4, try outer.nextOrdinal(allocator, "charge"));
    try std.testing.expectEqual(7, probe.calls);
}

test "an upstream ordinal refusal does not consume pin capacity or a retry cursor" {
    const allocator = std.testing.allocator;
    var probe: Probe = .{ .unavailable = true };
    var sequence = ordinals.Sequence.init(allocator, std.testing.io, probe.port());
    defer sequence.deinit() catch |err| std.log.err("closing failed ordinal sequence: {t}", .{err});
    var root = try ordinals.OrdinalSlot.init(&sequence, null);
    defer root.finish() catch |err| std.log.err("closing failed ordinal slot: {t}", .{err});
    try std.testing.expectError(error.InvalidIdentity, root.nextOrdinal(allocator, "scope"));
    try std.testing.expectEqual(1, try root.beginAttempt());
    try std.testing.expectError(error.InvalidIdentity, root.nextOrdinal(allocator, "scope"));
    probe.unavailable = false;
    try std.testing.expectEqual(1, try root.nextOrdinal(allocator, "scope"));
    try std.testing.expectEqual(2, try root.beginAttempt());
    try std.testing.expectEqual(1, try root.nextOrdinal(allocator, "scope"));
    try std.testing.expectEqual(1, probe.calls);
}
