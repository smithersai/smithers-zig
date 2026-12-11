const std = @import("std");
const wire = @import("wire.zig");
const model = @import("model.zig");
const fold = @import("fold.zig");
const SteerPayload = @import("steer_payload.zig").SteerPayload;

test "notification wire prefixes and percent-encoded drain identity match Smithers" {
    var memory: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer memory.deinit();
    const allocator = memory.allocator();
    try std.testing.expectEqualStrings("/notifications/admission/a/b", try wire.admissionSource(allocator, "a/b"));
    const source = try wire.drainSource(allocator, "a/b", "c! 東京", null);
    try std.testing.expectEqualStrings("/notifications/drain/a%2Fb/c!%20%E6%9D%B1%E4%BA%AC", source);
    const other = try wire.drainSource(allocator, "a", "b/c! 東京", null);
    try std.testing.expect(!std.mem.eql(u8, source, other));
    var detail: model.Diagnostic = .{};
    try std.testing.expectError(error.NotificationInvalid, wire.drainSource(allocator, "ok", "bad\x00value", &detail));
    try std.testing.expectEqualStrings("boundary", detail.path.?);
}

test "notification canonical fingerprint is independent of JSON property order" {
    var memory: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer memory.deinit();
    const allocator = memory.allocator();
    const one = try std.json.parseFromSliceLeaky(model.Json, allocator, "{\"z\":2,\"a\":1}", .{});
    const two = try std.json.parseFromSliceLeaky(model.Json, allocator, "{\"a\":1,\"z\":2}", .{});
    const first = try wire.validate(allocator, "run", .humanSteer("run", "id", "person:a", one, null), null, null);
    const second = try wire.validate(allocator, "run", .humanSteer("run", "id", "person:a", two, null), null, null);
    try std.testing.expectEqual(try wire.fingerprint(allocator, .standard, first), try wire.fingerprint(allocator, .standard, second));
    const reserved = try std.json.parseFromSliceLeaky(model.Json, allocator, "{\"kind\":\"outside_change\"}", .{});
    try std.testing.expectError(error.NotificationRefused, wire.validate(allocator, "run", .humanSteer("run", "id", "person:a", reserved, null), null, null));
    var detail: model.Diagnostic = .{};
    try std.testing.expectError(error.NotificationInvalid, wire.validate(allocator, "run", .humanSteer("run", "id", "person:a", one, null), 0, &detail));
    try std.testing.expectEqualStrings("version", detail.path.?);
    var nested: model.Json = .null;
    for (0..256) |_| {
        var array = std.json.Array.init(allocator);
        try array.append(nested);
        nested = .{ .array = array };
    }
    try std.testing.expectError(error.NotificationInvalid, wire.validate(allocator, "run", .humanSteer("run", "id", "person:a", nested, null), null, null));
}

test "promotion preserves pending order and gives confirmed ids precedence over a cutoff" {
    var memory: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer memory.deinit();
    const allocator = memory.allocator();
    var state: fold.State = .{};
    state.cursor = 40;
    try state.pending.appendSlice(allocator, &.{
        .{ .id = "old", .lineage = "root", .coalesce = null, .delivery = .steer, .at_boundary = true, .outside_change = false, .seq = 12 },
        .{ .id = "new", .lineage = "root", .coalesce = null, .delivery = .steer, .at_boundary = true, .outside_change = false, .seq = 40 },
        .{ .id = "followup", .lineage = "root", .coalesce = null, .delivery = .queue, .at_boundary = false, .outside_change = false, .seq = 13 },
        .{ .id = "other", .lineage = "fork", .coalesce = null, .delivery = .steer, .at_boundary = true, .outside_change = false, .seq = 8 },
    });
    const timed = try state.select(allocator, .{ .run_id = "run", .target_lineage_id = "root", .boundary = "turn", .cutoff_seq = 15, .would_idle = true });
    try std.testing.expectEqual(@as(usize, 1), timed.len);
    try std.testing.expectEqualStrings("old", timed[0].id);
    const named = try state.select(allocator, .{ .run_id = "run", .target_lineage_id = "root", .boundary = "turn", .ids = &.{ "followup", "new", "old", "other" }, .cutoff_seq = 1, .would_idle = true });
    try std.testing.expectEqual(@as(usize, 2), named.len);
    try std.testing.expectEqualStrings("old", named[0].id);
    try std.testing.expectEqualStrings("new", named[1].id);
}

test "human steering decodes legacy messages and detaches tool additions" {
    var memory: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer memory.deinit();
    const allocator = memory.allocator();
    const old = try std.json.parseFromSliceLeaky(model.Json, allocator, "{\"body\":\"\"}", .{});
    var notice: model.Notification = .humanSteer("root", "steer", "person:test", old, null);
    try std.testing.expectEqualStrings("", (try SteerPayload.decode(allocator, notice)).?.message);
    notice.tag = .@"system-event";
    try std.testing.expect((try SteerPayload.decode(allocator, notice)) == null);
    notice.tag = .@"human-steer";
    var name = "read".*;
    notice.payload = try (SteerPayload{ .tools = &.{&name} }).encode(allocator);
    name[0] = 'x';
    try std.testing.expectEqualStrings("read", (try SteerPayload.decode(allocator, notice)).?.tools[0]);
    try std.testing.expectError(error.NotificationInvalid, (SteerPayload{ .tools = &.{} }).encode(allocator));
}
