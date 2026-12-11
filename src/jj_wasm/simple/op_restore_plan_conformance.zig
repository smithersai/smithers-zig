// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const object = @import("object.zig");
const commits = @import("commit.zig");
const index = @import("commit_index.zig");
const operation = @import("op_store.zig");
const restore = @import("op_restore_plan.zig");
const wc = @import("working_copy.zig");

const Wire = struct {
    id: []const u8,
    operation: []const u8,
    view: []const u8,
    commit: []const u8,
    chain: []const struct { id: []const u8, wire: []const u8 },
};

test "operation restore reproduces the pinned WASI view, checkout and operation" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const Fixture = struct { current: Wire, target: Wire, restored: Wire };
    var fixture = try std.json.parseFromSlice(Fixture, allocator, @embedFile("op_restore_oracle.json"), .{});
    defer fixture.deinit();
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const owner = arena.allocator();
    var history: [3]restore.History = undefined;
    for ([_]Wire{ fixture.value.current, fixture.value.target, fixture.value.restored }, &history) |record, *slot| {
        const op = try operation.decodeOperation(owner, try unhex(owner, record.operation));
        const view = try operation.decodeView(owner, try unhex(owner, record.view), .{});
        const commit = try commits.decode(owner, try unhex(owner, record.commit));
        const chain = try owner.alloc(index.Segment, record.chain.len);
        var parent: ?*const index.Segment = null;
        for (chain, 0..) |*part, offset| {
            const saved = record.chain[record.chain.len - 1 - offset];
            part.* = try index.decode(try unhex(owner, saved.wire), parent, try object.parseId(saved.id));
            parent = part;
        }
        slot.* = .{ .id = try object.parseId(record.id), .operation = op.value, .view = view.value, .working = commit.value, .index = parent.? };
    }
    const recorded = history[2].operation.metadata;
    var input: restore.Input = .{
        .current = history[0],
        .target = history[1],
        .operation_heads = &.{history[0].id},
        .checkout = .{ .operation_id = history[0].id, .workspace_name = .default },
        .metadata = .{
            .start_time = recorded.start_time,
            .end_time = recorded.end_time,
            .hostname = recorded.hostname,
            .username = recorded.username,
        },
    };
    var restored = try restore.plan(allocator, io, input);
    defer restored.deinit();
    try std.testing.expectEqual(history[2].id, restored.operation.id);
    try std.testing.expectEqual(history[2].operation.view_id, restored.view.id);
    try std.testing.expectEqualSlices(u8, try unhex(owner, fixture.value.restored.operation), restored.operation.bytes);
    try std.testing.expectEqualSlices(u8, try unhex(owner, fixture.value.restored.view), restored.view.bytes);
    try std.testing.expectEqual(history[0].working.?.root_trees[0], restored.previous_root.?);
    try std.testing.expectEqual(history[1].working.?.root_trees[0], restored.target_root);
    var checkout = try wc.decodeCheckout(allocator, restored.checkout_bytes);
    defer checkout.deinit();
    try std.testing.expectEqual(history[2].id, checkout.value.operation_id);
    try std.testing.expectEqualStrings("default", checkout.value.workspace_name.value);

    input.current.index = history[1].index;
    try std.testing.expectError(error.WorkingCopyMismatch, restore.plan(allocator, io, input));
    input.current.index = history[0].index;
    input.checkout.operation_id = @splat(0);
    try std.testing.expectError(error.WorkingCopyMismatch, restore.plan(allocator, io, input));
}

fn unhex(allocator: std.mem.Allocator, value: []const u8) ![]const u8 {
    const bytes = try allocator.alloc(u8, value.len / 2);
    errdefer allocator.free(bytes);
    return std.fmt.hexToBytes(bytes, value);
}
