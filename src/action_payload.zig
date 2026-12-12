//! Lowers authored references to the pinned PlannedInput wire and restores resolved payloads.
const std = @import("std");
const canonical = @import("canonical.zig");
const engine = @import("engine.zig");
const plan = @import("plan.zig");
const wire = @import("plan/wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const Payload = plan.authoring.Payload;
pub const Error = canonical.CanonicalError || error{InvalidPayload} || Io.Cancelable;
const max_depth = 1000;
const max_members = 1_000_000;

/// Builds the payload literal and references in pinned UTF-16 key order.
/// Barriers follow the payload inputs.
pub fn lower(arena: Allocator, io: Io, payload: Payload, barriers: []const plan.InputRef) Error![]const plan.InputRef {
    var inputs: std.ArrayList(plan.InputRef) = .empty;
    try inputs.append(arena, .{ .literal = null });
    var visit: Walk = .{ .arena = arena, .io = io, .mode = .{ .write = &inputs } };
    const literal = try visit.collect(payload);
    inputs.items[0] = .{ .literal = literal };
    if (barriers.len > max_members - inputs.items.len) return error.InvalidPayload;
    try inputs.appendSlice(arena, barriers);
    return inputs.toOwnedSlice(arena);
}

/// Uses the authored template rather than interpreting inert JSON as references.
pub fn restore(arena: Allocator, io: Io, payload: Payload, request: engine.ActionRequest) Error!Json {
    var scratch: std.heap.ArenaAllocator = .init(arena);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    const expected = try lower(temporary, io, payload, &.{});
    const stored = request.step.material.inputs;
    if (stored.len < expected.len or request.input.len != stored.len) return error.InvalidPayload;
    if (stored[0] != .literal) return error.InvalidPayload;
    const planned = stored[0].literal orelse return error.InvalidPayload;
    const actual = request.input[0] orelse return error.InvalidPayload;
    const rendered = try canonical.serialize(temporary, expected[0].literal.?);
    if (!std.mem.eql(u8, rendered, try canonical.serialize(temporary, planned)) or
        !std.mem.eql(u8, rendered, try canonical.serialize(temporary, actual))) return error.InvalidPayload;
    for (expected[1..], stored[1..expected.len]) |wanted, received| {
        if (received != .ref or !std.mem.eql(u8, wanted.ref.from, received.ref.from) or
            wanted.ref.path.len != received.ref.path.len) return error.InvalidPayload;
        for (wanted.ref.path, received.ref.path) |left, right| {
            if (!std.mem.eql(u8, left, right)) return error.InvalidPayload;
        }
    }
    var visit: Walk = .{ .arena = arena, .io = io, .mode = .{ .read = request.input[1..expected.len] } };
    return visit.collect(payload);
}

const Pending = struct {
    value: Payload,
    slot: *Json,
    depth: u16,
};

const Walk = struct {
    arena: Allocator,
    io: Io,
    mode: union(enum) { write: *std.ArrayList(plan.InputRef), read: []const ?Json },
    used: usize = 0,
    visited: usize = 0,

    fn collect(walk: *Walk, payload: Payload) Error!Json {
        var scratch: std.heap.ArenaAllocator = .init(walk.arena);
        defer scratch.deinit();
        const allocator = scratch.allocator();
        var result: Json = .null;
        var pending: std.ArrayList(Pending) = .empty;
        try pending.append(allocator, .{ .value = payload, .slot = &result, .depth = 0 });
        while (pending.pop()) |item| {
            try walk.io.checkCancel();
            if (item.depth > max_depth or walk.visited == max_members) return error.InvalidPayload;
            walk.visited += 1;
            switch (item.value) {
                .json => |value| item.slot.* = value,
                .reference => |ref| item.slot.* = try walk.reference(ref.node, ref.path),
                .array => |items| {
                    try walk.checkChildren(pending.items.len, items.len);
                    item.slot.* = try wire.array(walk.arena, items.len);
                    try pending.ensureUnusedCapacity(allocator, items.len);
                    var index = items.len;
                    while (index > 0) {
                        index -= 1;
                        pending.appendAssumeCapacity(.{ .value = items[index], .slot = &item.slot.array.items[index], .depth = item.depth + 1 });
                    }
                },
                .object => |members| try walk.object(allocator, &pending, item, members),
            }
        }
        return result;
    }

    fn object(walk: *Walk, scratch: Allocator, pending: *std.ArrayList(Pending), item: Pending, source: []const Payload.Member) Error!void {
        try walk.checkChildren(pending.items.len, source.len);
        for (source) |member| {
            if (!std.unicode.utf8ValidateSlice(member.name)) return error.InvalidPayload;
        }
        const members = try scratch.dupe(Payload.Member, source);
        defer scratch.free(members);
        std.mem.sort(Payload.Member, members, {}, before);
        item.slot.* = .{ .object = .empty };
        const map = &item.slot.object;
        try map.ensureTotalCapacity(walk.arena, @intCast(members.len));
        for (members, 0..) |member, index| {
            if (index != 0 and std.mem.eql(u8, members[index - 1].name, member.name)) return error.InvalidPayload;
            map.putAssumeCapacityNoClobber(member.name, .null);
        }
        try pending.ensureUnusedCapacity(scratch, members.len);
        var index = members.len;
        while (index > 0) {
            index -= 1;
            pending.appendAssumeCapacity(.{ .value = members[index].value, .slot = &map.values()[index], .depth = item.depth + 1 });
        }
    }

    fn before(_: void, left: Payload.Member, right: Payload.Member) bool {
        return canonical.utf16LessThan(left.name, right.name);
    }

    fn checkChildren(walk: Walk, pending: usize, count: usize) Error!void {
        if (count > max_members - walk.visited - pending) return error.InvalidPayload;
    }

    fn reference(walk: *Walk, node: []const u8, path: []const []const u8) Error!Json {
        const index = walk.used;
        walk.used += 1;
        return switch (walk.mode) {
            .write => |inputs| blk: {
                try inputs.append(walk.arena, .{ .ref = .{ .from = node, .path = path } });
                break :blk try wire.object(walk.arena, &.{
                    .{ .name = "_tag", .value = wire.str("PlannedInput") },
                    .{ .name = "input", .value = .{ .integer = @intCast(index) } },
                    .{ .name = "path", .value = try wire.strings(walk.arena, path) },
                });
            },
            .read => |values| if (index < values.len) (values[index] orelse error.InvalidPayload) else error.InvalidPayload,
        };
    }
};

test "authored references follow UTF-16 key order and preserve an inert marker-shaped value" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const inert = try wire.object(arena, &.{
        .{ .name = "_tag", .value = wire.str("PlannedInput") },
        .{ .name = "input", .value = .{ .integer = 0 } },
        .{ .name = "path", .value = try wire.strings(arena, &.{"item"}) },
    });
    const template: Payload = .{ .object = &.{
        .{ .name = "", .value = .{ .reference = .{ .node = "b" } } },
        .{ .name = "😀", .value = .{ .reference = .{ .node = "a", .path = &.{"item"} } } },
        .{ .name = "inert", .value = .{ .json = inert } },
    } };
    const inputs = try lower(arena, io, template, &.{});
    try std.testing.expectEqual(@as(usize, 3), inputs.len);
    try std.testing.expectEqualStrings("a", inputs[1].ref.from);
    try std.testing.expectEqualStrings("item", inputs[1].ref.path[0]);
    try std.testing.expectEqualStrings("b", inputs[2].ref.from);
    try std.testing.expectEqual(@as(i64, 0), inputs[0].literal.?.object.get("😀").?.object.get("input").?.integer);
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "payload",
        .flow = "fixture",
        .nodes = &.{
            .{ .id = "a", .material = .{ .body = .{ .string = "source-a" } } },
            .{ .id = "b", .material = .{ .body = .{ .string = "source-b" } } },
            .{ .id = "c", .material = .{ .body = .{ .string = "consumer" }, .inputs = inputs } },
        },
    });
    defer compiled.deinit();
    var request: engine.ActionRequest = .{
        .execution_id = "run",
        .step = &compiled.nodes[2],
        .attempt = 1,
        .lease_until_ms = 1000,
        .payload = .null,
        .input = &.{ inputs[0].literal, .{ .integer = 9 }, @as(Json, .null) },
        .resume_value = null,
    };
    const restored = try restore(arena, io, template, request);
    try std.testing.expectEqual(@as(i64, 9), restored.object.get("😀").?.integer);
    try std.testing.expect(restored.object.get("").? == .null);
    try std.testing.expectEqualStrings("PlannedInput", restored.object.get("inert").?.object.get("_tag").?.string);
    request.input = &.{ inputs[0].literal, null, @as(Json, .null) };
    try std.testing.expectError(error.InvalidPayload, restore(arena, io, template, request));
}
