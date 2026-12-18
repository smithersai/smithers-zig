const std = @import("std");
const bounded = @import("../bounded_json.zig");
const canonical = @import("../canonical.zig");

const limits: bounded.StrictLimits = .{
    .max_bytes = 1024,
    .max_depth = 8,
    .max_members = 16,
    .max_nodes = 32,
    .max_string_bytes = 128,
    .max_key_bytes = 64,
};

test "encoded byte accounting agrees with canonical scalar and container encoding" {
    const gpa = std.testing.allocator;
    const text = "{\"é😀\":[null,true,false,-0,1e21,\"\\n\\u0001\"]}";
    const parsed = try std.json.parseFromSlice(bounded.Json, gpa, text, .{});
    defer parsed.deinit();
    const encoded = try canonical.serialize(gpa, parsed.value);
    defer gpa.free(encoded);
    var exact = limits;
    exact.max_bytes = encoded.len;
    var admitted = try bounded.admitStrict(gpa, parsed.value, exact, .{});
    defer admitted.deinit();
    try std.testing.expectEqual(encoded.len, admitted.ok.bytes);
    const result = try canonical.serialize(gpa, admitted.ok.value);
    defer gpa.free(result);
    try std.testing.expectEqualStrings(encoded, result);

    exact.max_bytes -= 1;
    var refused = try bounded.admitStrict(gpa, parsed.value, exact, .{});
    defer refused.deinit();
    try std.testing.expectEqual(bounded.IssueCode.bytes, refused.refused.code);

    var controls: [32]u8 = undefined;
    for (&controls, 0..) |*control, i| control.* = @intCast(i);
    try std.testing.expectEqual(@as(?usize, 174), bounded.encodedStringBytes(&controls, 174));
    try std.testing.expect(bounded.encodedStringBytes(&controls, 173) == null);
}

test "strict paths distinguish numeric keys, array indices and position-only diagnostics" {
    const gpa = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(bounded.Json, gpa, "{\"0\":[null, false]}", .{});
    defer parsed.deinit();
    var narrow = limits;
    narrow.max_nodes = 3;
    var refused = try bounded.admitStrict(gpa, parsed.value, narrow, .{});
    defer refused.deinit();
    try std.testing.expectEqualStrings("$[\"0\"][1]", refused.refused.path);
    try std.testing.expectEqualStrings("exceeds the 3-node limit", refused.refused.complaint);
    const wide = try std.json.parseFromSlice(bounded.Json, gpa, "{\"éé\":true}", .{});
    defer wide.deinit();
    narrow = limits;
    narrow.max_key_bytes = 5;
    var named = try bounded.admitStrict(gpa, wide.value, narrow, .{});
    defer named.deinit();
    try std.testing.expectEqualStrings("$[\"éé\"]", named.refused.path);
    var position = try bounded.admitStrict(gpa, wide.value, narrow, .{ .bounded_text = true });
    defer position.deinit();
    try std.testing.expectEqualStrings("$[key:0]", position.refused.path);
    try std.testing.expectEqualStrings("exceeds the 5-byte key limit", position.refused.complaint);
}

test "object admission follows JavaScript enumeration for array-index keys" {
    const gpa = std.testing.allocator;
    const text = "{\"keyTooLong\":true,\"15\":null,\"4294967295\":true,\"00\":null,\"1\":false}";
    const parsed = try std.json.parseFromSlice(bounded.Json, gpa, text, .{});
    defer parsed.deinit();
    var result = try bounded.admitStrict(gpa, parsed.value, limits, .{});
    defer result.deinit();
    const expected = [_][]const u8{ "1", "15", "keyTooLong", "4294967295", "00" };
    for (result.ok.value.object.keys(), expected) |actual, key| try std.testing.expectEqualStrings(key, actual);

    var narrow = limits;
    narrow.max_key_bytes = 5;
    var refused = try bounded.admitStrict(gpa, parsed.value, narrow, .{ .bounded_text = true });
    defer refused.deinit();
    try std.testing.expectEqualStrings("$[key:2]", refused.refused.path);
}

test "strict tree rejects reserved records and sharing but ordinary forks each occurrence" {
    const gpa = std.testing.allocator;
    const reserved = try std.json.parseFromSlice(bounded.Json, gpa, "{\"__proto__\":1}", .{});
    defer reserved.deinit();
    var refused = try bounded.admitStrict(gpa, reserved.value, limits, .{ .bounded_text = true });
    defer refused.deinit();
    try std.testing.expectEqualStrings("$.__proto__", refused.refused.path);
    try std.testing.expectEqualStrings("uses a reserved property name", refused.refused.complaint);

    var shared = try std.json.Array.initCapacity(gpa, 1);
    defer shared.deinit();
    shared.appendAssumeCapacity(.{ .string = "value" });
    var root = try std.json.Array.initCapacity(gpa, 2);
    defer root.deinit();
    root.appendNTimesAssumeCapacity(.{ .array = shared }, 2);
    var strict = try bounded.admitStrict(gpa, .{ .array = root }, limits, .{});
    defer strict.deinit();
    try std.testing.expectEqualStrings("$[1]", strict.refused.path);
    try std.testing.expectEqual(bounded.IssueCode.cycle, strict.refused.code);
    const ordinary_limits: bounded.Limits = .{ .max_depth = 8, .max_members = 8, .max_nodes = 16 };
    var ordinary = try bounded.admit(gpa, .{ .array = root }, ordinary_limits, .{});
    defer ordinary.deinit();
    const copies = ordinary.ok.value.array.items;
    try std.testing.expect(copies[0].array.items.ptr != copies[1].array.items.ptr);
    shared.items[0] = .null;
    try std.testing.expectEqualStrings("value", copies[1].array.items[0].string);

    root.items[1] = .{ .array = root };
    var cycle = try bounded.admit(gpa, .{ .array = root }, ordinary_limits, .{});
    defer cycle.deinit();
    try std.testing.expectEqualStrings("$[1]", cycle.refused.path);
    try std.testing.expectEqualStrings("contains a cycle", cycle.refused.complaint);
}

test "both admission modes own their object keys, nested arrays and scalar storage" {
    const gpa = std.testing.allocator;
    var key = "name".*;
    var value = "owned".*;
    var number = "1.25".*;
    var items = try std.json.Array.initCapacity(gpa, 2);
    defer items.deinit();
    items.appendAssumeCapacity(.{ .string = &value });
    items.appendAssumeCapacity(.{ .number_string = &number });
    var object: std.json.ObjectMap = .empty;
    defer object.deinit(gpa);
    try object.put(gpa, &key, .{ .array = items });
    const original: bounded.Json = .{ .object = object };
    var ordinary = try bounded.admit(gpa, original, .{ .max_depth = 2, .max_members = 2, .max_nodes = 4 }, .{});
    defer ordinary.deinit();
    var strict = try bounded.admitStrict(gpa, original, limits, .{});
    defer strict.deinit();
    try std.testing.expect(ordinary == .ok);
    try std.testing.expect(strict == .ok);

    @memset(&key, 'x');
    @memset(&value, 'x');
    @memset(&number, 'x');
    @memset(items.items, .null);
    object.values()[0] = .null;
    for ([_]bounded.Json{ ordinary.ok.value, strict.ok.value }) |copy| {
        var writer: std.Io.Writer.Allocating = .init(gpa);
        defer writer.deinit();
        try bounded.writeAdmitted(&writer.writer, copy);
        try std.testing.expectEqualStrings("{\"name\":[\"owned\",1.25]}", writer.written());
    }
}

test "strict member accounting is cumulative and counts empty containers toward node depth" {
    const gpa = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(bounded.Json, gpa, "{\"left\":[1,2],\"right\":{\"a\":1}}", .{});
    defer parsed.deinit();
    var narrow = limits;
    narrow.max_members = 4;
    var strict = try bounded.admitStrict(gpa, parsed.value, narrow, .{});
    defer strict.deinit();
    try std.testing.expectEqual(bounded.IssueCode.members, strict.refused.code);
    try std.testing.expectEqualStrings("$.right", strict.refused.path);
    var ordinary = try bounded.admit(gpa, parsed.value, .{ .max_depth = 2, .max_members = 2, .max_nodes = 6 }, .{});
    defer ordinary.deinit();
    try std.testing.expectEqual(@as(usize, 30), ordinary.ok.bytes);

    narrow.max_depth = 0;
    const empty: bounded.Json = .{ .object = .{} };
    var rejected = try bounded.admitStrict(gpa, empty, narrow, .{});
    defer rejected.deinit();
    try std.testing.expectEqual(bounded.IssueCode.depth, rejected.refused.code);
    var plain = try bounded.admit(gpa, empty, .{ .max_depth = 0, .max_members = 0, .max_nodes = 1 }, .{});
    defer plain.deinit();
    try std.testing.expectEqual(@as(usize, 2), plain.ok.bytes);
}

test "ordinary object preflight controls diagnostic order without relaxing limits" {
    const gpa = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(bounded.Json, gpa, "{\"a\":0,\"b\":0,\"c\":0}", .{});
    defer parsed.deinit();
    const ordinary_limits: bounded.Limits = .{ .max_depth = 2, .max_members = 2, .max_nodes = 2 };
    var preflight = try bounded.admit(gpa, parsed.value, ordinary_limits, .{});
    defer preflight.deinit();
    try std.testing.expectEqual(bounded.IssueCode.nodes, preflight.refused.code);
    try std.testing.expectEqualStrings("$", preflight.refused.path);
    var refusal = try bounded.admit(gpa, parsed.value, ordinary_limits, .{ .preflight_objects = false });
    defer refusal.deinit();
    try std.testing.expectEqual(bounded.IssueCode.members, refusal.refused.code);
    try std.testing.expectEqualStrings("$", refusal.refused.path);
}

test "malformed text and non-finite numbers have located refusals" {
    const gpa = std.testing.allocator;
    var root: std.json.ObjectMap = .{};
    defer root.deinit(gpa);
    try root.put(gpa, "\xed\xa0\x80", .{ .float = std.math.inf(f64) });
    var key_refusal = try bounded.admitStrict(gpa, .{ .object = root }, limits, .{ .bounded_text = true });
    defer key_refusal.deinit();
    try std.testing.expectEqualStrings("$[key:0]", key_refusal.refused.path);
    try std.testing.expectEqualStrings("has an ill-formed property name", key_refusal.refused.complaint);
    root.clearRetainingCapacity();
    try root.put(gpa, "a", .{ .number_string = "01" });
    var number_refusal = try bounded.admitStrict(gpa, .{ .object = root }, limits, .{});
    defer number_refusal.deinit();
    try std.testing.expectEqualStrings("$.a", number_refusal.refused.path);
    try std.testing.expectEqual(bounded.IssueCode.number, number_refusal.refused.code);
}

test "postorder observation sees detached containers and locates failure" {
    const Observer = struct {
        seen: usize = 0,

        fn observe(context: ?*anyopaque, value: bounded.Json) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            const types = [_]std.meta.Tag(bounded.Json){ .object, .array, .object };
            try std.testing.expectEqual(types[self.seen], std.meta.activeTag(value));
            self.seen += 1;
            if (value == .array) return error.ObservationFailed;
        }
    };
    const gpa = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(bounded.Json, gpa, "{\"left\":[{\"value\":1}]}", .{});
    defer parsed.deinit();
    var observer: Observer = .{};
    var result = try bounded.admitStrict(gpa, parsed.value, limits, .{
        .on_container = .{ .context = &observer, .on_container = Observer.observe },
    });
    defer result.deinit();
    try std.testing.expectEqual(@as(usize, 2), observer.seen);
    try std.testing.expectEqualStrings("$.left", result.refused.path);
    try std.testing.expectEqual(bounded.IssueCode.inspection, result.refused.code);
}

test "deep native JSON admission is iterative and preserves managed allocator ownership" {
    const gpa = std.testing.allocator;
    const depth = 2000;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var input: bounded.Json = .null;
    for (0..depth) |_| {
        var array = try std.json.Array.initCapacity(arena.allocator(), 1);
        array.appendAssumeCapacity(input);
        input = .{ .array = array };
    }
    var deep = limits;
    deep.max_depth = depth;
    deep.max_members = depth;
    deep.max_nodes = depth + 1;
    deep.max_bytes = 2 * depth + 4;
    var result = try bounded.admitStrict(gpa, input, deep, .{});
    defer result.deinit();
    try std.testing.expectEqual(deep.max_bytes, result.ok.bytes);
    try std.testing.expectEqual(@intFromPtr(result.ok.arena), @intFromPtr(result.ok.value.array.allocator.ptr));
    deep.max_depth -= 1;
    var refused = try bounded.admitStrict(gpa, input, deep, .{});
    defer refused.deinit();
    try std.testing.expectEqual(bounded.IssueCode.depth, refused.refused.code);
    try std.testing.expectEqual(@as(usize, 1 + 3 * (depth - 1)), refused.refused.path.len);
}
