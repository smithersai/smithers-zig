const std = @import("std");
const capability = @import("../capability.zig");
const permission = capability.permission;
const testing = std.testing;

const required_wire = "{\"_tag\":\"@smthrs/capability/PermissionRequired\",\"code\":\"permission_required\",\"requestId\":\"r1\"," ++
    "\"runId\":\"run1\",\"capability\":{\"action\":\"fs:read\",\"resource\":\"/a\"},\"tier\":\"sealed\",\"meta\":{}}";
const denied_wire = "{\"_tag\":\"@smthrs/capability/PermissionDenied\",\"code\":\"permission_denied\"," ++
    "\"capability\":{\"action\":\"fs:read\",\"resource\":\"/a\"},\"reason\":\"configured policy\"}";
const store_wire = "{\"_tag\":\"@smthrs/capability/GrantStoreError\",\"code\":\"journal_failed\"}";

test "capability class wire schemas round trip pinned exact, pattern and rule data" {
    const allocator = testing.allocator;
    const exact = try std.json.parseFromSlice(std.json.Value, allocator, "{\"action\":\"fs:read\",\"resource\":\"/a\",\"hint\":42}", .{});
    defer exact.deinit();
    const actual = try capability.Capability.decode(exact.value);
    try testing.expectEqual(.@"fs:read", actual.action);
    try testing.expectEqualStrings("/a", actual.resource);
    try testing.expectEqualStrings("@smthrs/capability/Capability", capability.Capability.schema_id);
    const exact_bytes = try std.json.Stringify.valueAlloc(allocator, actual, .{});
    defer allocator.free(exact_bytes);
    try testing.expectEqualStrings("{\"action\":\"fs:read\",\"resource\":\"/a\"}", exact_bytes);

    const decoded = try std.json.parseFromSlice(std.json.Value, allocator,
        \\{"effect":"allow","pattern":{"action":"fs:*","resource":"/workspace/**","other":true},"label":"unused"}
    , .{});
    defer decoded.deinit();
    const rule = try permission.Rule.decode(decoded.value);
    try testing.expectEqual(.allow, rule.effect);
    try testing.expectEqual(.@"fs:*", rule.pattern.action);
    try testing.expectEqualStrings("@smthrs/capability/Rule", permission.Rule.schema_id);
    try testing.expectEqualStrings("@smthrs/capability/CapabilityPattern", capability.CapabilityPattern.schema_id);
    const rule_bytes = try std.json.Stringify.valueAlloc(allocator, rule, .{});
    defer allocator.free(rule_bytes);
    try testing.expectEqualStrings("{\"effect\":\"allow\",\"pattern\":{\"action\":\"fs:*\",\"resource\":\"/workspace/**\"}}", rule_bytes);
    try testing.expectError(error.InvalidCapabilityAction, capability.Capability.decode(decoded.value.object.get("pattern").?));
}

test "capability schemas reject incorrect field kinds and preserve the existing UTF-16 length error" {
    const allocator = testing.allocator;
    for ([_][]const u8{ "[]", "{\"action\":0,\"resource\":\"/a\"}", "{\"action\":\"fs:read\",\"resource\":[]}", "{\"action\":\"fs:read\"}" }) |text| {
        const data = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer data.deinit();
        try testing.expectError(error.InvalidCapabilityPayload, capability.Capability.decode(data.value));
    }
    var data = try std.json.parseFromSlice(std.json.Value, allocator, "{\"action\":\"fs:read\",\"resource\":\"\"}", .{});
    defer data.deinit();
    try testing.expectEqualStrings("", (try capability.Capability.decode(data.value)).resource);
    var bytes: [capability.max_resource_length * 2 + 1]u8 = undefined;
    const boundary = bytes[0 .. bytes.len - 1];
    for (0..boundary.len / 4) |i| @memcpy(boundary[4 * i ..][0..4], "🚀");
    data.value.object.getPtr("resource").?.* = .{ .string = boundary };
    try testing.expectEqualStrings(boundary, (try capability.Capability.decode(data.value)).resource);
    bytes[bytes.len - 1] = 'x';
    data.value.object.getPtr("resource").?.* = .{ .string = &bytes };
    try testing.expectError(error.ResourceTooLong, capability.Capability.decode(data.value));
    try testing.expectError(error.ResourceTooLong, capability.CapabilityPattern.decode(data.value));
    const bad_effect = try std.json.parseFromSlice(std.json.Value, allocator, "{\"effect\":\"maybe\",\"pattern\":{\"action\":\"fs:*\",\"resource\":\"**\"}}", .{});
    defer bad_effect.deinit();
    try testing.expectError(error.InvalidCapabilityPayload, permission.Rule.decode(bad_effect.value));
}

test "permission wire refinement checks each variant and preserves exact payload constraints" {
    const allocator = testing.allocator;
    for ([_][]const u8{ required_wire, denied_wire, store_wire }) |text| {
        const data = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer data.deinit();
        try testing.expect(try permission.isPermissionError(allocator, data.value));
        var owned = try permission.decodePermissionError(allocator, data.value);
        defer owned.deinit();
        const encoded = try std.json.Stringify.valueAlloc(allocator, owned.value, .{});
        defer allocator.free(encoded);
        try testing.expectEqualStrings(text, encoded);
    }
    for ([_][]const u8{
        "null",
        "{\"_tag\":\"@smthrs/capability/GrantStoreError\",\"code\":\"store_closed\",\"message\":null}",
        "{\"_tag\":\"@smthrs/capability/GrantStoreError\",\"code\":\"store_closed\",\"extra\":true}",
        "{\"_tag\":\"@smthrs/capability/PermissionDenied\",\"code\":\"permission_denied\",\"capability\":{\"action\":\"fs:*\",\"resource\":\"/a\"},\"reason\":\"no\"}",
        "{\"_tag\":\"@smthrs/capability/PermissionDenied\",\"code\":\"permission_denied\",\"capability\":{\"action\":\"fs:read\",\"resource\":\"/a\",\"extra\":1},\"reason\":\"no\"}",
    }) |text| {
        const invalid = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer invalid.deinit();
        try testing.expect(!try permission.isPermissionError(allocator, invalid.value));
        try testing.expectError(error.InvalidPermissionError, permission.decodePermissionError(allocator, invalid.value));
    }
}

test "permission metadata distinguishes readable JSON shape from owned constructor budgets" {
    const allocator = testing.allocator;
    var data = try std.json.parseFromSlice(std.json.Value, allocator, required_wire, .{});
    defer data.deinit();
    const context = data.value.object.getPtr("meta").?;
    const over_limit = try data.arena.allocator().alloc(u8, 65_536);
    @memset(over_limit, 'x');
    try context.object.put(data.arena.allocator(), "value", .{ .string = over_limit });
    try testing.expect(try permission.isPermissionError(allocator, data.value));
    try testing.expectError(error.MetadataTooLarge, permission.decodePermissionError(allocator, data.value));
    var foreign = try std.json.parseFromSlice(std.json.Value, allocator, "{\"_tag\":\"PlatformError\",\"reason\":{\"_tag\":\"PermissionDenied\",\"module\":\"fixture\",\"method\":\"read\",\"cause\":null}}", .{});
    defer foreign.deinit();
    const cause = foreign.value.object.getPtr("reason").?.object.getPtr("cause").?;
    cause.* = data.value;
    const borrowed = (try permission.fromPlatformErrorRecord(allocator, foreign.value)).?;
    try testing.expectEqual(data.value.object.keys().ptr, borrowed.object.keys().ptr);
    // Metadata is checked before later fields by the owned decoder.
    data.value.object.getPtr("requestId").?.* = .{ .integer = 7 };
    try testing.expectError(error.MetadataTooLarge, permission.decodePermissionError(allocator, data.value));
    try testing.expect(!try permission.isPermissionError(allocator, data.value));
}

test "permission metadata distinguishes repeated data and cycles without allocating a detached payload" {
    const allocator = testing.allocator;
    var input = try std.json.parseFromSlice(std.json.Value, allocator, required_wire, .{});
    defer input.deinit();
    var child = try std.json.Array.initCapacity(allocator, 2);
    defer child.deinit();
    child.appendAssumeCapacity(.{ .integer = 1 });
    child.appendAssumeCapacity(.{ .integer = 2 });
    var prefix = child;
    prefix.items = child.items[0..1];
    const context = input.value.object.getPtr("meta").?;
    try context.object.put(input.arena.allocator(), "first", .{ .array = child });
    try context.object.put(input.arena.allocator(), "second", .{ .array = prefix });
    try context.object.put(input.arena.allocator(), "third", .{ .array = child });
    try testing.expect(try permission.isPermissionError(allocator, input.value));
    var copied = try permission.decodePermissionError(allocator, input.value);
    defer copied.deinit();
    const meta = copied.value.permission_required.meta;
    try testing.expectEqual(@as(usize, 2), meta.get("first").?.array.items.len);
    try testing.expectEqual(@as(usize, 1), meta.get("second").?.array.items.len);
    try testing.expectEqual(meta.get("first").?.array.items.ptr, meta.get("third").?.array.items.ptr);
    child.items[1] = context.*;
    try testing.expect(!try permission.isPermissionError(allocator, input.value));
    try testing.expectError(error.MetadataCycle, permission.decodePermissionError(allocator, input.value));
    child.items[1] = .{ .float = std.math.inf(f64) };
    try testing.expect(!try permission.isPermissionError(allocator, input.value));
    try testing.expectError(error.InvalidMetadata, permission.decodePermissionError(allocator, input.value));
}

test "permission foreign platform recovery selects reason and returns its original valid cause" {
    const allocator = testing.allocator;
    var outer = try std.json.parseFromSlice(std.json.Value, allocator, "{\"_tag\":\"PlatformError\",\"cause\":false,\"reason\":{\"_tag\":\"PermissionDenied\",\"module\":\"foreign\",\"method\":\"read\",\"cause\":" ++ store_wire ++ "}}", .{});
    defer outer.deinit();
    const reason = outer.value.object.getPtr("reason").?;
    const original = reason.object.get("cause").?;
    const recovered = (try permission.fromPlatformErrorRecord(allocator, outer.value)).?;
    try testing.expectEqual(original.object.keys().ptr, recovered.object.keys().ptr);
    reason.object.getPtr("_tag").?.* = .{ .string = "Unknown" };
    try testing.expect(try permission.fromPlatformErrorRecord(allocator, outer.value) == null);
    reason.object.getPtr("_tag").?.* = .{ .string = "PermissionDenied" };
    reason.object.getPtr("cause").?.* = .{ .string = "refused" };
    try testing.expect(try permission.fromPlatformErrorRecord(allocator, outer.value) == null);
}
