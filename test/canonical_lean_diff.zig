//! Compare the native serializer and JSON admission with the pinned Lean model.
const std = @import("std");
const smithers = @import("smithers");
const canonical = smithers.canonical;
const bounded = smithers.bounded_json;
const testing = std.testing;

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Kind = enum { canonical, bounded, strict, string_bytes };
const Vector = struct {
    kind: Kind,
    expected: Json,
    flag: bool = false,
    limits: ?Json = null,
    value: Json = .null,
    text: ?[]const u16 = null,
    maximum: ?usize = null,
};

fn readText(arena: Allocator, input: Json) ![]u8 {
    const codes = try std.json.parseFromValueLeaky([]u16, arena, input, .{});
    return std.unicode.wtf16LeToWtf8Alloc(arena, codes);
}

fn readValue(arena: Allocator, input: Json) !Json {
    return switch (input) {
        .null, .bool => input,
        .array => |array| blk: {
            var items = try std.json.Array.initCapacity(arena, array.items.len);
            for (array.items) |value| items.appendAssumeCapacity(try readValue(arena, value));
            break :blk .{ .array = items };
        },
        .object => |object| blk: {
            if (object.get("n")) |number| {
                const text = number.string;
                const special = std.StaticStringMap(f64).initComptime(.{
                    .{ "-0", -0.0 },
                    .{ "nan", std.math.nan(f64) },
                    .{ "inf", std.math.inf(f64) },
                    .{ "-inf", -std.math.inf(f64) },
                });
                if (special.get(text)) |value| break :blk .{ .float = value };
                break :blk .{ .integer = try std.fmt.parseInt(i64, text, 10) };
            }
            if (object.get("s")) |text| break :blk .{ .string = try readText(arena, text) };
            const entries = object.get("o") orelse return error.InvalidLeanVector;
            var fields: std.json.ObjectMap = .empty;
            for (entries.array.items) |entry| {
                const items = entry.array.items;
                if (items.len != 2) return error.InvalidLeanVector;
                const name = try readText(arena, items[0]);
                if (fields.contains(name)) return error.InvalidLeanVector;
                try fields.put(arena, name, try readValue(arena, items[1]));
            }
            break :blk .{ .object = fields };
        },
        else => error.InvalidLeanVector,
    };
}

fn verifyVector(owner: Allocator, temporary: Allocator, vector: Vector) !void {
    if (vector.kind == .string_bytes) {
        const text = try std.unicode.wtf16LeToWtf8Alloc(temporary, vector.text orelse return error.InvalidLeanVector);
        const expected = try std.json.parseFromValueLeaky(?usize, temporary, vector.expected, .{});
        try testing.expectEqual(expected, bounded.encodedStringBytes(text, vector.maximum orelse std.math.maxInt(usize)));
        return;
    }
    const value = try readValue(temporary, vector.value);
    const expected = vector.expected.object;
    if (vector.kind == .canonical) {
        const options: canonical.Options = .{ .lone_surrogates = if (vector.flag) .escape else .reject };
        const result = try canonical.serializeWith(owner, value, options);
        defer result.deinit(owner);
        if (expected.get("text")) |text| {
            try testing.expect(result == .ok);
            try testing.expectEqualStrings(try readText(temporary, text), result.ok);
            const decoded = try canonical.parseDocumentWith(owner, result.ok, options);
            defer decoded.deinit();
            const again = try canonical.serializeWith(owner, decoded.value, options);
            defer again.deinit(owner);
            try testing.expect(again == .ok);
            try testing.expectEqualStrings(result.ok, again.ok);
        } else {
            try testing.expect(result == .refused);
            try testing.expectEqualStrings(expected.get("code").?.string, @tagName(result.refused.code));
            try testing.expectEqualStrings(try readText(temporary, expected.get("path").?), result.refused.path);
        }
        return;
    }
    const limits = vector.limits orelse return error.InvalidLeanVector;
    var result = if (vector.kind == .bounded)
        try bounded.admit(owner, value, try std.json.parseFromValueLeaky(bounded.Limits, temporary, limits, .{}), .{ .preflight_objects = vector.flag })
    else
        try bounded.admitStrict(owner, value, try std.json.parseFromValueLeaky(bounded.StrictLimits, temporary, limits, .{}), .{ .bounded_text = vector.flag });
    defer result.deinit();
    if (expected.get("code")) |code| {
        try testing.expect(result == .refused);
        try testing.expectEqualStrings(code.string, @tagName(result.refused.code));
        try testing.expectEqualStrings(expected.get("complaint").?.string, result.refused.complaint);
        try testing.expectEqualStrings(try readText(temporary, expected.get("path").?), result.refused.path);
    } else {
        try testing.expect(result == .ok);
        if (expected.get("bytes")) |bytes| try testing.expectEqual(@as(usize, @intCast(bytes.integer)), result.ok.bytes);
    }
}

test "Zig canonical JSON and both bounded walkers conform to the audited Lean model" {
    var rows = std.mem.tokenizeScalar(u8, @embedFile("lean_canonical"), '\n');
    var count: [4]usize = @splat(0);
    var line: usize = 0;
    while (rows.next()) |row| {
        line += 1;
        var temporary: std.heap.ArenaAllocator = .init(testing.allocator);
        defer temporary.deinit();
        const arena = temporary.allocator();
        const vector = try std.json.parseFromSliceLeaky(Vector, arena, row, .{});
        verifyVector(testing.allocator, arena, vector) catch |err| {
            std.log.err("canonical Lean vector {d} ({t}) disagreed: {s}", .{ line, vector.kind, row });
            return err;
        };
        count[@backingInt(vector.kind)] += 1;
    }
    const trees = 418;
    try testing.expectEqual([4]usize{ trees * 2, trees * 12, trees * 12, 14 * 7 }, count);
}
