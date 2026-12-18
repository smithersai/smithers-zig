//! Compare the native serializer and JSON admission with the pinned Lean model.
const std = @import("std");
const smithers = @import("smithers");
const canonical = smithers.canonical;
const bounded = smithers.bounded_json;
const testing = std.testing;

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Kind = enum { canonical, canonical_nested, bounded, strict, string_bytes };
const Vector = struct {
    kind: Kind,
    expected: Json,
    flag: bool = false,
    limits: ?Json = null,
    value: Json = .null,
    text: ?[]const u16 = null,
    maximum: ?usize = null,
    depth: ?usize = null,
};

fn readText(arena: Allocator, input: Json) ![]u8 {
    const codes = try std.json.parseFromValueLeaky([]u16, arena, input, .{});
    return std.unicode.wtf16LeToWtf8Alloc(arena, codes);
}

const Order = enum { insertion, enumeration };

fn readValue(arena: Allocator, input: Json, order: Order) !Json {
    return switch (input) {
        .null, .bool => input,
        .array => |array| blk: {
            var items = try std.json.Array.initCapacity(arena, array.items.len);
            for (array.items) |value| items.appendAssumeCapacity(try readValue(arena, value, order));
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
                const integer = std.fmt.parseInt(i64, text, 10) catch |err| switch (err) {
                    error.Overflow => break :blk .{ .float = try std.fmt.parseFloat(f64, text) },
                    else => |cause| return cause,
                };
                break :blk .{ .integer = integer };
            }
            if (object.get("s")) |text| break :blk .{ .string = try readText(arena, text) };
            const entries = object.get("o") orelse return error.InvalidLeanVector;
            var fields: std.json.ObjectMap = .empty;
            const members = entries.array.items;
            const keys = try arena.alloc([]const u8, members.len);
            var indices: usize = 0;
            for (members, keys) |entry, *key| {
                const items = entry.array.items;
                if (items.len != 2) return error.InvalidLeanVector;
                key.* = try readText(arena, items[0]);
                if (isIndex(key.*)) indices += 1;
            }
            // Lean receives JS own-key order. Insert numeric keys after the
            // other names and in reverse order to exercise Zig's reordering.
            for (0..members.len) |offset| {
                const position = if (order == .enumeration) offset else if (offset < members.len - indices)
                    offset + indices
                else
                    members.len - 1 - offset;
                const name = keys[position];
                if (fields.contains(name)) return error.InvalidLeanVector;
                try fields.put(arena, name, try readValue(arena, members[position].array.items[1], order));
            }
            break :blk .{ .object = fields };
        },
        else => error.InvalidLeanVector,
    };
}

fn isIndex(key: []const u8) bool {
    if (key.len == 0 or key.len > 10 or (key.len > 1 and key[0] == '0')) return false;
    for (key) |byte| if (!std.ascii.isDigit(byte)) return false;
    const number = std.fmt.parseUnsigned(u32, key, 10) catch return false;
    return number != std.math.maxInt(u32);
}

fn expectCopy(allocator: Allocator, expected: Json, actual: Json, bytes: usize) !void {
    var left: std.Io.Writer.Allocating = .init(allocator);
    defer left.deinit();
    var right: std.Io.Writer.Allocating = .init(allocator);
    defer right.deinit();
    try bounded.writeAdmitted(&left.writer, expected);
    try bounded.writeAdmitted(&right.writer, actual);
    try testing.expectEqual(bytes, right.written().len);
    try testing.expectEqualStrings(left.written(), right.written());
}

fn verifyCanonical(owner: Allocator, temporary: Allocator, value: Json, vector: Vector) !void {
    const expected = vector.expected.object;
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
}

fn verifyVector(owner: Allocator, temporary: Allocator, vector: Vector) !void {
    if (vector.kind == .string_bytes) {
        const text = try std.unicode.wtf16LeToWtf8Alloc(temporary, vector.text orelse return error.InvalidLeanVector);
        const expected = try std.json.parseFromValueLeaky(?usize, temporary, vector.expected, .{});
        try testing.expectEqual(expected, bounded.encodedStringBytes(text, vector.maximum orelse std.math.maxInt(usize)));
        return;
    }
    if (vector.kind == .canonical_nested) {
        var value: Json = .null;
        for (0..(vector.depth orelse return error.InvalidLeanVector)) |_| {
            var items = try std.json.Array.initCapacity(temporary, 1);
            items.appendAssumeCapacity(value);
            value = .{ .array = items };
        }
        return verifyCanonical(owner, temporary, value, vector);
    }
    const value = try readValue(temporary, vector.value, .insertion);
    if (vector.kind == .canonical) return verifyCanonical(owner, temporary, value, vector);
    const expected = vector.expected.object;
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
        const bytes = expected.get("bytes") orelse return error.InvalidLeanVector;
        try testing.expectEqual(@as(usize, @intCast(bytes.integer)), result.ok.bytes);
        const original = try readValue(temporary, vector.value, .enumeration);
        try expectCopy(temporary, original, result.ok.value, result.ok.bytes);
    }
}

test "Zig canonical JSON and both bounded walkers conform to the audited Lean model" {
    var rows = std.mem.tokenizeScalar(u8, @embedFile("lean_canonical"), '\n');
    var count: [5]usize = @splat(0);
    var line: usize = 0;
    while (rows.next()) |row| {
        line += 1;
        var temporary: std.heap.ArenaAllocator = .init(testing.allocator);
        defer temporary.deinit();
        const arena = temporary.allocator();
        const vector = try std.json.parseFromSliceLeaky(Vector, arena, row, .{});
        verifyVector(testing.allocator, arena, vector) catch |err| {
            std.log.err("canonical Lean vector {d} ({t}) disagreed: {s}", .{ line, vector.kind, row[0..@min(row.len, 512)] });
            return err;
        };
        count[@backingInt(vector.kind)] += 1;
    }
    const trees = 500;
    try testing.expectEqual([5]usize{ trees * 2, 6, trees * 18, trees * 12, 15 * 7 }, count);
}
