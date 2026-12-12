//! Versioned inert evaluation data. Reference cells retain graph identity.
const std = @import("std");
const canonical = @import("../canonical.zig");
const unicode = @import("../canonical/unicode.zig");
const object_order = @import("../bounded_json/object_order.zig");
const common = @import("common.zig");

const Allocator = common.Allocator;
const Json = common.Json;
const Writer = std.Io.Writer;
const Error = Allocator.Error || error{InvalidData};

pub const version = "devalue-5.9.2:";
pub const limits = struct {
    pub const bytes = 8 * 1024 * 1024;
    pub const nodes = 250_000;
    pub const edges = 500_000;
    pub const depth = 128;
};

/// Text uses UTF-8 with isolated UTF-16 code units represented as WTF-8.
/// BigInt stores a canonical signed decimal integer of arbitrary precision.
pub const Value = union(enum) {
    undefined_value,
    null,
    boolean: bool,
    number: f64,
    string: []const u8,
    bigint: []const u8,
    array: *const Array,
    object: *const Object,
};

/// Entries are in strictly ascending index order. An absent position is a hole.
pub const Array = struct {
    len: u32,
    entries: []const Entry,
    pub const Entry = struct { index: u32, value: Value };
};

/// Named members are distinct and use JavaScript property enumeration order
/// when encoded. Empty containers can still carry distinct reference identities.
pub const Object = struct {
    null_prototype: bool = false,
    members: []const Member,
    pub const Member = struct { key: []const u8, value: Value };
};

const absent: i64 = -1;
const hole: i64 = -2;
const nan: i64 = -3;
const pos_inf: i64 = -4;
const neg_inf: i64 = -5;
const neg_zero: i64 = -6;
const sparse: i64 = -7;
const forbidden_key = "__proto__";

pub fn decode(allocator: Allocator, input: []const u8) Allocator.Error!common.Owned(Value) {
    var owned = try common.Owned(Value).init(allocator);
    errdefer owned.deinit();
    owned.result = .{ .ok = decodeValue(allocator, owned.arena.allocator(), input) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidData => {
            owned.result = .{ .refused = common.errorAt(.invalid_suite, "Evaluation data encoding is unknown or corrupt", null) };
            return owned;
        },
    } };
    return owned;
}

pub fn encode(allocator: Allocator, input: Value) Allocator.Error!common.Owned([]const u8) {
    var owned = try common.Owned([]const u8).init(allocator);
    errdefer owned.deinit();
    owned.result = .{ .ok = encodeValue(allocator, owned.arena.allocator(), input) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidData => {
            owned.result = .{ .refused = common.errorAt(.invalid_suite, "Evaluation data cannot be encoded for durability", null) };
            return owned;
        },
    } };
    return owned;
}

fn decodeValue(allocator: Allocator, arena: Allocator, input: []const u8) Error!Value {
    if (input.len > limits.bytes or !std.mem.startsWith(u8, input, version)) return error.InvalidData;
    const parsed = canonical.parseLegacyDocument(allocator, input[version.len..], .{
        .max_bytes = limits.bytes - version.len,
        .max_depth = 3,
        .max_tokens = 2 * limits.edges + 3 * limits.nodes,
        .preserve_number_lexemes = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidData,
    };
    defer parsed.deinit();
    if (parsed.value != .array) {
        const number = try indexNumber(parsed.value);
        return specialValue(number) orelse error.InvalidData;
    }
    const rows = parsed.value.array.items;
    if (rows.len == 0 or rows.len > limits.nodes) return error.InvalidData;
    const resolved = try allocator.alloc(?Value, rows.len);
    defer allocator.free(resolved);
    @memset(resolved, null);
    var decoder: Decoder = .{ .arena = arena, .wire = rows, .resolved = resolved };
    return decoder.follow(0, 0);
}

const Decoder = struct {
    arena: Allocator,
    wire: []const Json,
    resolved: []?Value,
    edges: usize = 0,

    fn follow(decoder: *Decoder, ref: i64, depth: usize) Error!Value {
        if (specialValue(ref)) |value| return value;
        const index = std.math.cast(usize, ref) orelse return error.InvalidData;
        if (index >= decoder.wire.len) return error.InvalidData;
        if (decoder.resolved[index]) |value| return value;
        if (depth >= limits.depth) return error.InvalidData;
        const item = decoder.wire[index];
        const result: Value = switch (item) {
            .null => .null,
            .bool => |value| .{ .boolean = value },
            .string => |value| .{ .string = try decoder.arena.dupe(u8, value) },
            .number_string => |value| .{ .number = std.fmt.parseFloat(f64, value) catch return error.InvalidData },
            .object => |object| try decoder.record(index, object.keys(), object.values(), depth),
            .array => |array| try decoder.list(index, array.items, depth),
            else => return error.InvalidData,
        };
        decoder.resolved[index] = result;
        return result;
    }

    fn count(decoder: *Decoder, edges: usize) Error!void {
        if (edges > limits.edges - decoder.edges) return error.InvalidData;
        decoder.edges += edges;
    }

    fn record(decoder: *Decoder, index: usize, keys: []const []const u8, values: []const Json, depth: usize) Error!Value {
        try decoder.count(keys.len);
        const members = try decoder.arena.alloc(Object.Member, keys.len);
        const object = try decoder.arena.create(Object);
        object.* = .{ .members = members };
        const result: Value = .{ .object = object };
        decoder.resolved[index] = result;
        for (keys, values, members) |key, value, *member| {
            if (std.mem.eql(u8, key, forbidden_key)) return error.InvalidData;
            member.* = .{ .key = try decoder.arena.dupe(u8, key), .value = try decoder.follow(try indexNumber(value), depth + 1) };
        }
        return result;
    }

    fn list(decoder: *Decoder, index: usize, items: []const Json, depth: usize) Error!Value {
        if (items.len != 0 and items[0] == .string) {
            const tag = items[0].string;
            if (std.mem.eql(u8, tag, "BigInt")) {
                if (items.len != 2 or items[1] != .string or !validBigInt(items[1].string)) return error.InvalidData;
                return .{ .bigint = try decoder.arena.dupe(u8, items[1].string) };
            }
            if (std.mem.eql(u8, tag, "null")) return decoder.nullRecord(index, items[1..], depth);
            return error.InvalidData;
        }
        const array = try decoder.arena.create(Array);
        const result: Value = .{ .array = array };
        decoder.resolved[index] = result;
        if (items.len != 0 and (try indexNumber(items[0])) == sparse) {
            if (items.len < 2 or items.len % 2 != 0) return error.InvalidData;
            const len = std.math.cast(u32, try indexNumber(items[1])) orelse return error.InvalidData;
            const pair_count = (items.len - 2) / 2;
            try decoder.count(pair_count);
            // The declared logical length never controls allocation.
            var entries: std.array_hash_map.Auto(u32, Value) = .empty;
            defer entries.deinit(decoder.arena);
            try entries.ensureTotalCapacity(decoder.arena, pair_count);
            var i: usize = 2;
            while (i < items.len) : (i += 2) {
                const position = std.math.cast(u32, try indexNumber(items[i])) orelse return error.InvalidData;
                if (position >= len) return error.InvalidData;
                entries.putAssumeCapacity(position, try decoder.follow(try indexNumber(items[i + 1]), depth + 1));
            }
            const values = try decoder.arena.alloc(Array.Entry, entries.count());
            for (entries.keys(), entries.values(), values) |position, value, *entry| entry.* = .{ .index = position, .value = value };
            std.mem.sortUnstable(Array.Entry, values, {}, byIndex);
            array.* = .{ .len = len, .entries = values };
        } else {
            try decoder.count(items.len);
            const values = try decoder.arena.alloc(Array.Entry, items.len);
            var count_entries: usize = 0;
            for (items, 0..) |item, position| {
                const ref = try indexNumber(item);
                if (ref == hole) continue;
                values[count_entries] = .{ .index = @intCast(position), .value = try decoder.follow(ref, depth + 1) };
                count_entries += 1;
            }
            array.* = .{ .len = @intCast(items.len), .entries = values[0..count_entries] };
        }
        return result;
    }

    fn nullRecord(decoder: *Decoder, index: usize, items: []const Json, depth: usize) Error!Value {
        if (items.len % 2 != 0) return error.InvalidData;
        const pairs = items.len / 2;
        try decoder.count(pairs);
        const object = try decoder.arena.create(Object);
        const result: Value = .{ .object = object };
        decoder.resolved[index] = result;
        // Use an ordered string index that keeps the last duplicate member.
        var values: std.array_hash_map.String(Value) = .empty;
        defer values.deinit(decoder.arena);
        try values.ensureTotalCapacity(decoder.arena, pairs);
        var i: usize = 0;
        while (i < items.len) : (i += 2) {
            if (items[i] != .string or std.mem.eql(u8, items[i].string, forbidden_key)) return error.InvalidData;
            values.putAssumeCapacity(items[i].string, try decoder.follow(try indexNumber(items[i + 1]), depth + 1));
        }
        const members = try decoder.arena.alloc(Object.Member, values.count());
        for (values.keys(), values.values(), members) |key, value, *member| {
            member.* = .{ .key = try decoder.arena.dupe(u8, key), .value = value };
        }
        object.* = .{ .null_prototype = true, .members = members };
        return result;
    }
};

fn byIndex(_: void, a: Array.Entry, b: Array.Entry) bool {
    return a.index < b.index;
}

fn indexNumber(value: Json) Error!i64 {
    if (value != .number_string) return error.InvalidData;
    const number = std.fmt.parseFloat(f64, value.number_string) catch return error.InvalidData;
    if (!std.math.isFinite(number) or number < -7 or number > std.math.maxInt(u32) or @trunc(number) != number)
        return error.InvalidData;
    return @intFromFloat(number);
}

fn specialValue(ref: i64) ?Value {
    return switch (ref) {
        absent => .undefined_value,
        nan => .{ .number = std.math.nan(f64) },
        pos_inf => .{ .number = std.math.inf(f64) },
        neg_inf => .{ .number = -std.math.inf(f64) },
        neg_zero => .{ .number = -0.0 },
        else => null,
    };
}

fn specialRef(value: Value) ?i64 {
    if (value == .undefined_value) return absent;
    if (value != .number) return null;
    const number = value.number;
    if (std.math.isNan(number)) return nan;
    if (std.math.isInf(number)) return if (number > 0) pos_inf else neg_inf;
    if (number == 0 and std.math.signbit(number)) return neg_zero;
    return null;
}

fn validBigInt(value: []const u8) bool {
    if (value.len == 0) return false;
    if (std.mem.eql(u8, value, "0")) return true;
    const digits = if (value[0] == '-') value[1..] else value;
    if (digits.len == 0 or digits[0] == '0') return false;
    for (digits) |digit| if (!std.ascii.isDigit(digit)) return false;
    return true;
}

fn encodeValue(allocator: Allocator, arena: Allocator, input: Value) Error![]const u8 {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    var encoder: Encoder = .{ .arena = scratch.allocator() };
    const root = try encoder.flatten(input, 0);
    if (root < 0) return std.fmt.allocPrint(arena, version ++ "{d}", .{root});

    const framing = version.len + 1 + encoder.rows.items.len;
    const bytes = limits.bytes - encoder.remaining;
    if (framing > encoder.remaining) return error.InvalidData;
    const output = try arena.alloc(u8, framing + bytes);
    errdefer arena.free(output);
    var writer: Writer = .fixed(output);
    writer.writeAll(version ++ "[") catch return error.InvalidData;
    for (encoder.rows.items, 0..) |row, index| {
        if (index != 0) writer.writeByte(',') catch return error.InvalidData;
        writer.writeAll(row) catch return error.InvalidData;
    }
    writer.writeByte(']') catch return error.InvalidData;
    return output;
}

const ValueKey = struct {
    pub fn hash(_: ValueKey, value: Value) u64 {
        const tag = @as(u64, @backingInt(value));
        return switch (value) {
            .undefined_value, .null => std.hash.int(tag),
            .boolean => |val| std.hash.int(2 * tag + @as(u64, @intFromBool(val))),
            .number => |val| std.hash.Wyhash.hash(tag, std.mem.asBytes(&val)),
            .string, .bigint => |val| std.hash.Wyhash.hash(tag, val),
            .array => |val| std.hash.int(tag +% @as(u64, @intFromPtr(val))),
            .object => |val| std.hash.int(tag +% @as(u64, @intFromPtr(val))),
        };
    }

    pub fn eql(_: ValueKey, left: Value, right: Value) bool {
        if (std.meta.activeTag(left) != std.meta.activeTag(right)) return false;
        return switch (left) {
            .undefined_value, .null => true,
            .boolean => |value| value == right.boolean,
            .number => |value| value == right.number,
            .string => |value| std.mem.eql(u8, value, right.string),
            .bigint => |value| std.mem.eql(u8, value, right.bigint),
            .array => |value| value == right.array,
            .object => |value| value == right.object,
        };
    }
};

const Encoder = struct {
    arena: Allocator,
    rows: std.ArrayList([]const u8) = .empty,
    known: std.HashMapUnmanaged(Value, usize, ValueKey, 80) = .empty,
    remaining: usize = limits.bytes,
    edges: usize = 0,
    text_bytes: usize = 0,

    fn flatten(encoder: *Encoder, value: Value, depth: usize) Error!i64 {
        if (specialRef(value)) |ref| return ref;
        switch (value) {
            .string, .bigint => |text| try encoder.countText(text),
            else => {},
        }
        if (encoder.known.get(value)) |index| return @intCast(index);
        if (depth >= limits.depth or encoder.rows.items.len == limits.nodes) return error.InvalidData;
        const index = encoder.rows.items.len;
        try encoder.rows.append(encoder.arena, &.{});
        try encoder.known.put(encoder.arena, value, index);
        var fragment: Fragment = .{ .storage = .init(encoder.arena), .remaining = &encoder.remaining };
        defer fragment.storage.deinit();
        const writer = &fragment.writer;
        const completed = switch (value) {
            .undefined_value => error.InvalidData,
            .null => writer.writeAll("null"),
            .boolean => |boolean| writer.writeAll(if (boolean) "true" else "false"),
            .number => |number| canonical.writeNumber(writer, number),
            .string => |string| quote(writer, string),
            .bigint => |bigint| bigintRow(writer, bigint),
            .array => |array| encoder.arrayRow(writer, array, depth + 1),
            .object => |object| encoder.objectRow(writer, object, depth + 1),
        };
        completed catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.WriteFailed => fragment.failure,
            else => error.InvalidData,
        };
        encoder.rows.items[index] = try fragment.storage.toOwnedSlice();
        return @intCast(index);
    }

    fn countText(encoder: *Encoder, value: []const u8) Error!void {
        if (value.len > limits.bytes - encoder.text_bytes) return error.InvalidData;
        encoder.text_bytes += value.len;
    }

    fn count(encoder: *Encoder, edges: usize) Error!void {
        if (edges > limits.edges - encoder.edges) return error.InvalidData;
        encoder.edges += edges;
    }

    fn objectRow(encoder: *Encoder, writer: *Writer, object: *const Object, depth: usize) (Error || Writer.Error)!void {
        const members = object.members;
        try encoder.count(members.len);
        const keys = try encoder.arena.alloc([]const u8, members.len);
        defer encoder.arena.free(keys);
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer seen.deinit(encoder.arena);
        try seen.ensureTotalCapacity(encoder.arena, @intCast(keys.len));
        for (keys, members) |*key, member| {
            try encoder.countText(member.key);
            if (std.mem.eql(u8, member.key, forbidden_key) or seen.getOrPutAssumeCapacity(member.key).found_existing)
                return error.InvalidData;
            key.* = member.key;
        }
        const order = try object_order.indices(encoder.arena, keys);
        defer if (order) |positions| encoder.arena.free(positions);
        try writer.writeAll(if (object.null_prototype) "[\"null\"" else "{");
        for (0..members.len) |index| {
            const member = members[if (order) |positions| positions[index] else index];
            if (object.null_prototype or index != 0) try writer.writeByte(',');
            try quote(writer, member.key);
            try writer.writeByte(if (object.null_prototype) ',' else ':');
            try writer.print("{d}", .{try encoder.flatten(member.value, depth)});
        }
        try writer.writeByte(if (object.null_prototype) ']' else '}');
    }

    fn arrayRow(encoder: *Encoder, writer: *Writer, array: *const Array, depth: usize) (Error || Writer.Error)!void {
        try encoder.count(array.entries.len);
        var next: u64 = 0;
        for (array.entries) |entry| {
            if (entry.index < next or entry.index >= array.len) return error.InvalidData;
            next = @as(u64, entry.index) + 1;
        }
        const len: u64 = array.len;
        const population: u64 = array.entries.len;
        const digits = std.fmt.count("{d}", .{len});
        const holes_cost = (len - population) * 3;
        const sparse_cost = 4 + digits + population * (digits + 1);
        if (holes_cost > sparse_cost) {
            try writer.print("[{d},{d}", .{ sparse, len });
            for (array.entries) |entry| {
                try writer.print(",{d},{d}", .{ entry.index, try encoder.flatten(entry.value, depth) });
            }
        } else {
            try writer.writeByte('[');
            var cursor: usize = 0;
            for (0..len) |position| {
                if (position != 0) try writer.writeByte(',');
                const ref = if (cursor < array.entries.len and array.entries[cursor].index == position) select: {
                    defer cursor += 1;
                    break :select try encoder.flatten(array.entries[cursor].value, depth);
                } else hole;
                try writer.print("{d}", .{ref});
            }
        }
        try writer.writeByte(']');
    }
};

const Fragment = struct {
    storage: Writer.Allocating,
    remaining: *usize,
    failure: Error = error.InvalidData,
    writer: Writer = .{ .buffer = &.{}, .vtable = &.{ .drain = drain } },

    fn drain(writer: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const fragment: *Fragment = @alignCast(@fieldParentPtr("writer", writer));
        const size = Writer.countSplat(data, splat);
        if (size > fragment.remaining.*) return error.WriteFailed;
        const written = fragment.storage.writer.writeSplat(data, splat) catch {
            fragment.failure = error.OutOfMemory;
            return error.WriteFailed;
        };
        fragment.remaining.* -= written;
        return written;
    }
};

fn bigintRow(writer: *Writer, value: []const u8) (Error || Writer.Error)!void {
    if (!validBigInt(value)) return error.InvalidData;
    try writer.print("[\"BigInt\",\"{s}\"]", .{value});
}

fn quote(writer: *Writer, text: []const u8) (Error || Writer.Error)!void {
    if (unicode.kind(text) == .invalid) return error.InvalidData;
    try writer.writeByte('"');
    var cursor = std.unicode.Wtf8View.initUnchecked(text).iterator();
    var start: usize = 0;
    while (cursor.nextCodepointSlice()) |part| {
        const point = std.unicode.wtf8Decode(part) catch return error.InvalidData;
        const replacement: ?[]const u8 = switch (point) {
            '"' => "\\\"",
            '\\' => "\\\\",
            '<' => "\\u003C",
            0x08 => "\\b",
            0x0c => "\\f",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            0x2028 => "\\u2028",
            0x2029 => "\\u2029",
            else => null,
        };
        const unicode_escape = point < 0x20 or (point >= 0xd800 and point <= 0xdfff);
        if (replacement == null and !unicode_escape) continue;
        try writer.writeAll(text[start .. cursor.i - part.len]);
        if (replacement) |encoded| try writer.writeAll(encoded) else try writer.print("\\u{x:0>4}", .{point});
        start = cursor.i;
    }
    try writer.writeAll(text[start..]);
    try writer.writeByte('"');
}

test "eval durable data preserves pooled identities cycles and the pinned bytes" {
    const allocator = std.testing.allocator;
    const source = version ++
        "[{\"values\":1,\"self\":0},[2,2,-1,4,5,6,7,-3,-4,-5,-6],[\"null\",\"value\",3],\"shared\",null,true,\"x\",[\"BigInt\",\"1\"]]";
    var decoded = try decode(allocator, source);
    defer decoded.deinit();
    const root = decoded.result.ok.object;
    try std.testing.expectEqual(root, root.members[1].value.object);
    const values = root.members[0].value.array.entries;
    try std.testing.expectEqual(@as(usize, 11), values.len);
    try std.testing.expectEqual(values[0].value.object, values[1].value.object);
    try std.testing.expect(values[0].value.object.null_prototype);
    try std.testing.expectEqualStrings("shared", values[0].value.object.members[0].value.string);
    try std.testing.expectEqual(.undefined_value, std.meta.activeTag(values[2].value));
    try std.testing.expectEqual(.null, std.meta.activeTag(values[3].value));
    try std.testing.expect(values[4].value.boolean);
    try std.testing.expectEqualStrings("1", values[6].value.bigint);
    try std.testing.expect(std.math.isNan(values[7].value.number));
    try std.testing.expectEqual(std.math.inf(f64), values[8].value.number);
    try std.testing.expectEqual(-std.math.inf(f64), values[9].value.number);
    try std.testing.expect(std.math.signbit(values[10].value.number));
    var encoded = try encode(allocator, decoded.result.ok);
    defer encoded.deinit();
    try std.testing.expectEqualStrings(source, encoded.result.ok);

    const recorded = version ++ "[{\"self\":0,\"shared\":1,\"again\":1,\"big\":2},{\"x\":3},[\"BigInt\",\"1\"],\"value\"]";
    var legacy = try decode(allocator, recorded);
    defer legacy.deinit();
    const legacy_root = legacy.result.ok.object;
    try std.testing.expectEqual(legacy_root, legacy_root.members[0].value.object);
    try std.testing.expectEqual(legacy_root.members[1].value.object, legacy_root.members[2].value.object);
    try std.testing.expectEqualStrings("1", legacy_root.members[3].value.bigint);
}

test "eval durable data keeps sparse lengths bounded by retained entries" {
    const allocator = std.testing.allocator;
    const sources = [_][]const u8{
        version ++ "[[-2,-2,1],\"last\"]",
        version ++ "[[-7,4294967295,4294967294,1],\"last\"]",
    };
    const lengths = [_]u32{ 3, 4294967295 };
    for (sources, lengths) |source, size| {
        var value = try decode(allocator, source);
        defer value.deinit();
        const array = value.result.ok.array;
        try std.testing.expectEqual(size, array.len);
        try std.testing.expectEqual(@as(usize, 1), array.entries.len);
        try std.testing.expectEqual(size - 1, array.entries[0].index);
        try std.testing.expectEqualStrings("last", array.entries[0].value.string);
        var rendered = try encode(allocator, value.result.ok);
        defer rendered.deinit();
        try std.testing.expectEqualStrings(source, rendered.result.ok);
    }
    const authored: Value = .{ .object = &.{ .members = &.{
        .{ .key = "z", .value = .{ .string = "<\u{2028}\u{2029}" } },
        .{ .key = "9", .value = .{ .number = 0.001 } },
        .{ .key = "1", .value = .{ .number = 0.001 } },
    } } };
    var encoded = try encode(allocator, authored);
    defer encoded.deinit();
    try std.testing.expectEqualStrings(version ++ "[{\"1\":1,\"9\":1,\"z\":2},0.001,\"\\u003C\\u2028\\u2029\"]", encoded.result.ok);

    var legacy = try decode(allocator, version ++ "[\"\\ud800\"]");
    defer legacy.deinit();
    try std.testing.expectEqualStrings("\xed\xa0\x80", legacy.result.ok.string);
    var legacy_encoded = try encode(allocator, legacy.result.ok);
    defer legacy_encoded.deinit();
    try std.testing.expectEqualStrings(version ++ "[\"\\ud800\"]", legacy_encoded.result.ok);
}

test "eval durable data refuses corrupt envelopes and keys with the source error code" {
    const allocator = std.testing.allocator;
    for ([_][]const u8{
        "unrecognized:[]",
        version ++ "invalid",
        version ++ "-2",
        version ++ "[[1]]",
        version ++ "[[-7,1,1,-1]]",
        version ++ "[[\"Date\",\"2026-01-01T00:00:00.000Z\"]]",
        version ++ "[{\"__proto__\":0}]",
        version ++ "[[\"null\",\"__proto__\",0]]",
    }) |input| {
        var failure = try decode(allocator, input);
        defer failure.deinit();
        try std.testing.expectEqual(.invalid_suite, failure.result.refused.code);
        try std.testing.expectEqualStrings("Evaluation data encoding is unknown or corrupt", failure.result.refused.message);
    }
    var rejected = try encode(allocator, .{ .object = &.{ .members = &.{.{ .key = "__proto__", .value = .null }} } });
    defer rejected.deinit();
    try std.testing.expectEqual(.invalid_suite, rejected.result.refused.code);
    try std.testing.expectEqualStrings("Evaluation data cannot be encoded for durability", rejected.result.refused.message);

    for ([_]i64{ absent, nan, pos_inf, neg_inf, neg_zero }) |ref| {
        var buffer: [32]u8 = undefined;
        const source = try std.fmt.bufPrint(&buffer, version ++ "{d}", .{ref});
        var decoded = try decode(allocator, source);
        defer decoded.deinit();
        var encoded = try encode(allocator, decoded.result.ok);
        defer encoded.deinit();
        try std.testing.expectEqualStrings(source, encoded.result.ok);
    }
}
