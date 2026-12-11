//! Local SQLite persistence wire conventions from TanStack DB 0.4.11.
const std = @import("std");
const canonical = @import("../canonical.zig");
const json = @import("../rpc/json.zig");
const Key = @import("schema.zig").Key;
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || error{ InvalidCollection, InvalidKey, InvalidStoredRow, CollectionLimit };
pub const max_id_bytes = 4096;
const type_key = "__tanstack_db_persisted_type__";

pub fn tableName(allocator: Allocator, id: []const u8, tombstone: bool) Error![]const u8 {
    if (id.len == 0 or id.len > max_id_bytes or !std.unicode.utf8ValidateSlice(id))
        return error.InvalidCollection;
    if (std.mem.startsWith(u8, id, "tanstack-db-cache:") or
        std.mem.startsWith(u8, id, "\x00tanstack-db-cache:")) return error.InvalidCollection;
    var hash: u32 = 0x811c9dc5;
    var len: usize = 0;
    var it = (std.unicode.Utf8View.initUnchecked(id)).iterator();
    while (it.nextCodepoint()) |point| {
        if (point <= 0xffff) {
            hash = (hash ^ point) *% 0x01000193;
            len += 1;
        } else {
            const adjusted = point - 0x10000;
            hash = (hash ^ (0xd800 + (adjusted >> 10))) *% 0x01000193;
            hash = (hash ^ (0xdc00 + (adjusted & 0x3ff))) *% 0x01000193;
            len += 2;
        }
    }
    var hash_buf: [7]u8 = undefined;
    var len_buf: [8]u8 = undefined;
    return std.fmt.allocPrint(allocator, "{c}_{s}_{s}", .{
        @as(u8, if (tombstone) 't' else 'c'),
        radix(hash, "abcdefghijklmnopqrstuvwxyz234567", &hash_buf),
        radix(@intCast(len), "0123456789abcdefghijklmnopqrstuvwxyz", &len_buf),
    });
}

fn radix(value: u32, alphabet: []const u8, buf: []u8) []const u8 {
    var current = value;
    var end = buf.len;
    while (true) {
        end -= 1;
        buf[end] = alphabet[current % alphabet.len];
        current = @intCast(current / alphabet.len);
        if (current == 0) return buf[end..];
    }
}

pub fn encodeKey(allocator: Allocator, key: Key, limit: usize) Error![]const u8 {
    if (!key.valid()) return error.InvalidKey;
    switch (key) {
        .string => |value| {
            if (value.len > limit -| 2 or limit < 2) return error.CollectionLimit;
            return std.fmt.allocPrint(allocator, "s:{s}", .{value});
        },
        .number => |number| {
            var buf: [66]u8 = undefined;
            var output: std.Io.Writer = .fixed(&buf);
            output.writeAll("n:") catch return error.InvalidKey;
            if (number == 0 and std.math.signbit(number)) {
                output.writeAll("-0") catch return error.InvalidKey;
            } else {
                canonical.writeNumber(&output, number) catch return error.InvalidKey;
            }
            const encoded = output.buffered();
            if (encoded.len > limit) return error.CollectionLimit;
            return allocator.dupe(u8, encoded);
        },
    }
}

pub fn validateKey(allocator: Allocator, encoded: []const u8) Error!void {
    if (std.mem.startsWith(u8, encoded, "s:")) {
        if (!std.unicode.utf8ValidateSlice(encoded[2..])) return error.InvalidKey;
        return;
    }
    if (!std.mem.startsWith(u8, encoded, "n:")) return error.InvalidKey;
    const value = std.fmt.parseFloat(f64, encoded[2..]) catch return error.InvalidKey;
    const canonical_key = try encodeKey(allocator, .{ .number = value }, 66);
    defer allocator.free(canonical_key);
    if (!std.mem.eql(u8, encoded, canonical_key)) return error.InvalidKey;
}

/// The caller's row codec represents JSON, including the reserved field name.
/// TanStack's tagged extended JS values that have no JSON equivalent are refused.
pub fn translate(allocator: Allocator, text: []const u8, limit: usize, direction: enum { encode, decode }) Error![]const u8 {
    if (text.len > limit) return error.CollectionLimit;
    var doc = json.parse(allocator, text, .{ .max_frame = limit }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidStoredRow,
    };
    defer doc.deinit();
    var value = doc.value;
    const changed = switch (direction) {
        .encode => try encode(doc.arena.allocator(), &value),
        .decode => try decode(&value),
    };
    if (!changed) return allocator.dupe(u8, text);
    const translated = try std.json.Stringify.valueAlloc(allocator, value, .{});
    if (translated.len <= limit) return translated;
    allocator.free(translated);
    return error.CollectionLimit;
}

fn encode(allocator: Allocator, value: *std.json.Value) Error!bool {
    var changed = false;
    switch (value.*) {
        .array => |array| for (array.items) |*item| {
            changed = (try encode(allocator, item)) or changed;
        },
        .object => |*object| for (object.keys(), object.values()) |key, *item| {
            if (std.mem.eql(u8, key, type_key) and item.* == .string) {
                var tagged: std.json.ObjectMap = .{};
                try tagged.put(allocator, type_key, .{ .string = "string" });
                try tagged.put(allocator, "value", item.*);
                item.* = .{ .object = tagged };
                changed = true;
                continue;
            }
            changed = (try encode(allocator, item)) or changed;
        },
        else => {},
    }
    return changed;
}

fn decode(value: *std.json.Value) Error!bool {
    var changed = false;
    switch (value.*) {
        .array => |array| for (array.items) |*item| {
            changed = (try decode(item)) or changed;
        },
        .object => |*object| {
            if (object.get(type_key)) |tag| {
                if (object.get("value")) |item| {
                    if (tag == .string and item == .string) {
                        if (!std.mem.eql(u8, tag.string, "string")) return error.InvalidStoredRow;
                        value.* = item;
                        return true;
                    }
                }
            }
            for (object.values()) |*item| changed = (try decode(item)) or changed;
        },
        else => {},
    }
    return changed;
}

test "TanStack DB 0.4.11 table and scalar key wire uses UTF-16 FNV and JS number formatting" {
    const allocator = std.testing.allocator;
    for ([_]struct { id: []const u8, name: []const u8 }{
        .{ .id = "notes", .name = "c_cbycxwk_5" },
        .{ .id = "unicode-😀", .name = "c_dbj4gg2_a" },
        .{ .id = "a\x00b", .name = "c_iphk6s_3" },
    }) |fixture| {
        const name = try tableName(allocator, fixture.id, false);
        defer allocator.free(name);
        try std.testing.expectEqualStrings(fixture.name, name);
    }
    for ([_]struct { key: Key, encoded: []const u8 }{
        .{ .key = .{ .number = -0.0 }, .encoded = "n:-0" },
        .{ .key = .{ .number = 0 }, .encoded = "n:0" },
        .{ .key = .{ .number = 1e-7 }, .encoded = "n:1e-7" },
        .{ .key = .{ .number = 1e-6 }, .encoded = "n:0.000001" },
        .{ .key = .{ .number = 1e21 }, .encoded = "n:1e+21" },
        .{ .key = .{ .number = 1000000000000000100.0 }, .encoded = "n:1000000000000000100" },
        .{ .key = .{ .number = 5e-324 }, .encoded = "n:5e-324" },
        .{ .key = .{ .string = "n:01" }, .encoded = "s:n:01" },
    }) |fixture| {
        const encoded = try encodeKey(allocator, fixture.key, 1024);
        defer allocator.free(encoded);
        try std.testing.expectEqualStrings(fixture.encoded, encoded);
        try validateKey(allocator, encoded);
    }
    try std.testing.expectError(error.InvalidKey, validateKey(allocator, "n:1e21"));
    try std.testing.expectError(error.InvalidCollection, tableName(allocator, "tanstack-db-cache:owned", false));
}

test "SQLite JSON wire escapes a row-owned tag key and preserves unrecognized data by refusal" {
    const allocator = std.testing.allocator;
    const plain = "{\"id\":\"a\",\"items\":[{\"" ++ type_key ++ "\":\"date\",\"value\":\"row text\"}]}";
    const persisted = "{\"id\":\"a\",\"items\":[{\"" ++ type_key ++ "\":{\"" ++ type_key ++ "\":\"string\",\"value\":\"date\"},\"value\":\"row text\"}]}";
    const encoded = try translate(allocator, plain, 1024, .encode);
    defer allocator.free(encoded);
    try std.testing.expectEqualStrings(persisted, encoded);
    const decoded = try translate(allocator, encoded, 1024, .decode);
    defer allocator.free(decoded);
    try std.testing.expectEqualStrings(plain, decoded);
    try std.testing.expectError(error.InvalidStoredRow, translate(allocator, "{\"" ++ type_key ++ "\":\"date\",\"value\":\"2025-01-01T00:00:00.000Z\"}", 1024, .decode));
}
