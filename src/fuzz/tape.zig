//! Smithers' seeded xoshiro coordinator and immutable random-word tapes.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || error{ InvalidText, InvalidTape, WordLimit };
pub const max_safe_integer = 9_007_199_254_740_991;
const base64 = std.base64.url_safe_no_pad;

pub fn mix32(value: u32) u32 {
    var hash = value;
    hash ^= hash >> 16;
    hash *%= 0x85ebca6b;
    hash ^= hash >> 13;
    hash *%= 0xc2b2ae35;
    return hash ^ (hash >> 16);
}

fn absorb(hash: u32, unit: u16) u32 {
    return (hash ^ unit) *% 0x01000193;
}

fn hashParts(prefix: []const u8, input: []const u8, salt: u32) error{InvalidText}!u32 {
    var hash: u32 = 0x811c9dc5 ^ salt;
    var count: u32 = @intCast(prefix.len);
    for (prefix) |byte| hash = absorb(hash, byte);
    const view = std.unicode.Utf8View.init(input) catch return error.InvalidText;
    var units = view.iterator();
    while (units.nextCodepoint()) |point| {
        if (point <= 0xffff) {
            hash = absorb(hash, @intCast(point));
        } else {
            const pair = point - 0x10000;
            hash = absorb(hash, 0xd800 + @as(u16, @intCast(pair >> 10)));
            hash = absorb(hash, 0xdc00 + @as(u16, @truncate(pair & 0x3ff)));
            count +%= 1;
        }
        count +%= 1;
    }
    return mix32(hash ^ count);
}

pub fn hashString(input: []const u8, salt: u32) error{InvalidText}!u32 {
    return hashParts("", input, salt);
}

pub fn hashHex(input: []const u8) error{InvalidText}![16]u8 {
    const high = try hashString(input, 1);
    const low = try hashString(input, 2);
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u32, bytes[0..4], high, .big);
    std.mem.writeInt(u32, bytes[4..8], low, .big);
    return std.fmt.bytesToHex(bytes, .lower);
}

pub const Seed = union(enum) { number: i64, string: []const u8 };

pub const Rng = struct {
    state: [4]u32,

    pub fn init(seed: Seed) error{ InvalidSeed, InvalidText }!Rng {
        var buffer: [24]u8 = undefined;
        const prefix, const input = switch (seed) {
            .number => |value| blk: {
                if (@abs(value) > max_safe_integer) return error.InvalidSeed;
                break :blk .{ "number:", std.fmt.bufPrint(&buffer, "{d}", .{value}) catch return error.InvalidSeed };
            },
            .string => |value| .{ "string:", value },
        };
        return .{ .state = .{
            (try hashParts(prefix, input, 3)) | 1,
            try hashParts(prefix, input, 4),
            try hashParts(prefix, input, 5),
            try hashParts(prefix, input, 6),
        } };
    }

    pub fn next(rng: *Rng) u32 {
        const state = &rng.state;
        const result = std.math.rotl(u32, state[1] *% 5, 7) *% 9;
        const temporary = state[1] << 9;
        state[2] ^= state[0];
        state[3] ^= state[1];
        state[1] ^= state[2];
        state[0] ^= state[3];
        state[2] ^= temporary;
        state[3] = std.math.rotl(u32, state[3], 11);
        return result;
    }

    pub fn below(rng: *Rng, bound: u64) u64 {
        const word: f64 = @floatFromInt(rng.next());
        const maximum: f64 = @floatFromInt(bound);
        return @intFromFloat(word / 0x100000000 * maximum);
    }
};

pub const Tape = struct {
    words: []const u32 = &.{},
    key: u64 = 0,

    pub fn at(tape: Tape, position: usize) u32 {
        if (position < tape.words.len) return tape.words[position];
        const index: u32 = @truncate(position);
        const key: u32 = @truncate(tape.key);
        return mix32(key ^ ((index +% 1) *% 0x9e3779b9));
    }

    pub fn materialize(tape: Tape, allocator: Allocator, len: usize) Allocator.Error![]u32 {
        const words = try allocator.alloc(u32, len);
        for (words, 0..) |*word, index| word.* = tape.at(index);
        return words;
    }
};

pub const Used = struct { max: usize = 0 };

/// Copies of a cursor share the immutable tape and the greatest position read.
pub const Cursor = struct {
    tape: Tape,
    used: *Used,
    limit: usize,
    position: usize = 0,

    pub fn next(cursor: *Cursor) error{WordLimit}!u32 {
        if (cursor.position >= cursor.limit) return error.WordLimit;
        const word = cursor.tape.at(cursor.position);
        cursor.position += 1;
        cursor.used.max = @max(cursor.used.max, cursor.position);
        return word;
    }

    pub fn nextDouble(cursor: *Cursor) error{WordLimit}!f64 {
        const high: u53 = (try cursor.next()) >> 5;
        const low: u53 = (try cursor.next()) >> 6;
        return @as(f64, @floatFromInt((high << 26) + low)) / 0x20000000000000;
    }

    pub fn copyFrom(cursor: *Cursor, source: Cursor) void {
        cursor.position = source.position;
    }

    pub fn snapshot(cursor: Cursor) [4]usize {
        return .{ cursor.position, 0, 0, 0 };
    }
};

pub fn encodeWords(allocator: Allocator, words: []const u32) Error![]u8 {
    const size = std.math.mul(usize, words.len, 4) catch return error.WordLimit;
    // The unpadded encoder needs at most two bytes per input byte.
    if (size > std.math.maxInt(usize) / 2) return error.WordLimit;
    const bytes = try allocator.alloc(u8, size);
    defer allocator.free(bytes);
    for (words, 0..) |word, index| std.mem.writeInt(u32, bytes[index * 4 ..][0..4], word, .little);
    const encoded = try allocator.alloc(u8, base64.Encoder.calcSize(bytes.len));
    _ = base64.Encoder.encode(encoded, bytes);
    return encoded;
}

/// Base64url text as the pinned codec reads it: padding is optional, line
/// breaks are skipped, and trailing bits that complete no byte are ignored.
/// A token copied from a wrapped log therefore still replays.
pub const Encoded = struct {
    text: []const u8,
    /// Number of bytes that decode writes.
    len: usize,

    pub fn init(text: []const u8) error{InvalidTape}!Encoded {
        var symbols: usize = 0;
        var padding: usize = 0;
        for (text) |byte| switch (byte) {
            '\r', '\n' => {},
            '=' => padding += 1,
            else => {
                if (padding != 0 or !isSymbol(byte)) return error.InvalidTape;
                symbols += 1;
            },
        };
        if (symbols % 4 == 1 or padding > 2 or (padding != 0 and (symbols + padding) % 4 != 0)) return error.InvalidTape;
        return .{ .text = text, .len = symbols / 4 * 3 + symbols % 4 * 3 / 4 };
    }

    pub fn decode(encoded: Encoded, bytes: []u8) void {
        var pending: u12 = 0;
        var bits: u4 = 0;
        var written: usize = 0;
        for (encoded.text) |byte| {
            if (!isSymbol(byte)) continue;
            pending = pending << 6 | base64.Decoder.char_to_index[byte];
            bits += 6;
            if (bits < 8) continue;
            bits -= 8;
            bytes[written] = @truncate(pending >> bits);
            written += 1;
        }
    }

    fn isSymbol(byte: u8) bool {
        return base64.Decoder.char_to_index[byte] < 64;
    }
};

pub fn decodeWords(allocator: Allocator, str: []const u8, max_words: usize) Error![]u32 {
    const encoded: Encoded = try .init(str);
    if (encoded.len % 4 != 0) return error.InvalidTape;
    if (encoded.len / 4 > max_words) return error.WordLimit;
    const bytes = try allocator.alloc(u8, encoded.len);
    defer allocator.free(bytes);
    encoded.decode(bytes);
    const words = try allocator.alloc(u32, bytes.len / 4);
    for (words, 0..) |*word, index| word.* = std.mem.readInt(u32, bytes[index * 4 ..][0..4], .little);
    return words;
}

test "tapes checkpoint independent cursors and encode upstream little-endian words" {
    const allocator = std.testing.allocator;
    const tape: Tape = .{ .words = &.{ 7, 8 }, .key = 99 };
    var used: Used = .{};
    var left: Cursor = .{ .tape = tape, .used = &used, .limit = 5 };
    var right = left;
    try std.testing.expectEqual(@as(u32, 7), try left.next());
    try std.testing.expectEqual(@as(u32, 8), try left.next());
    try std.testing.expectEqual(tape.at(2), try left.next());
    try std.testing.expectEqual(@as(u32, 7), try right.next());
    right.copyFrom(left);
    try std.testing.expectEqual([4]usize{ 3, 0, 0, 0 }, right.snapshot());
    try std.testing.expectEqual(@as(usize, 3), used.max);
    const fraction = try left.nextDouble();
    try std.testing.expect(fraction >= 0 and fraction < 1);
    try std.testing.expectError(error.WordLimit, left.next());
    try std.testing.expectEqual(@as(usize, 5), used.max);
    const words = [_]u32{ 0, 1, 0xffffffff, 0x80000000, 12345 };
    const encoded = try encodeWords(allocator, &words);
    defer allocator.free(encoded);
    const decoded = try decodeWords(allocator, encoded, words.len);
    defer allocator.free(decoded);
    try std.testing.expectEqualSlices(u32, &words, decoded);
    try std.testing.expectError(error.WordLimit, decodeWords(allocator, encoded, words.len - 1));
    try std.testing.expectError(error.InvalidTape, decodeWords(allocator, "AAA", 1));
    try std.testing.expectError(error.InvalidTape, decodeWords(allocator, "******", 1));
}

test "the public upstream failure hash remains stable" {
    try std.testing.expectEqualStrings("5221cfd5c623c984", &(try hashHex("failure\x00Died:RangeError")));
}
