//! Package-owned streaming SHA-256 and last-call text-prefix reuse.
//! Ported from flows/crypto Sha256.ts and internal/sha256.ts.
const std = @import("std");

const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const max_input_bytes = std.math.maxInt(u64) / 8;

pub const State = struct {
    hash: Sha256 = .init(.{}),
    bytes: u64 = 0,

    pub fn update(state: *State, bytes: []const u8) error{InvalidInput}!void {
        if (state.bytes > max_input_bytes or bytes.len > max_input_bytes - state.bytes)
            return error.InvalidInput;
        state.hash.update(bytes);
        state.bytes += @intCast(bytes.len);
    }

    /// Finalize a copy, leaving the original prefix open for updates.
    pub fn finish(state: State) [64]u8 {
        var hash = state.hash;
        return std.fmt.bytesToHex(hash.finalResult(), .lower);
    }
};

pub const StreamError = std.Io.Reader.ShortError || error{InvalidInput};

/// Consume one byte stream through EOF without buffering its full contents.
pub fn digestStream(reader: *std.Io.Reader) StreamError![64]u8 {
    var state: State = .{};
    var buffer: [8192]u8 = undefined;
    while (true) {
        const count = try reader.readSliceShort(&buffer);
        try state.update(buffer[0..count]);
        if (count < buffer.len) return state.finish();
    }
}

pub const DigestParts = struct {
    allocator: Allocator,
    entries: []Entry = &.{},

    const Entry = struct {
        text: []const u8,
        state: State,
    };

    pub const Error = Allocator.Error || error{ InvalidInput, InvalidText };

    pub fn init(allocator: Allocator) DigestParts {
        return .{ .allocator = allocator };
    }

    pub fn deinit(cache: *DigestParts) void {
        cache.freeTail(0);
        cache.* = undefined;
    }

    /// Hash the concatenated UTF-8 parts. Failed calls preserve the prior state.
    pub fn digest(cache: *DigestParts, parts: []const []const u8) Error![64]u8 {
        if (parts.len > std.math.maxInt(u32)) return error.InvalidInput;
        const previous = cache.entries;
        var same: usize = 0;
        while (same < parts.len and same < previous.len and std.mem.eql(u8, parts[same], previous[same].text)) : (same += 1) {}
        var state: State = if (same == 0) .{} else previous[same - 1].state;
        if (same == parts.len and same == previous.len) return state.finish();

        const next = try cache.allocator.alloc(Entry, parts.len);
        errdefer cache.allocator.free(next);
        @memcpy(next[0..same], previous[0..same]);
        var initialized = same;
        errdefer for (next[same..initialized]) |entry| cache.allocator.free(entry.text);
        for (parts[same..], next[same..]) |part, *entry| {
            if (!std.unicode.utf8ValidateSlice(part)) return error.InvalidText;
            const copy = try cache.allocator.dupe(u8, part);
            errdefer cache.allocator.free(copy);
            try state.update(copy);
            entry.* = .{ .text = copy, .state = state };
            initialized += 1;
        }
        cache.freeTail(same);
        cache.entries = next;
        return state.finish();
    }

    fn freeTail(cache: *DigestParts, keep: usize) void {
        for (cache.entries[keep..]) |entry| cache.allocator.free(entry.text);
        cache.allocator.free(cache.entries);
    }
};

test "pinned fragment edits and truncation preserve SHA-256 across padding boundaries" {
    var cache = DigestParts.init(std.testing.allocator);
    defer cache.deinit();
    var text: [140 + "🙂changed".len]u8 = @splat('a');
    for (0..140) |length| {
        const prefix = text[0..length];
        for ([_][]const u8{ "tail", "changed", "" }) |suffix| {
            @memcpy(text[length..][0.."🙂".len], "🙂");
            @memcpy(text[length + "🙂".len ..][0..suffix.len], suffix);
            const expected = try @import("../crypto.zig").Digest.standard.digest(text[0 .. length + "🙂".len + suffix.len]);
            try std.testing.expectEqual(expected, try cache.digest(&.{ prefix, "🙂", suffix }));
        }
        const expected = try @import("../crypto.zig").Digest.standard.digest(prefix);
        try std.testing.expectEqual(expected, try cache.digest(&.{prefix}));
        @memset(&text, 'a');
    }
    try std.testing.expectEqualStrings("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", &(try cache.digest(&.{})));
}

test "prefix reuses owned text and rejects malformed or split UTF-8 without changing it" {
    var cache = DigestParts.init(std.testing.allocator);
    defer cache.deinit();
    var text = "prefix".*;
    const known = try cache.digest(&.{ &text, "tail" });
    const owned = cache.entries[0].text.ptr;
    text[0] = 'P';
    try std.testing.expectError(error.InvalidText, cache.digest(&.{ "prefix", "\xf0\x9f", "\x99\x82" }));
    try std.testing.expectEqual(known, try cache.digest(&.{ "prefix", "tail" }));
    try std.testing.expect(cache.entries[0].text.ptr == owned);
    const changed = try cache.digest(&.{ "prefix", "changed" });
    try std.testing.expect(cache.entries[0].text.ptr == owned);
    try std.testing.expectEqual(try @import("../crypto.zig").Digest.standard.digest("prefixchanged"), changed);
}

test "prefix allocation failures preserve prior digest and ownership" {
    var failed: std.testing.FailingAllocator = .init(std.testing.allocator, .{});
    var cache = DigestParts.init(failed.allocator());
    defer cache.deinit();
    const known = try cache.digest(&.{ "prefix", "tail" });
    const owned = cache.entries[0].text.ptr;
    failed.fail_index = failed.alloc_index + 2;
    try std.testing.expectError(error.OutOfMemory, cache.digest(&.{ "prefix", "changed", "extension" }));
    try std.testing.expectEqual(known, try cache.digest(&.{ "prefix", "tail" }));
    try std.testing.expect(cache.entries[0].text.ptr == owned);
}

test "pinned stream bytes ignore chunk boundaries and preserve read errors" {
    const Stream = struct {
        remaining: []const u8,
        chunk: usize,
        reader: std.Io.Reader = .{ .vtable = &.{ .stream = read }, .buffer = &.{}, .seek = 0, .end = 0 },

        fn read(reader: *std.Io.Reader, output: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const stream: *@This() = @fieldParentPtr("reader", reader);
            if (stream.remaining.len == 0) return error.EndOfStream;
            const len = limit.minInt(@min(stream.remaining.len, stream.chunk));
            try output.writeAll(stream.remaining[0..len]);
            stream.remaining = stream.remaining[len..];
            return len;
        }
    };
    var bytes: [2 * 8192 + 1]u8 = undefined;
    for (&bytes, 0..) |*byte, index| byte.* = @truncate(index * 31);
    for ([_]usize{ 1, 13, 64, 65, 300 }) |size| {
        var length: usize = 0;
        while (length <= 300) : (length += 7) {
            var stream: Stream = .{ .remaining = bytes[0..length], .chunk = size };
            const expected = try @import("../crypto.zig").Digest.standard.digest(bytes[0..length]);
            try std.testing.expectEqual(expected, try digestStream(&stream.reader));
        }
    }
    for ([_]usize{ 8192, 2 * 8192, bytes.len }) |length| {
        var reader: std.Io.Reader = .fixed(bytes[0..length]);
        const expected = try @import("../crypto.zig").Digest.standard.digest(bytes[0..length]);
        try std.testing.expectEqual(expected, try digestStream(&reader));
    }
    var bad: std.Io.Reader = .failing;
    try std.testing.expectError(error.ReadFailed, digestStream(&bad));
}
