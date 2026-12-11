//! Replaces supported echoes in text and streams before they reach a guest.
const std = @import("std");
const binding = @import("binding.zig");
const match = @import("echo_match.zig");
const encodings = @import("forms.zig");

pub const Target = struct { value: binding.Redacted, replacement: []const u8 };
pub const Forms = encodings.Forms;
pub const forms = encodings.Forms.init;

const Pattern = struct {
    kind: match.Kind,
    bytes: []const u8,
    maximum: usize,
    replacement: []const u8,
};

pub const Scrubber = struct {
    allocator: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    values: []Forms,
    buckets: [256][]const Pattern,
    maximum: usize,

    pub fn init(allocator: std.mem.Allocator, targets: []const Target) !Scrubber {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        const values = try allocator.alloc(Forms, targets.len);
        errdefer allocator.free(values);
        var count: usize = 0;
        errdefer for (values[0..count]) |*value| value.deinit();
        var patterns: std.ArrayList(Pattern) = .empty;
        for (targets, values) |target, *value| {
            value.* = try Forms.init(allocator, target.value.reveal());
            count += 1;
            if (value.count == 0) continue;
            const replacement = try scratch.dupe(u8, target.replacement);
            for (value.slice()) |literal| {
                try patterns.append(scratch, .{
                    .kind = .literal,
                    .bytes = literal,
                    .maximum = literal.len,
                    .replacement = replacement,
                });
            }
            const raw = value.slice()[0];
            const percent_max = std.math.mul(usize, raw.len, 3) catch return error.OutOfMemory;
            const json_max = std.math.mul(usize, utf16Length(raw), 6) catch return error.OutOfMemory;
            for ([_]match.Kind{ .percent, .json }, [_]usize{ percent_max, json_max }) |kind, max| {
                try patterns.append(scratch, .{
                    .kind = kind,
                    .bytes = raw,
                    .maximum = max,
                    .replacement = replacement,
                });
            }
        }
        // Stable ties keep the first supplied target when two echoes consume
        // the same bytes. Longest actual match still wins during scanning.
        std.mem.sort(Pattern, patterns.items, {}, longerFirst);
        const buckets = try buildBuckets(scratch, patterns.items);
        return .{
            .allocator = allocator,
            .arena = arena,
            .values = values,
            .buckets = buckets,
            .maximum = if (patterns.items.len == 0) 0 else patterns.items[0].maximum,
        };
    }

    pub fn deinit(scrubber: *Scrubber) void {
        for (scrubber.values) |*value| value.deinit();
        scrubber.allocator.free(scrubber.values);
        scrubber.arena.deinit();
        scrubber.* = undefined;
    }

    pub fn active(scrubber: *const Scrubber) bool {
        return scrubber.maximum != 0;
    }

    /// The caller owns the returned scrubbed bytes.
    pub fn text(scrubber: *const Scrubber, allocator: std.mem.Allocator, input: []const u8) ![]u8 {
        var out: std.Io.Writer.Allocating = .init(allocator);
        defer out.deinit();
        _ = scrubber.scan(&out.writer, input, true) catch return error.OutOfMemory;
        return out.toOwnedSlice();
    }

    pub fn write(scrubber: *const Scrubber, writer: *std.Io.Writer, input: []const u8) std.Io.Writer.Error!void {
        _ = try scrubber.scan(writer, input, true);
    }

    fn scan(
        scrubber: *const Scrubber,
        writer: *std.Io.Writer,
        input: []const u8,
        final: bool,
    ) std.Io.Writer.Error!usize {
        if (!scrubber.active()) {
            try writer.writeAll(input);
            return input.len;
        }
        var start: usize = 0;
        var at: usize = 0;
        while (at < input.len) {
            var length: usize = 0;
            var replacement: []const u8 = "";
            var partial = false;
            for (scrubber.buckets[input[at]]) |pattern| {
                switch (match.matches(pattern.kind, input[at..], pattern.bytes)) {
                    .none => {},
                    .partial => partial = true,
                    .whole => |consumed| if (consumed > length) {
                        length = consumed;
                        replacement = pattern.replacement;
                    },
                }
            }
            if (partial and !final) break;
            if (length == 0) {
                at += 1;
                continue;
            }
            try writer.writeAll(input[start..at]);
            try writer.writeAll(replacement);
            at += length;
            start = at;
        }
        try writer.writeAll(input[start..at]);
        return at;
    }
};

fn utf16Length(text: []const u8) usize {
    var points = (std.unicode.Utf8View.initUnchecked(text)).iterator();
    var units: usize = 0;
    while (points.nextCodepoint()) |point| units += if (point > 0xffff) @as(usize, 2) else 1;
    return units;
}

fn longerFirst(_: void, a: Pattern, b: Pattern) bool {
    return a.maximum > b.maximum;
}

fn buildBuckets(allocator: std.mem.Allocator, patterns: []const Pattern) ![256][]const Pattern {
    var result: [256][]const Pattern = undefined;
    for (&result, 0..) |*bucket, i| {
        const byte: u8 = @intCast(i);
        var count: usize = 0;
        for (patterns) |pattern| if (match.firstByte(pattern.kind, pattern.bytes, byte)) {
            count += 1;
        };
        const selected = try allocator.alloc(Pattern, count);
        var at: usize = 0;
        for (patterns) |pattern| if (match.firstByte(pattern.kind, pattern.bytes, byte)) {
            selected[at] = pattern;
            at += 1;
        };
        bucket.* = selected;
    }
    return result;
}

pub const Stream = struct {
    allocator: std.mem.Allocator,
    scrubber: *const Scrubber,
    held: []u8,
    length: usize = 0,

    pub fn init(allocator: std.mem.Allocator, scrubber: *const Scrubber) !Stream {
        return .{
            .allocator = allocator,
            .scrubber = scrubber,
            .held = try allocator.alloc(u8, scrubber.maximum),
        };
    }

    pub fn deinit(stream: *Stream) void {
        std.crypto.secureZero(u8, stream.held);
        stream.allocator.free(stream.held);
        stream.* = undefined;
    }

    /// Writes all bytes except an unresolved suffix, which is retained until
    /// the next call. A writer failure ends consumption of this stream.
    pub fn push(stream: *Stream, writer: *std.Io.Writer, bytes: []const u8) !void {
        if (stream.length == 0) return stream.flushChunk(writer, bytes);
        const size = std.math.add(usize, stream.length, bytes.len) catch return error.OutOfMemory;
        const joined = try stream.allocator.alloc(u8, size);
        defer {
            std.crypto.secureZero(u8, joined);
            stream.allocator.free(joined);
        }
        @memcpy(joined[0..stream.length], stream.held[0..stream.length]);
        @memcpy(joined[stream.length..], bytes);
        return stream.flushChunk(writer, joined);
    }

    fn flushChunk(stream: *Stream, writer: *std.Io.Writer, bytes: []const u8) std.Io.Writer.Error!void {
        const consumed = try stream.scrubber.scan(writer, bytes, false);
        const suffix = bytes[consumed..];
        @memcpy(stream.held[0..suffix.len], suffix);
        if (stream.length > suffix.len) std.crypto.secureZero(u8, stream.held[suffix.len..stream.length]);
        stream.length = suffix.len;
    }

    pub fn finish(stream: *Stream, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        _ = try stream.scrubber.scan(writer, stream.held[0..stream.length], true);
        std.crypto.secureZero(u8, stream.held[0..stream.length]);
        stream.length = 0;
    }
};

test "mixed percent, mixed JSON and aligned base64 echoes are scrubbed across every split" {
    const allocator = std.testing.allocator;
    const value = "fixture/ α😀";
    var scrubber = try Scrubber.init(allocator, &.{.{ .value = .init(value), .replacement = "<redacted>" }});
    defer scrubber.deinit();
    const prefix = "user:" ++ value;
    const encoder = std.base64.standard.Encoder;
    var base: [encoder.calcSize(prefix.len)]u8 = undefined;
    const encoded = encoder.encode(&base, prefix);
    const echoes = [_][]const u8{ value, "fixture/%20%ce%B1%F0%9f%98%80", "fixture\\/ α\\uD83d\\udE00", encoded };
    for (echoes) |echo| for (0..echo.len + 1) |i| {
        var output: std.Io.Writer.Allocating = .init(allocator);
        defer output.deinit();
        var stream = try Stream.init(allocator, &scrubber);
        defer stream.deinit();
        try stream.push(&output.writer, echo[0..i]);
        try stream.push(&output.writer, echo[i..]);
        try stream.finish(&output.writer);
        try std.testing.expect(std.mem.indexOf(u8, output.written(), "<redacted>") != null);
        try std.testing.expect(std.mem.indexOf(u8, output.written(), echo) == null);
    };
}

test "stream with a partial longer echo waits before replacing the shorter one" {
    const allocator = std.testing.allocator;
    var scrubber = try Scrubber.init(allocator, &.{
        .{ .value = .init("abcdefgh"), .replacement = "<short>" },
        .{ .value = .init("abcdefghijkl"), .replacement = "<long>" },
    });
    defer scrubber.deinit();
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    var stream = try Stream.init(allocator, &scrubber);
    defer stream.deinit();
    try stream.push(&out.writer, "xabcdefgh");
    try std.testing.expectEqualStrings("x", out.written());
    try stream.push(&out.writer, "ijklx");
    try stream.finish(&out.writer);
    try std.testing.expectEqualStrings("x<long>x", out.written());
}

test {
    _ = encodings;
}
