//! Provider response framing with independent pending record and wire byte limits.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const default_max_record_bytes = 4 * 1024 * 1024;
pub const default_max_response_bytes = 64 * 1024 * 1024;

pub const FrameError = Allocator.Error || error{ InvalidRequest, InvalidProviderOutput, ResponseTooLarge, RecordTooLarge };
pub const Format = enum { sse, ndjson };
pub const Limits = struct {
    max_record_bytes: usize = default_max_record_bytes,
    max_response_bytes: usize = default_max_response_bytes,
};

pub const Sink = struct {
    context: ?*anyopaque,
    /// The sink borrows frame bytes until it returns.
    receive: *const fn (?*anyopaque, []const u8) anyerror!void,
};

const Guard = struct {
    total: usize = 0,
    record: usize = 0,
    in_line: bool = false,
    skip_lf: bool = false,

    fn prepare(guard: *Guard, bytes: []const u8, format: Format, limits: Limits) FrameError!void {
        if (bytes.len > limits.max_response_bytes - guard.total) return error.ResponseTooLarge;
        guard.total += bytes.len;
        for (bytes) |byte| {
            if (guard.skip_lf and byte == '\n') {
                guard.skip_lf = false;
                continue;
            }
            guard.skip_lf = byte == '\r';
            if (byte == '\r' or byte == '\n') {
                if (format == .sse and guard.in_line) {
                    if (guard.record == limits.max_record_bytes) return error.RecordTooLarge;
                    guard.record += 1;
                } else guard.record = 0;
                guard.in_line = false;
                continue;
            }
            if (guard.record == limits.max_record_bytes) return error.RecordTooLarge;
            guard.record += 1;
            guard.in_line = true;
        }
    }
};

pub const Decoder = struct {
    allocator: Allocator,
    format: Format,
    limits: Limits,
    guard: Guard = .{},
    require_frame: bool,
    emitted: bool = false,
    ended: bool = false,
    failed: bool = false,
    first_line: bool = true,
    skip_lf: bool = false,
    line: std.ArrayList(u8) = .empty,
    data: std.ArrayList(u8) = .empty,
    replaced: std.ArrayList(u8) = .empty,

    pub fn init(allocator: Allocator, format: Format, limits: Limits, require_frame: bool) FrameError!Decoder {
        if (limits.max_record_bytes == 0 or limits.max_response_bytes == 0 or
            limits.max_record_bytes > (1 << 53) - 1 or limits.max_response_bytes > (1 << 53) - 1)
            return error.InvalidRequest;
        return .{ .allocator = allocator, .format = format, .limits = limits, .require_frame = require_frame };
    }

    pub fn deinit(decoder: *Decoder) void {
        decoder.line.deinit(decoder.allocator);
        decoder.data.deinit(decoder.allocator);
        decoder.replaced.deinit(decoder.allocator);
        decoder.* = undefined;
    }

    pub fn push(decoder: *Decoder, chunk: []const u8, sink: Sink) anyerror!void {
        if (decoder.failed) return error.InvalidProviderOutput;
        if (decoder.ended) return;
        errdefer decoder.failed = true;
        // Validate the full supplied chunk before delivering any of its frames,
        // as the Effect byte gate does before UTF-8 decoding.
        try decoder.guard.prepare(chunk, decoder.format, decoder.limits);
        var remaining = chunk;
        while (remaining.len != 0) {
            if (decoder.skip_lf) {
                decoder.skip_lf = false;
                if (remaining[0] == '\n') {
                    remaining = remaining[1..];
                    continue;
                }
            }
            const end = std.mem.findAny(u8, remaining, "\r\n") orelse {
                try decoder.line.appendSlice(decoder.allocator, remaining);
                return;
            };
            if (decoder.line.items.len == 0) {
                try decoder.acceptLine(remaining[0..end], sink);
            } else {
                try decoder.line.appendSlice(decoder.allocator, remaining[0..end]);
                try decoder.acceptLine(decoder.line.items, sink);
                decoder.line.clearRetainingCapacity();
            }
            if (decoder.ended) return;
            decoder.skip_lf = remaining[end] == '\r';
            remaining = remaining[end + 1 ..];
        }
    }

    pub fn finish(decoder: *Decoder, sink: Sink) anyerror!void {
        if (decoder.failed) return error.InvalidProviderOutput;
        if (decoder.ended) return;
        errdefer decoder.failed = true;
        if (decoder.format == .ndjson) {
            if (decoder.line.items.len != 0) try decoder.acceptLine(decoder.line.items, sink);
        } else if (decoder.require_frame and !decoder.emitted) {
            return error.InvalidProviderOutput;
        }
        decoder.line.clearRetainingCapacity();
        decoder.data.clearRetainingCapacity();
        decoder.ended = true;
    }

    fn acceptLine(decoder: *Decoder, raw: []const u8, sink: Sink) anyerror!void {
        var line = raw;
        if (decoder.first_line) {
            decoder.first_line = false;
            line = stripBom(line);
            if (decoder.format == .sse) line = stripBom(line);
        }
        const text = try decoder.validText(line);
        if (decoder.format == .ndjson) {
            if (!allWhitespace(text)) try sink.receive(sink.context, text);
            return;
        }
        if (line.len == 0) {
            const bytes = decoder.data.items;
            defer decoder.data.clearRetainingCapacity();
            if (bytes.len <= 1) return;
            const frame = bytes[0 .. bytes.len - 1];
            decoder.emitted = true;
            if (std.mem.eql(u8, frame, "[DONE]")) {
                decoder.ended = true;
                return;
            }
            return sink.receive(sink.context, frame);
        }
        const separator = std.mem.findScalar(u8, text, ':') orelse text.len;
        if (!std.mem.eql(u8, text[0..separator], "data")) return;
        var value = if (separator == text.len) "" else text[separator + 1 ..];
        if (value.len != 0 and value[0] == ' ') value = value[1..];
        try decoder.data.appendSlice(decoder.allocator, value);
        try decoder.data.append(decoder.allocator, '\n');
    }

    fn validText(decoder: *Decoder, input: []const u8) Allocator.Error![]const u8 {
        return replaceInvalidText(decoder.allocator, &decoder.replaced, input);
    }
};

pub fn replaceInvalidText(allocator: Allocator, output: *std.ArrayList(u8), input: []const u8) Allocator.Error![]const u8 {
    if (std.unicode.utf8ValidateSlice(input)) return input;
    output.clearRetainingCapacity();
    var rest = input;
    while (rest.len != 0) {
        const lead = rest[0];
        const width = std.unicode.utf8ByteSequenceLength(lead) catch {
            try output.appendSlice(allocator, "\xef\xbf\xbd");
            rest = rest[1..];
            continue;
        };
        var count: usize = 1;
        while (count < width and count < rest.len and validContinuation(lead, rest[count], count)) count += 1;
        const text = if (count == width) rest[0..count] else "\xef\xbf\xbd";
        try output.appendSlice(allocator, text);
        rest = rest[count..];
    }
    return output.items;
}

fn validContinuation(lead: u8, next: u8, at: usize) bool {
    if (next < 0x80 or next > 0xbf) return false;
    if (at != 1) return true;
    return switch (lead) {
        0xe0 => next >= 0xa0,
        0xed => next <= 0x9f,
        0xf0 => next >= 0x90,
        0xf4 => next <= 0x8f,
        else => true,
    };
}

pub fn stripBom(text: []const u8) []const u8 {
    return if (std.mem.startsWith(u8, text, "\xef\xbb\xbf")) text[3..] else text;
}

/// A streaming UTF-8 decoder does not flush an unfinished code point when
/// the caller cuts the input at a byte cap.
pub fn stripIncompleteUtf8Tail(text: []const u8) []const u8 {
    var cursor = text.len;
    while (cursor != 0 and text.len - cursor < 4) {
        cursor -= 1;
        const first = text[cursor];
        if (first >= 0x80 and first <= 0xbf) continue;
        const width = std.unicode.utf8ByteSequenceLength(first) catch return text;
        const tail = text[cursor..];
        if (tail.len >= width) return text;
        for (tail[1..], 1..) |byte, i| if (!validContinuation(first, byte, i)) return text;
        return text[0..cursor];
    }
    return text;
}

pub fn trimWhitespace(text: []const u8) []const u8 {
    const view = std.unicode.Utf8View.init(text) catch return text;
    var iter = view.iterator();
    var first: ?usize = null;
    var end: usize = 0;
    while (iter.nextCodepointSlice()) |part| {
        if (isWhitespace(std.unicode.utf8Decode(part) catch return text)) continue;
        if (first == null) first = iter.i - part.len;
        end = iter.i;
    }
    return text[first orelse end .. end];
}

fn isWhitespace(point: u21) bool {
    return switch (point) {
        0x09...0x0d, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

fn allWhitespace(text: []const u8) bool {
    var iter = std.unicode.Utf8View.initUnchecked(text).iterator();
    while (iter.nextCodepoint()) |point| if (!isWhitespace(point)) return false;
    return true;
}

test "SSE dispatch is independent of byte boundaries and stops at the terminal sentinel" {
    const Capture = struct {
        count: usize = 0,

        fn receive(context: ?*anyopaque, frame: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            try std.testing.expectEqualStrings("λ😀\nsecond", frame);
            self.count += 1;
        }
    };
    const bytes = "\xef\xbb\xbf: keepalive\r\nevent: delta\r\ndata: λ😀\rdata: second\n\r\ndata:\n\ndata: [DONE]\n\ndata: ignored\n\n";
    const allocator = std.testing.allocator;
    for (0..bytes.len + 1) |split| {
        var decoder = try Decoder.init(allocator, .sse, .{}, true);
        defer decoder.deinit();
        var capture: Capture = .{};
        const sink: Sink = .{ .context = &capture, .receive = Capture.receive };
        try decoder.push(bytes[0..split], sink);
        try decoder.push(bytes[split..], sink);
        try decoder.finish(sink);
        try std.testing.expectEqual(@as(usize, 1), capture.count);
    }
}

test "NDJSON emits partial final records and uses the UTF-8 replacement policy" {
    const Capture = struct {
        count: usize = 0,

        fn receive(context: ?*anyopaque, frame: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            const expected = [_][]const u8{ "{\"x\":\"�!\"}", "{\"truncated\": [" };
            try std.testing.expect(self.count < expected.len);
            try std.testing.expectEqualStrings(expected[self.count], frame);
            self.count += 1;
        }
    };
    const allocator = std.testing.allocator;
    var decoder = try Decoder.init(allocator, .ndjson, .{}, false);
    defer decoder.deinit();
    var capture: Capture = .{};
    const sink: Sink = .{ .context = &capture, .receive = Capture.receive };
    try decoder.push("  \n{\"x\":\"\xe2", sink);
    try decoder.push("\x82!\"}\r\n{\"truncated\": [", sink);
    try decoder.finish(sink);
    try std.testing.expectEqual(@as(usize, 2), capture.count);
}

test "byte limits preflight a chunk and SSE requires a complete frame" {
    const Harness = struct {
        fn receive(_: ?*anyopaque, _: []const u8) anyerror!void {
            return error.UnexpectedFrame;
        }
    };
    const allocator = std.testing.allocator;
    const sink: Sink = .{ .context = null, .receive = Harness.receive };
    var record = try Decoder.init(allocator, .ndjson, .{ .max_record_bytes = 4 }, false);
    defer record.deinit();
    try std.testing.expectError(error.RecordTooLarge, record.push("ok\n12345\n", sink));
    var response = try Decoder.init(allocator, .sse, .{ .max_response_bytes = 8 }, true);
    defer response.deinit();
    try response.push(": abc\n", sink);
    try std.testing.expectError(error.ResponseTooLarge, response.push("  \n", sink));
    var incomplete = try Decoder.init(allocator, .sse, .{}, true);
    defer incomplete.deinit();
    try incomplete.push("data: partial\n", sink);
    try std.testing.expectError(error.InvalidProviderOutput, incomplete.finish(sink));
}
