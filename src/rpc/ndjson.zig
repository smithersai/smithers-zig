//! Incremental byte framing for Effect's application/x-ndjson transport.
const std = @import("std");

pub const content_type = "application/x-ndjson";
pub const default_max_buffer_size = 16 * 1024 * 1024;
pub const MaxBufferSizeExceeded = error{MaxBufferSizeExceeded};
pub const NdjsonDecodeError = error{NdjsonDecodeError};

pub const Sink = struct {
    context: ?*anyopaque,
    receive: *const fn (?*anyopaque, []const u8) anyerror!void,
};

pub const Decoder = struct {
    allocator: std.mem.Allocator,
    maximum: usize,
    held: std.ArrayList(u8) = .empty,

    pub fn init(allocator: std.mem.Allocator, maximum: usize) Decoder {
        return .{ .allocator = allocator, .maximum = maximum };
    }

    pub fn deinit(decoder: *Decoder) void {
        decoder.held.deinit(decoder.allocator);
        decoder.* = undefined;
    }

    /// Calls the sink per complete, nonempty frame. A line borrows the
    /// duration of the callback. Complete frames before a failure stay delivered.
    pub fn push(decoder: *Decoder, bytes: []const u8, sink: Sink) !void {
        errdefer decoder.held.clearRetainingCapacity();
        var lines = std.mem.splitScalar(u8, bytes, '\n');
        while (lines.next()) |line| {
            const complete = lines.index != null;
            if (line.len > decoder.maximum - decoder.held.items.len) return error.MaxBufferSizeExceeded;
            if (decoder.held.items.len == 0 and complete) {
                try deliver(sink, line);
            } else {
                try decoder.held.appendSlice(decoder.allocator, line);
                if (complete) {
                    try deliver(sink, decoder.held.items);
                    decoder.held.clearRetainingCapacity();
                }
            }
        }
    }

    pub fn finish(decoder: *Decoder) NdjsonDecodeError!void {
        if (decoder.held.items.len == 0) return;
        decoder.held.clearRetainingCapacity();
        return error.NdjsonDecodeError;
    }

    fn deliver(sink: Sink, line: []const u8) !void {
        const trimmed = if (std.mem.endsWith(u8, line, "\r")) line[0 .. line.len - 1] else line;
        if (trimmed.len != 0) try sink.receive(sink.context, trimmed);
    }
};

test "NDJSON reconstructs UTF-8 and CRLF at every split and skips empty frames" {
    const Harness = struct {
        count: usize = 0,
        fn read(ctx: ?*anyopaque, line: []const u8) anyerror!void {
            const harness: *@This() = @ptrCast(@alignCast(ctx.?));
            const expected = [_][]const u8{ "{\"text\":\"λ😀\"}", "{\"_tag\":\"Pong\"}" };
            try std.testing.expectEqualStrings(expected[harness.count], line);
            harness.count += 1;
        }
    };
    const stream = "{\"text\":\"λ😀\"}\r\n\n{\"_tag\":\"Pong\"}\n";
    for (0..stream.len + 1) |split| {
        var decoder: Decoder = .init(std.testing.allocator, 32);
        defer decoder.deinit();
        var harness: Harness = .{};
        const sink: Sink = .{ .context = &harness, .receive = Harness.read };
        try decoder.push(stream[0..split], sink);
        try decoder.push(stream[split..], sink);
        try decoder.finish();
        try std.testing.expectEqual(@as(usize, 2), harness.count);
    }
}

test "NDJSON incomplete and complete frames share the same byte limit" {
    const Harness = struct {
        fn read(_: ?*anyopaque, _: []const u8) anyerror!void {
            return error.ShouldNotRead;
        }
    };
    var decoder: Decoder = .init(std.testing.allocator, 4);
    defer decoder.deinit();
    const sink: Sink = .{ .context = null, .receive = Harness.read };
    try decoder.push("null", sink);
    try std.testing.expectError(error.MaxBufferSizeExceeded, decoder.push("0\n", sink));
    try std.testing.expectError(error.MaxBufferSizeExceeded, decoder.push("false\n", sink));
    try decoder.push("tru", sink);
    try std.testing.expectError(error.NdjsonDecodeError, decoder.finish());
}
