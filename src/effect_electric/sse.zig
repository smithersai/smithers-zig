//! Bounded direct Electric message framing over an authorized HTTP body.
const std = @import("std");
const batch = @import("batch.zig");
const http = @import("http.zig");

const Allocator = http.Allocator;
const Text = http.Text;
const Io = std.Io;
pub const Error = http.Error || batch.Error || error{StreamLimit};

pub const Limits = struct {
    event_bytes: usize = 1024 * 1024,
    batches: usize = 16,

    pub fn valid(self: Limits) bool {
        return self.event_bytes > 0 and self.event_bytes <= batch.default_body_bytes and
            self.batches > 0 and self.batches <= 128;
    }
};

pub const End = enum {
    eof,
    disconnected,
    invalid_media,
    unreadable,
    bounded,
};

pub const Boundary = struct {
    batch: batch.Batch,
    lsn: ?u64,

    pub fn deinit(self: *Boundary) void {
        self.batch.deinit();
    }
};

pub fn eventStream(value: Text) bool {
    const media = std.mem.sliceTo(value, ';');
    return std.ascii.eqlIgnoreCase(std.mem.trim(u8, media, " \t"), "text/event-stream");
}

pub const Offset = struct {
    lsn: u64,
    part: u64,

    pub fn parse(value: Text) ?Offset {
        const first, const last = std.mem.cutScalar(u8, value, '_') orelse return null;
        return .{ .lsn = decimal(first) orelse return null, .part = decimal(last) orelse return null };
    }
};

/// Borrows a reader owned by its HTTP caller. EOF never dispatches an
/// unterminated frame or returns an uncommitted message prefix.
pub const Reader = struct {
    allocator: Allocator,
    io: Io,
    body: http.Stream,
    remaining: usize,
    event_limit: usize,
    batch_limit: usize,
    input: [8192]u8 = undefined,
    position: usize = 0,
    end: usize = 0,
    line: std.ArrayList(u8) = .empty,
    event: std.ArrayList(u8) = .empty,
    skip_lf: bool = false,
    first_line: bool = true,
    eof: bool = false,

    pub fn deinit(self: *Reader) void {
        self.line.deinit(self.allocator);
        self.event.deinit(self.allocator);
    }

    /// Each data frame holds one JSON object. Multiple data lines join with
    /// LF, and only a complete up-to-date frame finishes a transaction batch.
    /// The returned batch is owned by the supplied allocator.
    pub fn next(self: *Reader, allocator: Allocator) Error!?Boundary {
        var scratch: std.heap.ArenaAllocator = .init(self.allocator);
        defer scratch.deinit();
        const memory = scratch.allocator();
        var messages: std.json.Array = .init(memory);
        var info: batch.Info = .{};
        while (try self.nextEvent()) |input| {
            if (!std.unicode.utf8ValidateSlice(input)) return error.Unreadable;
            if (messages.items.len == batch.max_messages) return error.BodyTooLarge;
            const parsed = std.json.parseFromSliceLeaky(batch.Json, memory, input, .{
                .max_value_len = self.event_limit,
                .allocate = .alloc_always,
            }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Unreadable,
            };
            try batch.inspect(&info, parsed);
            try messages.append(parsed);
            if (info.up_to_date) {
                const head = batch.field(parsed, "headers") orelse return error.Unreadable;
                const lsn = if (batch.string(head, "global_last_seen_lsn")) |text| decimal(text) else null;
                if (lsn == null and !info.must_refetch) return error.Unreadable;
                const decoded = try batch.fromValue(allocator, .{ .array = messages }, self.batch_limit);
                return .{ .batch = decoded, .lsn = lsn };
            }
        }
        return null;
    }

    fn nextEvent(self: *Reader) Error!?Text {
        self.event.clearRetainingCapacity();
        while (try self.nextLine()) |raw| {
            var line = raw;
            if (self.first_line) {
                self.first_line = false;
                if (std.mem.startsWith(u8, line, "\xef\xbb\xbf")) line = line[3..];
            }
            if (line.len == 0) {
                if (self.event.items.len != 0) return self.event.items;
                continue;
            }
            const field, const value = std.mem.cutScalar(u8, line, ':') orelse continue;
            if (!http.equal(field, "data")) continue;
            const data = if (std.mem.startsWith(u8, value, " ")) value[1..] else value;
            if (self.event.items.len != 0) try self.append(&self.event, "\n");
            try self.append(&self.event, data);
        }
        return null;
    }

    fn nextLine(self: *Reader) Error!?Text {
        self.line.clearRetainingCapacity();
        while (true) {
            if (self.position == self.end) {
                if (self.eof) return null;
                try self.io.checkCancel();
                if (self.remaining == 0) return error.StreamLimit;
                const capacity = @min(self.input.len, self.remaining);
                const count = try self.body.read(self.body.context, self.io, self.input[0..capacity]);
                if (count > capacity) return error.BodyFailed;
                if (count == 0) {
                    self.eof = true;
                    return null;
                }
                self.position = 0;
                self.end = count;
                self.remaining -= count;
            }
            if (self.skip_lf) {
                self.skip_lf = false;
                if (self.input[self.position] == '\n') {
                    self.position += 1;
                    continue;
                }
            }
            const input = self.input[self.position..self.end];
            const end = std.mem.indexOfAny(u8, input, "\r\n") orelse input.len;
            try self.append(&self.line, input[0..end]);
            self.position += end;
            if (end == input.len) continue;
            self.skip_lf = input[end] == '\r';
            self.position += 1;
            return self.line.items;
        }
    }

    fn append(self: *Reader, buffer: *std.ArrayList(u8), value: Text) Error!void {
        if (value.len > self.event_limit - buffer.items.len) return error.BodyTooLarge;
        try buffer.appendSlice(self.allocator, value);
    }
};

fn decimal(value: Text) ?u64 {
    if (value.len == 0 or value.len > 20) return null;
    for (value) |digit| if (!std.ascii.isDigit(digit)) return null;
    return std.fmt.parseInt(u64, value, 10) catch null;
}

const BytePeer = struct {
    input: Text,

    fn read(context: ?*anyopaque, _: Io, out: []u8) http.Error!usize {
        const source: *BytePeer = @ptrCast(@alignCast(context.?));
        if (source.input.len == 0) return 0;
        out[0] = source.input[0];
        source.input = source.input[1..];
        return 1;
    }

    fn finish(_: ?*anyopaque, _: Io, _: http.Finish) void {}

    fn stream(self: *BytePeer) http.Stream {
        return .{ .context = self, .read = read, .finish = finish };
    }
};

test "Electric SSE has EventSource byte framing and discards messages without a finished boundary" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var input: BytePeer = .{ .input = "\xef\xbb\xbf: ready\r\n\r\nid: no-durable-identity\rdata: {\"key\":\"wire/a\",\r" ++
        "data: \"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"a\"}}\r\r" ++
        "data: {\"headers\":{\"control\":\"up-to-date\",\"global_last_seen_lsn\":\"9007199254740997\"}}\r\n\r\n" ++
        "event: ignored\ndata: {\"headers\":{\"control\":\"up-to-date\",\"global_last_seen_lsn\":\"9007199254740998\"}}\n" };
    var reader: Reader = .{
        .allocator = allocator,
        .io = io,
        .body = input.stream(),
        .remaining = 1024,
        .event_limit = 256,
        .batch_limit = 1024,
    };
    defer reader.deinit();
    var admitted = (try reader.next(allocator)).?;
    defer admitted.deinit();
    try std.testing.expectEqual(@as(usize, 1), admitted.batch.info.changes);
    try std.testing.expectEqual(@as(?u64, 9_007_199_254_740_997), admitted.lsn);
    try std.testing.expectEqualStrings("wire/a", batch.string(admitted.batch.messages()[0], "key").?);
    try std.testing.expect((try reader.next(allocator)) == null);
}

test "Electric SSE bounds incomplete lines and recognizes only the exact media type" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var input: BytePeer = .{ .input = "data: {{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{" };
    var reader: Reader = .{
        .allocator = allocator,
        .io = io,
        .body = input.stream(),
        .remaining = 128,
        .event_limit = 32,
        .batch_limit = 128,
    };
    defer reader.deinit();
    try std.testing.expectError(error.BodyTooLarge, reader.next(allocator));
    try std.testing.expect(eventStream("text/event-stream; charset=utf-8"));
    try std.testing.expect(!eventStream("text/event-stream-other"));
}
