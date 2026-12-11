//! Scoped stderr drainage and bounded host-only diagnostics for a subprocess.
const std = @import("std");
const diagnostics = @import("diagnostics.zig");
const privacy = @import("../journal/redaction.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const max_line = 32 * 1024;
const max_block = 64 * 1024;
const max_block_lines = 256;
const omitted = "[overlong line omitted]";
pub const default_tail_bytes = 2048;
pub const terminal_drain_ms = 250;

pub const Drain = struct {
    allocator: Allocator,
    io: Io,
    server: []u8,
    reporter: diagnostics.Reporter,
    task: Io.Future(void) = undefined,
    ready: Io.Event = .unset,
    finished: Io.Event = .unset,
    file: ?Io.File = null,
    mutex: Io.Mutex = .init,
    tail: Tail,

    /// Reserves the drainer before opening a pipe, so a missing runtime worker can leave stderr ignored.
    pub fn start(allocator: Allocator, io: Io, server: []const u8, reporter: diagnostics.Reporter, maximum: usize) (Allocator.Error || Io.ConcurrentError)!*Drain {
        const drain = try allocator.create(Drain);
        errdefer allocator.destroy(drain);
        const name = try allocator.dupe(u8, server);
        errdefer allocator.free(name);
        drain.* = .{ .allocator = allocator, .io = io, .server = name, .reporter = reporter, .tail = .{ .maximum = @min(maximum, diagnostics.maximum_detail_bytes) } };
        drain.task = try io.concurrent(run, .{drain});
        return drain;
    }

    pub fn attached(drain: *Drain, file: ?Io.File) void {
        drain.file = file;
        drain.ready.set(drain.io);
    }

    pub fn awaitTerminal(drain: *Drain) void {
        const timeout: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(terminal_drain_ms) } };
        drain.finished.waitTimeout(drain.io, timeout) catch |err| switch (err) {
            error.Timeout, error.Canceled => return,
        };
    }

    pub fn stop(drain: *Drain) void {
        drain.task.cancel(drain.io);
        if (drain.file) |file| file.close(drain.io);
        drain.file = null;
    }

    pub fn destroy(drain: *Drain) void {
        drain.stop();
        const allocator = drain.allocator;
        allocator.free(drain.server);
        std.crypto.secureZero(u8, &drain.tail.bytes);
        allocator.destroy(drain);
    }

    pub fn report(drain: *Drain) void {
        var bytes: [diagnostics.maximum_detail_bytes]u8 = undefined;
        defer std.crypto.secureZero(u8, &bytes);
        drain.mutex.lockUncancelable(drain.io);
        const count = drain.tail.used;
        const truncated = drain.tail.truncated;
        @memcpy(bytes[0..count], drain.tail.bytes[0..count]);
        drain.mutex.unlock(drain.io);
        if (count == 0) return;
        // This value already passed the injected redactor before tail clipping.
        drain.reporter.observer.receive(drain.reporter.observer.context, .{
            .server = drain.server,
            .source = .stderr,
            .detail = .init(bytes[0..count]),
            .truncated = truncated,
        }) catch return;
    }

    fn run(drain: *Drain) void {
        const io = drain.io;
        defer drain.finished.set(io);
        drain.ready.wait(io) catch return;
        const file = drain.file orelse return;
        var pending: Pending = .{};
        defer std.crypto.secureZero(u8, &pending.bytes);
        var bytes: [4096]u8 = undefined;
        defer std.crypto.secureZero(u8, &bytes);
        while (true) {
            const result = io.operate(.{ .file_read_streaming = .{ .file = file, .data = &.{&bytes} } }) catch return;
            const count = result.file_read_streaming catch return;
            if (count == 0 or count > bytes.len) return;
            pending.feed(drain, bytes[0..count]);
            std.crypto.secureZero(u8, bytes[0..count]);
        }
    }

    fn receiveComplete(drain: *Drain, bytes: []const u8) void {
        if (bytes.len == 0 or !std.unicode.utf8ValidateSlice(bytes)) return;
        var arena: std.heap.ArenaAllocator = .init(drain.allocator);
        defer arena.deinit();
        const cleaned = drain.reporter.redactor.apply(drain.reporter.redactor.context, arena.allocator(), .stderr, .{ .string = bytes }) catch return;
        if (cleaned != .string or !std.unicode.utf8ValidateSlice(cleaned.string)) return;
        // Normalize after redaction, as the whole source line may contain punctuation or whitespace in a secret.
        const flat = flatten(arena.allocator(), cleaned.string, drain.tail.maximum) catch return;
        drain.append(flat.bytes, flat.truncated);
    }

    fn append(drain: *Drain, text: []const u8, truncated: bool) void {
        drain.mutex.lockUncancelable(drain.io);
        defer drain.mutex.unlock(drain.io);
        drain.tail.append(text, truncated);
    }
};

const Pending = struct {
    bytes: [max_block]u8 = undefined,
    used: usize = 0,
    line_start: usize = 0,
    lines: usize = 0,
    open: Nesting = .{},
    private_label: [64]u8 = undefined,
    private_width: usize = 0,
    continuation: bool = false,
    withheld: bool = false,

    fn feed(pending: *Pending, drain: *Drain, chunk: []const u8) void {
        if (pending.withheld) return;
        var remaining = chunk;
        while (remaining.len != 0) {
            const newline = std.mem.findScalar(u8, remaining, '\n');
            const part = remaining[0 .. newline orelse remaining.len];
            if (part.len > max_line - (pending.used - pending.line_start) or part.len > max_block - pending.used) {
                pending.withhold(drain);
                return;
            }
            @memcpy(pending.bytes[pending.used..][0..part.len], part);
            pending.used += part.len;
            if (newline == null) break;
            pending.receiveLine(drain);
            if (pending.withheld) return;
            remaining = remaining[part.len + 1 ..];
        }
    }

    fn receiveLine(pending: *Pending, drain: *Drain) void {
        if (pending.used > pending.line_start and pending.bytes[pending.used - 1] == '\r') {
            pending.used -= 1;
            pending.bytes[pending.used] = 0;
        }
        const line = pending.bytes[pending.line_start..pending.used];
        if (!std.unicode.utf8ValidateSlice(line)) {
            pending.withhold(drain);
            return;
        }
        const opening = privateMarker(line, "-----BEGIN ");
        if (opening) |marker| {
            if (pending.private_width != 0 or marker.label.len > pending.private_label.len or
                !pending.open.closed() or pending.continuation or
                std.mem.trim(u8, line[0..marker.start], " \t").len != 0 or
                privateMarker(line[marker.end..], "-----BEGIN ") != null)
            {
                pending.withhold(drain);
                return;
            }
            @memcpy(pending.private_label[0..marker.label.len], marker.label);
            pending.private_width = marker.label.len;
        }
        if (pending.private_width != 0) {
            const trailing = if (opening) |marker| line[marker.end..] else line;
            const closed = if (privateMarker(trailing, "-----END ")) |marker| blk: {
                if (!std.mem.eql(u8, pending.private_label[0..pending.private_width], marker.label) or
                    std.mem.trim(u8, trailing[0..marker.start], " \t").len != 0 or
                    std.mem.trim(u8, trailing[marker.end..], " \t").len != 0)
                {
                    pending.withhold(drain);
                    return;
                }
                break :blk true;
            } else false;
            pending.reset();
            if (closed) {
                pending.private_width = 0;
                drain.append(privacy.placeholder, false);
            }
            return;
        }
        if (!pending.open.scan(line)) {
            pending.withhold(drain);
            return;
        }
        const trailing = std.mem.trimEnd(u8, line, " \t");
        pending.continuation = if (trailing.len == 0) pending.continuation else std.mem.endsWith(u8, trailing, "+") or hasEmptySensitiveAssignment(trailing);
        if (pending.open.closed() and !pending.continuation) {
            drain.receiveComplete(pending.bytes[0..pending.used]);
            pending.reset();
            return;
        }
        pending.lines += 1;
        if (pending.lines == max_block_lines or pending.used == max_block) {
            pending.withhold(drain);
            return;
        }
        pending.bytes[pending.used] = '\n';
        pending.used += 1;
        pending.line_start = pending.used;
    }

    fn reset(pending: *Pending) void {
        std.crypto.secureZero(u8, pending.bytes[0..pending.used]);
        pending.used = 0;
        pending.line_start = 0;
        pending.lines = 0;
        pending.open = .{};
        pending.continuation = false;
    }

    fn withhold(pending: *Pending, drain: *Drain) void {
        pending.reset();
        pending.withheld = true;
        drain.append(omitted, true);
    }
};

const Nesting = struct {
    stack: [max_block_lines]u8 = undefined,
    depth: usize = 0,
    quote: ?u8 = null,

    fn closed(state: Nesting) bool {
        return state.depth == 0 and state.quote == null;
    }

    fn scan(state: *Nesting, bytes: []const u8) bool {
        var escaped = false;
        for (bytes, 0..) |byte, index| {
            if (state.quote) |quote| {
                if (escaped) {
                    escaped = false;
                } else if (byte == '\\') {
                    escaped = true;
                } else if (byte == quote) {
                    state.quote = null;
                }
                continue;
            }
            switch (byte) {
                '"', '`' => state.quote = byte,
                '\'' => if (index == 0 or !std.ascii.isAlphanumeric(bytes[index - 1])) {
                    state.quote = byte;
                },
                '{', '[', '(' => {
                    if (state.depth == state.stack.len) return false;
                    state.stack[state.depth] = switch (byte) {
                        '{' => '}',
                        '[' => ']',
                        else => ')',
                    };
                    state.depth += 1;
                },
                '}', ']', ')' => if (state.depth != 0) {
                    if (state.stack[state.depth - 1] != byte) return false;
                    state.depth -= 1;
                },
                else => {},
            }
        }
        return true;
    }
};

const PrivateMarker = struct { label: []const u8, start: usize, end: usize };

fn privateMarker(line: []const u8, marker: []const u8) ?PrivateMarker {
    const begin = std.mem.find(u8, line, marker) orelse return null;
    const start = begin + marker.len;
    const terminator = "PRIVATE KEY-----";
    const end = (std.mem.find(u8, line[start..], terminator) orelse return null) + start + terminator.len;
    return .{ .label = line[start .. end - "-----".len], .start = begin, .end = end };
}

fn hasEmptySensitiveAssignment(line: []const u8) bool {
    const last = line[line.len - 1];
    if (last != '=' and last != ':') return false;
    const name = std.mem.trim(u8, line[0 .. line.len - 1], " \t\"'");
    if (name.len == 0) return false;
    return privacy.isSensitiveKey(name);
}

const Tail = struct {
    maximum: usize,
    bytes: [diagnostics.maximum_detail_bytes]u8 = undefined,
    used: usize = 0,
    truncated: bool = false,

    fn append(tail: *Tail, clean: []const u8, truncated: bool) void {
        tail.truncated = tail.truncated or truncated;
        if (clean.len == 0) return;
        if (clean.len >= tail.maximum) {
            const clipped = utf8Tail(clean, tail.maximum);
            tail.truncated = tail.truncated or tail.used != 0 or clean.len > tail.maximum;
            @memcpy(tail.bytes[0..clipped.len], clipped);
            tail.used = clipped.len;
            return;
        }
        if (tail.used != 0) {
            const prior = utf8Tail(tail.bytes[0..tail.used], tail.maximum - clean.len - 1);
            tail.truncated = tail.truncated or prior.len != tail.used;
            std.mem.copyForwards(u8, tail.bytes[0..prior.len], prior);
            tail.used = prior.len;
            if (tail.used != 0) {
                tail.bytes[tail.used] = ' ';
                tail.used += 1;
            }
        }
        @memcpy(tail.bytes[tail.used..][0..clean.len], clean);
        tail.used += clean.len;
    }
};

fn utf8Tail(input: []const u8, maximum: usize) []const u8 {
    var start = input.len -| maximum;
    while (start < input.len and input[start] & 0xc0 == 0x80) start += 1;
    return input[start..];
}

fn flatten(allocator: Allocator, input: []const u8, maximum: usize) Allocator.Error!struct { bytes: []const u8, truncated: bool } {
    // Work within a fixed cap even when the trusted redactor expands its output.
    const safe_bound = max_block * 2;
    const clipped = utf8Tail(input, safe_bound);
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(allocator);
    var cursor = std.unicode.Utf8View.initUnchecked(clipped).iterator();
    var space = false;
    while (cursor.nextCodepointSlice()) |slice| {
        const point = std.unicode.utf8Decode(slice) catch return .{ .bytes = "", .truncated = true };
        switch (point) {
            0x9...0xd, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => {
                space = output.items.len != 0;
                continue;
            },
            else => {},
        }
        if (space) try output.append(allocator, ' ');
        space = false;
        try output.appendSlice(allocator, slice);
    }
    const tail = utf8Tail(output.items, maximum);
    return .{ .bytes = try allocator.dupe(u8, std.mem.trimStart(u8, tail, " ")), .truncated = clipped.len != input.len or output.items.len != tail.len };
}
