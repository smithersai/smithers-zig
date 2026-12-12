//! Bounded live progress with separate stdout and stderr redaction.
const std = @import("std");
const kernel = @import("../kernel.zig");
const journal = @import("../journal.zig");
const redaction = @import("../journal/redaction.zig");
const line_redactor = @import("../journal/line_redactor.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Stream = kernel.CommandOutput.Stream;
pub const default_maximum_lines = 200;
pub const default_last_lines = 80;
const line_units = 1600;
const live_limit = "… live output limit reached; captured task output is unchanged\n";

pub const Sink = struct {
    context: ?*anyopaque,
    /// Receives a complete display line. The argument lives until return.
    write: *const fn (?*anyopaque, Io, Stream, []const u8) anyerror!void,
};

pub const Options = struct {
    sink: Sink,
    /// Borrowed for the lifetime of the observer. A caller chooses what
    /// environment the output is permitted to reference.
    environment: ?*const std.process.Environ.Map = null,
    sensitive_names: []const []const u8 = &.{},
    maximum_lines: usize = default_maximum_lines,
    last_lines: usize = default_last_lines,
};

pub const Observer = struct {
    allocator: Allocator,
    sink: Sink,
    maximum_lines: usize,
    secrets: [][]const u8,
    pipes: [2]Pipe,
    last: []Entry,
    printed: usize = 0,
    limit_announced: bool = false,
    first: usize = 0,
    saved: usize = 0,
    unseen: usize = 0,
    closed: bool = false,
    failure: ?anyerror = null,

    pub fn init(allocator: Allocator, options: Options) Allocator.Error!Observer {
        const secrets = try knownSecrets(allocator, options.environment, options.sensitive_names);
        errdefer allocator.free(secrets);
        var stdout = try journal.LineRedactor.init(allocator, .{});
        errdefer stdout.deinit();
        var stderr = try journal.LineRedactor.init(allocator, .{});
        errdefer stderr.deinit();
        const last = try allocator.alloc(Entry, options.last_lines);
        return .{
            .allocator = allocator,
            .sink = options.sink,
            .maximum_lines = options.maximum_lines,
            .secrets = secrets,
            .pipes = .{ .{ .reader = stdout }, .{ .reader = stderr } },
            .last = last,
        };
    }

    pub fn deinit(observer: *Observer) void {
        for (0..observer.saved) |offset| {
            const index = (observer.first + offset) % observer.last.len;
            observer.allocator.free(observer.last[index].text);
        }
        observer.allocator.free(observer.last);
        for (&observer.pipes) |*pipe| pipe.reader.deinit();
        observer.allocator.free(observer.secrets);
        observer.* = undefined;
    }

    /// The returned port borrows the observer for one process invocation.
    pub fn port(observer: *Observer) kernel.CommandOutput {
        return .{ .context = observer, .chunk = observeChunk, .close = closePort };
    }

    pub fn chunk(observer: *Observer, io: Io, stream: Stream, data: []const u8) void {
        if (observer.closed or observer.failure != null) return;
        const pipe = &observer.pipes[@backingInt(stream)];
        if (observer.secrets.len != 0) pipe.reader.policy = .{ .context = observer, .redact = protectKnown };
        pipe.feed(observer, io, stream, data) catch |err| {
            observer.failure = err;
        };
    }

    pub fn close(observer: *Observer, io: Io) void {
        if (observer.closed) return;
        observer.closed = true;
        if (observer.failure != null) return;
        for ([_]Stream{ .stdout, .stderr }) |stream| {
            const pipe = &observer.pipes[@backingInt(stream)];
            if (pipe.used != 0) {
                pipe.point(observer, io, stream, 0xfffd, "\xef\xbf\xbd") catch |err| {
                    observer.failure = err;
                    return;
                };
                pipe.used = 0;
            }
            observer.emit(io, stream, pipe.reader.flush() catch |err| {
                observer.failure = err;
                return;
            }) catch |err| {
                observer.failure = err;
                return;
            };
        }
        if (observer.saved == 0) return;
        if (observer.unseen != 0) {
            var message: [160]u8 = undefined;
            const text = std.fmt.bufPrint(&message, "… {d} more lines not shown; the last {d} follow\n", .{ observer.unseen, observer.saved }) catch |err| {
                observer.failure = err;
                return;
            };
            observer.sink.write(observer.sink.context, io, observer.last[observer.first].stream, text) catch |err| {
                observer.failure = err;
                return;
            };
        }
        for (0..observer.saved) |offset| {
            const line = observer.last[(observer.first + offset) % observer.last.len];
            observer.sink.write(observer.sink.context, io, line.stream, line.text) catch |err| {
                observer.failure = err;
                return;
            };
        }
    }

    fn observeChunk(context: ?*anyopaque, io: Io, stream: Stream, data: []const u8) void {
        const observer: *Observer = @ptrCast(@alignCast(context orelse return));
        observer.chunk(io, stream, data);
    }

    fn closePort(context: ?*anyopaque, io: Io) void {
        const observer: *Observer = @ptrCast(@alignCast(context orelse return));
        observer.close(io);
    }

    fn emit(observer: *Observer, io: Io, stream: Stream, output: ?[]const u8) !void {
        const clean = output orelse return;
        defer observer.allocator.free(clean);
        var lines = std.mem.splitScalar(u8, clean, '\n');
        while (lines.next()) |line| {
            const bound = utf16Bound(line, line_units);
            var bytes: [line_units * 3 + 5]u8 = undefined;
            var writer = Io.Writer.fixed(&bytes);
            try writer.writeAll(line[0..bound]);
            if (bound < line.len) try writer.writeAll(" …");
            try writer.writeByte('\n');
            const text = writer.buffered();
            if (observer.printed < observer.maximum_lines) {
                observer.printed += 1;
                try observer.sink.write(observer.sink.context, io, stream, text);
                continue;
            }
            if (!observer.limit_announced) {
                observer.limit_announced = true;
                try observer.sink.write(observer.sink.context, io, stream, live_limit);
            }
            try observer.remember(stream, text);
        }
    }

    fn remember(observer: *Observer, stream: Stream, text: []const u8) Allocator.Error!void {
        if (observer.last.len == 0) return;
        const owned = try observer.allocator.dupe(u8, text);
        if (observer.saved < observer.last.len) {
            const index = (observer.first + observer.saved) % observer.last.len;
            observer.last[index] = .{ .stream = stream, .text = owned };
            observer.saved += 1;
            return;
        }
        observer.allocator.free(observer.last[observer.first].text);
        observer.last[observer.first] = .{ .stream = stream, .text = owned };
        observer.first = (observer.first + 1) % observer.last.len;
        observer.unseen +|= 1;
    }

    fn protectKnown(context: ?*anyopaque, allocator: Allocator, input: []const u8, budget: usize) line_redactor.Error!?[]const u8 {
        const observer: *const Observer = @ptrCast(@alignCast(context orelse return error.RedactionLimitExceeded));
        var output: std.ArrayList(u8) = .empty;
        defer output.deinit(allocator);
        var start: usize = 0;
        var at: usize = 0;
        while (at < input.len) {
            const found = matching(observer.secrets, input[at..]) orelse {
                at += 1;
                continue;
            };
            if (at - start + redaction.placeholder.len > budget - output.items.len) return error.RedactionLimitExceeded;
            try output.appendSlice(allocator, input[start..at]);
            try output.appendSlice(allocator, redaction.placeholder);
            at += found;
            start = at;
        }
        if (start == 0) return null;
        if (input.len - start > budget - output.items.len) return error.RedactionLimitExceeded;
        try output.appendSlice(allocator, input[start..]);
        return try output.toOwnedSlice(allocator);
    }
};

const Entry = struct { stream: Stream, text: []const u8 };

const Pipe = struct {
    reader: journal.LineRedactor,
    utf8: [4]u8 = undefined,
    used: usize = 0,
    need: usize = 0,
    control: Control = .text,

    fn feed(pipe: *Pipe, observer: *Observer, io: Io, stream: Stream, bytes: []const u8) !void {
        for (bytes) |byte| {
            if (pipe.used != 0 and byte & 0xc0 != 0x80) {
                pipe.used = 0;
                try pipe.point(observer, io, stream, 0xfffd, "\xef\xbf\xbd");
            }
            if (pipe.used == 0) {
                if (byte < 0x80) {
                    try pipe.point(observer, io, stream, byte, &.{byte});
                    continue;
                }
                pipe.need = std.unicode.utf8ByteSequenceLength(byte) catch {
                    try pipe.point(observer, io, stream, 0xfffd, "\xef\xbf\xbd");
                    continue;
                };
            }
            pipe.utf8[pipe.used] = byte;
            pipe.used += 1;
            if (pipe.used < pipe.need) continue;
            const part = pipe.utf8[0..pipe.need];
            pipe.used = 0;
            const code = std.unicode.utf8Decode(part) catch {
                try pipe.point(observer, io, stream, 0xfffd, "\xef\xbf\xbd");
                continue;
            };
            try pipe.point(observer, io, stream, code, part);
        }
    }

    fn point(pipe: *Pipe, observer: *Observer, io: Io, stream: Stream, code: u21, bytes: []const u8) !void {
        switch (pipe.control) {
            .text => switch (code) {
                0x1b => pipe.control = .escape,
                0x9b => pipe.control = .csi,
                0x9d => pipe.control = .osc,
                0x90, 0x98, 0x9e, 0x9f => pipe.control = .sequence,
                0x0a => try observer.emit(io, stream, try pipe.reader.line("")),
                0x09, 0x20...0x7e, 0xa0...0x10ffff => pipe.reader.part(bytes),
                else => {},
            },
            .escape => switch (code) {
                '[' => pipe.control = .csi,
                ']' => pipe.control = .osc,
                'P', 'X', '^', '_' => pipe.control = .sequence,
                0x20...0x2f => {},
                0x1b => {},
                else => pipe.control = .text,
            },
            .csi => switch (code) {
                0x40...0x7e => pipe.control = .text,
                0x1b => pipe.control = .escape,
                0x0a => {
                    pipe.control = .text;
                    try observer.emit(io, stream, try pipe.reader.line(""));
                },
                else => {},
            },
            .osc => switch (code) {
                0x07, 0x9c => pipe.control = .text,
                0x1b => pipe.control = .osc_escape,
                else => {},
            },
            .sequence => switch (code) {
                0x9c => pipe.control = .text,
                0x1b => pipe.control = .sequence_escape,
                else => {},
            },
            .osc_escape => pipe.control = if (code == '\\' or code == 0x9c or code == 0x07) .text else .osc,
            .sequence_escape => pipe.control = if (code == '\\' or code == 0x9c) .text else .sequence,
        }
    }
};

const Control = enum { text, escape, csi, osc, sequence, osc_escape, sequence_escape };

fn utf16Bound(text: []const u8, limit: usize) usize {
    var offset: usize = 0;
    var units: usize = 0;
    while (offset < text.len) {
        const width = std.unicode.utf8ByteSequenceLength(text[offset]) catch break;
        const more: usize = if (width == 4) 2 else 1;
        if (width > text.len - offset or more > limit - units) break;
        offset += width;
        units += more;
    }
    return offset;
}

fn knownSecrets(allocator: Allocator, environment: ?*const std.process.Environ.Map, sensitive: []const []const u8) Allocator.Error![][]const u8 {
    const source = environment orelse return &.{};
    var items: std.StringHashMapUnmanaged(void) = .empty;
    defer items.deinit(allocator);
    var keys = source.iterator();
    while (keys.next()) |entry| {
        const name = entry.key_ptr.*;
        const value = entry.value_ptr.*;
        if (value.len == 0) continue;
        var explicit = false;
        for (sensitive) |key| {
            if (!std.mem.eql(u8, key, name)) continue;
            explicit = true;
            break;
        }
        const public = std.mem.eql(u8, name, "CLAUDE_CODE_CHILD_SESSION") or std.mem.eql(u8, name, "SMITHERS_OPENAI_AUTH");
        if (!explicit and (public or !redaction.isSensitiveKey(name))) continue;
        try items.put(allocator, value, {});
        var parts = std.mem.splitScalar(u8, value, '\n');
        while (parts.next()) |part| {
            const line = if (parts.index != null and std.mem.endsWith(u8, part, "\r")) part[0 .. part.len - 1] else part;
            if (line.len != 0) try items.put(allocator, line, {});
        }
    }
    const result = try allocator.alloc([]const u8, items.count());
    var values = items.keyIterator();
    for (result) |*slot| slot.* = values.next().?.*;
    std.mem.sortUnstable([]const u8, result, {}, secretBefore);
    return result;
}

fn secretBefore(_: void, left: []const u8, right: []const u8) bool {
    if (left[0] != right[0]) return left[0] < right[0];
    return left.len > right.len;
}

fn matching(secrets: []const []const u8, remainder: []const u8) ?usize {
    const first = remainder[0];
    var low: usize = 0;
    var high = secrets.len;
    while (low < high) {
        const mid = low + (high - low) / 2;
        if (secrets[mid][0] < first) low = mid + 1 else high = mid;
    }
    for (secrets[low..]) |secret| {
        if (secret[0] != first) break;
        if (std.mem.startsWith(u8, remainder, secret)) return secret.len;
    }
    return null;
}

test "live output matches the pinned observer across split UTF-8, redaction and tail limits" {
    const Capture = struct {
        bytes: std.ArrayList(u8) = .empty,
        streams: std.ArrayList(Stream) = .empty,

        fn write(context: ?*anyopaque, _: Io, stream: Stream, text: []const u8) !void {
            const capture: *@This() = @ptrCast(@alignCast(context orelse return error.MissingCapture));
            try capture.bytes.appendSlice(std.testing.allocator, text);
            try capture.streams.append(std.testing.allocator, stream);
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var capture: Capture = .{};
    defer capture.bytes.deinit(allocator);
    defer capture.streams.deinit(allocator);
    var environment: std.process.Environ.Map = .init(allocator);
    defer environment.deinit();
    try environment.put("BUILD_TOKEN", "synthetic command material");
    try environment.put("RUN_SETTING", "explicit synth");
    try environment.put("CLAUDE_CODE_CHILD_SESSION", "public-mode");
    try environment.put("API_SECRET", "synthetic first\r\nsynthetic second");
    var observer = try Observer.init(allocator, .{
        .sink = .{ .context = &capture, .write = Capture.write },
        .environment = &environment,
        .sensitive_names = &.{"RUN_SETTING"},
        .maximum_lines = 2,
        .last_lines = 2,
    });
    defer observer.deinit();
    observer.chunk(io, .stdout, "status ");
    observer.chunk(io, .stdout, "\x1b[31mcaf\xc3");
    observer.chunk(io, .stdout, "\xa9 synthetic command ");
    observer.chunk(io, .stdout, "material\x1b[0m\n");
    observer.chunk(io, .stderr, "-----BEGIN PRIVATE KEY-----\nsynthetic pem body\n");
    observer.chunk(io, .stdout, "public-mode explicit synth\n");
    observer.chunk(io, .stderr, "-----END PRIVATE KEY-----\n");
    observer.chunk(io, .stderr, "log synthetic second\n");
    observer.chunk(io, .stdout, "last stdout");
    observer.close(io);
    observer.close(io);
    try std.testing.expectEqual(null, observer.failure);
    try std.testing.expectEqualSlices(Stream, &.{ .stdout, .stdout, .stderr, .stderr, .stderr, .stdout }, capture.streams.items);
    try std.testing.expectEqualStrings(
        "status café [REDACTED]\n" ++
            "public-mode [REDACTED]\n" ++
            live_limit ++
            "… 1 more lines not shown; the last 2 follow\n" ++
            "log [REDACTED]\n" ++
            "last stdout\n",
        capture.bytes.items,
    );
}

test "live output strips control sequences across chunk boundaries and closes a UTF-8 tail" {
    const Capture = struct {
        bytes: std.ArrayList(u8) = .empty,

        fn write(context: ?*anyopaque, _: Io, _: Stream, text: []const u8) !void {
            const capture: *@This() = @ptrCast(@alignCast(context orelse return error.MissingCapture));
            try capture.bytes.appendSlice(std.testing.allocator, text);
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var capture: Capture = .{};
    defer capture.bytes.deinit(allocator);
    var observer = try Observer.init(allocator, .{ .sink = .{ .context = &capture, .write = Capture.write } });
    defer observer.deinit();
    observer.chunk(io, .stdout, "check\x1b[3");
    observer.chunk(io, .stdout, "1m: \x1b]1;synthetic");
    observer.chunk(io, .stdout, "\x1b");
    observer.chunk(io, .stdout, "\\ok\npartial\xe2\x82");
    observer.close(io);
    try std.testing.expectEqual(null, observer.failure);
    try std.testing.expectEqualStrings("check: ok\npartial\xef\xbf\xbd\n", capture.bytes.items);
}

test "live output withholds a value when injected and native credentials overlap" {
    const Capture = struct {
        bytes: std.ArrayList(u8) = .empty,

        fn write(context: ?*anyopaque, _: Io, _: Stream, text: []const u8) !void {
            const capture: *@This() = @ptrCast(@alignCast(context orelse return error.MissingCapture));
            try capture.bytes.appendSlice(std.testing.allocator, text);
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var capture: Capture = .{};
    defer capture.bytes.deinit(allocator);
    var environment: std.process.Environ.Map = .init(allocator);
    defer environment.deinit();
    try environment.put("BUILD_TOKEN", "fixture sk-abcdefgh remainder");
    var observer = try Observer.init(allocator, .{ .environment = &environment, .sink = .{ .context = &capture, .write = Capture.write } });
    defer observer.deinit();
    observer.chunk(io, .stdout, "before fixture sk-abcdefgh remainder after\n");
    observer.chunk(io, .stdout, "ready\n");
    observer.close(io);
    try std.testing.expectEqual(null, observer.failure);
    try std.testing.expectEqualStrings("[REDACTED]\nready\n", capture.bytes.items);
}
