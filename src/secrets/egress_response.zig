//! Owns sanitized response headers and settles a streamed response once.
const std = @import("std");
const headers = @import("egress_headers.zig");
const types = @import("egress_types.zig");
const scrub = @import("scrub.zig");
const sensitive = @import("sensitive.zig");

pub const Completion = struct {
    clock: types.Clock,
    observer: ?types.Telemetry,
    host: []const u8,
    method: []const u8,
    started: u64,
    secrets: usize = 0,
    failure: ?types.Telemetry.Failure = null,

    pub fn settle(completion: Completion, io: std.Io, outcome: types.Outcome, status: u16) void {
        const observer = completion.observer orelse return;
        const ended = completion.clock.millis(completion.clock.context, io);
        observer.observe(observer.context, .{
            .host = completion.host,
            .method = completion.method,
            .outcome = outcome,
            .status = status,
            .secret_count = completion.secrets,
            .duration_ms = ended -| completion.started,
            .failure = completion.failure,
        });
    }
};

const Mode = enum { ready, unreadable, done };

pub const Answer = struct {
    allocator: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    status: u16,
    headers: []const types.Header,
    scrubber: ?scrub.Scrubber,
    response: ?types.Response,
    mode: Mode,
    completion: Completion,

    /// Consume the scrubbed response once. A consumer can release the answer
    /// without reading and the telemetry and transport settle as canceled.
    pub fn readTo(answer: *Answer, io: std.Io, writer: *std.Io.Writer) error{ Broken, Canceled, OutOfMemory }!void {
        if (answer.mode == .done) return;
        if (answer.mode == .unreadable) {
            answer.complete(io, .broken);
            return error.Broken;
        }
        answer.consume(io, writer) catch |err| {
            answer.complete(io, if (err == error.Canceled) .cancelled else .broken);
            return err;
        };
        answer.complete(io, .forwarded);
    }

    pub fn deinit(answer: *Answer, io: std.Io) void {
        if (answer.mode != .done) answer.complete(io, .cancelled);
        answer.arena.deinit();
        answer.* = undefined;
    }

    fn consume(answer: *Answer, io: std.Io, writer: *std.Io.Writer) error{ Broken, Canceled, OutOfMemory }!void {
        const response = answer.response orelse return;
        const reader = response.body orelse return;
        const scrubber = if (answer.scrubber) |*active| active else return error.Broken;
        var stream = try scrub.Stream.init(answer.allocator, scrubber);
        defer stream.deinit();
        var buffer: [16 * 1024]u8 = undefined;
        defer std.crypto.secureZero(u8, &buffer);
        while (true) {
            const size = reader.read(reader.context, io, &buffer) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.ReadFailed => return error.Broken,
            };
            if (size == 0) break;
            if (size > buffer.len) return error.Broken;
            stream.push(writer, buffer[0..size]) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.WriteFailed => return error.Broken,
            };
        }
        stream.finish(writer) catch return error.Broken;
    }

    fn complete(answer: *Answer, io: std.Io, outcome: types.Outcome) void {
        answer.mode = .done;
        answer.release(io);
        answer.completion.settle(io, outcome, answer.status);
    }

    fn release(answer: *Answer, io: std.Io) void {
        if (answer.response) |response| response.release(response.context, io);
        answer.response = null;
        if (answer.scrubber) |*scrubber| scrubber.deinit();
        answer.scrubber = null;
    }
};

/// Takes ownership of the raw response and scrubber on success.
pub fn build(
    allocator: std.mem.Allocator,
    io: std.Io,
    raw: types.Response,
    scrubber: *scrub.Scrubber,
    decodes: types.DecodesContent,
    completion: Completion,
) std.mem.Allocator.Error!Answer {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    const coding = try inspectCodings(allocator, raw.headers, decodes);
    const answered = try answerHeaders(allocator, scratch, raw.headers, scrubber, coding.decoded);
    var copied = completion;
    copied.host = try scratch.dupe(u8, completion.host);
    copied.method = try scratch.dupe(u8, completion.method);
    const unreadable = scrubber.active() and coding.encoded and !coding.decoded;
    var result: Answer = .{
        .allocator = allocator,
        .arena = arena,
        .status = raw.status,
        .headers = answered,
        .scrubber = scrubber.*,
        .response = raw,
        .mode = if (unreadable) .unreadable else .ready,
        .completion = copied,
    };
    if (std.mem.eql(u8, copied.method, "HEAD") or shouldBeEmpty(raw.status)) {
        result.complete(io, .forwarded);
    } else if (unreadable) {
        result.release(io);
    }
    return result;
}

fn shouldBeEmpty(status: u16) bool {
    return status == 204 or status == 205 or status == 304;
}

fn inspectCodings(
    allocator: std.mem.Allocator,
    raw: []const types.Header,
    decodes: types.DecodesContent,
) !struct { encoded: bool, decoded: bool } {
    var codings: std.ArrayList([]const u8) = .empty;
    defer codings.deinit(allocator);
    var secret_bytes: sensitive.Buffers = .init(allocator);
    defer secret_bytes.deinit();
    var encoded = false;
    for (raw) |header| {
        if (!std.ascii.eqlIgnoreCase(header.name, "content-encoding")) continue;
        var pieces = std.mem.splitScalar(u8, header.value, ',');
        while (pieces.next()) |item| {
            const coding = try secret_bytes.dupe(std.mem.trim(u8, item, " \t"));
            for (coding) |*byte| byte.* = std.ascii.toLower(byte.*);
            encoded = encoded or !std.mem.eql(u8, coding, "identity");
            try codings.append(allocator, coding);
        }
    }
    return .{ .encoded = encoded, .decoded = encoded and decodes.decoded(decodes.context, codings.items) };
}

fn answerHeaders(
    allocator: std.mem.Allocator,
    owner: std.mem.Allocator,
    raw: []const types.Header,
    scrubber: *const scrub.Scrubber,
    decoded: bool,
) ![]const types.Header {
    var answer: std.ArrayList(types.Header) = .empty;
    for (raw) |header| {
        if (!headers.validName(header.name) or !headers.validValue(header.value)) continue;
        if (!headers.forwarded(raw, header.name)) continue;
        if (decoded and std.ascii.eqlIgnoreCase(header.name, "content-encoding")) continue;
        const name = try allocator.dupe(u8, header.name);
        defer headers.erase(allocator, name);
        for (name) |*byte| byte.* = std.ascii.toLower(byte.*);
        const sanitized = try scrubber.text(owner, name);
        if (!std.mem.eql(u8, sanitized, name)) continue;
        const value = try scrubber.text(owner, header.value);
        if (!headers.validValue(value)) continue;
        try answer.append(owner, .{ .name = sanitized, .value = value });
    }
    return answer.items;
}
