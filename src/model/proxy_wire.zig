//! Bounded ModelProxy NDJSON records. A completed terminal line ends the body.
const std = @import("std");
const canonical = @import("../canonical.zig");
const event_wire = @import("event_wire.zig");
const failure = @import("failure.zig");
const failure_copy = @import("failure_copy.zig");
const framing = @import("framing.zig");
const route = @import("route.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const options: canonical.Options = .{ .lone_surrogates = .escape, .object_order = .javascript_insertion };

pub const content_type = "application/x-ndjson";
pub const request_id_header = "x-smithers-request-id";
pub const max_line_bytes = 1_048_576;
pub const max_error_body_bytes = 16_384;
pub const Error = Allocator.Error || error{ InvalidProxyLine, ProxyLineTooLarge, TruncatedProxyStream };
pub const WriteError = Error || Io.Writer.Error;

pub const ErrorLine = struct {
    code: failure.ModelErrorCode,
    message: []const u8,
    retryAfterMillis: ?f64 = null,
    resetAtEpochMillis: ?f64 = null,
    resetSource: ?[]const u8 = null,
    quotaScope: ?failure.QuotaScope = null,

    pub fn fromFailure(value: ?failure.ModelError) ErrorLine {
        const err = value orelse return .{ .code = .unknown, .message = failure_copy.modelHeadline(.unknown) };
        return .{
            .code = err.code,
            .message = failure_copy.modelHeadline(err.code),
            .retryAfterMillis = if (err.retryAfterMillis) |number| @floatFromInt(number) else null,
            .resetAtEpochMillis = if (err.resetAtEpochMillis) |number| @floatFromInt(number) else null,
            .resetSource = err.resetSource,
            .quotaScope = err.quotaScope,
        };
    }
};

pub const ErrorBody = struct { code: failure.ModelErrorCode, message: []const u8, requestId: []const u8 };
pub const Terminal = union(enum) { end, failure: ErrorLine };
pub const DecodedErrorBody = struct {
    wire: ErrorBody,
    parsed: std.json.Parsed(Json),

    pub fn deinit(decoded: *DecodedErrorBody) void {
        decoded.parsed.deinit();
        decoded.* = undefined;
    }
};

pub fn requestId(value: []const u8) ?[]const u8 {
    if (value.len == 0 or value.len > 128) return null;
    for (value) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "_.:-", byte) == null) return null;
    }
    return value;
}

pub fn readErrorBody(allocator: Allocator, bytes: []const u8) Error!DecodedErrorBody {
    if (bytes.len > max_error_body_bytes) return error.ProxyLineTooLarge;
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(allocator);
    const valid = try framing.replaceInvalidText(allocator, &output, framing.stripBom(bytes));
    var parsed = try parse(allocator, valid);
    errdefer parsed.deinit();
    const error_body = event_wire.decode(ErrorBody, parsed.arena.allocator(), parsed.value) catch |err| return wireError(err);
    return .{ .wire = error_body, .parsed = parsed };
}

pub fn writeErrorBody(allocator: Allocator, writer: *Io.Writer, body: ErrorBody) WriteError!void {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    var record: std.json.ObjectMap = .empty;
    event_wire.projectFields(arena.allocator(), &record, body) catch |err| return wireError(err);
    canonical.writeWith(allocator, writer, .{ .object = record }, options) catch |err| return encodeError(err);
}

pub fn writeEvent(allocator: Allocator, writer: *Io.Writer, event: route.ModelEvent) WriteError!void {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const value = event_wire.projectEvent(arena.allocator(), event) catch |err| return wireError(err);
    try writeLine(allocator, writer, value);
}

pub fn writeTerminal(allocator: Allocator, writer: *Io.Writer, terminal: Terminal) WriteError!void {
    if (terminal == .end) return writer.writeAll("{\"type\":\"end\"}\n");
    if (!validError(terminal.failure)) return error.InvalidProxyLine;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var record: std.json.ObjectMap = .empty;
    try record.put(scratch, "type", .{ .string = "error" });
    event_wire.projectFields(scratch, &record, terminal.failure) catch |err| return wireError(err);
    try writeLine(allocator, writer, .{ .object = record });
}

fn writeLine(allocator: Allocator, writer: *Io.Writer, value: Json) WriteError!void {
    // Finish and validate a record before touching the response writer.
    const encoded = canonical.serializeWith(allocator, value, options) catch |err| return encodeError(err);
    defer encoded.deinit(allocator);
    if (encoded == .refused) return error.InvalidProxyLine;
    if (encoded.ok.len > max_line_bytes) return error.ProxyLineTooLarge;
    try writer.writeAll(encoded.ok);
    try writer.writeByte('\n');
}

pub const Decoder = struct {
    allocator: Allocator,
    limit: usize,
    pending: std.ArrayList(u8) = .empty,
    decoded: std.ArrayList(u8) = .empty,
    retained: std.heap.ArenaAllocator,
    terminal: ?Terminal = null,
    at_start: bool = true,
    failed: bool = false,

    pub fn init(allocator: Allocator, limit: usize) Decoder {
        return .{ .allocator = allocator, .limit = @min(limit, max_line_bytes), .retained = .init(allocator) };
    }

    pub fn deinit(decoder: *Decoder) void {
        decoder.pending.deinit(decoder.allocator);
        decoder.decoded.deinit(decoder.allocator);
        decoder.retained.deinit();
        decoder.* = undefined;
    }

    pub fn feed(decoder: *Decoder, bytes: []const u8, sink: route.EventSink) anyerror!void {
        if (decoder.failed) return error.InvalidProxyLine;
        errdefer decoder.failed = true;
        var rest = bytes;
        while (rest.len != 0 and decoder.terminal == null) {
            const lf = std.mem.findScalar(u8, rest, '\n');
            const part = rest[0 .. lf orelse rest.len];
            if (part.len > decoder.limit - decoder.pending.items.len) return error.ProxyLineTooLarge;
            if (lf == null or decoder.pending.items.len != 0) {
                try decoder.pending.appendSlice(decoder.allocator, part);
                if (lf == null) return;
                try decoder.accept(decoder.pending.items, sink);
                decoder.pending.clearRetainingCapacity();
            } else try decoder.accept(part, sink);
            rest = rest[lf.? + 1 ..];
        }
    }

    /// The terminal error's strings borrow the decoder until deinit.
    pub fn finish(decoder: *const Decoder) Error!Terminal {
        if (decoder.failed) return error.InvalidProxyLine;
        return decoder.terminal orelse error.TruncatedProxyStream;
    }

    fn accept(decoder: *Decoder, bytes: []const u8, sink: route.EventSink) anyerror!void {
        const raw = if (decoder.at_start) framing.stripBom(bytes) else bytes;
        decoder.at_start = false;
        const text = try framing.replaceInvalidText(decoder.allocator, &decoder.decoded, raw);
        // Effect's NDJSON channel recognizes CR, but only after the proxy's
        // outer byte stream has delivered the entire LF-terminated segment.
        var lines = std.mem.splitScalar(u8, text, '\r');
        while (decoder.terminal == null) {
            const line = lines.next() orelse break;
            if (std.mem.trim(u8, line, " \t").len == 0) continue;
            const parsed = try parse(decoder.allocator, line);
            defer parsed.deinit();
            const value = parsed.value;
            if (value != .object) return error.InvalidProxyLine;
            const tag = value.object.get("type") orelse return error.InvalidProxyLine;
            if (tag != .string) return error.InvalidProxyLine;
            if (std.mem.eql(u8, tag.string, "end")) {
                decoder.terminal = .end;
                return;
            }
            const scratch = parsed.arena.allocator();
            if (std.mem.eql(u8, tag.string, "error")) {
                var err = event_wire.decode(ErrorLine, scratch, value) catch |failure_value| return wireError(failure_value);
                if (!validError(err)) return error.InvalidProxyLine;
                const retained = decoder.retained.allocator();
                err.message = try retained.dupe(u8, err.message);
                if (err.resetSource) |source| err.resetSource = try retained.dupe(u8, source);
                decoder.terminal = .{ .failure = err };
                return;
            }
            const event = event_wire.event(scratch, value) catch |err| return wireError(err);
            try sink.receive(sink.context, event);
        }
    }
};

fn validError(err: ErrorLine) bool {
    if (err.retryAfterMillis) |retry| if (!std.math.isFinite(retry) or retry < 0) return false;
    if (err.resetAtEpochMillis) |reset| if (!std.math.isFinite(reset)) return false;
    return true;
}

fn parse(allocator: Allocator, input: []const u8) Error!std.json.Parsed(Json) {
    return canonical.parseDocumentWith(allocator, input, options) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.CanonicalMalformed => error.InvalidProxyLine,
    };
}

fn wireError(err: event_wire.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidProxyLine,
    };
}

fn encodeError(err: canonical.CanonicalError) WriteError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.WriteFailed => error.WriteFailed,
        else => error.InvalidProxyLine,
    };
}

test {
    _ = @import("proxy_wire_conformance.zig");
}
