// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bounded single-request framing from smithers-ffi `atomic_protocol.rs`.
//! The injected backend owns operation validation and filesystem policy.

const std = @import("std");
pub const rejection = @import("atomic_protocol/rejection.zig");

pub const protocol = "flows-atomic/1";
pub const hard_limit = 256 * 1024 * 1024;
const request_header_limit = 256;
const response_header_bytes = 64;
const request_json_depth = 127;
const response_json_depth = 255;
const oversized_response = "{\"code\":\"EFBIG\",\"message\":\"response exceeds limit\",\"ok\":false}";

pub const Limits = struct {
    request: usize,
    content: usize,
    response: usize,

    fn admits(self: Limits, length: usize) bool {
        return self.request <= hard_limit and self.content <= hard_limit and
            self.response <= hard_limit and length <= self.request;
    }
};

pub const RequestError = error{
    RequestExceedsHardLimit,
    MissingFrame,
    FrameHeaderTooLong,
    InvalidFrameHeader,
    InvalidFrameProtocol,
    InvalidFrameLimit,
    FrameLimitExceeded,
    InvalidRequestJson,
} || std.Io.Reader.ShortError || std.mem.Allocator.Error;

pub const Request = struct {
    limits: Limits,
    message: Message,

    pub fn deinit(self: Request) void {
        self.message.deinit();
    }

    pub fn value(self: Request) std.json.Value {
        return self.message.document.value;
    }
};

const Message = struct {
    allocator: std.mem.Allocator,
    bytes: []u8,
    document: std.json.Parsed(std.json.Value),

    fn deinit(self: Message) void {
        self.document.deinit();
        self.allocator.free(self.bytes);
    }
};

pub const BackendResult = union(enum) {
    success: std.json.Value,
    failure: rejection.Failure,
};

/// Returned values and descriptions must live through serialization.
/// Transient backend results can use the request-scoped allocator.
pub const Backend = struct {
    context: *anyopaque,
    platform: rejection.Platform,
    run: *const fn (*anyopaque, std.mem.Allocator, std.json.Value, Limits) std.mem.Allocator.Error!BackendResult,
};

/// Read exactly one frame through EOF before handing the JSON to a backend.
pub fn readRequest(allocator: std.mem.Allocator, input: *std.Io.Reader) RequestError!Request {
    const bytes = input.allocRemaining(allocator, .limited(hard_limit + request_header_limit)) catch |err| switch (err) {
        error.StreamTooLong => return error.RequestExceedsHardLimit,
        else => |e| return e,
    };
    errdefer allocator.free(bytes);
    const newline = std.mem.findScalar(u8, bytes, '\n') orelse return error.MissingFrame;
    if (newline > request_header_limit) return error.FrameHeaderTooLong;
    const header = bytes[0..newline];
    if (!std.unicode.utf8ValidateSlice(header)) return error.InvalidFrameHeader;
    var fields = std.mem.splitScalar(u8, header, ' ');
    if (!std.mem.eql(u8, fields.first(), protocol)) return error.InvalidFrameProtocol;
    var raw: [4][]const u8 = undefined;
    for (&raw) |*field| field.* = fields.next() orelse return error.InvalidFrameProtocol;
    if (fields.next() != null) return error.InvalidFrameProtocol;
    const length = decimal(raw[0], true) orelse return error.InvalidFrameLimit;
    const limits: Limits = .{
        .request = decimal(raw[1], true) orelse return error.InvalidFrameLimit,
        .content = decimal(raw[2], true) orelse return error.InvalidFrameLimit,
        .response = decimal(raw[3], true) orelse return error.InvalidFrameLimit,
    };
    const body = bytes[newline + 1 ..];
    if (!limits.admits(length) or body.len != length) return error.FrameLimitExceeded;
    const document = parseJson(allocator, body, request_json_depth) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRequestJson,
    };
    errdefer document.deinit();
    if (!finiteNumbers(document.value)) return error.InvalidRequestJson;
    return .{ .limits = limits, .message = .{ .allocator = allocator, .bytes = bytes, .document = document } };
}

/// Frame an already serialized JSON request for a helper. The caller owns the stream.
pub fn writeRequest(output: *std.Io.Writer, body: []const u8, limits: Limits) (std.Io.Writer.Error || error{FrameLimitExceeded})!void {
    if (!limits.admits(body.len)) return error.FrameLimitExceeded;
    try output.print(protocol ++ " {d} {d} {d} {d}\n", .{ body.len, limits.request, limits.content, limits.response });
    try output.writeAll(body);
    try output.flush();
}

pub const ExchangeError = RequestError || std.Io.Writer.Error || error{InvalidResponseJson};

/// Serve one request with the pinned response envelope and EFBIG fallback.
pub fn exchange(allocator: std.mem.Allocator, input: *std.Io.Reader, output: *std.Io.Writer, backend: Backend) ExchangeError!void {
    const request = try readRequest(allocator, input);
    defer request.deinit();
    const transient = request.message.document.arena.allocator();
    const result = try backend.run(backend.context, transient, request.value(), request.limits);
    var body: BoundedBody = .{ .allocator = allocator, .ceiling = request.limits.response };
    defer body.bytes.deinit(allocator);
    var json: std.json.Stringify = .{ .writer = &body.writer };
    writeResult(transient, &json, request.value(), backend.platform, result) catch |err| switch (err) {
        error.WriteFailed => {
            if (body.out_of_memory) return error.OutOfMemory;
            // This control response is emitted even when the ceiling is smaller.
            return writeResponse(output, oversized_response);
        },
        else => |e| return e,
    };
    return writeResponse(output, body.bytes.items);
}

fn writeResponse(output: *std.Io.Writer, body: []const u8) std.Io.Writer.Error!void {
    try output.print(protocol ++ " {d}\n", .{body.len});
    try output.writeAll(body);
    try output.flush();
}

fn writeResult(allocator: std.mem.Allocator, json: *std.json.Stringify, request: std.json.Value, platform: rejection.Platform, result: BackendResult) (std.Io.Writer.Error || std.mem.Allocator.Error || error{InvalidResponseJson})!void {
    switch (result) {
        .failure => |failure| {
            if (!std.unicode.utf8ValidateSlice(failure.message)) return error.InvalidResponseJson;
            try json.write(rejection.classify(platform, request, failure));
        },
        .success => |value| {
            try json.beginObject();
            try json.objectField("ok");
            try json.write(true);
            try json.objectField("value");
            try writeValue(allocator, json, value, response_json_depth - 1);
            try json.endObject();
        },
    }
}

fn writeValue(allocator: std.mem.Allocator, json: *std.json.Stringify, value: std.json.Value, depth: usize) (std.Io.Writer.Error || std.mem.Allocator.Error || error{InvalidResponseJson})!void {
    switch (value) {
        .object => |object| {
            if (depth == 0) return error.InvalidResponseJson;
            try json.beginObject();
            var fields = object.iterator();
            while (fields.next()) |field| {
                if (!std.unicode.utf8ValidateSlice(field.key_ptr.*)) return error.InvalidResponseJson;
                try json.objectField(field.key_ptr.*);
                try writeValue(allocator, json, field.value_ptr.*, depth - 1);
            }
            try json.endObject();
        },
        .array => |array| {
            if (depth == 0) return error.InvalidResponseJson;
            try json.beginArray();
            for (array.items) |item| try writeValue(allocator, json, item, depth - 1);
            try json.endArray();
        },
        .number_string => |number| {
            if (number.len == 0 or !std.ascii.isDigit(number[number.len - 1]) or
                !(number[0] == '-' or std.ascii.isDigit(number[0])) or !try std.json.validate(allocator, number))
                return error.InvalidResponseJson;
            if (!finiteNumbers(value)) return error.InvalidResponseJson;
            try json.write(value);
        },
        .string => |string| {
            if (!std.unicode.utf8ValidateSlice(string)) return error.InvalidResponseJson;
            try json.write(value);
        },
        .float => |float| {
            if (!std.math.isFinite(float)) return error.InvalidResponseJson;
            try json.write(value);
        },
        .integer, .null, .bool => try json.write(value),
    }
}

const BoundedBody = struct {
    allocator: std.mem.Allocator,
    ceiling: usize,
    bytes: std.ArrayList(u8) = .empty,
    writer: std.Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    out_of_memory: bool = false,

    fn drain(writer: *std.Io.Writer, parts: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *BoundedBody = @fieldParentPtr("writer", writer);
        const last = parts[parts.len - 1];
        const prefix = parts[0 .. parts.len - 1];
        var remaining = self.ceiling - self.bytes.items.len;
        for (prefix) |part| {
            if (part.len > remaining) return error.WriteFailed;
            remaining -= part.len;
        }
        if (last.len > 0 and splat > remaining / last.len) return error.WriteFailed;
        remaining -= last.len * splat;
        const required = self.ceiling - remaining;
        const count = required - self.bytes.items.len;
        if (required > self.bytes.capacity) {
            const grown = @min(self.ceiling, @max(required, self.bytes.capacity + self.bytes.capacity / 2 + 8));
            self.bytes.ensureTotalCapacityPrecise(self.allocator, grown) catch {
                self.out_of_memory = true;
                return error.WriteFailed;
            };
        }
        for (prefix) |part| self.bytes.appendSliceAssumeCapacity(part);
        if (last.len != 0) for (0..splat) |_| self.bytes.appendSliceAssumeCapacity(last);
        return count;
    }
};

pub const ResponseError = error{
    ResponseUnframed,
    ResponseTagUnknown,
    ResponseLengthInvalid,
    ResponseLengthMismatch,
    InvalidResponseJson,
    EnvelopeMalformed,
} || std.Io.Reader.ShortError || std.mem.Allocator.Error;

pub const ReceivedRejection = struct {
    code: ?[]const u8,
    syscall: ?[]const u8,
    bad_argument: bool,
    message: ?[]const u8,

    pub fn errno(self: ReceivedRejection) ?rejection.Code {
        const code = self.code orelse return null;
        return std.meta.stringToEnum(rejection.Code, code);
    }
};

pub const Response = struct {
    result: union(enum) { success: ?std.json.Value, failure: ReceivedRejection },
    message: Message,

    pub fn deinit(self: Response) void {
        self.message.deinit();
    }
};

/// Read one bounded reply with the protocol's client-side envelope checks.
pub fn readResponse(allocator: std.mem.Allocator, input: *std.Io.Reader, ceiling: usize) ResponseError!Response {
    var header: [response_header_bytes]u8 = undefined;
    var newline: usize = 0;
    while (newline < header.len) : (newline += 1) {
        input.readSliceAll(header[newline..][0..1]) catch |err| switch (err) {
            error.EndOfStream => return error.ResponseUnframed,
            error.ReadFailed => return error.ReadFailed,
        };
        if (header[newline] == '\n') break;
    } else return error.ResponseUnframed;
    var fields = std.mem.splitScalar(u8, header[0..newline], ' ');
    if (!std.mem.eql(u8, fields.first(), protocol)) return error.ResponseTagUnknown;
    const declared = fields.next() orelse return error.ResponseTagUnknown;
    if (fields.next() != null) return error.ResponseTagUnknown;
    const length = decimal(declared, false) orelse return error.ResponseLengthInvalid;
    if (length > ceiling or length > hard_limit) return error.ResponseLengthInvalid;
    const body = input.allocRemaining(allocator, .limited(length)) catch |err| switch (err) {
        error.StreamTooLong => return error.ResponseLengthMismatch,
        else => |e| return e,
    };
    errdefer allocator.free(body);
    if (body.len != length) return error.ResponseLengthMismatch;
    const document = try parseJson(allocator, body, response_json_depth);
    errdefer document.deinit();
    const value = document.value;
    if (value != .object) return error.EnvelopeMalformed;
    const ok = rejection.field(value, "ok");
    if (ok != .bool) return error.EnvelopeMalformed;
    const code = try optionalString(value.object.get("code"), true);
    const syscall = try optionalString(value.object.get("syscall"), true);
    const description = try optionalString(value.object.get("message"), false);
    const bad_argument = if (value.object.get("badArgument")) |field|
        switch (field) {
            .bool => |b| b,
            else => return error.EnvelopeMalformed,
        }
    else
        false;
    return .{
        .result = if (ok.bool) .{ .success = value.object.get("value") } else .{ .failure = .{
            .code = code,
            .syscall = syscall,
            .bad_argument = bad_argument,
            .message = description,
        } },
        .message = .{ .allocator = allocator, .bytes = body, .document = document },
    };
}

fn optionalString(value: ?std.json.Value, nullable: bool) error{EnvelopeMalformed}!?[]const u8 {
    const field = value orelse return null;
    return switch (field) {
        .string => |string| string,
        .null => if (nullable) null else error.EnvelopeMalformed,
        else => error.EnvelopeMalformed,
    };
}

fn decimal(raw: []const u8, allow_plus: bool) ?usize {
    if (raw.len == 0) return null;
    const digits = if (allow_plus and raw[0] == '+') raw[1..] else raw;
    if (digits.len == 0) return null;
    for (digits) |digit| {
        if (!std.ascii.isDigit(digit)) return null;
    }
    return std.fmt.parseInt(usize, digits, 10) catch |err| switch (err) {
        error.Overflow, error.InvalidCharacter => null,
    };
}

fn parseJson(allocator: std.mem.Allocator, body: []const u8, depth: usize) (std.mem.Allocator.Error || error{InvalidResponseJson})!std.json.Parsed(std.json.Value) {
    if (!nestingAdmitted(body, depth) or !std.unicode.utf8ValidateSlice(body))
        return error.InvalidResponseJson;
    return std.json.parseFromSlice(std.json.Value, allocator, body, .{ .duplicate_field_behavior = .use_last }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidResponseJson,
    };
}

fn nestingAdmitted(bytes: []const u8, max: usize) bool {
    var depth: usize = 0;
    var quoted = false;
    var escaped = false;
    for (bytes) |byte| {
        if (quoted) {
            if (escaped) {
                escaped = false;
            } else if (byte == '\\') {
                escaped = true;
            } else if (byte == '"') {
                quoted = false;
            }
            continue;
        }
        switch (byte) {
            '"' => quoted = true,
            '[', '{' => {
                if (depth == max) return false;
                depth += 1;
            },
            ']', '}' => {
                if (depth == 0) return false;
                depth -= 1;
            },
            else => {},
        }
    }
    return depth == 0 and !quoted;
}

fn finiteNumbers(value: std.json.Value) bool {
    switch (value) {
        .array => |array| for (array.items) |item| {
            if (!finiteNumbers(item)) return false;
        },
        .object => |object| for (object.values()) |item| {
            if (!finiteNumbers(item)) return false;
        },
        .number_string => |number| {
            const float = std.fmt.parseFloat(f64, number) catch return false;
            return std.math.isFinite(float);
        },
        else => {},
    }
    return true;
}

test "pinned frame round trips a Windows path and shares both ceilings with its backend" {
    const Handler = struct {
        calls: usize = 0,

        fn run(context: *anyopaque, allocator: std.mem.Allocator, request: std.json.Value, limits: Limits) std.mem.Allocator.Error!BackendResult {
            const self: *@This() = @ptrCast(@alignCast(context));
            self.calls += 1;
            const path = rejection.field(request, "path");
            if (limits.content != 512 or limits.response != 256 or path != .string or
                !std.mem.eql(u8, path.string, "C:\\workspace\\file"))
                return .{ .failure = .{ .code = .EINVAL, .message = "unexpected fixture inputs" } };
            var stat: std.json.ObjectMap = .empty;
            try stat.put(allocator, "type", .{ .string = "File" });
            return .{ .success = .{ .object = stat } };
        }
    };
    const allocator = std.testing.allocator;
    var frame: std.Io.Writer.Allocating = .init(allocator);
    defer frame.deinit();
    const body =
        \\{"operation":"stat","path":"C:\\workspace\\file"}
    ;
    try writeRequest(&frame.writer, body, .{ .request = 1024, .content = 512, .response = 256 });
    try std.testing.expectEqualStrings(protocol ++ " 49 1024 512 256\n" ++ body, frame.written());
    var input: std.Io.Reader = .fixed(frame.written());
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    var handler: Handler = .{};
    try exchange(allocator, &input, &output.writer, .{ .context = &handler, .platform = .windows, .run = Handler.run });
    try std.testing.expectEqual(@as(usize, 1), handler.calls);
    try std.testing.expectEqualStrings(protocol ++ " 35\n{\"ok\":true,\"value\":{\"type\":\"File\"}}", output.written());
    var reply: std.Io.Reader = .fixed(output.written());
    const parsed = try readResponse(allocator, &reply, 256);
    defer parsed.deinit();
    try std.testing.expectEqualStrings("File", parsed.result.success.?.object.get("type").?.string);
}

test "malformed requests never reach a backend or write a response" {
    const Handler = struct {
        fn run(context: *anyopaque, _: std.mem.Allocator, _: std.json.Value, _: Limits) std.mem.Allocator.Error!BackendResult {
            const calls: *usize = @ptrCast(@alignCast(context));
            calls.* += 1;
            return .{ .success = .null };
        }
    };
    const cases = [_]struct { []const u8, RequestError }{
        .{ "", error.MissingFrame },
        .{ &(@as([257]u8, @splat('x')) ++ "\n{}".*), error.FrameHeaderTooLong },
        .{ "\xff 2 2 2 2\n{}", error.InvalidFrameHeader },
        .{ "other/1 2 2 2 2\n{}", error.InvalidFrameProtocol },
        .{ protocol ++ " 2 2 2\n{}", error.InvalidFrameProtocol },
        .{ protocol ++ " 2 2 2  2\n{}", error.InvalidFrameProtocol },
        .{ protocol ++ " invalid 2 2 2\n{}", error.InvalidFrameLimit },
        .{ protocol ++ " -2 2 2 2\n{}", error.InvalidFrameLimit },
        .{ protocol ++ " 2 1 2 2\n{}", error.FrameLimitExceeded },
        .{ protocol ++ " 2 2 2 2\n{", error.FrameLimitExceeded },
        .{ protocol ++ " 2 2 2 2\n{}extra", error.FrameLimitExceeded },
        .{ protocol ++ " 2 268435457 2 2\n{}", error.FrameLimitExceeded },
        .{ protocol ++ " 2 2 268435457 2\n{}", error.FrameLimitExceeded },
        .{ protocol ++ " 2 2 2 268435457\n{}", error.FrameLimitExceeded },
        .{ protocol ++ " 1 2 2 2\n{", error.InvalidRequestJson },
        .{ protocol ++ " 5 5 0 2\n1e400", error.InvalidRequestJson },
        .{ &(protocol.* ++ " 256 256 0 2\n".* ++ @as([128]u8, @splat('[')) ++ @as([128]u8, @splat(']'))), error.InvalidRequestJson },
    };
    var calls: usize = 0;
    for (cases) |case| {
        var input: std.Io.Reader = .fixed(case[0]);
        var output: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer output.deinit();
        try std.testing.expectError(case[1], exchange(std.testing.allocator, &input, &output.writer, .{
            .context = &calls,
            .platform = .unix,
            .run = Handler.run,
        }));
        try std.testing.expectEqualStrings("", output.written());
    }
    try std.testing.expectEqual(@as(usize, 0), calls);
}

test "request parser admits Rust unsigned plus prefix and ordinary JSON whitespace" {
    var input: std.Io.Reader = .fixed(protocol ++ " +7 007 +0 128\n [\"\" ] ");
    const request = try readRequest(std.testing.allocator, &input);
    defer request.deinit();
    try std.testing.expectEqual(@as(usize, 7), request.limits.request);
    try std.testing.expectEqual(@as(usize, 0), request.limits.content);
    try std.testing.expectEqualStrings("", request.value().array.items[0].string);
}

test "backend rejection serializes the typed errno, syscall, and argument flag" {
    const Handler = struct {
        fn run(_: *anyopaque, _: std.mem.Allocator, _: std.json.Value, _: Limits) std.mem.Allocator.Error!BackendResult {
            return .{ .failure = .{ .code = .EINVAL, .message = "unsupported flag" } };
        }
    };
    const body = "{\"operation\":\"writeFile\",\"options\":{\"flag\":\"bad\"}}";
    const allocator = std.testing.allocator;
    var frame: std.Io.Writer.Allocating = .init(allocator);
    defer frame.deinit();
    try writeRequest(&frame.writer, body, .{ .request = 128, .content = 64, .response = 128 });
    var input: std.Io.Reader = .fixed(frame.written());
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    var context: u8 = 0;
    try exchange(allocator, &input, &output.writer, .{ .context = &context, .platform = .unix, .run = Handler.run });
    const payload = "{\"badArgument\":true,\"code\":\"EINVAL\",\"message\":\"unsupported flag\",\"ok\":false,\"syscall\":\"open\"}";
    const expected = try std.fmt.allocPrint(allocator, protocol ++ " {d}\n{s}", .{ payload.len, payload });
    defer allocator.free(expected);
    try std.testing.expectEqualStrings(expected, output.written());
    var reply: std.Io.Reader = .fixed(output.written());
    const parsed = try readResponse(allocator, &reply, 128);
    defer parsed.deinit();
    try std.testing.expectEqual(rejection.Code.EINVAL, parsed.result.failure.errno().?);
    try std.testing.expect(parsed.result.failure.bad_argument);
}

test "response ceiling measures encoded bytes and always emits the original EFBIG control frame" {
    const Handler = struct {
        fn run(_: *anyopaque, _: std.mem.Allocator, _: std.json.Value, _: Limits) std.mem.Allocator.Error!BackendResult {
            return .{ .success = .{ .string = "é\n" } };
        }
    };
    const allocator = std.testing.allocator;
    const payload = "{\"ok\":true,\"value\":\"é\\n\"}";
    var context: u8 = 0;
    for ([_]usize{ payload.len, payload.len - 1, 0 }) |ceiling| {
        const frame = try std.fmt.allocPrint(allocator, protocol ++ " 2 2 0 {d}\n{{}}", .{ceiling});
        defer allocator.free(frame);
        var input: std.Io.Reader = .fixed(frame);
        var output: std.Io.Writer.Allocating = .init(allocator);
        defer output.deinit();
        try exchange(allocator, &input, &output.writer, .{ .context = &context, .platform = .unix, .run = Handler.run });
        const expected_body = if (ceiling == payload.len) payload else oversized_response;
        const expected = try std.fmt.allocPrint(allocator, protocol ++ " {d}\n{s}", .{ expected_body.len, expected_body });
        defer allocator.free(expected);
        try std.testing.expectEqualStrings(expected, output.written());
    }
}

test "client fails closed on malformed response frames and envelopes" {
    const allocator = std.testing.allocator;
    const cases = [_]struct { []const u8, ResponseError }{
        .{ "", error.ResponseUnframed },
        .{ &(@as([64]u8, @splat('x')) ++ "\n{}".*), error.ResponseUnframed },
        .{ "other/1 2\n{}", error.ResponseTagUnknown },
        .{ protocol ++ " +2\n{}", error.ResponseLengthInvalid },
        .{ protocol ++ " 257\n{}", error.ResponseLengthInvalid },
        .{ protocol ++ " 4\n{}", error.ResponseLengthMismatch },
        .{ protocol ++ " 2\n{}extra", error.ResponseLengthMismatch },
        .{ protocol ++ " 2\n\xffx", error.InvalidResponseJson },
        .{ protocol ++ " 2\n{}", error.EnvelopeMalformed },
        .{ protocol ++ " 23\n{\"ok\":false,\"code\":123}", error.EnvelopeMalformed },
        .{ protocol ++ " 27\n{\"ok\":false,\"message\":null}", error.EnvelopeMalformed },
    };
    for (cases) |case| {
        var input: std.Io.Reader = .fixed(case[0]);
        try std.testing.expectError(case[1], readResponse(allocator, &input, 256));
    }
}

test "output refuses raw JSON injection from an invalid backend number" {
    const Handler = struct {
        fn run(_: *anyopaque, _: std.mem.Allocator, _: std.json.Value, _: Limits) std.mem.Allocator.Error!BackendResult {
            return .{ .success = .{ .number_string = "0,\"extra\":1" } };
        }
    };
    var input: std.Io.Reader = .fixed(protocol ++ " 2 2 0 128\n{}");
    var output: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer output.deinit();
    var context: u8 = 0;
    try std.testing.expectError(error.InvalidResponseJson, exchange(std.testing.allocator, &input, &output.writer, .{
        .context = &context,
        .platform = .unix,
        .run = Handler.run,
    }));
    try std.testing.expectEqualStrings("", output.written());
}

test "client accepts unbuffered one-byte reads and keeps transport errors typed" {
    const ByteStream = struct {
        pending: []const u8,
        reader: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },

        fn stream(reader: *std.Io.Reader, output: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const self: *@This() = @fieldParentPtr("reader", reader);
            if (self.pending.len == 0) return error.EndOfStream;
            if (limit == .nothing) return 0;
            try output.writeByte(self.pending[0]);
            self.pending = self.pending[1..];
            return 1;
        }
    };
    const payload = protocol ++ " 24\n{\"ok\":true,\"value\":\"é\"}";
    var stream: ByteStream = .{ .pending = payload };
    const response = try readResponse(std.testing.allocator, &stream.reader, 32);
    defer response.deinit();
    try std.testing.expectEqualStrings("é", response.result.success.?.string);
    var failing_reader: std.Io.Reader = .failing;
    try std.testing.expectError(error.ReadFailed, readResponse(std.testing.allocator, &failing_reader, 128));
    var failing_writer: std.Io.Writer = .failing;
    try std.testing.expectError(error.WriteFailed, writeRequest(&failing_writer, "{}", .{ .request = 2, .content = 0, .response = 128 }));
}

test "exchange and client release all transient allocations on failure" {
    const Fixture = struct {
        fn run(_: *anyopaque, allocator: std.mem.Allocator, request: std.json.Value, _: Limits) std.mem.Allocator.Error!BackendResult {
            var value: std.json.ObjectMap = .empty;
            try value.put(allocator, "path", rejection.field(request, "path"));
            return .{ .success = .{ .object = value } };
        }

        fn roundTrip(allocator: std.mem.Allocator) !void {
            var input: std.Io.Reader = .fixed(protocol ++ " 18 18 0 128\n{\"path\":\"example\"}");
            var buffer: [128]u8 = undefined;
            var output: std.Io.Writer = .fixed(&buffer);
            var context: u8 = 0;
            try exchange(allocator, &input, &output, .{ .context = &context, .platform = .unix, .run = run });
            var reply: std.Io.Reader = .fixed(output.buffered());
            const parsed = try readResponse(allocator, &reply, 128);
            defer parsed.deinit();
            try std.testing.expectEqualStrings("example", parsed.result.success.?.object.get("path").?.string);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Fixture.roundTrip, .{});
}
