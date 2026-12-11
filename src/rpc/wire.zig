//! Effect RPC 4.1.1 JSON envelopes for Smithers' NDJSON mounts.
const std = @import("std");
const canonical = @import("../canonical.zig");
const json = @import("json.zig");

pub const Json = json.Json;
pub const Limits = json.Limits;
pub const DecodeError = json.DecodeError;
pub const EncodeError = canonical.CanonicalError || error{InvalidPayload};
pub const Ndjson = @import("ndjson.zig").Decoder;

pub const Id = union(enum) {
    text: []const u8,
    number: i64,

    pub fn decode(value: Json) error{InvalidPayload}!Id {
        return if (value == .string) .{ .text = value.string } else .{ .number = try json.integer(value) };
    }

    pub fn eql(a: Id, b: Id) bool {
        if (a == .text and b == .text) return std.mem.eql(u8, a.text, b.text);
        if (a == .number and b == .number) return a.number == b.number;
        return false;
    }

    pub fn jsonStringify(id: Id, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (id) {
            .text => |text| try stream.write(text),
            .number => |number| try stream.write(number),
        }
    }

    fn validate(id: Id) error{InvalidPayload}!void {
        switch (id) {
            .text => |text| try validateText(text),
            .number => |n| if (n < -json.max_safe_integer or n > json.max_safe_integer) return error.InvalidPayload,
        }
    }
};

pub const Header = [2][]const u8;
pub const Request = struct {
    id: Id,
    tag: []const u8,
    payload: Json,
    headers: []const Header = &.{},
    notification: bool = false,
    discard: bool = false,
    trace_id: ?[]const u8 = null,
    span_id: ?[]const u8 = null,
    sampled: ?bool = null,
};

pub const ClientMessage = union(enum) { request: Request, ack: Id, interrupt: Id, ping, eof };

pub const Failure = union(enum) { fail: Json, die: Json, interrupt: ?i64 };
pub const Exit = union(enum) { success: Json, failure: []const Failure };
pub const ResponseExit = struct { id: Id, exit: Exit };
pub const Chunk = struct { id: Id, values: []const Json };
pub const ProtocolFailure = struct { ids: ?[]const Id, detail: Json };
pub const ServerMessage = union(enum) {
    request: Request,
    chunk: Chunk,
    exit: ResponseExit,
    protocol_error: ProtocolFailure,
    defect: Json,
    pong,
};

pub const OwnedClient = std.json.Parsed(ClientMessage);
pub const OwnedServer = std.json.Parsed(ServerMessage);

pub fn decodeClient(allocator: std.mem.Allocator, input: []const u8, limits: Limits) DecodeError!OwnedClient {
    const document = try json.parse(allocator, input, limits);
    errdefer document.deinit();
    const arena = document.arena.allocator();
    const record = try json.object(document.value);
    const tag = try json.field(record, "_tag");
    const value: ClientMessage = if (std.mem.eql(u8, tag, "Request"))
        .{ .request = try decodeRequest(arena, record) }
    else if (std.mem.eql(u8, tag, "Ack"))
        .{ .ack = try requestId(record) }
    else if (std.mem.eql(u8, tag, "Interrupt"))
        .{ .interrupt = try requestId(record) }
    else if (std.mem.eql(u8, tag, "Ping"))
        .ping
    else if (std.mem.eql(u8, tag, "Eof"))
        .eof
    else
        return error.InvalidPayload;
    return .{ .arena = document.arena, .value = value };
}

pub fn decodeServer(allocator: std.mem.Allocator, input: []const u8, limits: Limits) DecodeError!OwnedServer {
    const document = try json.parse(allocator, input, limits);
    errdefer document.deinit();
    const arena = document.arena.allocator();
    const record = try json.object(document.value);
    const tag = try json.field(record, "_tag");
    const value: ServerMessage = if (std.mem.eql(u8, tag, "Request"))
        .{ .request = try decodeRequest(arena, record) }
    else if (std.mem.eql(u8, tag, "Chunk"))
        .{ .chunk = try decodeChunk(record) }
    else if (std.mem.eql(u8, tag, "Exit"))
        .{ .exit = .{ .id = try requestId(record), .exit = try decodeExit(arena, try json.require(record, "exit")) } }
    else if (std.mem.eql(u8, tag, "Defect"))
        .{ .defect = try json.require(record, "defect") }
    else if (std.mem.eql(u8, tag, "ClientProtocolError"))
        .{ .protocol_error = try decodeProtocolFailure(arena, record) }
    else if (std.mem.eql(u8, tag, "Pong"))
        .pong
    else
        return error.InvalidPayload;
    return .{ .arena = document.arena, .value = value };
}

fn requestId(record: json.Object) error{InvalidPayload}!Id {
    return Id.decode(try json.require(record, "requestId"));
}

fn flag(record: json.Object, key: []const u8, must_true: bool) error{InvalidPayload}!?bool {
    const value = record.get(key) orelse return null;
    if (value != .bool or (must_true and !value.bool)) return error.InvalidPayload;
    return value.bool;
}

fn decodeRequest(arena: std.mem.Allocator, record: json.Object) DecodeError!Request {
    const value = try json.require(record, "headers");
    if (value != .array) return error.InvalidPayload;
    const headers = try arena.alloc(Header, value.array.items.len);
    for (value.array.items, headers) |header, *slot| {
        if (header != .array or header.array.items.len != 2) return error.InvalidPayload;
        slot.* = .{ try json.string(header.array.items[0]), try json.string(header.array.items[1]) };
    }
    const tag = try json.field(record, "tag");
    if (tag.len == 0) return error.InvalidPayload;
    return .{
        .id = try Id.decode(try json.require(record, "id")),
        .tag = tag,
        .payload = try json.require(record, "payload"),
        .headers = headers,
        .notification = (try flag(record, "isNotification", true)) orelse false,
        .discard = (try flag(record, "discard", true)) orelse false,
        .trace_id = try json.optional(record, "traceId"),
        .span_id = try json.optional(record, "spanId"),
        .sampled = try flag(record, "sampled", false),
    };
}

fn decodeChunk(record: json.Object) DecodeError!Chunk {
    const values = try json.require(record, "values");
    if (values != .array or values.array.items.len == 0) return error.InvalidPayload;
    return .{ .id = try requestId(record), .values = values.array.items };
}

fn decodeExit(arena: std.mem.Allocator, value: Json) DecodeError!Exit {
    const record = try json.object(value);
    const tag = try json.field(record, "_tag");
    if (std.mem.eql(u8, tag, "Success")) return .{ .success = try json.require(record, "value") };
    if (!std.mem.eql(u8, tag, "Failure")) return error.InvalidPayload;
    const cause = try json.require(record, "cause");
    if (cause != .array) return error.InvalidPayload;
    const reasons = try arena.alloc(Failure, cause.array.items.len);
    for (cause.array.items, reasons) |item, *slot| {
        const reason = try json.object(item);
        const kind = try json.field(reason, "_tag");
        if (std.mem.eql(u8, kind, "Fail")) {
            slot.* = .{ .fail = try json.require(reason, "error") };
        } else if (std.mem.eql(u8, kind, "Die")) {
            slot.* = .{ .die = try json.require(reason, "defect") };
        } else if (std.mem.eql(u8, kind, "Interrupt")) {
            const fiber = reason.get("fiberId") orelse .null;
            slot.* = .{ .interrupt = if (fiber == .null) null else try json.integer(fiber) };
        } else return error.InvalidPayload;
    }
    return .{ .failure = reasons };
}

fn decodeProtocolFailure(arena: std.mem.Allocator, record: json.Object) DecodeError!ProtocolFailure {
    const detail = try json.require(record, "error");
    if (record.get("requestIds")) |value| {
        if (value != .array) return error.InvalidPayload;
        const ids = try arena.alloc(Id, value.array.items.len);
        for (value.array.items, ids) |item, *id| id.* = try Id.decode(item);
        return .{ .ids = ids, .detail = detail };
    }
    return .{ .ids = null, .detail = detail };
}

pub fn writeClient(allocator: std.mem.Allocator, writer: *std.Io.Writer, message: ClientMessage) EncodeError!void {
    switch (message) {
        .request => |request| try writeRequest(allocator, writer, request),
        .ack => |id| {
            try id.validate();
            try writeSimple(writer, .{ ._tag = "Ack", .requestId = id });
        },
        .interrupt => |id| {
            try id.validate();
            try writeSimple(writer, .{ ._tag = "Interrupt", .requestId = id });
        },
        .ping => try writeSimple(writer, .{ ._tag = "Ping" }),
        .eof => try writeSimple(writer, .{ ._tag = "Eof" }),
    }
    try writer.writeByte('\n');
}

pub fn writeServer(allocator: std.mem.Allocator, writer: *std.Io.Writer, message: ServerMessage) EncodeError!void {
    switch (message) {
        .request => |request| try writeRequest(allocator, writer, request),
        .chunk => |chunk| try writeChunk(allocator, writer, chunk),
        .exit => |exit| try writeExit(allocator, writer, exit),
        .protocol_error => |info| {
            if (info.ids) |ids| for (ids) |id| try id.validate();
            var stream: std.json.Stringify = .{ .writer = writer };
            try stream.beginObject();
            try writeField(&stream, "_tag", "ClientProtocolError");
            try writeRaw(allocator, &stream, "error", info.detail);
            if (info.ids) |ids| try writeField(&stream, "requestIds", ids);
            try stream.endObject();
        },
        .defect => |detail| {
            var stream: std.json.Stringify = .{ .writer = writer };
            try stream.beginObject();
            try writeField(&stream, "_tag", "Defect");
            try writeRaw(allocator, &stream, "defect", detail);
            try stream.endObject();
        },
        .pong => try writeSimple(writer, .{ ._tag = "Pong" }),
    }
    try writer.writeByte('\n');
}

fn writeSimple(writer: *std.Io.Writer, value: anytype) std.Io.Writer.Error!void {
    try std.json.Stringify.value(value, .{}, writer);
}

fn writeField(stream: *std.json.Stringify, name: []const u8, value: anytype) std.Io.Writer.Error!void {
    try stream.objectField(name);
    try stream.write(value);
}

fn writeRaw(allocator: std.mem.Allocator, stream: *std.json.Stringify, name: []const u8, value: Json) EncodeError!void {
    try stream.objectField(name);
    try stream.beginWriteRaw();
    try canonical.write(allocator, stream.writer, value);
    stream.endWriteRaw();
}

fn writeRequest(allocator: std.mem.Allocator, writer: *std.Io.Writer, request: Request) EncodeError!void {
    if (request.tag.len == 0) return error.InvalidPayload;
    try request.id.validate();
    try validateText(request.tag);
    if (request.trace_id) |trace| try validateText(trace);
    if (request.span_id) |span| try validateText(span);
    for (request.headers) |header| {
        try validateText(header[0]);
        try validateText(header[1]);
    }
    var stream: std.json.Stringify = .{ .writer = writer };
    try stream.beginObject();
    try writeField(&stream, "_tag", "Request");
    try writeField(&stream, "id", request.id);
    try writeField(&stream, "tag", request.tag);
    try writeRaw(allocator, &stream, "payload", request.payload);
    try writeField(&stream, "headers", request.headers);
    if (request.notification) try writeField(&stream, "isNotification", true);
    if (request.discard) try writeField(&stream, "discard", true);
    if (request.trace_id) |trace| try writeField(&stream, "traceId", trace);
    if (request.span_id) |span| try writeField(&stream, "spanId", span);
    if (request.sampled) |sampled| try writeField(&stream, "sampled", sampled);
    try stream.endObject();
}

fn validateText(text: []const u8) error{InvalidPayload}!void {
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidPayload;
}

fn writeChunk(allocator: std.mem.Allocator, writer: *std.Io.Writer, chunk: Chunk) EncodeError!void {
    if (chunk.values.len == 0) return error.InvalidPayload;
    try chunk.id.validate();
    var stream: std.json.Stringify = .{ .writer = writer };
    try stream.beginObject();
    try writeField(&stream, "_tag", "Chunk");
    try writeField(&stream, "requestId", chunk.id);
    try stream.objectField("values");
    try stream.beginArray();
    for (chunk.values) |value| {
        try stream.beginWriteRaw();
        try canonical.write(allocator, stream.writer, value);
        stream.endWriteRaw();
    }
    try stream.endArray();
    try stream.endObject();
}

fn writeExit(allocator: std.mem.Allocator, writer: *std.Io.Writer, response: ResponseExit) EncodeError!void {
    try response.id.validate();
    var stream: std.json.Stringify = .{ .writer = writer };
    try stream.beginObject();
    try writeField(&stream, "_tag", "Exit");
    try writeField(&stream, "requestId", response.id);
    try stream.objectField("exit");
    try stream.beginObject();
    switch (response.exit) {
        .success => |value| {
            try writeField(&stream, "_tag", "Success");
            try writeRaw(allocator, &stream, "value", value);
        },
        .failure => |reasons| {
            try writeField(&stream, "_tag", "Failure");
            try stream.objectField("cause");
            try stream.beginArray();
            for (reasons) |reason| {
                try stream.beginObject();
                switch (reason) {
                    .fail => |value| {
                        try writeField(&stream, "_tag", "Fail");
                        try writeRaw(allocator, &stream, "error", value);
                    },
                    .die => |value| {
                        try writeField(&stream, "_tag", "Die");
                        try writeRaw(allocator, &stream, "defect", value);
                    },
                    .interrupt => |fiber| {
                        if (fiber) |n| try (Id{ .number = n }).validate();
                        try writeField(&stream, "_tag", "Interrupt");
                        try writeField(&stream, "fiberId", fiber);
                    },
                }
                try stream.endObject();
            }
            try stream.endArray();
        },
    }
    try stream.endObject();
    try stream.endObject();
}

test {
    _ = @import("ndjson.zig");
}

test "Effect NDJSON protocol fixtures round-trip requests, chunks and terminal causes" {
    const allocator = std.testing.allocator;
    const request = "{\"_tag\":\"Request\",\"id\":\"17\",\"tag\":\"Projection.Subscribe\",\"payload\":null," ++
        "\"headers\":[[\"x-client\",\"tests\"]],\"traceId\":\"trace\",\"sampled\":false}\n";
    const parsed = try decodeClient(allocator, request, .{});
    defer parsed.deinit();
    var writer: std.Io.Writer.Allocating = .init(allocator);
    defer writer.deinit();
    try writeClient(allocator, &writer.writer, parsed.value);
    try std.testing.expectEqualStrings(request, writer.written());
    writer.clearRetainingCapacity();
    const exit = "{\"_tag\":\"Exit\",\"requestId\":17,\"exit\":{\"_tag\":\"Failure\",\"cause\":[" ++
        "{\"_tag\":\"Fail\",\"error\":\"run_unavailable\"},{\"_tag\":\"Interrupt\",\"fiberId\":null}]}}\n";
    const terminal = try decodeServer(allocator, exit, .{});
    defer terminal.deinit();
    try writeServer(allocator, &writer.writer, terminal.value);
    try std.testing.expectEqualStrings(exit, writer.written());
    writer.clearRetainingCapacity();
    const chunk = "{\"_tag\":\"Chunk\",\"requestId\":17,\"values\":[{\"x\":1}]}\n";
    const streamed = try decodeServer(allocator, chunk, .{});
    defer streamed.deinit();
    try writeServer(allocator, &writer.writer, streamed.value);
    try std.testing.expectEqualStrings(chunk, writer.written());
}

test "wire admits only safe numeric identifiers and nonempty chunks" {
    const allocator = std.testing.allocator;
    const unsafe_id = "{\"_tag\":\"Ack\",\"requestId\":9007199254740992}";
    const empty_chunk = "{\"_tag\":\"Chunk\",\"requestId\":1,\"values\":[]}";
    const duplicate_id = "{\"_tag\":\"Ack\",\"requestId\":1,\"requestId\":2}";
    const nested_defect = "{\"_tag\":\"Defect\",\"defect\":[[null]]}";
    try std.testing.expectError(error.InvalidPayload, decodeClient(allocator, unsafe_id, .{}));
    try std.testing.expectError(error.InvalidPayload, decodeServer(allocator, empty_chunk, .{}));
    try std.testing.expectError(error.InvalidJson, decodeClient(allocator, duplicate_id, .{}));
    try std.testing.expectError(error.ResourceLimit, decodeServer(allocator, nested_defect, .{ .max_depth = 2 }));
}
