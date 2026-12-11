//! Outbound MCP frames and correlated JSON-RPC replies.
const std = @import("std");
const json = @import("../rpc/json.zig");
const wire = @import("wire.zig");
const diagnostics = @import("diagnostics.zig");

const Allocator = std.mem.Allocator;
const eql = std.mem.eql;
pub const Error = Allocator.Error || std.Io.Cancelable || error{
    SpawnFailed,
    ConnectionClosed,
    Timeout,
    ProtocolError,
    ToolNotFound,
    ToolFailed,
    InvalidResponse,
};

pub const Request = struct { id: u64, bytes: []const u8, timeout_ms: u64, method: []const u8 = "" };

pub const Transport = struct {
    context: *anyopaque,
    /// Returns an owned, bounded frame containing the correlated reply. The adapter
    /// handles framing, unrelated messages, deadlines, and best-effort cancellation.
    exchange: *const fn (*anyopaque, Allocator, std.Io, Request) Error![]u8,
    notify: *const fn (*anyopaque, std.Io, []const u8, u64) Error!void,
    close: *const fn (*anyopaque, std.Io) void,
};

pub fn request(allocator: Allocator, id: u64, method: []const u8, params: anytype) Allocator.Error![]u8 {
    return std.json.Stringify.valueAlloc(allocator, .{ .jsonrpc = "2.0", .id = id, .method = method, .params = params }, .{});
}

pub fn notification(allocator: Allocator, method: []const u8) Allocator.Error![]u8 {
    return std.json.Stringify.valueAlloc(allocator, .{ .jsonrpc = "2.0", .method = method }, .{});
}

pub fn cancellation(buffer: []u8, id: u64) error{NoSpaceLeft}![]u8 {
    return std.fmt.bufPrint(
        buffer,
        "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{{\"requestId\":{d},\"reason\":\"request no longer awaited\"}}}}",
        .{id},
    );
}

const Reply = union(enum) { result: json.Json, remote_error: RemoteError };
const RemoteError = struct { code: f64, message: []const u8, data: ?json.Json };

pub const Diagnostic = struct { reporter: diagnostics.Reporter, server: []const u8 };

pub const Incoming = union(enum) {
    notification,
    request: ServerRequest,
    reply: struct { id: ?i64, body: Reply },
};

pub const ServerRequest = struct {
    id: wire.Id,
    method: []const u8,

    pub fn response(request_message: ServerRequest, allocator: Allocator) Error![]u8 {
        if (eql(u8, request_message.method, "ping"))
            return wire.result(allocator, request_message.id, struct {}{});
        return wire.failure(allocator, request_message.id, .method_not_found);
    }
};

pub fn frame(allocator: Allocator, bytes: []const u8, limit: usize, id: u64, method: []const u8) Error!json.Json {
    return frameObserved(allocator, bytes, limit, id, method, null);
}

pub fn frameObserved(allocator: Allocator, bytes: []const u8, limit: usize, id: u64, method: []const u8, diagnostic: ?Diagnostic) Error!json.Json {
    json.preflight(allocator, bytes, .{ .max_frame = limit }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ProtocolError,
    };
    const parsed = std.json.parseFromSliceLeaky(json.Json, allocator, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ProtocolError,
    };
    var selected: ?Reply = null;
    if (parsed == .array) {
        for (parsed.array.items) |item| {
            if (item != .object) continue;
            const reply = try candidate(item.object, id) orelse continue;
            if (selected != null) return error.ProtocolError;
            selected = reply;
        }
    } else if (parsed == .object) {
        selected = try candidate(parsed.object, id);
    }
    const reply = selected orelse return error.ProtocolError;
    return switch (reply) {
        .result => |result| result,
        .remote_error => |failure| {
            if (diagnostic) |host| reportRemote(allocator, host, failure);
            if (!eql(u8, method, "tools/call")) return error.ProtocolError;
            if ((failure.code == -32601 or failure.code == -32602) and toolMissing(failure.message)) return error.ToolNotFound;
            return error.ToolFailed;
        },
    };
}

fn reportRemote(allocator: Allocator, host: Diagnostic, failure: RemoteError) void {
    var object: json.Object = .empty;
    defer object.deinit(allocator);
    const code: json.Json = if (@abs(failure.code) <= json.max_safe_integer)
        .{ .integer = @intFromFloat(failure.code) }
    else
        .{ .float = failure.code };
    object.put(allocator, "code", code) catch return;
    object.put(allocator, "message", .{ .string = failure.message }) catch return;
    if (failure.data) |data| object.put(allocator, "data", data) catch return;
    host.reporter.report(allocator, host.server, .@"remote-error", .{ .object = object });
}

fn candidate(record: json.Object, id: u64) Error!?Reply {
    const message = try classify(record);
    if (message != .reply) return null;
    const actual = message.reply.id orelse return null;
    return if (actual == id) message.reply.body else null;
}

pub fn classify(record: json.Object) Error!Incoming {
    const version = json.field(record, "jsonrpc") catch return error.ProtocolError;
    if (!eql(u8, version, "2.0")) return error.ProtocolError;
    if (record.get("method")) |method| {
        if (method != .string or record.contains("result") or record.contains("error")) return error.ProtocolError;
        if (record.get("params")) |params| if (params != .object) return error.ProtocolError;
        const id = record.get("id") orelse return .notification;
        return .{ .request = .{ .method = method.string, .id = wire.Id.decode(id) catch return error.ProtocolError } };
    }
    const raw_id = record.get("id") orelse return error.ProtocolError;
    const result = record.get("result");
    const failure = record.get("error");
    if ((result == null) == (failure == null)) return error.ProtocolError;
    if (raw_id == .null) {
        return .{ .reply = .{ .id = null, .body = .{ .remote_error = try remoteError(failure orelse return error.ProtocolError) } } };
    }
    const actual = try numericId(raw_id);
    const body: Reply = if (result) |value| .{ .result = value } else .{ .remote_error = try remoteError(failure.?) };
    return .{ .reply = .{ .id = actual, .body = body } };
}

fn remoteError(value: json.Json) Error!RemoteError {
    const payload = json.object(value) catch return error.ProtocolError;
    const value_code = payload.get("code") orelse return error.ProtocolError;
    const code = switch (value_code) {
        .integer => |number| @as(f64, @floatFromInt(number)),
        .float => |number| number,
        .number_string => |text| std.fmt.parseFloat(f64, text) catch return error.ProtocolError,
        else => return error.ProtocolError,
    };
    if (!std.math.isFinite(code) or code != @trunc(code)) return error.ProtocolError;
    const message = json.field(payload, "message") catch return error.ProtocolError;
    return .{ .code = code, .message = message, .data = payload.get("data") };
}

fn numericId(value: json.Json) Error!i64 {
    if (value != .string) return json.integer(value) catch error.ProtocolError;
    const text = value.string;
    if (text.len == 0 or (text.len > 1 and text[0] == '0')) return error.ProtocolError;
    for (text) |byte| if (!std.ascii.isDigit(byte)) return error.ProtocolError;
    const id = std.fmt.parseInt(i64, text, 10) catch return error.ProtocolError;
    if (id > json.max_safe_integer) return error.ProtocolError;
    return id;
}

fn toolMissing(message: []const u8) bool {
    var tool = false;
    var missing = false;
    for ([_][]const u8{ "tool", "unknown", "unrecognized", "no such", "not found" }, 0..) |needle, i| {
        if (!containsBoundedWord(message, needle)) continue;
        if (i == 0) tool = true else missing = true;
    }
    return tool and missing;
}

fn containsBoundedWord(text: []const u8, needle: []const u8) bool {
    if (text.len < needle.len) return false;
    for (0..text.len - needle.len + 1) |start| {
        const end = start + needle.len;
        if (start != 0 and word(text[start - 1])) continue;
        if (end != text.len and word(text[end])) continue;
        if (std.ascii.eqlIgnoreCase(text[start..end], needle)) return true;
    }
    return false;
}

fn word(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '_';
}

pub fn inbound(allocator: Allocator, bytes: []const u8, limit: usize) Error!?json.Json {
    json.preflight(allocator, bytes, .{ .max_frame = limit }) catch |err| switch (err) {
        error.InvalidJson => return null,
        error.OutOfMemory => return error.OutOfMemory,
        error.ResourceLimit, error.InvalidPayload => return error.ProtocolError,
    };
    return std.json.parseFromSliceLeaky(json.Json, allocator, bytes, .{
        .duplicate_field_behavior = .use_last,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
}
