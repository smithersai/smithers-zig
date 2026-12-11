//! Outbound MCP frames and correlated JSON-RPC replies.
const std = @import("std");
const json = @import("../rpc/json.zig");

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

const Reply = union(enum) { result: json.Json, remote_error: RemoteError };
const RemoteError = struct { code: f64, message: []const u8 };

pub fn frame(allocator: Allocator, bytes: []const u8, limit: usize, id: u64, method: []const u8) Error!json.Json {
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
            if (!eql(u8, method, "tools/call")) return error.ProtocolError;
            if ((failure.code == -32601 or failure.code == -32602) and toolMissing(failure.message)) return error.ToolNotFound;
            return error.ToolFailed;
        },
    };
}

fn candidate(record: json.Object, id: u64) Error!?Reply {
    const version = json.field(record, "jsonrpc") catch return error.ProtocolError;
    if (!eql(u8, version, "2.0")) return error.ProtocolError;
    if (record.get("method")) |method| {
        if (method != .string or record.contains("result") or record.contains("error")) return error.ProtocolError;
        if (record.get("params")) |params| if (params != .object) return error.ProtocolError;
        if (record.get("id")) |request_id| {
            if (request_id != .string) _ = json.integer(request_id) catch return error.ProtocolError;
        }
        return null;
    }
    const raw_id = record.get("id") orelse return error.ProtocolError;
    const result = record.get("result");
    const failure = record.get("error");
    if ((result == null) == (failure == null)) return error.ProtocolError;
    if (raw_id == .null) {
        _ = try remoteError(failure orelse return error.ProtocolError);
        return null;
    }
    const actual = try numericId(raw_id);
    if (result) |value| return if (actual == id) .{ .result = value } else null;
    const error_reply = try remoteError(failure.?);
    return if (actual == id) .{ .remote_error = error_reply } else null;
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
    return .{ .code = code, .message = message };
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

pub fn replyMatches(record: json.Object, id: u64) Error!bool {
    return (try candidate(record, id)) != null;
}
