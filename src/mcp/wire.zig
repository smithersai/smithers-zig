//! JSON-RPC 2.0 framing for MCP's initialize and tool methods.
const std = @import("std");
const json = @import("../rpc/json.zig");
const rpc = @import("../rpc/wire.zig");

pub const Json = json.Json;
pub const Object = json.Object;
pub const Id = rpc.Id;
pub const default_max_frame = 10 * 1024 * 1024;
pub const default_limits: json.Limits = .{ .max_frame = default_max_frame };

pub const Code = enum(i32) {
    parse_error = -32700,
    invalid_request = -32600,
    method_not_found = -32601,
    invalid_params = -32602,
    internal_error = -32603,
    not_initialized = -32002,

    fn message(code: Code) []const u8 {
        return switch (code) {
            .parse_error => "Parse error",
            .invalid_request => "Invalid Request",
            .method_not_found => "Method not found",
            .invalid_params => "Invalid params",
            .internal_error => "Internal error",
            .not_initialized => "Server not initialized",
        };
    }
};

pub const Request = struct {
    id: ?Id,
    method: []const u8,
    params: ?Json,

    pub fn decode(input: Json) error{InvalidPayload}!Request {
        const record = try json.object(input);
        const version = try json.field(record, "jsonrpc");
        if (!std.mem.eql(u8, version, "2.0") or record.contains("result") or record.contains("error")) return error.InvalidPayload;
        const method = try json.field(record, "method");
        if (method.len == 0) return error.InvalidPayload;
        return .{
            .id = if (record.get("id")) |value| try Id.decode(value) else null,
            .method = method,
            .params = record.get("params"),
        };
    }

    pub fn arguments(request: Request) error{InvalidPayload}!Object {
        return if (request.params) |value| json.object(value) else .{};
    }
};

pub fn result(allocator: std.mem.Allocator, id: Id, value: anytype) std.mem.Allocator.Error![]u8 {
    return std.json.Stringify.valueAlloc(allocator, .{ .jsonrpc = "2.0", .id = id, .result = value }, .{ .emit_null_optional_fields = false });
}

pub fn failure(allocator: std.mem.Allocator, id: ?Id, code: Code) std.mem.Allocator.Error![]u8 {
    return std.json.Stringify.valueAlloc(allocator, .{
        .jsonrpc = "2.0",
        .id = id,
        .@"error" = .{ .code = @backingInt(code), .message = code.message() },
    }, .{});
}
