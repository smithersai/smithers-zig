//! Agent-authored programs import this module as `smithers` inside the sandbox.
const std = @import("std");

pub const ParkCode = enum { approval, event, timer, quota, plugin };

pub const Client = struct {
    input: *std.Io.Reader,
    output: *std.Io.Writer,

    /// Issues a synchronous host tool call. The parsed result uses the caller's arena.
    pub fn call(client: Client, arena: std.mem.Allocator, name: []const u8, payload: anytype) !std.json.Value {
        try client.send(.{ .call = .{ .name = name, .payload = payload } });
        const line = try client.input.takeDelimiter('\n') orelse return error.HostDisconnected;
        return std.json.parseFromSliceLeaky(std.json.Value, arena, line, .{ .allocate = .alloc_always });
    }

    pub fn done(client: Client, value: anytype) !void {
        try client.send(.{ .outcome = .{ ._tag = "Done", .value = value } });
    }

    pub fn to(client: Client, source: []const u8) !void {
        try client.send(.{ .outcome = .{ ._tag = "To", .script = .{ .text = source } } });
    }

    pub fn park(client: Client, code: ParkCode, message: []const u8) !void {
        try client.send(.{ .outcome = .{ ._tag = "Park", .reason = .{ .code = @tagName(code), .message = message } } });
    }

    fn send(client: Client, frame: anytype) !void {
        try std.json.Stringify.value(frame, .{}, client.output);
        try client.output.writeByte('\n');
        try client.output.flush();
    }
};
