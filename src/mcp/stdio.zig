//! Newline-delimited MCP framing over an injected writer.
const std = @import("std");
const server = @import("server.zig");
const ndjson = @import("../rpc/ndjson.zig");

pub const Error = server.McpError || std.Io.Writer.Error || error{ McpInputTooLarge, IncompleteFrame };

pub const Stdio = struct {
    session: *server.Session,
    io: std.Io,
    output: *std.Io.Writer,
    decoder: ndjson.Decoder,

    pub fn init(session: *server.Session, allocator: std.mem.Allocator, io: std.Io, output: *std.Io.Writer) Stdio {
        return .{
            .session = session,
            .io = io,
            .output = output,
            .decoder = .init(allocator, session.server.limits.max_frame),
        };
    }

    pub fn deinit(transport: *Stdio) void {
        transport.session.close();
        transport.decoder.deinit();
        transport.* = undefined;
    }

    pub fn push(transport: *Stdio, bytes: []const u8) Error!void {
        errdefer transport.session.close();
        if (transport.session.phase == .closed) return error.ConnectionClosed;
        transport.decoder.push(bytes, .{ .context = transport, .receive = receive }) catch |err| switch (err) {
            error.MaxBufferSizeExceeded => return error.McpInputTooLarge,
            error.OutOfMemory,
            error.ConnectionClosed,
            error.Timeout,
            error.ProtocolError,
            error.InvalidTool,
            error.DuplicateTool,
            error.ToolNotFound,
            error.ToolFailed,
            error.InvalidRequest,
            error.InvalidResponse,
            error.Unauthorized,
            error.Canceled,
            error.WriteFailed,
            => |known| return known,
            else => return error.ProtocolError,
        };
    }

    pub fn finish(transport: *Stdio) Error!void {
        defer transport.session.close();
        transport.decoder.finish() catch return error.IncompleteFrame;
    }

    fn receive(context: ?*anyopaque, bytes: []const u8) Error!void {
        const transport: *Stdio = @ptrCast(@alignCast(context orelse return error.ProtocolError));
        const allocator = transport.decoder.allocator;
        const reply = (try transport.session.handle(allocator, transport.io, bytes)) orelse return;
        defer allocator.free(reply);
        try transport.output.writeAll(reply);
        try transport.output.writeByte('\n');
        try transport.output.flush();
    }
};
