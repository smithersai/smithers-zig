//! Scoped, bounded HTTP transport for unary Effect NDJSON requests.
const std = @import("std");
const wire = @import("wire.zig");
const framing = @import("ndjson.zig");
const service = @import("service.zig");
const idna = @import("../url_idna.zig");
const text_decode = @import("../text_decode.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = service.Error;
pub const ConfigError = Allocator.Error || error{ InvalidRemoteUrl, InvalidRemoteCredential };

/// Owns URL storage in the supplied arena. Fragments do not go on the wire.
pub fn endpoint(arena: Allocator, remote: []const u8) ConfigError!std.Uri {
    const value = text_decode.trimWhitespace(remote);
    if (value.len == 0 or value.len > 4096 or !std.unicode.utf8ValidateSlice(value)) return error.InvalidRemoteUrl;
    for (value) |byte| if (byte <= 0x20 or byte == 0x7f or byte == '\\') return error.InvalidRemoteUrl;
    const scheme_end = std.mem.indexOf(u8, value, "://") orelse return error.InvalidRemoteUrl;
    const host_start = scheme_end + 3;
    const authority_end = std.mem.indexOfAnyPos(u8, value, host_start, "/?#") orelse value.len;
    const authority = value[host_start..authority_end];
    if (authority.len == 0 or std.mem.indexOfScalar(u8, authority, '@') != null) return error.InvalidRemoteUrl;
    const base = if (authority[0] == '[') (std.mem.indexOfScalar(u8, authority, ']') orelse return error.InvalidRemoteUrl) + 1 else std.mem.indexOfScalar(u8, authority, ':') orelse authority.len;
    if (base == 0) return error.InvalidRemoteUrl;
    const suffix = authority[base..];
    if (suffix.len != 0) {
        if (suffix[0] != ':') return error.InvalidRemoteUrl;
        for (suffix[1..]) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidRemoteUrl;
    }
    const buffer = if (suffix.len == 1) try std.mem.concat(arena, u8, &.{ value[0 .. authority_end - 1], value[authority_end..] }) else try arena.dupe(u8, value);
    const parts = std.Uri.parse(buffer) catch return error.InvalidRemoteUrl;
    const scheme = if (std.ascii.eqlIgnoreCase(parts.scheme, "https")) "https" else if (std.ascii.eqlIgnoreCase(parts.scheme, "http")) "http" else return error.InvalidRemoteUrl;
    if (parts.user != null or parts.password != null) return error.InvalidRemoteUrl;
    const raw_host = parts.host orelse return error.InvalidRemoteUrl;
    var remaining = buffer;
    var result = std.Uri.resolveInPlace(parts, buffer.len, &remaining) catch return error.InvalidRemoteUrl;
    result.scheme = scheme;
    result.host = try encodeHost(arena, raw_host);
    result.fragment = null;
    const path = std.mem.trimEnd(u8, result.path.percent_encoded, "/");
    result.path = .{ .percent_encoded = if (std.mem.endsWith(u8, path, "/rpc")) path else try std.mem.concat(arena, u8, &.{ path, "/rpc" }) };
    return result;
}

test "control endpoint preserves the query, validates the authority and appends /rpc once" {
    var scope: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer scope.deinit();
    const arena = scope.allocator();
    for ([_][]const u8{ "", "/", "/rpc", "/rpc///", "/prefix", "/prefix/rpc/", "/discard/../prefix" }) |path| {
        const raw = try std.fmt.allocPrint(arena, "HTTPS://Bücher.example:{s}?mode=test#detail", .{path});
        const uri = try endpoint(arena, raw);
        try std.testing.expectEqualStrings("https", uri.scheme);
        try std.testing.expectEqualStrings("xn--bcher-kva.example", uri.host.?.percent_encoded);
        try std.testing.expectEqualStrings(if (std.mem.indexOf(u8, path, "prefix") != null) "/prefix/rpc" else "/rpc", uri.path.percent_encoded);
        try std.testing.expectEqualStrings("mode=test", uri.query.?.percent_encoded);
        try std.testing.expect(uri.fragment == null and uri.port == null);
    }
    for ([_][]const u8{ "control.example.test", "ssh://host/rpc", "https://operator:secret@host/rpc", "https://[::1]suffix/rpc", "https://a:6_5/", "https://a\\b" }) |raw| {
        try std.testing.expectError(error.InvalidRemoteUrl, endpoint(arena, raw));
    }
    try std.testing.expectError(error.InvalidRemoteCredential, bearer(arena, "token\r\nsecond-header"));
    try std.testing.expectEqualStrings("Bearer fixture", (try bearer(arena, "\tfixture \n")).?);
}

test "unary frames reject duplicate exits, trailing partial messages, and empty bodies" {
    const allocator = std.testing.allocator;
    const frame = "{\"_tag\":\"Exit\",\"requestId\":0,\"exit\":{\"_tag\":\"Success\",\"value\":null}}\n";
    const decoded = try decodeReply(allocator, "\r\n" ++ frame, .{});
    defer decoded.deinit();
    try std.testing.expect(decoded.value.exit.id.eql(.{ .number = 0 }));
    try std.testing.expectError(error.UnexpectedReply, decodeReply(allocator, frame ++ frame, .{}));
    try std.testing.expectError(error.ProtocolFailed, decodeReply(allocator, frame ++ "{", .{}));
    try std.testing.expectError(error.UnexpectedReply, decodeReply(allocator, "\n", .{}));
    try std.testing.expectError(error.ProtocolFailed, decodeReply(allocator, frame, .{ .max_frame = 16 }));
}

fn encodeHost(arena: Allocator, raw: std.Uri.Component) ConfigError!std.Uri.Component {
    var decoded: [4096]u8 = undefined;
    const host = raw.toRaw(&decoded) catch return error.InvalidRemoteUrl;
    if (host.len == 0) return error.InvalidRemoteUrl;
    if (host[0] == '[') {
        if (raw.percent_encoded[0] != '[' or host.len < 3 or host[host.len - 1] != ']') return error.InvalidRemoteUrl;
        _ = Io.net.Ip6Address.parse(host[1 .. host.len - 1], 0) catch return error.InvalidRemoteUrl;
        return .{ .percent_encoded = try arena.dupe(u8, host) };
    }
    const ascii = idna.toAscii(arena, host) catch |err| switch (err) {
        error.InvalidDomain => return error.InvalidRemoteUrl,
        error.OutOfMemory => return error.OutOfMemory,
    };
    if (ascii.len == 0) return error.InvalidRemoteUrl;
    for (ascii) |byte| if (byte <= 0x20 or byte == 0x7f or std.mem.indexOfScalar(u8, "#%/:<>?@[\\]^|", byte) != null)
        return error.InvalidRemoteUrl;
    return .{ .percent_encoded = ascii };
}

pub fn bearer(arena: Allocator, token: []const u8) ConfigError!?[]const u8 {
    const value = text_decode.trimWhitespace(token);
    if (value.len == 0) return null;
    if (value.len > 8192 or !std.unicode.utf8ValidateSlice(value)) return error.InvalidRemoteCredential;
    for (value) |byte| if (byte <= 0x20 or byte == 0x7f) return error.InvalidRemoteCredential;
    return try std.mem.concat(arena, u8, &.{ "Bearer ", value });
}

pub const Native = struct {
    http: *std.http.Client,
    uri: std.Uri,
    authorization: ?[]const u8 = null,
    timeout: Io.Timeout,
    limits: wire.Limits = .{},

    pub fn transport(native: *Native) service.Transport {
        return .{ .context = native, .exchange = exchange };
    }

    fn exchange(context: ?*anyopaque, allocator: Allocator, io: Io, message: wire.Request) Error!wire.OwnedServer {
        const native: *Native = @ptrCast(@alignCast(context orelse return error.ProtocolFailed));
        if (native.http.io.userdata != io.userdata or native.http.io.vtable != io.vtable) return error.ProtocolFailed;
        try io.checkCancel();
        const deadline = native.timeout.toDeadline(io);
        if (deadline.toDurationFromNow(io)) |remaining| if (remaining.raw.nanoseconds <= 0) return error.Disconnected;
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        var writing: Io.Writer.Allocating = .init(arena);
        defer writing.deinit();
        wire.writeClient(arena, &writing.writer, .{ .request = message }) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidPayload,
        };
        if (writing.written().len > native.limits.max_frame) return error.InvalidPayload;
        const body = try native.fetchBounded(arena, io, writing.written(), deadline);
        return decodeReply(allocator, body, native.limits);
    }

    fn fetchBounded(native: *Native, arena: Allocator, io: Io, body: []const u8, deadline: Io.Timeout) Error![]const u8 {
        if (deadline == .none) return native.fetch(arena, body);
        const Completion = union(enum) { response: Error![]const u8, deadline: Io.Cancelable!void };
        var results: [2]Completion = undefined;
        var race = Io.Select(Completion).init(io, &results);
        defer race.cancelDiscard();
        race.concurrent(.deadline, Io.Timeout.sleep, .{ deadline, io }) catch return error.Disconnected;
        race.concurrent(.response, fetch, .{ native, arena, body }) catch return error.Disconnected;
        return switch (try race.await()) {
            .response => |response| response,
            .deadline => |expired| blk: {
                try expired;
                break :blk error.Disconnected;
            },
        };
    }

    fn fetch(native: *Native, arena: Allocator, body: []const u8) Error![]const u8 {
        var request = native.http.request(.POST, native.uri, .{
            .redirect_behavior = .unhandled,
            .keep_alive = false,
            .headers = .{
                .authorization = if (native.authorization) |value| .{ .override = value } else .omit,
                .content_type = .{ .override = framing.content_type },
                .accept_encoding = .{ .override = "identity" },
            },
        }) catch |err| return networkError(err);
        defer {
            if (request.connection) |connection| connection.closing = true;
            request.deinit();
        }
        request.sendBodyComplete(@constCast(body)) catch |err| return networkError(err);
        var response = request.receiveHead(&.{}) catch |err| return networkError(err);
        const status = @backingInt(response.head.status);
        if (status == 401 or status == 403) return error.Unauthorized;
        if (status < 200 or status >= 300 or response.head.content_encoding != .identity) return error.ProtocolFailed;
        const limit = native.limits.max_frame;
        const expected_length = response.head.content_length;
        if (expected_length) |length| if (length > limit) return error.ProtocolFailed;
        var transfer: [4096]u8 = undefined;
        const reader = response.reader(&transfer);
        const bytes = reader.allocRemaining(arena, .limited(limit +| 1)) catch |err| {
            try native.http.io.checkCancel();
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.StreamTooLong => error.ProtocolFailed,
                error.ReadFailed => if (response.bodyErr() != null) error.ProtocolFailed else error.Disconnected,
            };
        };
        if (bytes.len > limit) return error.ProtocolFailed;
        if (expected_length) |length| if (bytes.len != length) return error.ProtocolFailed;
        return bytes;
    }
};

fn networkError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.Disconnected,
    };
}

fn decodeReply(allocator: Allocator, bytes: []const u8, limits: wire.Limits) Error!wire.OwnedServer {
    const Receive = struct {
        allocator: Allocator,
        limits: wire.Limits,
        reply: ?wire.OwnedServer = null,

        fn frame(context: ?*anyopaque, line: []const u8) !void {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            if (state.reply != null) return error.UnexpectedReply;
            const parsed = try wire.decodeServer(state.allocator, line, state.limits);
            errdefer parsed.deinit();
            if (parsed.value != .exit) return error.UnexpectedReply;
            state.reply = parsed;
        }
    };
    var receive: Receive = .{ .allocator = allocator, .limits = limits };
    errdefer if (receive.reply) |reply| reply.deinit();
    var decoder: wire.Ndjson = .init(allocator, limits.max_frame);
    defer decoder.deinit();
    decoder.push(bytes, .{ .context = &receive, .receive = Receive.frame }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.UnexpectedReply => error.UnexpectedReply,
        else => error.ProtocolFailed,
    };
    decoder.finish() catch return error.ProtocolFailed;
    return receive.reply orelse error.UnexpectedReply;
}
