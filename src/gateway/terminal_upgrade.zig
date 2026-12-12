//! Optional authenticated terminal viewer route on the native gateway.
const std = @import("std");
const gateway = @import("../gateway.zig");
const authority = @import("authority.zig");
const terminal = @import("../platform_node/terminal.zig");
const mux = terminal.multiplexer;
const ws = terminal.websocket;
const native = @import("terminal_upgrade_socket.zig");

pub const registry = @import("terminal_registry.zig");
pub const host = @import("terminal_host.zig");
pub const seat = @import("terminal_seat.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Http = std.http;
const prefix = "/api/terminals/";

pub const Credentials = struct {
    terminal_id: terminal.SessionId,
    authorization: ?[]const u8,
    cookie: ?[]const u8,
};

pub const Admitted = struct {
    session: *mux.Session,
    viewer: mux.Admission,
    /// Retains the session and bound viewer-authorizer context across upgrade.
    release: ?Release = null,

    pub const Release = struct {
        context: ?*anyopaque,
        run: *const fn (?*anyopaque, Io) void,
    };

    fn deinit(admission: Admitted, io: Io) void {
        if (admission.release) |release| {
            const before = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(before);
            release.run(release.context, io);
        }
    }
};

pub const Decision = union(enum) { admitted: Admitted, unauthenticated, forbidden, not_found, inactive, lost, unavailable };

pub const Endpoint = struct {
    context: ?*anyopaque,
    /// Authenticates supplied credentials, authorizes the exact terminal, and
    /// supplies a scoped viewer whose live grants are checked by the bridge.
    admit: *const fn (?*anyopaque, Allocator, Io, Credentials) error{ Canceled, OutOfMemory }!Decision,
};

pub fn matches(target: []const u8) bool {
    return std.mem.startsWith(u8, target, prefix);
}

const Target = struct {
    id: terminal.SessionId,
    cursor: ?[]const u8 = null,

    fn parse(target: []const u8) ?Target {
        if (!matches(target)) return null;
        const name, const query = std.mem.cutScalar(u8, target[prefix.len..], '?') orelse .{ target[prefix.len..], "" };
        if (name.len != @sizeOf(terminal.SessionId)) return null;
        var result: Target = .{ .id = undefined };
        _ = std.ascii.lowerString(&result.id, name);
        if (!terminal.isSessionId(result.id)) return null;
        if (query.len != 0) {
            if (!std.mem.startsWith(u8, query, "cursor=")) return null;
            const cursor = query["cursor=".len..];
            _ = ws.Cursor.decode(cursor) catch return null;
            result.cursor = cursor;
        }
        return result;
    }
};

const Opening = struct {
    key: []const u8,
    cookie: ?[]const u8,
    mode: ws.Mode,

    const Parse = union(enum) { opening: Opening, bad_request, upgrade_required };

    fn read(request: *Http.Server.Request) Parse {
        if (request.head.version != .@"HTTP/1.1") return .upgrade_required;
        if ((request.head.content_length orelse 0) != 0 or request.head.transfer_encoding != .none or request.head.expect != null)
            return .bad_request;
        var upgrade: ?[]const u8 = null;
        var connection: ?[]const u8 = null;
        var key: ?[]const u8 = null;
        var version: ?[]const u8 = null;
        var protocols: ?[]const u8 = null;
        var cookie: ?[]const u8 = null;
        var headers = request.iterateHeaders();
        while (headers.next()) |header| {
            const field: *?[]const u8 = if (eq(header.name, "upgrade"))
                &upgrade
            else if (eq(header.name, "connection"))
                &connection
            else if (eq(header.name, "sec-websocket-key"))
                &key
            else if (eq(header.name, "sec-websocket-version"))
                &version
            else if (eq(header.name, "sec-websocket-protocol"))
                &protocols
            else if (eq(header.name, "cookie"))
                &cookie
            else
                continue;
            if (field.* != null or header.value.len == 0) return .bad_request;
            for (header.value) |byte| if (byte < 0x20 or byte > 0x7e) return .bad_request;
            field.* = header.value;
        }
        if (!eq(upgrade orelse "", "websocket") or !eq(version orelse "", "13")) return .upgrade_required;
        var connection_values = std.mem.splitScalar(u8, connection orelse "", ',');
        var found_upgrade = false;
        while (connection_values.next()) |value| {
            const token = std.mem.trim(u8, value, " ");
            if (!isToken(token) or eq(token, "close")) return .bad_request;
            if (eq(token, "upgrade")) found_upgrade = true;
        }
        if (!found_upgrade) return .bad_request;
        const key_text = key orelse return .bad_request;
        var decoded: [16]u8 = undefined;
        var encoded: [24]u8 = undefined;
        const base64 = std.base64.standard;
        if (key_text.len != encoded.len) return .bad_request;
        base64.Decoder.decode(&decoded, key_text) catch return .bad_request;
        if (!std.mem.eql(u8, key_text, base64.Encoder.encode(&encoded, &decoded))) return .bad_request;
        var mode: ws.Mode = .legacy;
        if (protocols) |offered| {
            var values = std.mem.splitScalar(u8, offered, ',');
            var count: usize = 0;
            while (values.next()) |value| {
                const token = std.mem.trim(u8, value, " ");
                count += 1;
                if (count > 16 or !isToken(token)) return .bad_request;
                if (std.mem.eql(u8, token, ws.resumable_subprotocol)) {
                    if (mode == .resumable) return .bad_request;
                    mode = .resumable;
                }
            }
        }
        return .{ .opening = .{ .key = key_text, .cookie = cookie, .mode = mode } };
    }
};

pub fn serve(
    endpoint: Endpoint,
    options: gateway.Options,
    allocator: Allocator,
    io: Io,
    ingress: gateway.Request,
    request: *Http.Server.Request,
    stream: ?Io.net.Stream,
    status: *?Http.Status,
) !void {
    const requested_host = authority.Authority.parse(ingress.host orelse "") orelse return refuse(request, status, .misdirected_request);
    if (!requested_host.isAllowed(options.host, options.allowed_hosts, options.authorizer == null))
        return refuse(request, status, .misdirected_request);
    if (ingress.origin == null or !authority.sameOrigin(requested_host, ingress.origin, options.external_scheme orelse ingress.scheme))
        return refuse(request, status, .forbidden);
    if (ingress.method != .GET) return refuse(request, status, .method_not_allowed);
    const target = Target.parse(ingress.target) orelse return refuse(request, status, .not_found);
    const opening = switch (Opening.read(request)) {
        .opening => |value| value,
        .bad_request => return refuse(request, status, .bad_request),
        .upgrade_required => return refuse(request, status, .upgrade_required),
    };
    if (target.cursor != null and opening.mode != .resumable) return refuse(request, status, .bad_request);
    if (comptime !native.supported) return refuse(request, status, .service_unavailable);
    const socket_stream = stream orelse return refuse(request, status, .service_unavailable);
    const admission = switch (try endpoint.admit(endpoint.context, allocator, io, .{
        .terminal_id = target.id,
        .authorization = ingress.authorization,
        .cookie = opening.cookie,
    })) {
        .admitted => |admitted| admitted,
        .unauthenticated => return refuse(request, status, .unauthorized),
        .forbidden => return refuse(request, status, .forbidden),
        .not_found => return refuse(request, status, .not_found),
        .inactive => return refuse(request, status, .conflict),
        .lost => return refuse(request, status, .gone),
        .unavailable => return refuse(request, status, .service_unavailable),
    };
    defer admission.deinit(io);
    var socket: native.Socket = .{ .stream = socket_stream };
    var connection = ws.Connection.open(allocator, io, admission.session, socket.channel(), .{
        .terminal_id = target.id,
        .admission = admission.viewer,
        .mode = opening.mode,
        .start = if (target.cursor) |cursor| .{ .resume_at = cursor } else .beginning,
    }) catch |err| switch (err) {
        error.InvalidCursor => return refuse(request, status, .bad_request),
        error.PermissionDenied => return refuse(request, status, .forbidden),
        error.TerminalViewerSessionEnded => return refuse(request, status, .unauthorized),
        error.TerminalViewerAccessChanged, error.TerminalViewerUnverified => return refuse(request, status, .service_unavailable),
        error.InvalidSession, error.ChildIdentityMismatch => return refuse(request, status, .gone),
        error.ResourceLimit => return refuse(request, status, .too_many_requests),
        else => return err,
    };
    defer connection.deinit(io);

    const protocol_headers: []const Http.Header = if (opening.mode == .resumable)
        &.{.{ .name = "sec-websocket-protocol", .value = ws.resumable_subprotocol }}
    else
        &.{};
    status.* = .switching_protocols;
    var upgraded = try request.respondWebSocket(.{ .key = opening.key, .extra_headers = protocol_headers });
    try upgraded.flush();
    try socket.activate(io, upgraded.input.buffered());
    while ((try connection.step(io, .none)) != .closed) {}
}

fn refuse(request: *Http.Server.Request, status: *?Http.Status, code: Http.Status) !void {
    request.head.expect = null;
    const headers: []const Http.Header = switch (code) {
        .upgrade_required => &.{.{ .name = "sec-websocket-version", .value = "13" }},
        .method_not_allowed => &.{.{ .name = "allow", .value = "GET" }},
        else => &.{.{ .name = "cache-control", .value = "no-store" }},
    };
    status.* = code;
    try request.respond("", .{ .status = code, .keep_alive = false, .extra_headers = headers });
}

fn isToken(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "!#$%&'*+-.^_`|~", byte) == null) return false;
    }
    return true;
}

const eq = std.ascii.eqlIgnoreCase;
