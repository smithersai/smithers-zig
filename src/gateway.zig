//! Transport-neutral headless gateway admission and dispatch.
const std = @import("std");
const rpc = @import("rpc.zig");
const json = @import("rpc/json.zig");
const model = @import("gateway/model.zig");
const authority = @import("gateway/authority.zig");
const trace = @import("observability/trace.zig");
pub const route = @import("gateway/route.zig");
pub const action_fact_events = @import("gateway/action_fact_events.zig");
pub const action_fact_watch = @import("gateway/action_fact_watch.zig");
pub const tickets = @import("gateway/tickets.zig");
pub const http = @import("gateway/http.zig");

pub const GatewayError = model.GatewayError;
pub const GatewayErrorCode = model.Code;
pub const Health = model.Health;
pub const RuntimeIdentity = model.RuntimeIdentity;
pub const Scheme = authority.Scheme;
pub const Route = route.Route;
pub const default_port = 7331;
pub const default_max_request_body_bytes = 1024 * 1024;
pub const default_heartbeat_millis = 30_000;

pub const BodyError = error{ Unreadable, BodyTooLarge, Canceled };
pub const Body = struct {
    context: ?*anyopaque,
    /// Returns the number of bytes written. Zero signals end of input.
    read: *const fn (?*anyopaque, std.Io, []u8) BodyError!usize,
};

pub const Request = struct {
    method: std.http.Method,
    target: []const u8,
    host: ?[]const u8,
    origin: ?[]const u8 = null,
    authorization: ?[]const u8 = null,
    content_length: ?u64 = null,
    /// The scheme established by the transport. Forwarding headers are inert.
    scheme: ?Scheme = null,
    body: ?Body = null,
    /// Detached parent for application telemetry under the active request.
    trace_context: ?trace.Context = null,
};

pub const Authorizer = struct {
    context: ?*anyopaque,
    accept: *const fn (?*anyopaque, std.Io, Request, Route, route.Scope) error{Canceled}!bool,
};

pub const Reply = struct {
    status: std.http.Status,
    content_type: ?[]const u8 = null,
    cache_control: ?[]const u8 = null,
    body: []const u8 = "",
};

pub const Listener = struct {
    context: ?*anyopaque,
    /// Borrowed reply. The transport suppresses its body on HEAD requests.
    send: *const fn (?*anyopaque, std.Io, Reply) anyerror!void,
    /// The transport writes the response head, then calls the producer within
    /// the request scope. `ChunkSink` owns backpressure and flushing.
    stream: ?*const fn (?*anyopaque, std.Io, Reply, Producer) anyerror!void = null,
};

pub const Producer = struct {
    context: ?*anyopaque,
    produce: *const fn (?*anyopaque, std.Io, ChunkSink) anyerror!void,
};

pub const ChunkSink = struct {
    context: ?*anyopaque,
    write: *const fn (?*anyopaque, std.Io, []const u8) anyerror!void,
};

pub const Routed = struct {
    route: Route,
    request: Request,
    body: []const u8,
    path: []const u8 = "",
    heartbeat_millis: u64 = default_heartbeat_millis,
};

pub const Mounts = struct {
    context: ?*anyopaque,
    flow_proxy: bool = false,
    /// Control POST authenticates here per procedure, after bounded ingress.
    dispatch: *const fn (?*anyopaque, std.mem.Allocator, std.Io, Routed, Listener) anyerror!void,
};

pub const Serialization = enum { ndjson, json, binary };

pub const Options = struct {
    host: []const u8 = "127.0.0.1",
    port: u16 = default_port,
    listen: bool = false,
    authorizer: ?Authorizer = null,
    heartbeat_millis: ?u64 = null,
    max_request_body_bytes: usize = default_max_request_body_bytes,
    ticket_lifetime_millis: u64 = tickets.default_millis,
    ticket_store: ?*tickets.Store = null,
    external_scheme: ?Scheme = null,
    allowed_hosts: []const []const u8 = &.{},
    serialization: Serialization = .ndjson,

    pub fn bindRefusal(options: Options, runtime_enabled: bool) ?GatewayError {
        if (options.heartbeat_millis) |millis| {
            if (millis == 0 or millis > model.max_safe_integer)
                return bindFailed("The gateway keepalive cadence must be a positive safe integer");
        }
        if (options.max_request_body_bytes == 0 or options.max_request_body_bytes > model.max_safe_integer or
            options.max_request_body_bytes == std.math.maxInt(usize))
            return bindFailed("The gateway request body limit must be a positive safe integer");
        if (options.ticket_lifetime_millis == 0 or options.ticket_lifetime_millis > model.max_safe_integer)
            return bindFailed("The gateway ticket lifetime must be a positive safe integer");
        if (runtime_enabled and options.authorizer == null)
            return bindFailed("Refusing to enable the runtime bridge without a bearer credential");
        if (authority.isLoopbackBind(options.host)) return null;
        if (!options.listen)
            return bindFailed("Refusing non-loopback gateway bind without an explicit --listen opt-in");
        if (options.authorizer == null)
            return bindFailed("Refusing non-loopback gateway bind without a bearer credential");
        return null;
    }
};

fn bindFailed(message: []const u8) GatewayError {
    return .{ .code = .bind_failed, .message = message };
}

pub const Gateway = struct {
    options: Options,
    health: Health,
    mounts: Mounts,

    pub const Init = union(enum) { ready: Gateway, refused: GatewayError };

    pub fn init(options: Options, health: Health, mounts: Mounts) error{InvalidPayload}!Init {
        if (mounts.flow_proxy and options.authorizer == null)
            return .{ .refused = bindFailed("Refusing to serve flow proxy endpoints without a bearer authorizer") };
        if (options.bindRefusal(health.runtime_bridge != null)) |refusal| return .{ .refused = refusal };
        try health.validate();
        return .{ .ready = .{ .options = options, .health = health, .mounts = mounts } };
    }

    pub fn handle(
        gateway: Gateway,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: Request,
        listener: Listener,
    ) !void {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const options = gateway.options;
        const credentials = options.authorizer;
        const host = authority.Authority.parse(request.host orelse "");
        if (host == null or !host.?.isAllowed(options.host, options.allowed_hosts, credentials == null)) {
            return refuse(scratch, io, listener, .misdirected_request, .{
                .code = .invalid_host,
                .message = "This gateway does not allow the supplied Host value",
            });
        }
        if (!authority.sameOrigin(host.?, request.origin, options.external_scheme orelse request.scheme)) {
            return refuse(scratch, io, listener, .forbidden, .{
                .code = .invalid_origin,
                .message = "The browser Origin must match an allowed gateway Host",
            });
        }

        const path = try route.normalize(scratch, request.target);
        const resolved = Route.match(path) orelse if (gateway.mounts.flow_proxy and std.mem.startsWith(u8, path, "/flow-"))
            Route.flow_proxy
        else
            return listener.send(listener.context, io, .{ .status = .not_found });
        const scope = resolved.scope();
        const ticket = resolved == .@"/auth/ticket";
        var redeemed: ?[]u8 = null;
        defer if (redeemed) |bytes| {
            std.crypto.secureZero(u8, bytes);
            scratch.free(bytes);
        };
        var effective = request;
        if (scope != .none and (!ticket or request.method == .POST)) {
            if (credentials) |auth| {
                if (ticket and request.authorization == null) return unauthorized(scratch, io, listener);
                if (!try auth.accept(auth.context, io, request, resolved, scope)) {
                    if (!resolved.socket()) return unauthorized(scratch, io, listener);
                    const store = options.ticket_store orelse return unauthorized(scratch, io, listener);
                    const key = tickets.presented(request.target) orelse return unauthorized(scratch, io, listener);
                    redeemed = try store.redeem(scratch, io, key);
                    effective.authorization = redeemed orelse return unauthorized(scratch, io, listener);
                    if (!try auth.accept(auth.context, io, effective, resolved, scope))
                        return unauthorized(scratch, io, listener);
                }
            }
        }
        if (!resolved.accepts(request.method)) {
            return listener.send(listener.context, io, .{ .status = .not_found });
        }
        if (ticket) {
            if (credentials == null) return listener.send(listener.context, io, .{ .status = .not_found });
            const store = options.ticket_store orelse
                return listener.send(listener.context, io, .{ .status = .not_found });
            const credential = effective.authorization orelse return unauthorized(scratch, io, listener);
            const issued = try store.issue(io, credential, options.ticket_lifetime_millis);
            return sendJson(scratch, io, listener, .ok, "no-store", .{
                .ticket = @as([]const u8, &issued),
                .expiresInMs = options.ticket_lifetime_millis,
            });
        }
        if (resolved == .@"/health") return sendJson(scratch, io, listener, .ok, null, gateway.health);

        const max = options.max_request_body_bytes;
        var body: []const u8 = "";
        if (resolved.bounded()) {
            if (request.content_length) |length| {
                if (length > max) return tooLarge(scratch, io, listener, resolved, max);
            }
            body = readBody(scratch, io, request.body, max) catch |err| switch (err) {
                error.BodyTooLarge => return tooLarge(scratch, io, listener, resolved, max),
                error.Unreadable => {
                    return malformed(scratch, io, listener, resolved, "a body the server could not read");
                },
                else => return err,
            };
            if (resolved.rpc() and !try carriesRpcRequest(allocator, options.serialization, body, max)) {
                return malformed(scratch, io, listener, resolved, "no RPC request message");
            }
        }
        if ((resolved == .@"/branch" or resolved.runtime()) and gateway.health.runtime_bridge == null)
            return listener.send(listener.context, io, .{ .status = .not_found });
        effective.body = null;
        return gateway.mounts.dispatch(gateway.mounts.context, scratch, io, .{
            .route = resolved,
            .request = effective,
            .body = body,
            .path = path,
            .heartbeat_millis = options.heartbeat_millis orelse default_heartbeat_millis,
        }, listener);
    }
};

fn readBody(allocator: std.mem.Allocator, io: std.Io, source: ?Body, max: usize) (BodyError ||
    std.mem.Allocator.Error)![]const u8 {
    const body = source orelse return "";
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);
    var chunk: [8192]u8 = undefined;
    while (true) {
        const remain = max - bytes.items.len;
        const dst = chunk[0..@min(chunk.len, remain + 1)];
        const count = try body.read(body.context, io, dst);
        if (count > dst.len) return error.Unreadable;
        if (count > remain) return error.BodyTooLarge;
        if (count == 0) return bytes.toOwnedSlice(allocator);
        try bytes.appendSlice(allocator, dst[0..count]);
    }
}

pub fn carriesRpcRequest(
    allocator: std.mem.Allocator,
    serialization: Serialization,
    body: []const u8,
    max: usize,
) std.mem.Allocator.Error!bool {
    if (serialization == .binary) return true;
    if (serialization == .json) {
        const document = (try readFrame(allocator, body, max)) orelse return false;
        defer document.deinit();
        if (document.value == .array) {
            const values = document.value.array.items;
            for (values) |value| if (!tagged(value)) return false;
            return values.len != 0;
        }
        return tagged(document.value);
    }
    const Scan = struct {
        allocator: std.mem.Allocator,
        max: usize,
        seen: bool = false,

        fn receive(ctx: ?*anyopaque, frame: []const u8) !void {
            const scan: *@This() = @ptrCast(@alignCast(ctx.?));
            const document = (try readFrame(scan.allocator, frame, scan.max)) orelse return error.InvalidFrame;
            defer document.deinit();
            if (!tagged(document.value)) return error.InvalidFrame;
            scan.seen = true;
        }
    };
    var scan: Scan = .{ .allocator = allocator, .max = max };
    var decoder: rpc.wire.Ndjson = .init(allocator, max);
    defer decoder.deinit();
    decoder.push(body, .{ .context = &scan, .receive = Scan.receive }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    // Effect keeps an incomplete suffix pending at the end of a decode.
    return scan.seen;
}

fn readFrame(
    allocator: std.mem.Allocator,
    body: []const u8,
    max: usize,
) std.mem.Allocator.Error!?std.json.Parsed(rpc.wire.Json) {
    return json.parse(allocator, body, .{ .max_frame = max }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
}

fn tagged(value: rpc.wire.Json) bool {
    if (value != .object) return false;
    const tag = value.object.get("_tag") orelse return false;
    return tag == .string;
}

fn tooLarge(allocator: std.mem.Allocator, io: std.Io, listener: Listener, mount: Route, max: usize) !void {
    const path = @tagName(mount);
    const message = try std.fmt.allocPrint(allocator, "POST {s} exceeds the {d}-byte request limit", .{ path, max });
    defer allocator.free(message);
    return refuse(allocator, io, listener, .payload_too_large, .{ .code = .request_too_large, .message = message });
}

fn malformed(allocator: std.mem.Allocator, io: std.Io, listener: Listener, mount: Route, what: []const u8) !void {
    const message = try std.fmt.allocPrint(allocator, "POST {s} carries {s}", .{ @tagName(mount), what });
    defer allocator.free(message);
    return refuse(allocator, io, listener, .bad_request, .{ .code = .malformed_request, .message = message });
}

fn refuse(
    allocator: std.mem.Allocator,
    io: std.Io,
    listener: Listener,
    status: std.http.Status,
    err: GatewayError,
) !void {
    return sendJson(allocator, io, listener, status, null, err);
}

fn unauthorized(allocator: std.mem.Allocator, io: std.Io, listener: Listener) !void {
    return refuse(allocator, io, listener, .unauthorized, .{
        .code = .unauthorized,
        .message = "A valid bearer credential is required",
    });
}

fn sendJson(
    allocator: std.mem.Allocator,
    io: std.Io,
    listener: Listener,
    status: std.http.Status,
    cache_control: ?[]const u8,
    value: anytype,
) !void {
    const body = try std.json.Stringify.valueAlloc(allocator, value, .{});
    defer allocator.free(body);
    try listener.send(listener.context, io, .{
        .status = status,
        .content_type = "application/json",
        .body = body,
        .cache_control = cache_control,
    });
}

test {
    _ = action_fact_events.testing;
    _ = action_fact_watch.testing;
    _ = authority;
    _ = route;
    _ = model;
    _ = tickets;
    _ = http;
}

test "gateway validates Host and Origin before auth, then bounds and validates before dispatch" {
    const Fixture = struct {
        reads: usize = 0,
        admits: usize = 0,
        calls: usize = 0,
        offset: usize = 0,
        status: std.http.Status = .internal_server_error,
        reply: [256]u8 = undefined,
        written: usize = 0,
        input: []const u8 = "{\"_tag\":\"Ping\"}\n",
        expected_route: Route = .@"/projections",

        fn authorize(
            ctx: ?*anyopaque,
            _: std.Io,
            request: Request,
            resolved: Route,
            scope: route.Scope,
        ) error{Canceled}!bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.admits += 1;
            return resolved == .@"/projections" and scope == .bearer_or_scoped and
                std.mem.eql(u8, request.authorization orelse "", "Bearer inert-fixture");
        }

        fn read(ctx: ?*anyopaque, _: std.Io, dst: []u8) BodyError!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.reads += 1;
            const n = @min(4, @min(dst.len, self.input.len - self.offset));
            @memcpy(dst[0..n], self.input[self.offset..][0..n]);
            self.offset += n;
            return n;
        }

        fn handle(ctx: ?*anyopaque, _: std.mem.Allocator, io: std.Io, received: Routed, listener: Listener) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.calls += 1;
            try std.testing.expectEqual(self.expected_route, received.route);
            try std.testing.expect(received.request.body == null);
            try std.testing.expectEqualStrings(self.input, received.body);
            return listener.send(listener.context, io, .{ .status = .ok });
        }

        fn answer(ctx: ?*anyopaque, _: std.Io, reply: Reply) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.status = reply.status;
            if (reply.body.len > self.reply.len) return error.UnexpectedReply;
            @memcpy(self.reply[0..reply.body.len], reply.body);
            self.written = reply.body.len;
        }
    };
    var fixture: Fixture = .{};
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const options: Options = .{
        .authorizer = .{ .context = &fixture, .accept = Fixture.authorize },
        .max_request_body_bytes = fixture.input.len,
    };
    const health: Health = .{
        .workspace_hash = "workspace-hash",
        .gateway_id = "gateway-1",
        .protocol_version = "1",
        .version = "1.0.0-rc.0",
    };
    const gateway = (try Gateway.init(options, health, .{ .context = &fixture, .dispatch = Fixture.handle })).ready;
    const listener: Listener = .{ .context = &fixture, .send = Fixture.answer };
    var request: Request = .{
        .target = "/PROJECTIONS/",
        .host = "foreign.invalid",
        .method = .POST,
        .scheme = .http,
        .body = .{ .context = &fixture, .read = Fixture.read },
    };
    try gateway.handle(allocator, io, request, listener);
    try std.testing.expectEqual(.misdirected_request, fixture.status);
    request.host = "localhost:7331";
    request.origin = "https://localhost:7331";
    try gateway.handle(allocator, io, request, listener);
    try std.testing.expectEqual(.forbidden, fixture.status);
    try std.testing.expectEqual(@as(usize, 0), fixture.admits);

    request.origin = "http://localhost:7331";
    request.content_length = options.max_request_body_bytes + 1;
    try gateway.handle(allocator, io, request, listener);
    try std.testing.expectEqual(.unauthorized, fixture.status);
    try std.testing.expectEqual(@as(usize, 0), fixture.reads);
    request.authorization = "Bearer inert-fixture";
    try gateway.handle(allocator, io, request, listener);
    try std.testing.expectEqual(.payload_too_large, fixture.status);
    try std.testing.expectEqual(@as(usize, 0), fixture.reads);

    request.content_length = 1;
    try gateway.handle(allocator, io, request, listener);
    try std.testing.expectEqual(.ok, fixture.status);
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);

    fixture.offset = 0;
    fixture.input = "{\"_tag\":\"Ping\"}\n!";
    try gateway.handle(allocator, io, request, listener);
    try std.testing.expectEqual(.payload_too_large, fixture.status);
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);

    fixture.expected_route = .@"/rpc";
    fixture.input = "{\"_tag\":\"Ping\"}\n";
    fixture.offset = 0;
    request.target = "/%72pc";
    request.authorization = null;
    const prior = fixture.admits;
    try gateway.handle(allocator, io, request, listener);
    try std.testing.expectEqual(prior, fixture.admits);
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);

    request.target = "/health";
    request.method = .GET;
    try gateway.handle(allocator, io, request, listener);
    try std.testing.expectEqual(.ok, fixture.status);
    try std.testing.expectEqual(prior, fixture.admits);
    const health_json = fixture.reply[0..fixture.written];
    try std.testing.expect(std.mem.indexOf(u8, health_json, "\"gatewayId\":\"gateway-1\"") != null);
}

test "tagged RPC body admission checks a whole batch before handing it to a mount" {
    const allocator = std.testing.allocator;
    const max = 1024;
    try std.testing.expect(try carriesRpcRequest(allocator, .ndjson, "{\"_tag\":\"Unknown\"}\r\n", max));
    try std.testing.expect(!try carriesRpcRequest(allocator, .ndjson, "{\"_tag\":\"Ping\"}", max));
    try std.testing.expect(!try carriesRpcRequest(allocator, .ndjson, "{\"_tag\":\"Ping\"}\n42\n", max));
    try std.testing.expect(!try carriesRpcRequest(allocator, .ndjson, "{}\n{\"_tag\":\"Ping\"}\n", max));
    try std.testing.expect(try carriesRpcRequest(allocator, .json, "[{\"_tag\":\"Ping\"}]", max));
    try std.testing.expect(!try carriesRpcRequest(allocator, .json, "[{\"_tag\":\"Ping\"},false]", max));
    try std.testing.expect(try carriesRpcRequest(allocator, .binary, &.{ 0xff, 0x81 }, max));
}

test "stateful ticket exchange restores the issuing authorization once on the socket mount" {
    const Fixture = struct {
        cache_control: bool = false,
        status: std.http.Status = .internal_server_error,
        answer_body: [256]u8 = undefined,
        length: usize = 0,
        upgraded: usize = 0,

        fn now(_: ?*anyopaque, _: std.Io) error{Canceled}!u64 {
            return 100;
        }

        fn random(_: ?*anyopaque, _: std.Io, key: *tickets.Key) error{ Canceled, EntropyUnavailable }!void {
            key.* = @splat(17);
        }

        fn authorize(
            _: ?*anyopaque,
            _: std.Io,
            request: Request,
            resolved: Route,
            scope: route.Scope,
        ) error{Canceled}!bool {
            return (resolved == .@"/auth/ticket" or resolved == .@"/rpc/ws") and scope == .bearer_or_scoped and
                std.mem.eql(u8, request.authorization orelse "", "Bearer inert-ticket-fixture");
        }

        fn dispatch(ctx: ?*anyopaque, _: std.mem.Allocator, io: std.Io, received: Routed, listener: Listener) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            try std.testing.expectEqual(.@"/rpc/ws", received.route);
            try std.testing.expectEqualStrings("Bearer inert-ticket-fixture", received.request.authorization.?);
            self.upgraded += 1;
            try listener.send(listener.context, io, .{ .status = .switching_protocols });
        }

        fn answer(ctx: ?*anyopaque, _: std.Io, reply: Reply) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.status = reply.status;
            self.cache_control = std.mem.eql(u8, reply.cache_control orelse "", "no-store");
            if (reply.body.len > self.answer_body.len) return error.UnexpectedReply;
            @memcpy(self.answer_body[0..reply.body.len], reply.body);
            self.length = reply.body.len;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var store: tickets.Store = .init(allocator, .{ .context = null, .now = Fixture.now, .random = Fixture.random });
    defer store.deinit();
    const options: Options = .{
        .authorizer = .{ .context = null, .accept = Fixture.authorize },
        .ticket_store = &store,
    };
    const health: Health = .{
        .workspace_hash = "workspace-hash",
        .gateway_id = "gateway-1",
        .protocol_version = "1",
        .version = "1.0.0-rc.0",
    };
    const gateway = (try Gateway.init(options, health, .{ .context = &fixture, .dispatch = Fixture.dispatch })).ready;
    const listener: Listener = .{ .context = &fixture, .send = Fixture.answer };
    try gateway.handle(allocator, io, .{
        .target = "/auth/ticket",
        .method = .POST,
        .host = "localhost",
        .authorization = "Bearer inert-ticket-fixture",
    }, listener);
    try std.testing.expectEqual(.ok, fixture.status);
    try std.testing.expect(fixture.cache_control);
    const parsed = try json.parse(allocator, fixture.answer_body[0..fixture.length], .{});
    defer parsed.deinit();
    const ticket = try json.field(try json.object(parsed.value), "ticket");
    const target = try std.fmt.allocPrint(allocator, "/rpc/ws?ticket={s}", .{ticket});
    defer allocator.free(target);
    const upgrade: Request = .{ .target = target, .method = .GET, .host = "localhost" };

    try gateway.handle(allocator, io, upgrade, listener);
    try std.testing.expectEqual(.switching_protocols, fixture.status);
    try gateway.handle(allocator, io, upgrade, listener);
    try std.testing.expectEqual(.unauthorized, fixture.status);
    try std.testing.expectEqual(@as(usize, 1), fixture.upgraded);
}

test "native binds refuse non-loopback listeners without explicit opt-in and credentials" {
    const Fixture = struct {
        fn accept(_: ?*anyopaque, _: std.Io, _: Request, _: Route, _: route.Scope) error{Canceled}!bool {
            return false;
        }
    };
    try std.testing.expect((Options{}).bindRefusal(false) == null);
    try std.testing.expectEqual(.bind_failed, (Options{}).bindRefusal(true).?.code);
    var options: Options = .{ .host = "0.0.0.0" };
    try std.testing.expectEqual(.bind_failed, options.bindRefusal(false).?.code);
    options.listen = true;
    try std.testing.expectEqual(.bind_failed, options.bindRefusal(false).?.code);
    options.authorizer = .{ .context = null, .accept = Fixture.accept };
    try std.testing.expect(options.bindRefusal(false) == null);
    options.heartbeat_millis = 0;
    try std.testing.expectEqual(.bind_failed, options.bindRefusal(false).?.code);
}
