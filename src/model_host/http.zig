//! Native streaming provider transport with explicit deadlines and redirect refusal.
const std = @import("std");
const route = @import("../model/route.zig");
const rebuild = @import("../model/rebuild_transport.zig");
const reset_metadata = @import("../model/reset_metadata.zig");
const wire_trace = @import("../model/wire_trace.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = route.RuntimeError;

/// Deployment-owned configuration for fresh, independent native HTTP clients.
/// The options and observer must outlive the pool they initialize.
pub const PoolOptions = struct {
    allow_loopback_http: bool = false,
    observer: ?HttpTransport.Observer = null,

    pub fn initPool(options: *PoolOptions, allocator: Allocator, io: Io) Allocator.Error!rebuild.Pool {
        const initial = try options.openClient(allocator, io);
        errdefer OwnedClient.destroy(initial.context, io);
        return rebuild.Pool.init(allocator, io, initial, .{ .context = options, .replace = replace });
    }

    fn replace(context: ?*anyopaque, allocator: Allocator, io: Io, _: u64) Error!rebuild.Client {
        const options: *const PoolOptions = @ptrCast(@alignCast(context orelse return error.Transport));
        return options.openClient(allocator, io);
    }

    fn openClient(options: *const PoolOptions, allocator: Allocator, io: Io) Allocator.Error!rebuild.Client {
        const owner = try allocator.create(OwnedClient);
        owner.client = .{ .allocator = allocator, .io = io };
        owner.transport = .{
            .allocator = allocator,
            .client = &owner.client,
            .allow_loopback_http = options.allow_loopback_http,
            .observer = options.observer,
        };
        return .{ .transport = owner.transport.service(), .context = owner, .destroy = OwnedClient.destroy };
    }
};

const OwnedClient = struct {
    client: std.http.Client,
    transport: HttpTransport,

    fn destroy(context: ?*anyopaque, _: Io) void {
        const owner: *OwnedClient = @ptrCast(@alignCast(context orelse return));
        const allocator = owner.client.allocator;
        owner.client.deinit();
        allocator.destroy(owner);
    }
};

pub const HttpTransport = struct {
    allocator: Allocator,
    client: *std.http.Client,
    allow_loopback_http: bool = false,
    observer: ?Observer = null,

    pub const Observer = struct {
        context: ?*anyopaque,
        redirect_refused: *const fn (?*anyopaque, u16) void,
        failed: ?*const fn (?*anyopaque, Stage, Error) void = null,
    };
    pub const Stage = enum { headers, connect, write, response, read };

    pub fn service(transport: *HttpTransport) route.Transport {
        return .{ .context = transport, .send = send };
    }

    fn send(context: ?*anyopaque, io: Io, request: route.Request, timeout: Io.Timeout) Error!route.Response {
        const transport: *const HttpTransport = @ptrCast(@alignCast(context orelse return error.Transport));
        if (transport.client.io.vtable != io.vtable or transport.client.io.userdata != io.userdata or
            transport.client.http_proxy != null or transport.client.https_proxy != null) return error.Transport;
        if (request.public.method != .POST or request.public.body.len > 64 * 1024 * 1024) return error.Transport;
        const uri = std.Uri.parse(request.public.url) catch return error.Transport;
        if (!transport.admits(uri)) return error.Transport;
        const deadline = timeout.toDeadline(io);
        if (expired(io, deadline)) return error.CallTimeout;

        const allocator = transport.allocator;
        const state = try allocator.create(State);
        state.* = .{ .arena = .init(allocator), .io = io, .observer = transport.observer };
        errdefer state.destroy();
        state.start(transport, request, uri, deadline) catch |err| {
            state.report(err);
            return err;
        };
        return .{ .context = state, .status = state.status, .headers = state.headers, .read = State.read, .close = State.close };
    }

    fn admits(transport: *const HttpTransport, uri: std.Uri) bool {
        if (uri.user != null or uri.password != null or uri.fragment != null) return false;
        const host = uri.host orelse return false;
        if (host.isEmpty()) return false;
        if (std.mem.eql(u8, uri.scheme, "https")) return true;
        if (!transport.allow_loopback_http or !std.mem.eql(u8, uri.scheme, "http")) return false;
        var buffer: [253]u8 = undefined;
        const raw = host.toRaw(&buffer) catch return false;
        if (std.mem.eql(u8, raw, "[::1]")) return true;
        const ip = Io.net.Ip4Address.parse(raw, 0) catch return false;
        return ip.bytes[0] == 127;
    }
};

const State = struct {
    arena: std.heap.ArenaAllocator,
    io: Io,
    observer: ?HttpTransport.Observer,
    stage: HttpTransport.Stage = .headers,
    request: ?std.http.Client.Request = null,
    reader: ?*Io.Reader = null,
    transfer: [16 * 1024]u8 = undefined,
    headers: []const route.Header = &.{},
    status: u16 = 0,

    fn start(state: *State, transport: *const HttpTransport, request: route.Request, uri: std.Uri, deadline: Io.Timeout) Error!void {
        if (deadline == .none) return state.open(transport, request, uri);
        const Result = union(enum) { response: Error!void, deadline: Io.Cancelable!void };
        var buffer: [2]Result = undefined;
        const io = state.io;
        var race = Io.Select(Result).init(io, &buffer);
        defer race.cancelDiscard();
        race.concurrent(.deadline, Io.Timeout.sleep, .{ deadline, io }) catch return error.Transport;
        race.concurrent(.response, State.open, .{ state, transport, request, uri }) catch return error.Transport;
        switch (try race.await()) {
            .response => |result| try result,
            .deadline => |timer| {
                try timer;
                return error.CallTimeout;
            },
        }
    }

    fn open(state: *State, transport: *const HttpTransport, model_request: route.Request, uri: std.Uri) Error!void {
        const allocator = state.arena.allocator();
        const prepared = model_request.public;
        const public = try checkedHeaders(allocator, prepared.publicHeaders, model_request.signed, false);
        const signed = try checkedHeaders(allocator, model_request.signed, &.{}, true);
        // Every header is sent on this connection only. Redirect handling never
        // forwards a request, including one with a provider-specific key header.
        const outgoing = try std.mem.concat(allocator, std.http.Header, &.{ public, signed });
        state.stage = .connect;
        state.request = transport.client.request(prepared.method, uri, .{
            .keep_alive = false,
            .redirect_behavior = .unhandled,
            .headers = .{ .authorization = .omit, .user_agent = .omit, .content_type = .omit, .accept_encoding = .{ .override = "identity" } },
            .extra_headers = outgoing,
        }) catch |err| return networkError(err);
        state.stage = .write;
        const request = &state.request.?;
        request.transfer_encoding = .{ .content_length = prepared.body.len };
        var buffer: [4096]u8 = undefined;
        var body = request.sendBodyUnflushed(&buffer) catch |err| return networkError(err);
        body.writer.writeAll(prepared.body) catch |err| return networkError(err);
        body.end() catch |err| return networkError(err);
        request.connection.?.flush() catch |err| return networkError(err);

        state.stage = .response;
        var response = request.receiveHead(&.{}) catch |err| return networkError(err);
        const status = @backingInt(response.head.status);
        if (status >= 300 and status < 400) {
            if (transport.observer) |observer| observer.redirect_refused(observer.context, status);
            return error.Transport;
        }
        if (response.head.content_encoding != .identity) return error.Transport;
        var result: std.ArrayList(route.Header) = .empty;
        var headers = response.head.iterateHeaders();
        while (headers.next()) |header| {
            if (header.value.len > 512) continue;
            const known = [_][]const u8{ "retry-after", "retry-after-ms" } ++ wire_trace.reported_headers;
            var allowed: ?[]const u8 = null;
            for (known) |name| {
                if (std.ascii.eqlIgnoreCase(header.name, name)) {
                    allowed = name;
                    break;
                }
            }
            if (allowed == null and reset_metadata.isWindowHeader(header.name)) allowed = header.name;
            if (allowed == null) if (model_request.affinity_header) |name| {
                if (std.ascii.eqlIgnoreCase(header.name, name)) allowed = name;
            };
            if (allowed) |name| try result.append(allocator, .{ .name = try allocator.dupe(u8, name), .value = try allocator.dupe(u8, header.value) });
        }
        state.headers = result.items;
        state.status = status;
        state.reader = response.reader(&state.transfer);
    }

    fn read(context: ?*anyopaque, io: Io, buffer: []u8, timeout: Io.Timeout) Error!usize {
        const state: *State = @ptrCast(@alignCast(context orelse return error.Transport));
        if (buffer.len == 0 or state.io.vtable != io.vtable or state.io.userdata != io.userdata) return error.Transport;
        state.stage = .read;
        const deadline = timeout.toDeadline(io);
        return state.readUntil(buffer, deadline) catch |err| {
            state.report(err);
            return err;
        };
    }

    fn readUntil(state: *State, buffer: []u8, deadline: Io.Timeout) Error!usize {
        if (deadline == .none) return state.readBody(buffer);
        const io = state.io;
        if (expired(io, deadline)) return error.CallTimeout;
        const Result = union(enum) { bytes: Error!usize, deadline: Io.Cancelable!void };
        var results: [2]Result = undefined;
        var race = Io.Select(Result).init(io, &results);
        defer race.cancelDiscard();
        race.concurrent(.deadline, Io.Timeout.sleep, .{ deadline, io }) catch return error.Transport;
        race.concurrent(.bytes, readBody, .{ state, buffer }) catch return error.Transport;
        return switch (try race.await()) {
            .bytes => |count| count,
            .deadline => |timer| blk: {
                try timer;
                break :blk error.CallTimeout;
            },
        };
    }

    fn readBody(state: *State, buffer: []u8) Error!usize {
        const reader = state.reader orelse return error.Transport;
        try state.io.checkCancel();
        const bytes = reader.peekGreedy(1) catch |err| switch (err) {
            error.EndOfStream => return 0,
            error.ReadFailed => {
                try state.io.checkCancel();
                return error.Transport;
            },
        };
        const length = @min(bytes.len, buffer.len);
        @memcpy(buffer[0..length], bytes[0..length]);
        reader.toss(length);
        return length;
    }

    fn close(context: ?*anyopaque, _: Io) void {
        const state: *State = @ptrCast(@alignCast(context orelse return));
        state.destroy();
    }

    fn report(state: *const State, err: Error) void {
        const observer = state.observer orelse return;
        const publish = observer.failed orelse return;
        publish(observer.context, state.stage, err);
    }

    fn destroy(state: *State) void {
        if (state.request) |*request| {
            // Close even when headers arrived but a bounded consumer refused the body.
            if (request.connection) |connection| connection.closing = true;
            request.deinit();
        }
        const allocator = state.arena.child_allocator;
        state.arena.deinit();
        allocator.destroy(state);
    }
};

fn checkedHeaders(allocator: Allocator, input: []const route.Header, overrides: []const route.Header, privileged: bool) Error![]const std.http.Header {
    if (input.len > 128 or overrides.len > 128) return error.Transport;
    var result: std.ArrayList(std.http.Header) = .empty;
    for (input) |header| {
        if (!route.validHeader(header) or route.transportHeader(header.name) or header.name.len > 256 or header.value.len > 16_384) return error.Transport;
        if (std.ascii.eqlIgnoreCase(header.name, "accept-encoding")) {
            if (!std.ascii.eqlIgnoreCase(header.value, "identity")) return error.Transport;
            continue;
        }
        for (overrides) |override| {
            if (std.ascii.eqlIgnoreCase(header.name, override.name)) break;
        } else {
            if (std.ascii.eqlIgnoreCase(header.name, "proxy-authorization") or
                (!privileged and std.ascii.eqlIgnoreCase(header.name, "authorization"))) return error.Transport;
            try result.append(allocator, .{ .name = header.name, .value = header.value });
        }
    }
    return result.items;
}

fn expired(io: Io, timeout: Io.Timeout) bool {
    const remaining = timeout.toDurationFromNow(io) orelse return false;
    return remaining.raw.nanoseconds <= 0;
}

fn networkError(err: anyerror) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        else => error.Transport,
    };
}
