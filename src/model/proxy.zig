//! Credential-free preparation and injected transport for the ModelProxy client.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const failure = @import("failure.zig");
const observations = @import("proxy_observation.zig");
const proxy_wire = @import("proxy_wire.zig");
const requests = @import("request.zig");
const route = @import("route.zig");
const timing = @import("timing.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const relative_validation_base = "https://model-proxy.invalid/";
const max_endpoint_bytes = 16_384;

pub const Error = requests.Error || error{InvalidProxyEndpoint};
pub const public_headers = [_]route.Header{
    .{ .name = "accept", .value = proxy_wire.content_type },
    .{ .name = "content-type", .value = "application/json" },
};

pub const Prepared = struct {
    arena: std.heap.ArenaAllocator,
    request: route.PublicRequest,

    pub fn deinit(prepared: *Prepared) void {
        prepared.arena.deinit();
        prepared.* = undefined;
    }
};

/// The exact serialized body and original endpoint identity are public.
/// Relative endpoints are resolved only for validation at this boundary.
pub fn prepare(allocator: Allocator, url: []const u8, input: Json, max_bytes: usize) Error!Prepared {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owned = arena.allocator();
    _ = try resolve(owned, relative_validation_base, url);
    const bytes = try requests.encode(owned, input, max_bytes);
    return .{ .arena = arena, .request = .{
        .routeId = "model-proxy",
        .protocolId = "model-proxy/ndjson",
        .modelId = try owned.dupe(u8, input.object.get("modelId").?.string),
        .url = try owned.dupe(u8, url),
        .publicHeaders = &public_headers,
        .body = bytes,
    } };
}

fn resolve(arena: Allocator, base_url: []const u8, url: []const u8) Error![]const u8 {
    if (url.len > max_endpoint_bytes or base_url.len > max_endpoint_bytes or !std.unicode.utf8ValidateSlice(url)) return error.InvalidProxyEndpoint;
    for (url) |byte| if (byte <= 0x20 or byte == 0x7f or byte == '\\') return error.InvalidProxyEndpoint;
    const base = std.Uri.parse(base_url) catch return error.InvalidProxyEndpoint;
    const uri = uri: {
        const delimiter = std.mem.findAny(u8, url, ":/?#") orelse url.len;
        if (delimiter < url.len and url[delimiter] == ':')
            break :uri std.Uri.parse(url) catch return error.InvalidProxyEndpoint;
        if (std.mem.startsWith(u8, url, "//")) {
            const network_path = try std.mem.concat(arena, u8, &.{ base.scheme, ":", url });
            break :uri std.Uri.parse(network_path) catch return error.InvalidProxyEndpoint;
        }
        const work = try arena.alloc(u8, url.len * 2 + base_url.len + 2);
        @memcpy(work[0..url.len], url);
        var scratch = work;
        break :uri std.Uri.resolveInPlace(base, url.len, &scratch) catch return error.InvalidProxyEndpoint;
    };
    const absolute = try std.fmt.allocPrint(arena, "{f}", .{uri});
    var checked = endpoint.make(arena, .{ .url = absolute }, false) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidRequest => return error.InvalidProxyEndpoint,
    };
    defer checked.deinit();
    return absolute;
}

pub const IdSource = struct {
    context: ?*anyopaque = null,
    bytes: *const fn (?*anyopaque, Io, *[16]u8) route.RuntimeError!void = random,

    pub fn mint(ids: IdSource, io: Io) route.RuntimeError![32]u8 {
        var bytes: [16]u8 = undefined;
        try ids.bytes(ids.context, io, &bytes);
        return std.fmt.bytesToHex(bytes, .lower);
    }

    fn random(_: ?*anyopaque, io: Io, bytes: *[16]u8) route.RuntimeError!void {
        io.randomSecure(bytes) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.Transport,
        };
    }
};

pub const Credentials = struct {
    context: ?*anyopaque,
    /// An authorized invocation owns these headers in its temporary arena.
    headers: *const fn (?*anyopaque, Allocator, Io, route.PublicRequest) route.RuntimeError![]const route.Header,
};

pub const Client = struct {
    url: []const u8,
    transport: route.Transport,
    permission: route.Permission,
    base_url: ?[]const u8 = null,
    credentials: ?Credentials = null,
    observations: ?observations.Services = null,
    clock: timing.Clock = .realtime,
    ids: IdSource = .{},
    max_request_bytes: usize = requests.default_max_body_bytes,
    max_response_line_bytes: usize = proxy_wire.max_line_bytes,
    response_start: Io.Duration = .fromSeconds(60),

    /// Returned failure text is owned by the invocation's allocator.
    pub fn model(client: *Client) route.Model {
        return .{ .context = client, .provider_name = "model-proxy", .stream = stream };
    }

    fn stream(pointer: ?*anyopaque, output: Allocator, io: Io, input: Json, sink: route.EventSink, alive: ?route.Liveness) anyerror!?failure.ModelError {
        const client: *const Client = @ptrCast(@alignCast(pointer.?));
        const started = if (client.observations != null) client.clock.now(client.clock.context, io) else 0;
        const id = try client.ids.mint(io);
        var observed = observations.Call.begin(client.observations, .client, &id, null, null, client.clock, io, started);
        defer observed.finish(output);
        const answer = client.exchange(output, io, input, sink, alive, &observed);
        if (answer) |result| {
            if (result) |err| {
                observed.code = err.code;
                observed.error_tag = failure.ModelError.tag;
                if (observed.outcome == null) observed.outcome = .failed;
            } else observed.outcome = .success;
        } else |err| {
            if (observed.outcome == null and err != error.Canceled) {
                observed.outcome = .failed;
                observed.code = .unknown;
                observed.error_tag = "defect";
            }
        }
        return answer;
    }

    fn exchange(client: *const Client, output: Allocator, io: Io, input: Json, sink: route.EventSink, alive: ?route.Liveness, observed: *observations.Call) anyerror!?failure.ModelError {
        const id = observed.request_id;
        var prepared = prepare(output, client.url, input, client.max_request_bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidProxyEndpoint => return refusal(output, id, .invalid_request, "Endpoint URL could not be parsed."),
            error.InvalidRequest, error.RequestTooLarge => return refusal(output, id, .invalid_request, "The request could not be encoded."),
        };
        defer prepared.deinit();
        const arena = prepared.arena.allocator();
        var request = prepared.request;
        if (std.Uri.parse(client.url)) |_| {
            request.url = try resolve(arena, relative_validation_base, client.url);
        } else |_| {
            const base = client.base_url orelse return refusal(output, id, .invalid_request, "The endpoint needs an HTTP origin.");
            request.url = resolve(arena, base, client.url) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return refusal(output, id, .invalid_request, "Endpoint URL could not be parsed."),
            };
        }
        // The supplied JSON remains alive for the whole client call.
        observed.model_id = input.object.get("modelId").?.string;
        try client.permission.check(client.permission.context, io, request.modelId, request.url);
        const trusted = if (client.credentials) |credentials|
            try credentials.headers(credentials.context, arena, io, request)
        else
            &.{};
        const trace_managed = if (client.observations) |services| services.tracer != null else false;
        for (trusted) |header| {
            if (!route.validHeader(header) or route.transportHeader(header.name) or reservedHeader(header.name) or
                (trace_managed and std.ascii.eqlIgnoreCase(header.name, "traceparent")))
                return refusal(output, id, .invalid_request, "A model proxy request header is invalid.");
        }
        var http = if (client.observations) |services| observations.HttpSpan.begin(services, io, .client, observed.context(), .POST) else null;
        defer if (http) |*span| span.finish();
        const propagation = observed.propagation(if (http) |*span| span.span.current() else null);
        var headers: [4]route.Header = .{ public_headers[0], public_headers[1], .{ .name = proxy_wire.request_id_header, .value = id }, undefined };
        if (propagation) |*encoded| headers[3] = .{ .name = "traceparent", .value = &encoded.traceparent };
        request.publicHeaders = headers[0..if (propagation == null) 3 else 4];
        const timeout: Io.Timeout = if (client.response_start.nanoseconds == 0) .none else .{
            .duration = .{ .clock = .awake, .raw = client.response_start },
        };
        const response = client.transport.send(client.transport.context, io, .{ .public = request, .signed = trusted }, timeout) catch |err| {
            if (http) |*span| span.outcome = if (err == error.Canceled) .interrupted else .failed;
            return switch (err) {
                error.Transport, error.CallTimeout => refusal(output, id, .transport, "The model host could not be reached."),
                else => return err,
            };
        };
        defer response.close(response.context, io);
        if (http) |*span| {
            span.status = response.status;
            span.outcome = .success;
            span.finish();
            http = null;
        }
        observed.status = response.status;
        if (response.status < 200 or response.status >= 300) {
            observed.outcome = if (response.status < 500) .refused else .failed;
            return try statusFailure(output, arena, io, response, id);
        }

        var relay: Relay = .{ .sink = sink, .observed = observed };
        var decoder = proxy_wire.Decoder.init(arena, client.max_response_line_bytes);
        defer decoder.deinit();
        var buffer: [8192]u8 = undefined;
        while (decoder.terminal == null) {
            const count = response.read(response.context, io, &buffer, .none) catch |err| switch (err) {
                error.Transport, error.CallTimeout => return refusal(output, id, .transport, "The model stream broke."),
                else => return err,
            };
            if (count == 0) break;
            if (count > buffer.len) return refusal(output, id, .transport, "The model stream broke.");
            if (alive) |beat| try beat.beat(beat.context, io);
            decoder.feed(buffer[0..count], .{ .context = &relay, .receive = Relay.receive }) catch |err| {
                if (relay.err) |cause| {
                    observed.outcome = .interrupted;
                    return cause;
                }
                return switch (err) {
                    error.ProxyLineTooLarge => refusal(output, id, .invalid_provider_output, "The model host sent an oversized line."),
                    error.InvalidProxyLine => refusal(output, id, .invalid_provider_output, "The model host sent an unreadable line."),
                    else => return err,
                };
            };
        }
        const terminal = decoder.finish() catch return refusal(output, id, .transport, "The model stream ended before it finished.");
        switch (terminal) {
            .end => return null,
            .failure => |err| {
                const source = if (err.resetSource) |text| try output.dupe(u8, text) else null;
                errdefer if (source) |text| output.free(text);
                var result = (try refusal(output, id, err.code, err.message)).?;
                result.resetSource = source;
                result.retryAfterMillis = err.retryAfterMillis;
                result.resetAtEpochMillis = err.resetAtEpochMillis;
                result.quotaScope = err.quotaScope;
                return result;
            },
        }
    }
};

const Relay = struct {
    sink: route.EventSink,
    observed: *observations.Call,
    err: ?anyerror = null,

    fn receive(pointer: ?*anyopaque, event: route.ModelEvent) anyerror!void {
        const relay: *Relay = @ptrCast(@alignCast(pointer.?));
        relay.observed.event(event);
        relay.sink.receive(relay.sink.context, event) catch |err| {
            relay.err = err;
            return err;
        };
    }
};

fn reservedHeader(name: []const u8) bool {
    for (public_headers) |header| if (std.ascii.eqlIgnoreCase(name, header.name)) return true;
    return std.ascii.eqlIgnoreCase(name, proxy_wire.request_id_header);
}

fn refusal(output: Allocator, id: []const u8, code: failure.ModelErrorCode, message: []const u8) Allocator.Error!?failure.ModelError {
    const identifier = try output.dupe(u8, id);
    errdefer output.free(identifier);
    return .{ .code = code, .message = try output.dupe(u8, message), .requestId = identifier };
}

fn statusFailure(output: Allocator, arena: Allocator, io: Io, response: route.Response, id: []const u8) route.RuntimeError!failure.ModelError {
    const code = try failure.classifyHttpStatus(arena, response.status, null, "", .@"opaque");
    var buffer: [proxy_wire.max_error_body_bytes + 1]u8 = undefined;
    var len: usize = 0;
    var decoded: ?proxy_wire.DecodedErrorBody = null;
    defer if (decoded) |*body| body.deinit();
    while (len < buffer.len) {
        const count = response.read(response.context, io, buffer[len..], .none) catch |err| switch (err) {
            error.Transport, error.CallTimeout => break,
            else => return err,
        };
        if (count == 0) {
            decoded = proxy_wire.readErrorBody(arena, buffer[0..len]) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => null,
            };
            break;
        }
        if (count > buffer.len - len) break;
        len += count;
    }
    const out = if (decoded) |body|
        (try refusal(output, id, body.wire.code, body.wire.message)).?
    else blk: {
        var message: [64]u8 = undefined;
        const text = std.fmt.bufPrint(&message, "The model host answered HTTP {d}.", .{response.status}) catch return error.Transport;
        break :blk (try refusal(output, id, code, text)).?;
    };
    var result = out;
    result.httpStatus = response.status;
    return result;
}

test {
    _ = @import("proxy_client_conformance.zig");
}
