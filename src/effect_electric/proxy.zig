//! Host-selected Electric shapes, credential-safe forwarding and row guards.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const http = @import("http.zig");
const query = @import("query.zig");
const batch = @import("batch.zig");

const Allocator = http.Allocator;
const Text = http.Text;
const Json = batch.Json;

pub const Error = Allocator.Error || std.Io.Cancelable || error{ InvalidConfiguration, AccessFailed };
pub const Cache = enum { no_store, public };
pub const SecretAs = enum { parameter, bearer };
pub const Refused = struct {
    pub const tag = "Refused";
    status: enum(u16) { unauthorized = 401, forbidden = 403, unavailable = 503 },
    retry_after: ?u32 = null,
};

pub const Credentials = struct {
    context: ?*anyopaque,
    /// Returns newly allocated secret bytes. The proxy wipes them after the request.
    load: *const fn (?*anyopaque, Allocator, std.Io) Error!?[]u8,
};

pub const Shape = struct {
    table: Text,
    where: ?Text = null,
    params: []const query.Pair = &.{},
    columns: ?[]const Text = null,
};

pub const Incoming = struct { method: std.http.Method, target: Text, request_id: Text };
pub const Decision = union(enum) { shape: Shape, refused: Refused };

pub const Resolver = struct {
    context: ?*anyopaque,
    shape: *const fn (?*anyopaque, Allocator, std.Io, Incoming) Error!Decision,
};

pub const Authority = struct {
    context: ?*anyopaque,
    allows: *const fn (?*anyopaque, Json) bool,
    retry_if_denied: ?*const fn (?*anyopaque, Json) bool = null,
};

pub const Guard = struct {
    context: ?*anyopaque,
    key_columns: []const Text,
    /// Takes current authorization after the entire body has arrived.
    /// A null or failed snapshot withholds the cursor.
    snapshot: *const fn (?*anyopaque, Allocator, std.Io) Error!?Authority,
};

pub const RefusalReason = enum {
    sse_refused,
    shape_refused,
    electric_unavailable,
    validate_failed,
    validate_superseded,
    replay_required,
    guarded_body_too_large,
    malformed_response,
};

const Content = union(enum) { empty, buffered: struct { bytes: Text, at: usize = 0 }, upstream: http.Stream };

pub const Reply = struct {
    arena: *std.heap.ArenaAllocator,
    io: std.Io,
    status: u16,
    headers: []const http.Header,
    body: Content = .empty,
    reason: ?RefusalReason = null,

    pub fn read(reply: *Reply, buffer: []u8) http.Error!usize {
        if (buffer.len == 0) return 0;
        return switch (reply.body) {
            .empty => 0,
            .buffered => |*value| blk: {
                const count = @min(buffer.len, value.bytes.len - value.at);
                @memcpy(buffer[0..count], value.bytes[value.at..][0..count]);
                value.at += count;
                break :blk count;
            },
            .upstream => |body| blk: {
                const count = body.read(body.context, reply.io, buffer) catch |failure| {
                    reply.finish(.canceled);
                    return failure;
                };
                if (count > buffer.len) {
                    reply.finish(.canceled);
                    return error.BodyFailed;
                }
                if (count == 0) reply.finish(.complete);
                break :blk count;
            },
        };
    }

    pub fn deinit(reply: *Reply) void {
        reply.finish(.canceled);
        http.release(reply.arena);
        reply.* = undefined;
    }

    fn finish(reply: *Reply, outcome: http.Finish) void {
        if (reply.body == .upstream) http.finish(reply.body.upstream, reply.io, outcome);
        reply.body = .empty;
    }
};

pub const Proxy = struct {
    io: std.Io,
    url: Text,
    resolver: Resolver,
    transport: http.Transport,
    source_id: ?Text = null,
    credentials: ?Credentials = null,
    secret_as: SecretAs = .parameter,
    cache: Cache = .no_store,
    guard: ?Guard = null,
    max_guarded_body_bytes: usize = batch.default_body_bytes,

    pub fn handle(proxy: Proxy, allocator: Allocator, incoming: Incoming) Error!Reply {
        if (incoming.request_id.len == 0 or incoming.request_id.len > 256 or !http.validText(incoming.request_id) or
            (proxy.guard != null and proxy.max_guarded_body_bytes == 0)) return error.InvalidConfiguration;
        const origin = query.origin(proxy.url) catch return error.InvalidConfiguration;
        const arena = try http.own(allocator);
        errdefer http.release(arena);
        const result = arena.allocator();
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        const work = scratch.allocator();
        const keeps = proxy.cache == .public and proxy.guard == null;

        const parameters = query.parse(work, incoming.target) catch |failure| switch (failure) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidUrl => return proxy.empty(arena, incoming, 400, true, null, null, false),
        };
        if (incoming.method != .GET) return proxy.empty(arena, incoming, 405, !keeps, null, null, true);
        if (proxy.guard != null and parameters.sse())
            return proxy.empty(arena, incoming, 503, true, 5, .sse_refused, false);
        const resolver = proxy.resolver;
        const decided = resolver.shape(resolver.context, work, proxy.io, incoming) catch |failure| switch (failure) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            else => return proxy.empty(arena, incoming, 500, !keeps, null, null, false),
        };
        if (decided == .refused) return proxy.empty(
            arena,
            incoming,
            @backingInt(decided.refused.status),
            true,
            decided.refused.retry_after,
            .shape_refused,
            false,
        );
        if (!keeps and parameters.sse()) return proxy.empty(arena, incoming, 400, true, null, .sse_refused, false);

        const secret = if (proxy.credentials) |provider|
            provider.load(provider.context, allocator, proxy.io) catch |failure| switch (failure) {
                error.Canceled => return error.Canceled,
                error.OutOfMemory => return error.OutOfMemory,
                else => return proxy.empty(arena, incoming, 503, true, 5, .electric_unavailable, false),
            }
        else
            null;
        defer if (secret) |bytes| zeroFree(allocator, bytes);
        const requested = try upstreamUrl(work, allocator, origin, parameters, decided.shape, proxy.source_id, secret, proxy.secret_as);
        defer zeroFree(allocator, requested);
        const bearer = if (secret != null and proxy.secret_as == .bearer)
            try std.mem.concat(allocator, u8, &.{ "Bearer ", secret.? })
        else
            null;
        defer if (bearer) |bytes| zeroFree(allocator, bytes);

        const response = proxy.transport.send(proxy.transport.context, result, proxy.io, .{
            .url = .{ .bytes = requested },
            .authorization = if (bearer) |value| .{ .bytes = value } else null,
            .request_id = incoming.request_id,
        }) catch |failure| switch (failure) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            else => return proxy.empty(arena, incoming, 502, !keeps, null, null, false),
        };
        const status = response.status;
        var body = response.body;
        defer http.finish(body, proxy.io, .canceled);
        if (status == 401 or status == 403 or status == 0 or (status >= 300 and status < 400 and status != 304))
            return proxy.empty(arena, incoming, 503, true, 5, .electric_unavailable, false);

        if (status == 204 or status == 205 or status == 304) {
            if (proxy.guard) |guard| {
                const validation = try proxy.validate(work, guard);
                if (validation != .allowed) return proxy.rejectedSnapshot(arena, incoming, validation);
            }
            return .{
                .arena = arena,
                .io = proxy.io,
                .status = status,
                .headers = try headers(result, response.headers, !keeps, incoming.request_id, null),
            };
        }

        if (proxy.guard) |guard| {
            if (status == 200) {
                // Headers may belong to the body's host lease, so copy them
                // before consuming or canceling that lease.
                const safe = try headers(result, response.headers, true, incoming.request_id, "application/json");
                const upstream = body;
                body = null;
                const bytes = http.collect(work, proxy.io, upstream, proxy.max_guarded_body_bytes) catch |failure|
                    switch (failure) {
                        error.Canceled => return error.Canceled,
                        error.OutOfMemory => return error.OutOfMemory,
                        error.BodyTooLarge => return proxy.empty(arena, incoming, 502, true, null, .guarded_body_too_large, false),
                        else => return proxy.empty(arena, incoming, 502, true, null, .malformed_response, false),
                    };
                var values = guardJson(work, bytes, proxy.max_guarded_body_bytes) catch |failure| switch (failure) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return proxy.empty(arena, incoming, 502, true, null, .malformed_response, false),
                };
                defer values.deinit();
                const validation = try proxy.validate(work, guard);
                if (validation != .allowed) return proxy.rejectedSnapshot(arena, incoming, validation);
                const output = filter(work, values.ok.value, guard.key_columns, validation.allowed) catch |failure|
                    switch (failure) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.Replay => return proxy.empty(arena, incoming, 503, true, 1, .replay_required, false),
                        else => return proxy.empty(arena, incoming, 502, true, null, .malformed_response, false),
                    };
                const encoded = try std.json.Stringify.valueAlloc(result, output, .{});
                if (encoded.len > proxy.max_guarded_body_bytes) return proxy.empty(
                    arena,
                    incoming,
                    502,
                    true,
                    null,
                    .guarded_body_too_large,
                    false,
                );
                return .{
                    .arena = arena,
                    .io = proxy.io,
                    .status = 200,
                    .headers = safe,
                    .body = .{ .buffered = .{ .bytes = encoded } },
                };
            }
            if (status >= 200 and status < 300) return proxy.empty(arena, incoming, 502, true, null, .malformed_response, false);
        }
        const retained_headers = try headers(result, response.headers, !keeps, incoming.request_id, null);
        const retained_body: Content = if (body) |stream| .{ .upstream = stream } else .empty;
        body = null;
        return .{ .arena = arena, .io = proxy.io, .status = status, .headers = retained_headers, .body = retained_body };
    }

    const Validation = union(enum) { allowed: Authority, failed, superseded };

    fn validate(proxy: Proxy, allocator: Allocator, guard: Guard) Error!Validation {
        const snapshot = guard.snapshot(guard.context, allocator, proxy.io) catch |failure| switch (failure) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            else => return .failed,
        };
        return if (snapshot) |authority| .{ .allowed = authority } else .superseded;
    }

    fn rejectedSnapshot(proxy: Proxy, arena: *std.heap.ArenaAllocator, incoming: Incoming, validation: Validation) Error!Reply {
        return proxy.empty(arena, incoming, 503, true, 1, if (validation == .failed) .validate_failed else .validate_superseded, false);
    }

    fn empty(
        proxy: Proxy,
        arena: *std.heap.ArenaAllocator,
        incoming: Incoming,
        status: u16,
        no_store: bool,
        retry_after: ?u32,
        reason: ?RefusalReason,
        allow_get: bool,
    ) Error!Reply {
        const allocator = arena.allocator();
        var fields: std.ArrayList(http.Header) = .empty;
        try fields.append(allocator, .{ .name = "x-request-id", .value = try allocator.dupe(u8, incoming.request_id) });
        if (no_store) try fields.append(allocator, .{ .name = "cache-control", .value = "private, no-store" });
        if (retry_after) |delay| try fields.append(allocator, .{
            .name = "retry-after",
            .value = try std.fmt.allocPrint(allocator, "{d}", .{delay}),
        });
        if (allow_get) try fields.append(allocator, .{ .name = "allow", .value = "GET" });
        return .{ .arena = arena, .io = proxy.io, .status = status, .headers = try fields.toOwnedSlice(allocator), .reason = reason };
    }
};

fn upstreamUrl(
    scratch: Allocator,
    allocator: Allocator,
    origin: Text,
    incoming: query.Incoming,
    shape: Shape,
    source_id: ?Text,
    secret: ?Text,
    send_as: SecretAs,
) Error![]u8 {
    if (shape.table.len == 0 or shape.params.len > 4096) return error.InvalidConfiguration;
    if (secret) |value| if (!http.validText(value)) return error.InvalidConfiguration;
    var entries: std.ArrayList(query.Pair) = .empty;
    defer entries.deinit(scratch);
    for (std.enums.values(query.Parameter)) |parameter| {
        const value = incoming.get(parameter) orelse continue;
        try entries.append(scratch, .{ .key = @tagName(parameter), .value = value });
    }
    try entries.append(scratch, .{ .key = "table", .value = shape.table });
    if (shape.where) |where| try entries.append(scratch, .{ .key = "where", .value = where });
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(scratch);
    for (shape.params) |param| {
        if (param.key.len == 0 or param.key.len > 12) return error.InvalidConfiguration;
        for (param.key) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidConfiguration;
        const entry = try seen.getOrPut(scratch, param.key);
        if (entry.found_existing) return error.InvalidConfiguration;
        const key = try std.fmt.allocPrint(scratch, "params[{s}]", .{param.key});
        try entries.append(scratch, .{ .key = key, .value = param.value });
    }
    if (shape.columns) |columns| {
        try entries.append(scratch, .{ .key = "columns", .value = try std.mem.join(scratch, ",", columns) });
    }
    if (source_id) |id| try entries.append(scratch, .{ .key = "source_id", .value = id });
    if (secret) |value| {
        if (send_as == .parameter) try entries.append(scratch, .{ .key = "secret", .value = value });
    }
    return query.url(allocator, origin, entries.items) catch |failure| switch (failure) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidUrl => error.InvalidConfiguration,
    };
}

fn zeroFree(allocator: Allocator, bytes: []u8) void {
    std.crypto.secureZero(u8, bytes);
    allocator.free(bytes);
}

fn headers(allocator: Allocator, offered: []const http.Header, no_store: bool, id: Text, content_type: ?Text) Error![]const http.Header {
    var copied: std.ArrayList(http.Header) = .empty;
    for (offered) |item| {
        if (!headerName(item.name) or !http.validText(item.value)) continue;
        if (dropHeader(item.name, no_store, content_type != null)) continue;
        try copied.append(allocator, .{
            .name = try allocator.dupe(u8, item.name),
            .value = try allocator.dupe(u8, item.value),
        });
    }
    if (no_store) try copied.append(allocator, .{ .name = "cache-control", .value = "private, no-store" });
    if (content_type) |kind| try copied.append(allocator, .{ .name = "content-type", .value = kind });
    try copied.append(allocator, .{ .name = "x-request-id", .value = try allocator.dupe(u8, id) });
    return copied.toOwnedSlice(allocator);
}

fn headerName(name: Text) bool {
    if (name.len == 0) return false;
    for (name) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "!#$%&'*+-.^_`|~", byte) == null) return false;
    }
    return true;
}

fn dropHeader(name: Text, no_store: bool, override_type: bool) bool {
    const always = [_]Text{
        "content-encoding", "content-length", "x-request-id",        "connection", "transfer-encoding",
        "set-cookie",       "authorization",  "proxy-authorization",
    };
    for (always) |entry| if (std.ascii.eqlIgnoreCase(name, entry)) return true;
    const prefix = "access-control-";
    if (name.len >= prefix.len and std.ascii.eqlIgnoreCase(name[0..prefix.len], prefix)) return true;
    if (override_type and std.ascii.eqlIgnoreCase(name, "content-type")) return true;
    if (no_store) {
        const validators = [_]Text{ "cache-control", "etag", "last-modified", "age", "surrogate-control", "cdn-cache-control", "expires" };
        for (validators) |entry| if (std.ascii.eqlIgnoreCase(name, entry)) return true;
    }
    return false;
}

const FilterError = Allocator.Error || error{ InvalidBody, Replay };

fn guardJson(allocator: Allocator, bytes: Text, maximum: usize) FilterError!bounded.Result {
    if (!std.unicode.utf8ValidateSlice(bytes)) return error.InvalidBody;
    const text = if (std.mem.startsWith(u8, bytes, "\xef\xbb\xbf")) bytes[3..] else bytes;
    const value = std.json.parseFromSliceLeaky(Json, allocator, text, .{
        .max_value_len = maximum,
    }) catch |failure| switch (failure) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidBody,
    };
    if (value != .array) return error.InvalidBody;
    var owned = try bounded.admit(allocator, value, .{
        .max_bytes = maximum,
        .max_depth = 64,
        .max_members = 100_000,
        .max_total_members = 500_000,
        .max_nodes = 500_001,
    }, .{});
    errdefer owned.deinit();
    if (owned != .ok) return error.InvalidBody;
    return owned;
}

fn filter(allocator: Allocator, batch_value: Json, keys: []const Text, authority: Authority) FilterError!Json {
    if (keys.len == 0) return error.InvalidBody;
    var selected: std.json.Array = .init(allocator);
    for (batch_value.array.items) |message| {
        if (message != .object) return error.InvalidBody;
        var cleaned = try message.object.clone(allocator);
        _ = cleaned.orderedRemove("old_value");
        if (cleaned.get("value")) |row| {
            if (row != .object) return error.InvalidBody;
            for (keys) |key| if (!row.object.contains(key)) return error.InvalidBody;
            const head = cleaned.get("headers") orelse .null;
            const operation = batch.string(head, "operation") orelse "";
            if (http.equal(operation, "delete")) {
                var primary: std.json.ObjectMap = .empty;
                for (keys) |key| try primary.put(allocator, key, row.object.get(key).?);
                try cleaned.put(allocator, "value", .{ .object = primary });
            } else if (!authority.allows(authority.context, row)) {
                if (authority.retry_if_denied) |retry_required| {
                    if (retry_required(authority.context, row)) return error.Replay;
                }
                continue;
            }
        }
        try selected.append(.{ .object = cleaned });
    }
    return .{ .array = selected };
}
