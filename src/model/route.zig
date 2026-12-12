//! Deterministic request preparation and resource-scoped provider delivery.
const std = @import("std");
const affinity = @import("affinity.zig");
const bounded_json = @import("../bounded_json.zig");
const canonical = @import("../canonical.zig");
const endpoint = @import("endpoint.zig");
const failure = @import("failure.zig");
const framing = @import("framing.zig");
const reset_metadata = @import("reset_metadata.zig");
const retry = @import("retry.zig");
const timing = @import("timing.zig");
const wire_trace = @import("wire_trace.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const RuntimeError = Allocator.Error || std.Io.Cancelable || error{ PermissionRequired, PermissionDenied, GrantStoreError, Transport, CallTimeout };
pub const ProtocolError = Allocator.Error || error{ InvalidRequest, InvalidProviderOutput };
pub const Header = struct { name: []const u8, value: []const u8 };

pub const StopReason = enum { stop, length, @"tool-calls", @"content-filter", @"error", aborted, unknown };
pub const Usage = struct {
    inputTokens: ?f64 = null,
    outputTokens: ?f64 = null,
    reasoningTokens: ?f64 = null,
    cachedInputTokens: ?f64 = null,
    cacheWriteTokens: ?f64 = null,
    totalTokens: ?f64 = null,
    costUsd: ?f64 = null,

    pub fn merge(previous: Usage, update: Usage) Usage {
        var result = previous;
        inline for (@typeInfo(Usage).@"struct".field_names) |field| {
            if (@field(update, field)) |number| @field(result, field) = number;
        }
        return result;
    }
};

pub const ModelEvent = union(enum) {
    @"text-start": struct { id: []const u8 },
    @"text-delta": struct { id: []const u8, text: []const u8 },
    @"text-end": struct { id: []const u8 },
    @"thinking-start": struct { id: []const u8, signature: ?[]const u8 = null },
    @"thinking-delta": struct { id: []const u8, text: []const u8 },
    @"thinking-end": struct { id: []const u8 },
    @"tool-call-start": struct { id: []const u8, name: []const u8 },
    @"tool-call-delta": struct { id: []const u8, arguments: []const u8 },
    @"tool-call-end": struct { id: []const u8, arguments: ?[]const u8 = null },
    @"tool-result": struct { id: []const u8, output: []const u8, isError: ?bool = null },
    usage: Usage,
    retry: struct {
        attempt: i64,
        code: []const u8,
        delayMillis: f64 = 0,
        elapsedMs: ?f64 = null,
        httpStatus: ?u16 = null,
    },
    settle: struct {
        stopReason: StopReason,
        responseId: ?[]const u8 = null,
        servedTier: ?[]const u8 = null,
        timing: ?*const timing.Timing = null,
        sessionId: ?[]const u8 = null,
        itemIds: ?[]const []const u8 = null,
    },

    pub fn jsonStringify(event: ModelEvent, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        try writer.objectField("type");
        try writer.write(@tagName(event));
        switch (event) {
            inline else => |payload| inline for (@typeInfo(@TypeOf(payload)).@"struct".field_names) |name| {
                const value = @field(payload, name);
                if (@typeInfo(@TypeOf(value)) == .optional) {
                    if (value) |present| {
                        try writer.objectField(name);
                        try writer.write(present);
                    }
                } else {
                    try writer.objectField(name);
                    try writer.write(value);
                }
            },
        }
        try writer.endObject();
    }
};

pub const EventSink = struct {
    context: ?*anyopaque,
    /// Events borrow the current frame's lifetime.
    receive: *const fn (?*anyopaque, ModelEvent) anyerror!void,
    on_terminal_frame: ?*const fn (?*anyopaque) void = null,

    /// Report a recognized terminal frame before delivering its events.
    pub fn terminalFrame(sink: EventSink) void {
        if (sink.on_terminal_frame) |mark| mark(sink.context);
    }
};

pub const Model = struct {
    context: ?*anyopaque,
    provider_name: []const u8,
    stream: *const fn (?*anyopaque, Allocator, std.Io, Json, EventSink, ?Liveness) anyerror!?failure.ModelError,

    pub const service_id = "/model/Model";
};

pub const Liveness = struct {
    context: ?*anyopaque,
    beat: *const fn (?*anyopaque, std.Io) std.Io.Cancelable!void,

    pub const service_id = "/model/Model/Liveness";
};

pub const PreparedRequest = struct {
    arena: *std.heap.ArenaAllocator,
    request: bounded_json.Result,
    routeId: []const u8,
    protocolId: []const u8,
    method: std.http.Method = .POST,
    modelId: []const u8,
    url: []const u8,
    publicHeaders: []const Header,
    body: []const u8,

    pub fn wire(prepared: *const PreparedRequest) PublicRequest {
        return .{
            .routeId = prepared.routeId,
            .protocolId = prepared.protocolId,
            .method = prepared.method,
            .modelId = prepared.modelId,
            .url = prepared.url,
            .publicHeaders = prepared.publicHeaders,
            .body = prepared.body,
        };
    }

    pub fn deinit(prepared: *PreparedRequest) void {
        prepared.request.deinit();
        const owner = prepared.arena.child_allocator;
        prepared.arena.deinit();
        owner.destroy(prepared.arena);
        prepared.* = undefined;
    }
};

pub const Step = union(enum) { more, terminal, failure: failure.ModelError };

pub const ProtocolSession = struct {
    context: ?*anyopaque,
    /// Accepts one bounded frame, delivers borrowed typed events and reports a terminal frame.
    on_frame: union(enum) {
        pure: *const fn (?*anyopaque, Allocator, []const u8, EventSink) anyerror!Step,
        timed: *const fn (?*anyopaque, Allocator, []const u8, EventSink, i64) anyerror!Step,
    },
    finish: ?*const fn (?*anyopaque, EventSink) anyerror!void = null,
    close: *const fn (?*anyopaque, Allocator) void,

    pub fn step(session: ProtocolSession, allocator: Allocator, io: std.Io, clock: retry.Clock, text: []const u8, sink: EventSink) anyerror!Step {
        return switch (session.on_frame) {
            .pure => |receive| receive(session.context, allocator, text, sink),
            .timed => |receive| receive(session.context, allocator, text, sink, clock.now(clock.context, io)),
        };
    }
};

pub const Protocol = struct {
    context: ?*anyopaque,
    id: []const u8,
    lower: *const fn (?*anyopaque, Allocator, Json) ProtocolError!Json,
    start: *const fn (?*anyopaque, Allocator, Json) ProtocolError!ProtocolSession,
    headers: ?*const fn (?*anyopaque, Allocator, Json) ProtocolError![]const Header = null,
    classify: ?*const fn (?*anyopaque, Allocator, u16, []const u8) Allocator.Error!failure.ModelErrorCode = null,
    classify_detail: ?*const fn (?*anyopaque, Allocator, u16, []const u8, i64) Allocator.Error!RefusalDetail = null,
    invalid_request_detail: ?*const fn (?*anyopaque, Json) ?failure.ModelError = null,
    affinity_header: ?[]const u8 = null,
};

pub const RefusalDetail = struct {
    code: failure.ModelErrorCode,
    /// Adapters return a stable code, with no provider message or payload.
    provider_code: ?[]const u8 = null,
    quota_scope: ?failure.QuotaScope = null,
    reset_at_ms: ?u64 = null,
};

pub const Auth = struct {
    context: ?*anyopaque,
    sign: *const fn (?*anyopaque, Allocator, std.Io, *const PreparedRequest) RuntimeError![]const Header,
    refreshRejected: ?*const fn (?*anyopaque, std.Io, []const Header) RuntimeError!void = null,
};

pub const Permission = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, std.Io, []const u8, []const u8) RuntimeError!void,
};

pub const PublicRequest = struct {
    routeId: []const u8,
    protocolId: []const u8,
    method: std.http.Method = .POST,
    modelId: []const u8,
    url: []const u8,
    publicHeaders: []const Header,
    body: []const u8,
};

pub const Request = struct { public: PublicRequest, signed: []const Header, affinity_header: ?[]const u8 = null };
pub const Response = struct {
    context: ?*anyopaque,
    status: u16,
    headers: []const Header = &.{},
    /// Supplies at most buffer.len bytes, and returns zero only on EOF.
    read: *const fn (?*anyopaque, std.Io, []u8, std.Io.Timeout) RuntimeError!usize,
    close: *const fn (?*anyopaque, std.Io) void,
};

pub const Transport = struct {
    context: ?*anyopaque,
    /// Starts an authenticated request bound to the prepared URL. The owned response
    /// is closed on every path. The transport must not follow redirects.
    send: *const fn (?*anyopaque, std.Io, Request, std.Io.Timeout) RuntimeError!Response,
};

pub const Route = struct {
    id: []const u8,
    provider_name: []const u8,
    protocol: Protocol,
    endpoint_options: endpoint.Options,
    auth: Auth,
    permission: Permission,
    transport: Transport,
    format: framing.Format = .sse,
    limits: framing.Limits = .{},
    response_start: std.Io.Duration = .fromSeconds(60),
    retries: retry.Policy = .{},
    affinity_store: ?affinity.Store = null,
    wire_trace: ?wire_trace.Trace = null,
    headers: []const Header = &.{},
    extra_body: ?std.json.ObjectMap = null,

    pub fn model(route: *Route) Model {
        return .{ .context = route, .provider_name = route.provider_name, .stream = execute };
    }

    pub fn prepare(route: *const Route, allocator: Allocator, request: Json) ProtocolError!PreparedRequest {
        var admitted = try bounded_json.admit(allocator, request, .{
            .max_bytes = 64 * 1024 * 1024,
            .max_depth = 100,
            .max_members = 200_000,
            .max_total_members = 500_000,
            .max_nodes = 500_001,
        }, .{});
        errdefer admitted.deinit();
        if (admitted != .ok) return error.InvalidRequest;
        const snapshot = admitted.ok.value;
        const id = try modelId(snapshot);
        const arena = try allocator.create(std.heap.ArenaAllocator);
        arena.* = .init(allocator);
        errdefer {
            arena.deinit();
            allocator.destroy(arena);
        }
        const owned = arena.allocator();
        var address = try endpoint.make(owned, route.endpoint_options, true);
        defer address.deinit();
        const url = try address.render(owned);
        const input = try route.protocol.lower(route.protocol.context, owned, snapshot);
        if (input != .object) return error.InvalidRequest;
        const body = if (route.extra_body) |extra| try mergeBody(owned, extra, input.object) else input;
        const bytes = canonical.serialize(owned, body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidRequest,
        };
        const specific = if (route.protocol.headers) |headers| try headers(route.protocol.context, owned, snapshot) else &.{};
        return .{
            .arena = arena,
            .request = admitted,
            .routeId = try owned.dupe(u8, route.id),
            .protocolId = try owned.dupe(u8, route.protocol.id),
            .modelId = id,
            .url = url,
            .publicHeaders = try publicHeaders(owned, route.headers, specific),
            .body = bytes,
        };
    }

    fn execute(context: ?*anyopaque, allocator: Allocator, io: std.Io, request: Json, sink: EventSink, liveness: ?Liveness) anyerror!?failure.ModelError {
        const route: *Route = @ptrCast(@alignCast(context.?));
        const clock = route.retries.clock;
        var watch = timing.Watch.start(allocator, io, .{ .context = clock.context, .now = clock.now });
        defer watch.deinit();
        var trace = if (route.wire_trace) |service| wire_trace.Capture{ .trace = service, .arena = .init(allocator) } else null;
        defer if (trace) |*capture| capture.arena.deinit();
        const capture = if (trace) |*active| active else null;
        const result = route.streamRequest(allocator, io, request, sink, liveness, &watch, capture);
        if (capture) |active| {
            watch.closed();
            try active.finish(io, route.id, route.protocol.id, watch.read(), result);
        }
        return result;
    }

    fn streamRequest(route: *const Route, allocator: Allocator, io: std.Io, request: Json, sink: EventSink, liveness: ?Liveness, watch: *timing.Watch, capture: ?*wire_trace.Capture) anyerror!?failure.ModelError {
        var prepared = route.prepare(allocator, request) catch |err| switch (err) {
            error.InvalidRequest => {
                if (route.protocol.invalid_request_detail) |detail| {
                    if (detail(route.protocol.context, request)) |refusal| return refusal;
                }
                return .{ .code = .invalid_request, .message = "Model request failed validation" };
            },
            else => return err,
        };
        defer prepared.deinit();
        watch.prepared(prepared.body.len);
        try route.permission.check(route.permission.context, io, prepared.modelId, prepared.url);
        var refreshed = false;
        while (true) {
            var scratch: std.heap.ArenaAllocator = .init(allocator);
            defer scratch.deinit();
            const signed = route.auth.sign(route.auth.context, scratch.allocator(), io, &prepared) catch |err| return runtimeFailure(err);
            for (signed) |header| if (!validHeader(header) or transportHeader(header.name))
                return .{ .code = .invalid_request, .message = "Signed model header failed validation" };
            watch.signed();

            const conversation = try route.affinityKey(scratch.allocator(), &prepared, signed);
            var token: ?[]u8 = null;
            defer if (token) |bytes| affinity.wipe(scratch.allocator(), bytes);
            var delivery = signed;
            var attached = false;
            if (conversation) |slot| {
                token = try slot.store.load(slot.store.context, scratch.allocator(), io, slot.key);
                if (token) |bytes| {
                    if (affinity.validToken(bytes)) {
                        delivery = try std.mem.concat(scratch.allocator(), Header, &.{ signed, &.{.{ .name = slot.name, .value = bytes }} });
                        attached = true;
                    }
                }
            }
            if (capture) |trace| try trace.start(io, .{
                .routeId = prepared.routeId,
                .protocolId = prepared.protocolId,
                .body = prepared.body,
                .session_id = headerValue(prepared.publicHeaders, "session-id"),
                .affinity = attached,
            });

            switch (try route.open(allocator, io, .{
                .public = prepared.wire(),
                .signed = delivery,
                .affinity_header = if (conversation) |slot| slot.name else null,
            }, watch)) {
                .response => |response| {
                    defer response.close(response.context, io);
                    watch.headers();
                    if (capture) |trace| trace.receiveHeaders(io, response);
                    if (conversation) |slot| {
                        if (affinity.returned(response.headers, slot.name)) |bytes| try slot.store.remember(slot.store.context, io, slot.key, bytes);
                    }
                    return readEvents(route, allocator, io, response, prepared.request.ok.value, sink, liveness, watch, capture);
                },
                .failure => |refusal| {
                    if (refusal.code == .authentication and !refreshed) {
                        if (route.auth.refreshRejected) |refresh| {
                            refresh(route.auth.context, io, signed) catch |err| return runtimeFailure(err);
                            refreshed = true;
                            continue;
                        }
                    }
                    return refusal;
                },
            }
        }
    }

    const Conversation = struct { store: affinity.Store, name: []const u8, key: affinity.Key };

    fn affinityKey(route: *const Route, allocator: Allocator, prepared: *const PreparedRequest, signed: []const Header) Allocator.Error!?Conversation {
        const store = route.affinity_store orelse return null;
        const name = route.protocol.affinity_header orelse return null;
        const cache_key = prepared.request.ok.value.object.get("cacheKey") orelse return null;
        if (cache_key != .string) return null;
        const key = (try affinity.keyFor(allocator, prepared, signed, cache_key.string, name)) orelse return null;
        return .{ .store = store, .name = name, .key = key };
    }

    const Open = union(enum) { response: Response, failure: failure.ModelError };

    fn open(route: *const Route, allocator: Allocator, io: std.Io, request: Request, watch: *timing.Watch) RuntimeError!Open {
        const policy = route.retries;
        const clock = policy.clock;
        const started = clock.now(clock.context, io);
        const timeout: std.Io.Timeout = if (route.response_start.nanoseconds == 0) .none else .{
            .duration = .{ .clock = .awake, .raw = route.response_start },
        };
        var retries: usize = 0;
        while (true) : (retries += 1) {
            const sent_at = clock.now(clock.context, io);
            policy.report(.{ .sent = .{ .at = sent_at } });
            watch.sent(sent_at);
            const opening = route.transport.send(route.transport.context, io, request, timeout);
            const refusal: failure.ModelError = if (opening) |response| body: {
                if (response.status >= 200 and response.status < 300) return .{ .response = response };
                defer response.close(response.context, io);
                var scratch: std.heap.ArenaAllocator = .init(allocator);
                defer scratch.deinit();
                break :body try route.readError(scratch.allocator(), io, request, response, clock);
            } else |err| switch (err) {
                error.Transport => .{ .code = .transport, .message = "Model transport failed" },
                error.CallTimeout => .{ .code = .transport, .message = "The provider did not start a response before its deadline" },
                else => return err,
            };
            const failed_at = clock.now(clock.context, io);
            policy.report(.{ .failed = .{
                .sent_at = sent_at,
                .at = failed_at,
                .code = @tagName(refusal.code),
                .http_status = refusal.httpStatus,
            } });
            try watch.failed(sent_at, failed_at, @tagName(refusal.code), refusal.httpStatus);
            const delay = retry.delay(policy, io, started, retries, refusal) orelse return .{ .failure = refusal };
            try clock.sleep(clock.context, io, delay);
        }
    }

    fn readError(route: *const Route, allocator: Allocator, io: std.Io, request: Request, response: Response, clock: retry.Clock) RuntimeError!failure.ModelError {
        const buffer = try allocator.alloc(u8, reset_metadata.max_body_bytes);
        const limit = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .raw = .fromSeconds(5), .clock = .awake });
        var length: usize = 0;
        while (length < buffer.len) {
            const count = response.read(response.context, io, buffer[length..], .{ .deadline = limit }) catch |err| switch (err) {
                error.Transport, error.CallTimeout => break,
                else => return err,
            };
            if (count == 0) break;
            if (count > buffer.len - length) return error.Transport;
            length += count;
        }
        const now = clock.now(clock.context, io);
        const raw = if (length == buffer.len) framing.stripIncompleteUtf8Tail(buffer) else buffer[0..length];
        var decoded: std.ArrayList(u8) = .empty;
        defer decoded.deinit(allocator);
        const body = try framing.replaceInvalidText(allocator, &decoded, framing.stripBom(raw));
        const detail: RefusalDetail = if (route.protocol.classify_detail) |classifier|
            try classifier(route.protocol.context, allocator, response.status, body, now)
        else if (route.protocol.classify) |classifier|
            .{ .code = try classifier(route.protocol.context, allocator, response.status, body) }
        else
            .{ .code = try classifyError(allocator, response.status, body) };
        const reset = try reset_metadata.fromResponse(allocator, response.headers, body, now);
        const retry_after = if (reset) |value| value.retry_after orelse if (detail.code == .rate_limited)
            @max(0, value.at - @as(f64, @floatFromInt(now)))
        else
            null else null;
        var source = if (detail.reset_at_ms == null) if (reset) |value| value.source else null else null;
        if (source) |*value| if (reflectsCredential(value.text(), request.signed)) {
            source = null;
        };
        const static_source: ?[]const u8 = if (source) |*value| static: {
            for ([_][]const u8{ "retry-after", "retry-after-ms" }) |name| {
                if (std.mem.eql(u8, value.text(), name)) break :static name;
            }
            break :static null;
        } else null;
        return .{
            .code = detail.code,
            .httpStatus = response.status,
            .message = "Provider request failed",
            .providerCode = detail.provider_code,
            .quotaScope = detail.quota_scope,
            .retryAfterMillis = retry_after,
            .resetAtEpochMillis = if (detail.reset_at_ms) |epoch| @floatFromInt(epoch) else if (reset) |value| value.at else null,
            .resetSource = static_source,
            .reported_reset_source = if (static_source == null) source else null,
        };
    }
};

fn reflectsCredential(text: []const u8, headers: []const Header) bool {
    for (headers) |header| {
        if (!endpoint.isCredentialName(header.name)) continue;
        if (header.value.len != 0 and std.ascii.findIgnoreCase(text, header.value) != null) return true;
        var words = std.mem.tokenizeAny(u8, header.value, " \t");
        if (words.next()) |scheme| {
            if (std.ascii.eqlIgnoreCase(scheme, "Bearer") or std.ascii.eqlIgnoreCase(scheme, "Basic")) {
                if (words.next()) |token| if (std.ascii.findIgnoreCase(text, token) != null) return true;
            }
        }
    }
    return false;
}

fn runtimeFailure(err: RuntimeError) RuntimeError!?failure.ModelError {
    return switch (err) {
        error.Transport => .{ .code = .transport, .message = "Model transport failed" },
        error.CallTimeout => .{ .code = .call_timeout, .message = "Model call timed out" },
        else => return err,
    };
}

fn modelId(request: Json) ProtocolError![]const u8 {
    if (request != .object) return error.InvalidRequest;
    const id = request.object.get("modelId") orelse return error.InvalidRequest;
    if (id != .string or id.string.len == 0) return error.InvalidRequest;
    for ([_][]const u8{ "system", "messages", "tools" }) |name| {
        const field = request.object.get(name) orelse return error.InvalidRequest;
        if (field != .array) return error.InvalidRequest;
    }
    const params = request.object.get("params") orelse return error.InvalidRequest;
    if (params != .object) return error.InvalidRequest;
    return id.string;
}

fn mergeBody(allocator: Allocator, extra: std.json.ObjectMap, body: std.json.ObjectMap) Allocator.Error!Json {
    var merged = try extra.clone(allocator);
    errdefer merged.deinit(allocator);
    var iter = body.iterator();
    while (iter.next()) |entry| try merged.put(allocator, entry.key_ptr.*, entry.value_ptr.*);
    return .{ .object = merged };
}

fn publicHeaders(allocator: Allocator, headers: []const Header, specific: []const Header) ProtocolError![]const Header {
    var merged: std.StringArrayHashMapUnmanaged([]const u8) = .empty;
    defer merged.deinit(allocator);
    try merged.put(allocator, "content-type", "application/json");
    for ([_][]const Header{ headers, specific }) |source| for (source) |header| {
        if (!validHeader(header) or transportHeader(header.name) or endpoint.isCredentialName(header.name))
            return error.InvalidRequest;
        const name = try std.ascii.allocLowerString(allocator, header.name);
        try merged.put(allocator, name, try allocator.dupe(u8, header.value));
    };
    const results = try allocator.alloc(Header, merged.count());
    for (merged.keys(), merged.values(), results) |name, value, *header| header.* = .{ .name = name, .value = value };
    std.mem.sortUnstable(Header, results, {}, headerLessThan);
    return results;
}

pub fn validHeader(header: Header) bool {
    if (header.name.len == 0) return false;
    for (header.name) |c| {
        if (!std.ascii.isAlphanumeric(c) and std.mem.findScalar(u8, "!#$%&'*+-.^_|~", c) == null and c != 0x60)
            return false;
    }
    for (header.value) |c| if ((c < 0x20 and c != '\t') or c == 0x7f) return false;
    return true;
}

pub fn transportHeader(name: []const u8) bool {
    for ([_][]const u8{ "host", "connection", "content-length", "transfer-encoding", "upgrade", "trailer", "te" }) |field| {
        if (std.ascii.eqlIgnoreCase(name, field)) return true;
    }
    return false;
}

fn headerValue(headers: []const Header, name: []const u8) ?[]const u8 {
    for (headers) |header| if (std.ascii.eqlIgnoreCase(header.name, name)) return header.value;
    return null;
}

fn headerLessThan(_: void, lhs: Header, rhs: Header) bool {
    return std.mem.order(u8, lhs.name, rhs.name) == .lt;
}

fn classifyError(allocator: Allocator, status: u16, body: []const u8) Allocator.Error!failure.ModelErrorCode {
    const root = std.json.parseFromSlice(Json, allocator, body, .{ .max_value_len = body.len }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return failure.classifyHttpStatus(allocator, status, null, body, .@"opaque"),
    };
    defer root.deinit();
    if (root.value != .object) return failure.classifyHttpStatus(allocator, status, null, body, .@"opaque");
    const nested = root.value.object.get("error") orelse .null;
    const code = stringField(nested, "code", "type") orelse stringField(root.value, "code", "type");
    const message = stringField(nested, "message", "detail") orelse stringField(root.value, "message", "detail") orelse "";
    return failure.classifyHttpStatus(allocator, status, code, message, .provider);
}

fn stringField(value: Json, first: []const u8, second: []const u8) ?[]const u8 {
    if (value != .object) return null;
    for ([_][]const u8{ first, second }) |field| {
        if (value.object.get(field)) |item| if (item == .string) return item.string;
    }
    return null;
}

const FrameContext = struct {
    allocator: Allocator,
    io: std.Io,
    clock: retry.Clock,
    session: ProtocolSession,
    sink: EventSink,
    watch: *timing.Watch,
    terminal: bool = false,
    refusal: ?failure.ModelError = null,

    fn frame(context: ?*anyopaque, text: []const u8) anyerror!void {
        const state: *FrameContext = @ptrCast(@alignCast(context.?));
        if (state.terminal) return error.StopFrameStream;
        state.watch.frame();
        switch (try state.session.step(state.allocator, state.io, state.clock, text, state.sink)) {
            .more => return,
            .terminal => state.terminal = true,
            .failure => |value| {
                state.refusal = value;
                state.terminal = true;
            },
        }
        return error.StopFrameStream;
    }
};

const TimedDelivery = struct {
    watch: *timing.Watch,
    downstream: EventSink,
    capture: ?*wire_trace.Capture,

    fn terminalFrame(pointer: ?*anyopaque) void {
        const delivery: *TimedDelivery = @ptrCast(@alignCast(pointer.?));
        delivery.watch.closed();
    }

    fn receive(pointer: ?*anyopaque, event: ModelEvent) anyerror!void {
        const delivery: *TimedDelivery = @ptrCast(@alignCast(pointer.?));
        if (delivery.capture) |capture| capture.event(delivery.watch.io, event);
        switch (event) {
            .@"thinking-start", .@"thinking-delta" => delivery.watch.thinking(),
            .@"text-delta", .@"tool-call-delta" => delivery.watch.output(),
            .settle => |settlement| {
                delivery.watch.completed();
                const observed = delivery.watch.read();
                var enriched = settlement;
                enriched.timing = &observed;
                return delivery.downstream.receive(delivery.downstream.context, .{ .settle = enriched });
            },
            else => {},
        }
        return delivery.downstream.receive(delivery.downstream.context, event);
    }
};

fn readEvents(
    route: *const Route,
    allocator: Allocator,
    io: std.Io,
    response: Response,
    request: Json,
    sink: EventSink,
    liveness: ?Liveness,
    watch: *timing.Watch,
    capture: ?*wire_trace.Capture,
) anyerror!?failure.ModelError {
    var decoder = framing.Decoder.init(allocator, route.format, route.limits, true) catch |err| return frameFailure(err);
    defer decoder.deinit();
    const session = route.protocol.start(route.protocol.context, allocator, request) catch |err| return frameFailure(err);
    defer session.close(session.context, allocator);
    var timed: TimedDelivery = .{ .watch = watch, .downstream = sink, .capture = capture };
    const timed_sink: EventSink = .{ .context = &timed, .receive = TimedDelivery.receive, .on_terminal_frame = TimedDelivery.terminalFrame };
    var context: FrameContext = .{
        .allocator = allocator,
        .io = io,
        .clock = route.retries.clock,
        .session = session,
        .sink = timed_sink,
        .watch = watch,
    };
    const frame_sink: framing.Sink = .{ .context = &context, .receive = FrameContext.frame };
    var bytes: [8192]u8 = undefined;
    while (!decoder.ended and !context.terminal) {
        const count = response.read(response.context, io, &bytes, .none) catch |err| return runtimeFailure(err);
        if (count == 0) {
            watch.closed();
            break;
        }
        if (count > bytes.len) return .{ .code = .transport, .message = "Model transport returned an invalid read length" };
        if (liveness) |beat| try beat.beat(beat.context, io);
        decoder.push(bytes[0..count], frame_sink) catch |err| {
            if (err == error.StopFrameStream and context.terminal) break;
            return frameFailure(err);
        };
    }
    if (!context.terminal) {
        decoder.finish(frame_sink) catch |err| {
            if (err != error.StopFrameStream or !context.terminal) return frameFailure(err);
        };
    }
    if (context.refusal) |refusal| return refusal;
    watch.closed();
    if (session.finish) |finish| try finish(session.context, timed_sink);
    return null;
}

fn frameFailure(err: anyerror) anyerror!?failure.ModelError {
    return switch (err) {
        error.InvalidRequest => .{ .code = .invalid_request, .message = "Model framing configuration failed validation" },
        error.InvalidProviderOutput, error.RecordTooLarge, error.ResponseTooLarge => .{
            .code = .invalid_provider_output,
            .message = "Model response framing or event validation failed",
        },
        else => return err,
    };
}

test "route preparation is deterministic and signing refresh retries authorization once" {
    const Harness = struct {
        attempts: u8 = 0,
        closes: u8 = 0,
        refreshes: u8 = 0,
        approvals: u8 = 0,
        beats: u8 = 0,
        events: u8 = 0,
        reads: u8 = 0,
        traced: u8 = 0,

        fn harness(context: ?*anyopaque) *@This() {
            return @ptrCast(@alignCast(context.?));
        }

        fn lower(_: ?*anyopaque, allocator: Allocator, request: Json) ProtocolError!Json {
            var body: std.json.ObjectMap = .empty;
            try body.put(allocator, "model", request.object.get("modelId").?);
            try body.put(allocator, "stream", .{ .bool = true });
            return .{ .object = body };
        }

        fn headers(_: ?*anyopaque, _: Allocator, _: Json) ProtocolError![]const Header {
            return &.{.{ .name = "X-API-Version", .value = "v1" }};
        }

        fn sign(context: ?*anyopaque, _: Allocator, _: std.Io, prepared: *const PreparedRequest) RuntimeError![]const Header {
            if (prepared.publicHeaders.len != 3 or !std.mem.eql(u8, prepared.publicHeaders[1].name, "x-api-version"))
                return error.Transport;
            return if (harness(context).refreshes == 0)
                &.{.{ .name = "authorization", .value = "Bearer old-fixture" }}
            else
                &.{.{ .name = "authorization", .value = "Bearer new-fixture" }};
        }

        fn refresh(context: ?*anyopaque, _: std.Io, rejected: []const Header) RuntimeError!void {
            if (!std.mem.eql(u8, rejected[0].value, "Bearer old-fixture")) return error.Transport;
            harness(context).refreshes += 1;
        }

        fn check(context: ?*anyopaque, _: std.Io, id: []const u8, url: []const u8) RuntimeError!void {
            if (!std.mem.eql(u8, id, "fixture") or !std.mem.eql(u8, url, "https://example.invalid/v1/model"))
                return error.PermissionDenied;
            harness(context).approvals += 1;
        }

        fn send(context: ?*anyopaque, _: std.Io, request: Request, timeout: std.Io.Timeout) RuntimeError!Response {
            const self = harness(context);
            if (timeout != .duration or self.approvals != 1 or
                !std.mem.eql(u8, request.public.body, "{\"model\":\"fixture\",\"stream\":true,\"tier\":\"standard\"}") or
                request.signed.len != 1)
                return error.Transport;
            self.attempts += 1;
            self.reads = 0;
            if (self.attempts == 2 and !std.mem.eql(u8, request.signed[0].value, "Bearer new-fixture")) return error.Transport;
            return .{
                .context = context,
                .status = if (self.attempts == 1) 401 else 200,
                .read = read,
                .close = close,
                .headers = &.{
                    .{ .name = "x-request-id", .value = "public-fixture-request" },
                    .{ .name = "set-cookie", .value = "private-provider-cookie" },
                },
            };
        }

        fn read(context: ?*anyopaque, _: std.Io, bytes: []u8, _: std.Io.Timeout) RuntimeError!usize {
            const self = harness(context);
            defer self.reads += 1;
            if (self.attempts == 1) return 0;
            const chunk = switch (self.reads) {
                0 => ": keepalive\n\n",
                1 => "data: delta\n\n",
                2 => "data: terminal\n\ndata: ignored\n\n",
                else => return error.Transport,
            };
            if (bytes.len < chunk.len) return error.Transport;
            @memcpy(bytes[0..chunk.len], chunk);
            return chunk.len;
        }

        fn close(context: ?*anyopaque, _: std.Io) void {
            harness(context).closes += 1;
        }

        fn start(context: ?*anyopaque, _: Allocator, _: Json) ProtocolError!ProtocolSession {
            return .{ .context = context, .on_frame = .{ .pure = step }, .close = end };
        }

        fn end(_: ?*anyopaque, _: Allocator) void {}

        fn step(_: ?*anyopaque, _: Allocator, text: []const u8, sink: EventSink) anyerror!Step {
            if (std.mem.eql(u8, text, "delta")) {
                try sink.receive(sink.context, .{ .@"text-delta" = .{ .id = "1", .text = "answer" } });
                return .more;
            }
            if (!std.mem.eql(u8, text, "terminal")) return error.InvalidProviderOutput;
            sink.terminalFrame();
            try sink.receive(sink.context, .{ .settle = .{ .stopReason = .stop } });
            return .terminal;
        }

        fn receive(context: ?*anyopaque, event: ModelEvent) anyerror!void {
            const self = harness(context);
            self.events += 1;
            if (self.events == 1) try std.testing.expectEqualStrings("answer", event.@"text-delta".text);
            if (self.events == 2) {
                try std.testing.expectEqual(StopReason.stop, event.settle.stopReason);
                const observed = event.settle.timing orelse return error.MissingTiming;
                try std.testing.expectEqual(@as(i64, 2), observed.attempts.?);
                try std.testing.expectEqual(@as(usize, 1), observed.failedTries.?.len);
                try std.testing.expectEqualStrings("authentication", observed.failedTries.?[0].code);
                try std.testing.expect(observed.requestBytes != null);
                try std.testing.expect(observed.headersMs != null);
                try std.testing.expect(observed.firstOutputMs != null);
                try std.testing.expect(observed.completedMs != null);
                try std.testing.expect(observed.closedMs != null);
                try std.testing.expect(observed.firstThinkingMs == null);
            }
        }

        fn beat(context: ?*anyopaque, _: std.Io) std.Io.Cancelable!void {
            harness(context).beats += 1;
        }

        fn traceWrite(context: ?*anyopaque, _: std.Io, record: Json) anyerror!void {
            const self = harness(context);
            try std.testing.expectEqual(@as(i64, 1), record.object.get("call").?.integer);
            const encoded = try canonical.serialize(std.testing.allocator, record);
            defer std.testing.allocator.free(encoded);
            try std.testing.expect(std.mem.find(u8, encoded, "private-provider-cookie") == null);
            try std.testing.expect(std.mem.find(u8, encoded, "Bearer") == null);
            if (self.traced == 0) {
                try std.testing.expectEqual(@as(u8, 0), self.attempts);
                try std.testing.expectEqualStrings("request", record.object.get("kind").?.string);
                try std.testing.expect(!record.object.contains("headers"));
            } else {
                try std.testing.expectEqual(@as(u8, 2), self.closes);
                try std.testing.expectEqualStrings("response", record.object.get("kind").?.string);
                try std.testing.expectEqualStrings("settled", record.object.get("outcome").?.string);
                const reported = record.object.get("headers").?.object;
                try std.testing.expectEqualStrings("public-fixture-request", reported.get("x-request-id").?.string);
                try std.testing.expectEqual(@as(usize, 1), reported.count());
                const observed = record.object.get("timing").?.object;
                try std.testing.expectEqual(@as(i64, 2), observed.get("attempts").?.integer);
                const failed = observed.get("failedTries").?.array.items;
                try std.testing.expectEqual(@as(usize, 1), failed.len);
                try std.testing.expectEqualStrings("authentication", failed[0].object.get("code").?.string);
            }
            self.traced += 1;
        }
    };
    const allocator = std.testing.allocator;
    const input = try std.json.parseFromSlice(Json, allocator, "{\"modelId\":\"fixture\",\"messages\":[],\"tools\":[],\"system\":[],\"params\":{}}", .{});
    defer input.deinit();
    const options = try std.json.parseFromSlice(Json, allocator, "{\"tier\":\"standard\",\"model\":\"cannot_override\"}", .{});
    defer options.deinit();

    var captured: Harness = .{};
    var history = wire_trace.History.init(allocator, std.testing.io);
    defer history.deinit();
    var route: Route = .{
        .id = "test",
        .provider_name = "fixture",
        .protocol = .{ .context = &captured, .id = "test", .lower = Harness.lower, .headers = Harness.headers, .start = Harness.start },
        .endpoint_options = .{ .url = "https://example.invalid", .path = "/v1/model" },
        .auth = .{ .context = &captured, .sign = Harness.sign, .refreshRejected = Harness.refresh },
        .permission = .{ .context = &captured, .check = Harness.check },
        .transport = .{ .context = &captured, .send = Harness.send },
        .wire_trace = .{ .history = &history, .clock = .realtime, .sink = .{ .context = &captured, .write = Harness.traceWrite } },
        .headers = &.{.{ .name = "X-Feature", .value = "1" }},
        .extra_body = options.value.object,
    };
    var prepared = try route.prepare(allocator, input.value);
    defer prepared.deinit();
    try std.testing.expectEqualStrings("application/json", prepared.publicHeaders[0].value);
    try std.testing.expectEqualStrings("x-feature", prepared.publicHeaders[2].name);
    try std.testing.expectEqual(@as(u8, 0), captured.attempts);

    const model_service = route.model();
    const result = try model_service.stream(model_service.context, allocator, std.testing.io, input.value, .{ .context = &captured, .receive = Harness.receive }, .{ .context = &captured, .beat = Harness.beat });
    try std.testing.expect(result == null);
    try std.testing.expectEqual(@as(u8, 2), captured.attempts);
    try std.testing.expectEqual(@as(u8, 2), captured.closes);
    try std.testing.expectEqual(@as(u8, 1), captured.refreshes);
    try std.testing.expectEqual(@as(u8, 3), captured.beats);
    try std.testing.expectEqual(@as(u8, 2), captured.events);
    try std.testing.expectEqual(@as(u8, 2), captured.traced);
}

test "public headers refuse credentials and model events keep source tag spellings" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidRequest, publicHeaders(allocator, &.{.{ .name = "Authorization", .value = "fixture" }}, &.{}));
    try std.testing.expectError(error.InvalidRequest, publicHeaders(allocator, &.{.{ .name = "Host", .value = "other.invalid" }}, &.{}));
    const event: ModelEvent = .{ .@"tool-call-end" = .{ .id = "one" } };
    const bytes = try std.json.Stringify.valueAlloc(allocator, event, .{});
    defer allocator.free(bytes);
    try std.testing.expectEqualStrings("{\"type\":\"tool-call-end\",\"id\":\"one\"}", bytes);
}

test "executor closes each failed response and spends only remaining retry budget" {
    const Harness = struct {
        now_millis: i64 = 100,
        sends: usize = 0,
        closes: usize = 0,
        events: usize = 0,
        waited: u32 = 0,
        body: []const u8 = "",
        offset: usize = 0,
        headers: []const Header = &.{.{ .name = "Retry-After", .value = "45" }},

        fn data(context: ?*anyopaque) *@This() {
            return @ptrCast(@alignCast(context.?));
        }

        fn now(context: ?*anyopaque, _: std.Io) i64 {
            return data(context).now_millis;
        }

        fn sleep(context: ?*anyopaque, _: std.Io, millis: u32) std.Io.Cancelable!void {
            const state = data(context);
            state.waited += millis;
            state.now_millis += millis;
        }

        fn entropy(_: ?*anyopaque, _: std.Io) f64 {
            return 0.5;
        }

        fn notify(context: ?*anyopaque, _: retry.TryEvent) void {
            data(context).events += 1;
        }

        fn lower(_: ?*anyopaque, _: Allocator, request: Json) ProtocolError!Json {
            return request;
        }

        fn start(_: ?*anyopaque, _: Allocator, _: Json) ProtocolError!ProtocolSession {
            return error.InvalidRequest;
        }

        fn sign(_: ?*anyopaque, _: Allocator, _: std.Io, _: *const PreparedRequest) RuntimeError![]const Header {
            return &.{};
        }

        fn check(_: ?*anyopaque, _: std.Io, _: []const u8, _: []const u8) RuntimeError!void {}

        fn send(context: ?*anyopaque, _: std.Io, _: Request, _: std.Io.Timeout) RuntimeError!Response {
            const state = data(context);
            if (state.sends != state.closes) return error.Transport;
            state.sends += 1;
            state.offset = 0;
            return .{
                .context = state,
                .status = 429,
                .headers = state.headers,
                .read = read,
                .close = close,
            };
        }

        fn read(context: ?*anyopaque, _: std.Io, buffer: []u8, _: std.Io.Timeout) RuntimeError!usize {
            const state = data(context);
            const count = @min(buffer.len, state.body.len - state.offset);
            @memcpy(buffer[0..count], state.body[state.offset..][0..count]);
            state.offset += count;
            return count;
        }

        fn close(context: ?*anyopaque, _: std.Io) void {
            data(context).closes += 1;
        }
    };
    var harness: Harness = .{};
    const clock: retry.Clock = .{
        .context = &harness,
        .now = Harness.now,
        .sleep = Harness.sleep,
        .random = Harness.entropy,
    };
    var route: Route = .{
        .id = "fixture",
        .provider_name = "fixture",
        .protocol = .{ .context = null, .id = "fixture", .lower = Harness.lower, .start = Harness.start },
        .endpoint_options = .{ .url = "https://example.invalid", .path = "/v1/model" },
        .auth = .{ .context = null, .sign = Harness.sign },
        .permission = .{ .context = null, .check = Harness.check },
        .transport = .{ .context = &harness, .send = Harness.send },
        .response_start = .fromSeconds(10),
        .retries = .{ .clock = clock, .observer = .{ .context = &harness, .notify = Harness.notify } },
    };
    const allocator = std.testing.allocator;
    const input = try std.json.parseFromSlice(Json, allocator, "{\"modelId\":\"fixture\",\"messages\":[],\"tools\":[],\"system\":[],\"params\":{}}", .{});
    defer input.deinit();
    var prepared = try route.prepare(allocator, input.value);
    defer prepared.deinit();
    var watch = timing.Watch.start(allocator, std.testing.io, .{ .context = clock.context, .now = clock.now });
    defer watch.deinit();
    const result = try route.open(allocator, std.testing.io, .{ .public = prepared.wire(), .signed = &.{} }, &watch);
    try std.testing.expect(result == .failure);
    try std.testing.expectEqual(failure.ModelErrorCode.rate_limited, result.failure.code);
    try std.testing.expectEqual(@as(?f64, 45_000), result.failure.retryAfterMillis);
    try std.testing.expectEqualStrings("retry-after", result.failure.resetSourceText().?);
    try std.testing.expectEqual(@as(usize, 2), harness.sends);
    try std.testing.expectEqual(@as(usize, 2), harness.closes);
    try std.testing.expectEqual(@as(usize, 4), harness.events);
    try std.testing.expectEqual(@as(u32, 45_000), harness.waited);

    route.retries.max_retries = 0;
    harness.headers = &.{
        .{ .name = "x-ratelimit-remaining-requests", .value = "0" },
        .{ .name = "x-ratelimit-reset-requests", .value = "3s" },
    };
    harness.body = "\xef\xbb\xbf{\"broken\":\"\xff\",\"windows\":[{\"retry_after_ms\":1500.25}]}";
    const reported = try route.open(allocator, std.testing.io, .{ .public = prepared.wire(), .signed = &.{} }, &watch);
    try std.testing.expect(reported == .failure);
    try std.testing.expectEqual(@as(?f64, 1500.25), reported.failure.retryAfterMillis);
    try std.testing.expectEqual(@as(?f64, 46_600.25), reported.failure.resetAtEpochMillis);
    try std.testing.expectEqualStrings("body.windows[0].retry_after_ms", reported.failure.resetSourceText().?);
    const serialized = try std.json.Stringify.valueAlloc(allocator, reported.failure, .{});
    defer allocator.free(serialized);
    try std.testing.expect(std.mem.indexOf(u8, serialized, "\"resetSource\":\"body.windows[0].retry_after_ms\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, serialized, "reported_reset_source") == null);

    harness.body = "{\"synthetic-credential\":{\"retry_after_ms\":1.25}}";
    const hidden = try route.open(allocator, std.testing.io, .{ .public = prepared.wire(), .signed = &.{.{
        .name = "authorization",
        .value = "Bearer synthetic-credential",
    }} }, &watch);
    try std.testing.expect(hidden == .failure);
    try std.testing.expectEqual(@as(?f64, 1.25), hidden.failure.retryAfterMillis);
    try std.testing.expectEqual(null, hidden.failure.resetSourceText());
}
