//! Opt-in paired model diagnostics with owned prompt-prefix history.
const std = @import("std");
const canonical = @import("../canonical.zig");
const calendar = @import("../triggers/calendar.zig");
const event_wire = @import("event_wire.zig");
const failure = @import("failure.zig");
const route = @import("route.zig");
const timing = @import("timing.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const serialization: canonical.Options = .{ .lone_surrogates = .escape, .object_order = .javascript_insertion };
const max_history = 1024;
const max_safe_integer = 9_007_199_254_740_991;

pub const Error = Allocator.Error || Io.Cancelable || error{ InvalidWireTrace, WireTraceIdentityExhausted };

pub const Request = struct {
    routeId: []const u8,
    protocolId: []const u8,
    body: []const u8,
    session_id: ?[]const u8 = null,
    affinity: bool = false,
};

pub const Answered = struct {
    routeId: []const u8,
    protocolId: []const u8,
    outcome: []const u8,
    stopReason: ?route.StopReason = null,
    status: ?u16 = null,
    timing: timing.Timing,
    usage: route.Usage,
    responseId: ?[]const u8 = null,
    servedTier: ?[]const u8 = null,
    headers: []const route.Header = &.{},
};

pub const reported_headers = [_][]const u8{
    "x-request-id", "request-id", "cf-ray", "openai-processing-ms", "x-envoy-upstream-service-time",
};

pub const Hash = struct {
    bytes: [14]u8 = @splat(0),
    len: u8,

    pub fn text(hash: *const Hash) []const u8 {
        return hash.bytes[0..hash.len];
    }
};

/// The pinned short hash reads JavaScript UTF-16 units, including lone surrogates.
pub fn shortHash(value: []const u8) Error!Hash {
    if (!std.unicode.wtf8ValidateSlice(value)) return error.InvalidWireTrace;
    var first: u32 = 0xdeadbeef;
    var second: u32 = 0x41c6ce57;
    var iterator: std.unicode.Wtf8Iterator = .{ .bytes = value, .i = 0 };
    while (iterator.nextCodepoint()) |point| {
        if (point <= 0xffff) {
            first = (first ^ point) *% 2654435761;
            second = (second ^ point) *% 1597334677;
            continue;
        }
        const pair = point - 0x10000;
        const high = 0xd800 + (pair >> 10);
        const low = 0xdc00 + (pair & 0x3ff);
        first = ((first ^ high) *% 2654435761 ^ low) *% 2654435761;
        second = ((second ^ high) *% 1597334677 ^ low) *% 1597334677;
    }
    first = ((first ^ (first >> 16)) *% 2246822507) ^ ((second ^ (second >> 13)) *% 3266489909);
    second = ((second ^ (second >> 16)) *% 2246822507) ^ ((first ^ (first >> 13)) *% 3266489909);
    var hash: Hash = .{ .len = 0 };
    var writer: Io.Writer = .fixed(&hash.bytes);
    writer.printInt(second, 36, .lower, .{}) catch return error.InvalidWireTrace;
    writer.printInt(first, 36, .lower, .{}) catch return error.InvalidWireTrace;
    hash.len = @intCast(writer.end);
    return hash;
}

const Prefix = struct { common: usize, previous: usize };

/// Hosts may share a history between several routes. No hashes or counters
/// are stored in process globals, and insertion owns its copies independently.
pub const History = struct {
    allocator: Allocator,
    io: Io,
    mutex: Io.Mutex = .init,
    rows: std.StringArrayHashMapUnmanaged([]Hash) = .empty,
    calls: u64 = 0,

    pub fn init(allocator: Allocator, io: Io) History {
        return .{ .allocator = allocator, .io = io };
    }

    pub fn deinit(history: *History) void {
        for (history.rows.keys(), history.rows.values()) |key, hashes| {
            history.allocator.free(key);
            history.allocator.free(hashes);
        }
        history.rows.deinit(history.allocator);
        history.* = undefined;
    }

    fn next(history: *History) Error!u64 {
        try history.mutex.lock(history.io);
        defer history.mutex.unlock(history.io);
        if (history.calls >= max_safe_integer) return error.WireTraceIdentityExhausted;
        history.calls += 1;
        return history.calls;
    }

    fn update(history: *History, slot: []const u8, hashes: []const Hash) Error!Prefix {
        try history.mutex.lock(history.io);
        defer history.mutex.unlock(history.io);
        const allocator = history.allocator;
        const owned = try allocator.dupe(Hash, hashes);
        errdefer allocator.free(owned);
        var prefix: Prefix = .{ .common = 0, .previous = 0 };
        if (history.rows.fetchOrderedRemove(slot)) |before| {
            defer allocator.free(before.value);
            prefix.previous = before.value.len;
            for (before.value[0..@min(before.value.len, hashes.len)], hashes[0..@min(before.value.len, hashes.len)]) |*previous, *current| {
                if (!std.mem.eql(u8, previous.text(), current.text())) break;
                prefix.common += 1;
            }
            history.rows.putAssumeCapacity(before.key, owned);
        } else {
            const key = try allocator.dupe(u8, slot);
            errdefer allocator.free(key);
            try history.rows.put(allocator, key, owned);
            if (history.rows.count() > max_history) {
                const first = history.rows.keys()[0];
                const evicted = history.rows.fetchOrderedRemove(first).?;
                allocator.free(evicted.key);
                allocator.free(evicted.value);
            }
        }
        return prefix;
    }
};

/// The invocation arena owns the result. Prompt and transcript bytes only
/// contribute short hashes. Cache and session identities are public metadata.
pub fn requestLine(history: *History, arena: Allocator, request: Request, at: i64, call: ?u64) Error!Json {
    const parsed = canonical.parseDocumentWith(history.allocator, request.body, serialization) catch |err| return projectError(err);
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidWireTrace;
    const fields = parsed.value.object;
    const preferred = fields.get("input") orelse .null;
    const chosen = if (preferred == .null) fields.get("messages") orelse .null else preferred;
    const inputs = if (chosen == .array) chosen.array.items else &.{};
    var items = try std.json.Array.initCapacity(arena, inputs.len);
    var kinds = try std.json.Array.initCapacity(arena, inputs.len);
    const hashes = try arena.alloc(Hash, inputs.len);
    for (inputs, hashes) |input, *hash| {
        const bytes = try stringify(history.allocator, input);
        defer history.allocator.free(bytes);
        hash.* = try shortHash(bytes);
        items.appendAssumeCapacity(str(hash.text()));
        kinds.appendAssumeCapacity(str(try kind(arena, input)));
    }
    const cache_key = try copiedString(arena, fields.get("prompt_cache_key"));
    const instructions = if (fields.get("instructions")) |value| instructions: {
        if (value != .string) break :instructions Json.null;
        const hash = try shortHash(value.string);
        break :instructions str(try arena.dupe(u8, hash.text()));
    } else .null;
    var result: std.json.ObjectMap = .empty;
    try result.put(arena, "at", str(calendar.iso(arena, at) catch |err| return projectError(err)));
    try result.put(arena, "kind", str("request"));
    if (call) |id| {
        if (id > max_safe_integer) return error.WireTraceIdentityExhausted;
        try result.put(arena, "call", integer(id));
    }
    try result.put(arena, "routeId", str(try arena.dupe(u8, request.routeId)));
    try result.put(arena, "protocolId", str(try arena.dupe(u8, request.protocolId)));
    try result.put(arena, "cacheKey", if (cache_key) |key| str(key) else .null);
    try result.put(arena, "sessionIdHeader", if (request.session_id) |id| str(try arena.dupe(u8, id)) else .null);
    try result.put(arena, "affinity", .{ .bool = request.affinity });
    try result.put(arena, "instructions", instructions);
    try result.put(arena, "bytes", integer(request.body.len));
    try result.put(arena, "items", .{ .array = items });
    try result.put(arena, "kinds", .{ .array = kinds });
    try result.put(arena, "commonPrefixItems", .null);
    try result.put(arena, "previousItems", .null);
    const prefix = try history.update(cache_key orelse request.routeId, hashes);
    result.getPtr("commonPrefixItems").?.* = integer(prefix.common);
    result.getPtr("previousItems").?.* = integer(prefix.previous);
    return .{ .object = result };
}

/// The record borrows the model timing and response strings for this append.
pub fn responseLine(arena: Allocator, call: u64, answered: Answered, at: i64) Error!Json {
    if (call > max_safe_integer) return error.WireTraceIdentityExhausted;
    var result: std.json.ObjectMap = .empty;
    try result.put(arena, "at", str(calendar.iso(arena, at) catch |err| return projectError(err)));
    try result.put(arena, "kind", str("response"));
    try result.put(arena, "call", integer(call));
    try result.put(arena, "routeId", str(answered.routeId));
    try result.put(arena, "protocolId", str(answered.protocolId));
    try result.put(arena, "outcome", str(answered.outcome));
    try result.put(arena, "stopReason", if (answered.stopReason) |reason| str(@tagName(reason)) else .null);
    try result.put(arena, "status", if (answered.status) |status| integer(status) else .null);
    try result.put(arena, "responseId", if (answered.responseId) |id| str(id) else .null);
    try result.put(arena, "servedTier", if (answered.servedTier) |tier| str(tier) else .null);
    var stages: std.json.ObjectMap = .empty;
    event_wire.projectFields(arena, &stages, answered.timing) catch |err| return projectError(err);
    try result.put(arena, "timing", .{ .object = stages });
    var usage: std.json.ObjectMap = .empty;
    event_wire.projectFields(arena, &usage, answered.usage) catch |err| return projectError(err);
    try result.put(arena, "usage", .{ .object = usage });
    var headers: std.json.ObjectMap = .empty;
    for (reported_headers) |name| {
        for (answered.headers) |header| {
            if (!std.ascii.eqlIgnoreCase(name, header.name)) continue;
            try headers.put(arena, name, str(header.value));
            break;
        }
    }
    try result.put(arena, "headers", .{ .object = headers });
    return .{ .object = result };
}

pub const Sink = struct {
    context: ?*anyopaque,
    /// The record borrows the invocation. A writer must cooperate with I/O
    /// cancellation and finish its use of the record before returning.
    write: *const fn (?*anyopaque, Io, Json) anyerror!void,
    write_timeout_ms: f64 = 1000,
};

pub const Diagnostic = struct {
    context: ?*anyopaque,
    report: *const fn (?*anyopaque, Io, Stage, anyerror) void,
    pub const Stage = enum { request, response, write, timeout };
};

pub const Trace = struct {
    history: *History,
    sink: Sink,
    clock: timing.Clock,
    diagnostic: ?Diagnostic = null,

    pub const service_id = "/model/WireTrace";

    /// The service is captured per route. Preparation and sink failures are
    /// reported as diagnostics, with cooperative interruption still observable.
    pub fn record(trace: Trace, allocator: Allocator, io: Io, request: Request) Io.Cancelable!?TracedCall {
        const id = trace.history.next() catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => {
                trace.report(io, .request, err);
                return null;
            },
        };
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const value = requestLine(trace.history, scratch.allocator(), request, trace.clock.now(trace.clock.context, io), id) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => {
                trace.report(io, .request, err);
                return null;
            },
        };
        try trace.append(io, value);
        return .{ .id = id, .trace = trace };
    }

    fn append(trace: Trace, io: Io, value: Json) Io.Cancelable!void {
        const Result = union(enum) { write: anyerror!void, timeout: Io.Cancelable!void };
        const duration: Io.Duration = .{ .nanoseconds = @intFromFloat(timeoutNanos(trace.sink.write_timeout_ms)) };
        const deadline: Io.Timeout = .{ .deadline = .fromNow(io, .{ .clock = .awake, .raw = duration }) };
        var outcomes: [2]Result = undefined;
        var tasks: Io.Select(Result) = .init(io, &outcomes);
        defer tasks.cancelDiscard();
        tasks.concurrent(.write, send, .{ trace.sink, io, value }) catch |err| {
            trace.report(io, .write, err);
            return io.checkCancel();
        };
        tasks.concurrent(.timeout, Io.Timeout.sleep, .{ deadline, io }) catch |err| {
            trace.report(io, .timeout, err);
            return io.checkCancel();
        };
        switch (try tasks.await()) {
            .write => |written| written catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => trace.report(io, .write, err),
            },
            .timeout => |result| {
                try result;
                trace.report(io, .timeout, error.WireTraceTimeout);
            },
        }
        try io.checkCancel();
    }

    fn send(sink: Sink, io: Io, value: Json) anyerror!void {
        return sink.write(sink.context, io, value);
    }

    fn report(trace: Trace, io: Io, stage: Diagnostic.Stage, err: anyerror) void {
        if (trace.diagnostic) |callback| {
            callback.report(callback.context, io, stage, err);
        } else {
            std.log.debug("model wire trace {s} failed with {s}", .{ @tagName(stage), @errorName(err) });
        }
    }
};

pub const TracedCall = struct {
    id: u64,
    trace: Trace,

    pub fn response(call: TracedCall, allocator: Allocator, io: Io, answer: Answered, at: i64) Io.Cancelable!void {
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const value = responseLine(scratch.allocator(), call.id, answer, at) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => {
                call.trace.report(io, .response, err);
                return;
            },
        };
        try call.trace.append(io, value);
    }
};

/// Retains only the allowlisted response facts through the route's closure.
pub const Capture = struct {
    trace: Trace,
    arena: std.heap.ArenaAllocator,
    traced: ?TracedCall = null,
    attempted: bool = false,
    stop: ?route.StopReason = null,
    usage: route.Usage = .{},
    response_id: ?[]const u8 = null,
    tier: ?[]const u8 = null,
    status: ?u16 = null,
    headers: []const route.Header = &.{},

    pub fn start(capture: *Capture, io: Io, request: Request) Io.Cancelable!void {
        if (capture.attempted) return;
        capture.attempted = true;
        capture.traced = try capture.trace.record(capture.arena.child_allocator, io, request);
    }

    pub fn receiveHeaders(capture: *Capture, io: Io, answer: route.Response) void {
        if (capture.traced == null) return;
        capture.status = answer.status;
        const owned = capture.arena.allocator();
        var headers: std.ArrayList(route.Header) = .empty;
        for (reported_headers) |name| {
            for (answer.headers) |header| {
                if (!std.ascii.eqlIgnoreCase(name, header.name)) continue;
                const value = owned.dupe(u8, header.value) catch |err| {
                    capture.trace.report(io, .response, err);
                    break;
                };
                headers.append(owned, .{ .name = name, .value = value }) catch |err| {
                    capture.trace.report(io, .response, err);
                    break;
                };
                break;
            }
        }
        capture.headers = headers.items;
    }

    pub fn event(capture: *Capture, io: Io, observed: route.ModelEvent) void {
        if (capture.traced == null) return;
        switch (observed) {
            .usage => |usage| capture.usage = capture.usage.merge(usage),
            .settle => |settled| {
                capture.stop = settled.stopReason;
                capture.response_id = capture.retain(io, settled.responseId);
                capture.tier = capture.retain(io, settled.servedTier);
            },
            else => {},
        }
    }

    fn retain(capture: *Capture, io: Io, value: ?[]const u8) ?[]const u8 {
        const bytes = value orelse return null;
        return capture.arena.allocator().dupe(u8, bytes) catch |err| {
            capture.trace.report(io, .response, err);
            return null;
        };
    }

    pub fn finish(capture: *Capture, io: Io, route_id: []const u8, protocol_id: []const u8, measured: timing.Timing, result: anyerror!?failure.ModelError) Io.Cancelable!void {
        const call = capture.traced orelse return;
        const outcome = if (result) |refusal|
            if (refusal) |model| @tagName(model.code) else if (capture.stop != null) "settled" else "ended"
        else |err| switch (err) {
            error.Canceled => "interrupted",
            error.PermissionRequired => "required",
            error.PermissionDenied => "denied",
            else => "unknown",
        };
        const failed = measured.failedTries orelse &.{};
        const status = capture.status orelse if (failed.len != 0) failed[failed.len - 1].httpStatus else null;
        const previous = io.swapCancelProtection(.blocked);
        const written = call.response(capture.arena.child_allocator, io, .{
            .routeId = route_id,
            .protocolId = protocol_id,
            .outcome = outcome,
            .stopReason = capture.stop,
            .status = status,
            .timing = measured,
            .usage = capture.usage,
            .responseId = capture.response_id,
            .servedTier = capture.tier,
            .headers = capture.headers,
        }, call.trace.clock.now(call.trace.clock.context, io));
        _ = io.swapCancelProtection(previous);
        try written;
        try io.checkCancel();
    }
};

fn timeoutNanos(millis: f64) f64 {
    if (!std.math.isFinite(millis) or millis <= 0) return 1_000_000_000;
    return @min(@as(f64, @floatFromInt(std.math.maxInt(i64))), @ceil(millis * 1_000_000));
}

pub const LineAppender = struct {
    allocator: Allocator,
    mutex: Io.Mutex = .init,
    context: ?*anyopaque,
    append: *const fn (?*anyopaque, Io, []const u8) anyerror!void,

    /// The injected filesystem chooses and owns the target. The mutex makes
    /// each complete record one append, including its terminating newline.
    pub fn sink(appender: *LineAppender, timeout_ms: f64) Sink {
        return .{ .context = appender, .write = write, .write_timeout_ms = timeout_ms };
    }

    fn write(pointer: ?*anyopaque, io: Io, value: Json) anyerror!void {
        const appender: *LineAppender = @ptrCast(@alignCast(pointer.?));
        var writer: Io.Writer.Allocating = .init(appender.allocator);
        defer writer.deinit();
        try canonical.writeWith(appender.allocator, &writer.writer, value, serialization);
        try writer.writer.writeByte('\n');
        try appender.mutex.lock(io);
        defer appender.mutex.unlock(io);
        try appender.append(appender.context, io, writer.written());
    }
};

fn projectError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.InvalidWireTrace,
    };
}

fn str(value: []const u8) Json {
    return .{ .string = value };
}

fn integer(value: u64) Json {
    return .{ .integer = @intCast(@min(value, max_safe_integer)) };
}

fn stringify(allocator: Allocator, value: Json) Error![]u8 {
    const encoded = canonical.serializeWith(allocator, value, serialization) catch |err| return projectError(err);
    if (encoded == .ok) return encoded.ok;
    encoded.deinit(allocator);
    return error.InvalidWireTrace;
}

fn copiedString(arena: Allocator, optional: ?Json) Allocator.Error!?[]const u8 {
    const value = optional orelse return null;
    if (value != .string) return null;
    return try arena.dupe(u8, value.string);
}

fn kind(arena: Allocator, input: Json) Error![]const u8 {
    if (input != .object) return "undefined";
    const tag = input.object.get("type") orelse .null;
    const chosen = if (tag == .null) input.object.get("role") orelse return "undefined" else tag;
    return switch (chosen) {
        .string => |text| arena.dupe(u8, text),
        .object => "[object Object]",
        .array => try arrayKind(arena, chosen.array.items, 0),
        else => try stringify(arena, chosen),
    };
}

fn arrayKind(arena: Allocator, items: []const Json, depth: u8) Error![]const u8 {
    if (depth == 64) return error.InvalidWireTrace;
    const values = try arena.alloc([]const u8, items.len);
    for (items, values) |item, *value| value.* = switch (item) {
        .string => |text| text,
        .object => "[object Object]",
        .null => "",
        .array => try arrayKind(arena, item.array.items, depth + 1),
        else => try stringify(arena, item),
    };
    return std.mem.join(arena, ",", values);
}

test {
    _ = @import("wire_trace_conformance.zig");
}
