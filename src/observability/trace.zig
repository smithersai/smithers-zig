//! Explicit Effect-compatible span context and terminal OTLP projection.
const std = @import("std");
const bounded_json = @import("../bounded_json.zig");
const scope_api = @import("../scope.zig");
const common = @import("common.zig");
const record = @import("record.zig");
const wire = @import("wire.zig");
const worker = @import("otlp_scope.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const Error = Allocator.Error || Io.Cancelable || error{
    InvalidSpanIdentity,
    InvalidSpanOptions,
    InvalidSpanAttribute,
    InvalidSpanTimestamp,
    InvalidTelemetry,
};

pub const Context = struct {
    ids: record.SpanIdentity,
    sampled: bool = true,
    trace_id_width: TraceIdWidth = .full,

    pub const TraceIdWidth = enum { full, compact };

    pub fn external(trace_id: []const u8, span_id: []const u8, sampled: bool) error{InvalidSpanIdentity}!Context {
        if (trace_id.len != 32 or span_id.len != 16) return error.InvalidSpanIdentity;
        var result: Context = .{ .ids = undefined, .sampled = sampled };
        _ = std.fmt.hexToBytes(&result.ids.trace_id, trace_id) catch return error.InvalidSpanIdentity;
        _ = std.fmt.hexToBytes(&result.ids.span_id, span_id) catch return error.InvalidSpanIdentity;
        if (!result.isValid()) return error.InvalidSpanIdentity;
        return result;
    }

    /// B3 admits 64-bit trace identifiers and retains that width when relaying
    /// them. Durable trace identities keep their 128-bit zero-padded storage.
    pub fn compact(trace_id: []const u8, span_id: []const u8, sampled: bool) error{InvalidSpanIdentity}!Context {
        if (trace_id.len != 16 or span_id.len != 16) return error.InvalidSpanIdentity;
        var result: Context = .{ .ids = .{ .trace_id = @splat(0), .span_id = undefined }, .sampled = sampled, .trace_id_width = .compact };
        _ = std.fmt.hexToBytes(result.ids.trace_id[8..], trace_id) catch return error.InvalidSpanIdentity;
        _ = std.fmt.hexToBytes(&result.ids.span_id, span_id) catch return error.InvalidSpanIdentity;
        if (!result.isValid()) return error.InvalidSpanIdentity;
        return result;
    }

    pub fn isValid(context: Context) bool {
        return !isZero(&context.ids.trace_id) and !isZero(&context.ids.span_id) and
            (context.trace_id_width == .full or isZero(context.ids.trace_id[0..8]));
    }

    /// Copy the current trace and span identifiers into a detached log record.
    pub fn log(context: Context, value: record.Log) record.Log {
        var scoped = value;
        scoped.span = context.ids;
        return scoped;
    }
};

pub const Kind = enum(u3) { internal = 1, server = 2, client = 3, producer = 4, consumer = 5 };
pub const Parent = union(enum) { inherit, root, external: Context };
pub const Attribute = struct { key: []const u8, value: Json };
pub const Link = struct { context: Context, attributes: std.json.ObjectMap = .empty };
pub const Event = struct { name: []const u8, timestamp_ns: u64, attributes: std.json.ObjectMap = .empty };

pub const Exception = struct {
    name: []const u8,
    message: []const u8,
    stack: ?[]const u8 = null,
};

/// Failure carries the detached, already-classified error descriptions. An
/// interrupt-only cause is distinct from a failure containing exceptions.
pub const Exit = union(enum) { success, interrupted, failure: []const Exception };
pub const Status = union(enum) {
    started: u64,
    ended: struct {
        start_ns: u64,
        end_ns: u64,
        outcome: std.meta.Tag(Exit),
    },
};
pub const Offer = enum { queued, dropped, closed, suppressed, already_ended };
pub const Update = enum { recorded, dropped, ignored };

pub const Clock = struct {
    context: ?*anyopaque,
    now: *const fn (?*anyopaque, Io) error{InvalidSpanTimestamp}!u64,
    pub const standard: Clock = .{ .context = null, .now = nativeNow };

    fn nativeNow(_: ?*anyopaque, io: Io) error{InvalidSpanTimestamp}!u64 {
        return std.math.cast(u64, Io.Clock.real.now(io).nanoseconds) orelse error.InvalidSpanTimestamp;
    }
};

pub const IdSource = struct {
    context: ?*anyopaque,
    fill: *const fn (?*anyopaque, Io, []u8) void,
    pub const standard: IdSource = .{ .context = null, .fill = nativeIds };

    fn nativeIds(_: ?*anyopaque, io: Io, bytes: []u8) void {
        io.random(bytes);
    }
};

pub const Sink = struct {
    context: *anyopaque,
    /// The record borrows this call and must be captured synchronously. Use
    /// otlp with the collector's privacy policy for redaction before queuing.
    offer: *const fn (*anyopaque, Io, Json) (Allocator.Error || Io.Cancelable)!worker.Offer,

    pub fn otlp(scope: *worker.ScopedExporter) Sink {
        return .{ .context = scope, .offer = offerOtlp };
    }

    fn offerOtlp(context: *anyopaque, _: Io, value: Json) (Allocator.Error || Io.Cancelable)!worker.Offer {
        const scope: *worker.ScopedExporter = @ptrCast(@alignCast(context));
        return scope.offer(.traces, value);
    }
};

pub const Limits = struct {
    attributes: usize = 64,
    events: usize = 64,
    links: usize = 32,
    exceptions: usize = 16,
    bytes: usize = 64 * 1024,

    fn valid(limits: Limits) bool {
        return limits.attributes <= 256 and limits.events <= 256 and limits.links <= 256 and
            limits.exceptions <= 256 and limits.bytes <= 512 * 1024;
    }
};

pub const Options = struct {
    /// A null allowlist exports all sampled names. Filtered spans still
    /// supply their trace and parent identity to children.
    spans: ?[]const []const u8 = null,
    minimum: record.Minimum = .all,
    timing: bool = true,
    limits: Limits = .{},
};

pub const Start = struct {
    name: []const u8,
    kind: Kind = .internal,
    parent: Parent = .inherit,
    sampled: ?bool = null,
    level: record.Level = .info,
    attributes: []const Attribute = &.{},
    links: []const Link = &.{},
};

/// Clock and identity source may be shared by multiple spans. When producers
/// are concurrent they must accept concurrent calls. The span owns its data.
pub const Tracer = struct {
    allocator: Allocator,
    io: Io,
    clock: Clock,
    ids: IdSource,
    sink: Sink,
    options: Options = .{},

    pub fn begin(tracer: Tracer, inherited: ?Context, options: Start) Error!Span {
        try tracer.io.checkCancel();
        if (!tracer.options.limits.valid() or !validName(options.name) or
            options.attributes.len > 4096 or options.links.len > 4096) return error.InvalidSpanOptions;
        const parent: ?Context = switch (options.parent) {
            .inherit => inherited,
            .root => null,
            .external => |explicit| explicit,
        };
        var ids: record.SpanIdentity = undefined;
        if (parent) |context| {
            if (!context.isValid()) return error.InvalidSpanIdentity;
            ids.trace_id = context.ids.trace_id;
        } else {
            tracer.ids.fill(tracer.ids.context, tracer.io, &ids.trace_id);
        }
        tracer.ids.fill(tracer.ids.context, tracer.io, &ids.span_id);
        const context: Context = .{
            .ids = ids,
            .sampled = options.sampled orelse ((parent == null or parent.?.sampled) and tracer.options.minimum.admits(options.level)),
            .trace_id_width = if (parent) |context| context.trace_id_width else .full,
        };
        if (!context.isValid()) return error.InvalidSpanIdentity;
        if (parent) |ancestor| if (std.mem.eql(u8, &ancestor.ids.span_id, &ids.span_id)) return error.InvalidSpanIdentity;

        const start_ns = if (tracer.options.timing) try tracer.clock.now(tracer.clock.context, tracer.io) else 0;
        var span: Span = .{
            .allocator = tracer.allocator,
            .io = tracer.io,
            .sink = tracer.sink,
            .clock = tracer.clock,
            .context = context,
            .parent = parent,
            .name = try tracer.allocator.dupe(u8, options.name),
            .kind = options.kind,
            .timing = tracer.options.timing,
            .limits = tracer.options.limits,
            .recording = context.sampled and allowed(tracer.options.spans, options.name),
            .status = .{ .started = start_ns },
        };
        errdefer span.deinit();
        for (options.attributes) |attribute| _ = try span.attribute(attribute);
        for (options.links) |link| _ = try span.link(link);
        return span;
    }
};

const CapturedEvent = struct { name: []u8, timestamp_ns: u64, attributes: bounded_json.Result };
const CapturedLink = struct { context: Context, attributes: bounded_json.Result };

/// Keep the span at a stable address while it is bound to a scope or shared.
/// Join users and scope finalizers before deinitializing it.
pub const Span = struct {
    allocator: Allocator,
    io: Io,
    clock: Clock,
    sink: Sink,
    context: Context,
    parent: ?Context,
    name: []u8,
    kind: Kind,
    timing: bool,
    recording: bool,
    limits: Limits,
    mutex: Io.Mutex = .init,
    status: Status,
    attributes: std.array_hash_map.String(bounded_json.Result) = .empty,
    events: std.ArrayList(CapturedEvent) = .empty,
    links: std.ArrayList(CapturedLink) = .empty,
    used: usize = 0,
    dropped_attributes: u32 = 0,
    dropped_events: u32 = 0,
    dropped_links: u32 = 0,

    pub fn deinit(span: *Span) void {
        const allocator = span.allocator;
        allocator.free(span.name);
        for (span.attributes.keys(), span.attributes.values()) |key, *data| {
            allocator.free(key);
            data.deinit();
        }
        for (span.events.items) |*entry| {
            allocator.free(entry.name);
            entry.attributes.deinit();
        }
        for (span.links.items) |*entry| entry.attributes.deinit();
        span.attributes.deinit(allocator);
        span.events.deinit(allocator);
        span.links.deinit(allocator);
        span.* = undefined;
    }

    pub fn current(span: *const Span) Context {
        return span.context;
    }

    pub fn readStatus(span: *Span) Status {
        span.mutex.lockUncancelable(span.io);
        defer span.mutex.unlock(span.io);
        return span.status;
    }

    pub fn attribute(span: *Span, input: Attribute) Error!Update {
        try span.mutex.lock(span.io);
        defer span.mutex.unlock(span.io);
        if (!span.recording or span.status == .ended) return .ignored;
        if (!validName(input.key)) return error.InvalidSpanAttribute;
        if (span.attributes.getPtr(input.key)) |previous| {
            const budget = span.limits.bytes - (span.used - previous.ok.bytes);
            const replacement = (try span.capture(input.value, budget)) orelse return drop(&span.dropped_attributes);
            span.used = span.used - previous.ok.bytes + replacement.ok.bytes;
            previous.deinit();
            previous.* = replacement;
            return .recorded;
        }
        if (span.attributes.count() == span.limits.attributes or input.key.len > span.limits.bytes - span.used)
            return drop(&span.dropped_attributes);
        var captured = (try span.capture(input.value, span.limits.bytes - span.used - input.key.len)) orelse
            return drop(&span.dropped_attributes);
        errdefer captured.deinit();
        const name = try span.allocator.dupe(u8, input.key);
        errdefer span.allocator.free(name);
        try span.attributes.put(span.allocator, name, captured);
        span.used += input.key.len + captured.ok.bytes;
        return .recorded;
    }

    pub fn event(span: *Span, input: Event) Error!Update {
        try span.mutex.lock(span.io);
        defer span.mutex.unlock(span.io);
        if (!span.recording or span.status == .ended) return .ignored;
        if (!validName(input.name)) return error.InvalidSpanAttribute;
        if (span.events.items.len == span.limits.events or input.name.len > span.limits.bytes - span.used)
            return drop(&span.dropped_events);
        var captured = (try span.capture(.{ .object = input.attributes }, span.limits.bytes - span.used - input.name.len)) orelse
            return drop(&span.dropped_events);
        errdefer captured.deinit();
        const name = try span.allocator.dupe(u8, input.name);
        errdefer span.allocator.free(name);
        try span.events.append(span.allocator, .{ .name = name, .timestamp_ns = input.timestamp_ns, .attributes = captured });
        span.used += input.name.len + captured.ok.bytes;
        return .recorded;
    }

    pub fn link(span: *Span, input: Link) Error!Update {
        try span.mutex.lock(span.io);
        defer span.mutex.unlock(span.io);
        if (!span.recording or span.status == .ended) return .ignored;
        if (!input.context.isValid()) return error.InvalidSpanIdentity;
        if (span.links.items.len == span.limits.links) return drop(&span.dropped_links);
        var captured = (try span.capture(.{ .object = input.attributes }, span.limits.bytes - span.used)) orelse
            return drop(&span.dropped_links);
        errdefer captured.deinit();
        try span.links.append(span.allocator, .{ .context = input.context, .attributes = captured });
        span.used += captured.ok.bytes;
        return .recorded;
    }

    /// First terminal transition wins. The borrowed exception data is valid
    /// through return, and unsuccessful export does not reopen the span.
    pub fn end(span: *Span, exit: Exit) Error!Offer {
        const timestamp = finish: {
            span.mutex.lockUncancelable(span.io);
            defer span.mutex.unlock(span.io);
            const start_ns = switch (span.status) {
                .ended => return .already_ended,
                .started => |time| time,
            };
            const end_ns = if (span.timing) try span.clock.now(span.clock.context, span.io) else 0;
            span.status = .{ .ended = .{ .start_ns = start_ns, .end_ns = end_ns, .outcome = std.meta.activeTag(exit) } };
            break :finish .{ start_ns, end_ns };
        };
        if (!span.recording) return .suppressed;
        var scratch: std.heap.ArenaAllocator = .init(span.allocator);
        defer scratch.deinit();
        const draft = try span.project(scratch.allocator(), timestamp[0], timestamp[1], exit);
        return switch (try span.sink.offer(span.sink.context, span.io, draft)) {
            .queued => .queued,
            .dropped => .dropped,
            .closed => .closed,
        };
    }

    /// The finalizer borrows the span; release its storage after scope close.
    pub fn bindScope(span: *Span, scope: *scope_api.Scope) anyerror!void {
        return scope.addFinalizerExit(.{ .context = span, .run = scopeClose });
    }

    fn scopeClose(context: ?*anyopaque, _: Io, exit: scope_api.Exit) anyerror!void {
        const span: *Span = @ptrCast(@alignCast(context.?));
        _ = try switch (exit) {
            .success => span.end(.success),
            .interrupted => span.end(.interrupted),
            .failure, .defect => |err| span.end(.{ .failure = &.{.{ .name = @errorName(err), .message = @errorName(err) }} }),
        };
    }

    fn capture(span: *Span, value: Json, available: usize) Error!?bounded_json.Result {
        var result = try bounded_json.admit(span.allocator, value, .{
            .max_bytes = available,
            .max_depth = 20,
            .max_members = 256,
            .max_total_members = 256,
            .max_nodes = 257,
        }, .{});
        switch (result) {
            .ok => return result,
            .refused => |refusal| {
                const code = refusal.code;
                result.deinit();
                return switch (code) {
                    .bytes, .depth, .nodes, .members, .array_length => null,
                    else => error.InvalidSpanAttribute,
                };
            },
        }
    }

    fn project(span: *const Span, arena: Allocator, start_ns: u64, end_ns: u64, exit: Exit) Error!Json {
        var fields: std.json.ObjectMap = .empty;
        try putIdentity(&fields, arena, span.context);
        if (span.parent) |context| try fields.put(arena, "parentSpanId", try hex(arena, &context.ids.span_id));
        try fields.put(arena, "name", record.str(span.name));
        try fields.put(arena, "kind", integer(@backingInt(span.kind)));
        try fields.put(arena, "startTimeUnixNano", try nanos(arena, start_ns));
        const end_timestamp = try nanos(arena, end_ns);
        try fields.put(arena, "endTimeUnixNano", end_timestamp);

        var attributes = try std.json.Array.initCapacity(arena, span.attributes.count() + 1);
        for (span.attributes.keys(), span.attributes.values()) |key, value| {
            attributes.appendAssumeCapacity(try wire.spanAttribute(arena, key, value.ok.value));
        }
        if (exit == .interrupted) attributes.appendAssumeCapacity(try wire.spanAttribute(arena, "effect.fiber.interrupted", .{ .bool = true }));
        try fields.put(arena, "attributes", .{ .array = attributes });
        try fields.put(arena, "droppedAttributesCount", integer(span.dropped_attributes));

        var events = try std.json.Array.initCapacity(arena, span.events.items.len);
        for (span.events.items) |item| {
            events.appendAssumeCapacity(try eventValue(arena, item.name, try nanos(arena, item.timestamp_ns), try wire.spanAttributes(arena, item.attributes.ok.value.object)));
        }
        var status: std.json.ObjectMap = .empty;
        var dropped_events = span.dropped_events;
        switch (exit) {
            .success => try status.put(arena, "code", integer(1)),
            .interrupted => try status.put(arena, "code", integer(0)),
            .failure => |exceptions| {
                try status.put(arena, "code", integer(if (exceptions.len == 0) 1 else 2));
                if (exceptions.len > 0) {
                    const first = exceptions[0];
                    const message = if (safeExceptionText(first.message)) first.message else "[Unrenderable]";
                    try status.put(arena, "message", record.str(message));
                }
                const admitted = @min(exceptions.len, span.limits.exceptions);
                dropped_events +|= @intCast(@min(exceptions.len - admitted, std.math.maxInt(u32)));
                var remaining = span.limits.bytes;
                for (exceptions[0..admitted]) |exception| {
                    const stack = exception.stack orelse "No stack trace available";
                    const size = exception.name.len +| exception.message.len +| stack.len;
                    if (size > remaining or !safeExceptionText(exception.name) or
                        !safeExceptionText(exception.message) or !safeExceptionText(stack))
                    {
                        dropped_events +|= 1;
                        continue;
                    }
                    remaining -= size;
                    try events.append(try exceptionValue(arena, exception, stack, end_timestamp));
                }
            },
        }
        try fields.put(arena, "events", .{ .array = events });
        try fields.put(arena, "droppedEventsCount", integer(dropped_events));
        try fields.put(arena, "status", .{ .object = status });

        var links = try std.json.Array.initCapacity(arena, span.links.items.len);
        for (span.links.items) |link_record| {
            var link_fields: std.json.ObjectMap = .empty;
            try putIdentity(&link_fields, arena, link_record.context);
            try link_fields.put(arena, "attributes", .{ .array = try wire.spanAttributes(arena, link_record.attributes.ok.value.object) });
            try link_fields.put(arena, "droppedAttributesCount", integer(0));
            links.appendAssumeCapacity(.{ .object = link_fields });
        }
        try fields.put(arena, "links", .{ .array = links });
        try fields.put(arena, "droppedLinksCount", integer(span.dropped_links));
        return .{ .object = fields };
    }
};

fn drop(counter: *u32) Update {
    counter.* +|= 1;
    return .dropped;
}

fn eventValue(arena: Allocator, name: []const u8, timestamp: Json, attributes: std.json.Array) Allocator.Error!Json {
    var event: std.json.ObjectMap = .empty;
    try event.put(arena, "name", record.str(name));
    try event.put(arena, "timeUnixNano", timestamp);
    try event.put(arena, "attributes", .{ .array = attributes });
    try event.put(arena, "droppedAttributesCount", integer(0));
    return .{ .object = event };
}

fn exceptionValue(arena: Allocator, exception: Exception, stack: []const u8, end: Json) Error!Json {
    var attributes = try std.json.Array.initCapacity(arena, 3);
    attributes.appendAssumeCapacity(try wire.spanAttribute(arena, "exception.type", record.str(exception.name)));
    attributes.appendAssumeCapacity(try wire.spanAttribute(arena, "exception.message", record.str(exception.message)));
    attributes.appendAssumeCapacity(try wire.spanAttribute(arena, "exception.stacktrace", record.str(stack)));
    return eventValue(arena, "exception", end, attributes);
}

fn putIdentity(fields: *std.json.ObjectMap, arena: Allocator, context: Context) Allocator.Error!void {
    try fields.put(arena, "traceId", try hex(arena, &context.ids.trace_id));
    try fields.put(arena, "spanId", try hex(arena, &context.ids.span_id));
}

fn hex(arena: Allocator, bytes: anytype) Allocator.Error!Json {
    const encoded = std.fmt.bytesToHex(bytes, .lower);
    return record.str(try arena.dupe(u8, &encoded));
}

fn nanos(arena: Allocator, value: u64) Allocator.Error!Json {
    return record.str(try std.fmt.allocPrint(arena, "{d}", .{value}));
}

fn integer(value: i64) Json {
    return .{ .integer = value };
}

fn allowed(names: ?[]const []const u8, name: []const u8) bool {
    for (names orelse return true) |entry| if (std.mem.eql(u8, entry, name)) return true;
    return false;
}

fn isZero(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, 0);
}

fn validName(name: []const u8) bool {
    return name.len > 0 and common.validText(name, 1024);
}

fn safeExceptionText(value: []const u8) bool {
    return common.validText(value, 16 * 1024);
}
