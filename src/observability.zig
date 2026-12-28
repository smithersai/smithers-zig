//! Portable Smithers observability with injected time, output and redaction.
const std = @import("std");
const bounded_json = @import("bounded_json.zig");
const canonical = @import("canonical.zig");
const journal = @import("journal.zig");
const journal_redaction = @import("journal/redaction.zig");
const common = @import("observability/common.zig");
const record = @import("observability/record.zig");
const format = @import("observability/format.zig");
const Queue = @import("observability/queue.zig").Queue;

pub const console = @import("observability/console.zig");
pub const endpoint = @import("observability/endpoint.zig");
pub const http_trace = @import("observability/http_trace.zig");
pub const resource = @import("observability/resource.zig");
pub const metric = @import("observability/metric.zig");
pub const otlp = @import("observability/otlp.zig");
pub const otlp_relay = @import("observability/otlp_relay.zig");
pub const otlp_runtime = @import("observability/otlp_runtime.zig");
pub const otlp_scope = @import("observability/otlp_scope.zig");
pub const trace = @import("observability/trace.zig");
pub const Clock = common.Clock;
pub const Signal = common.Signal;
pub const Log = record.Log;
pub const Level = record.Level;
pub const Minimum = record.Minimum;
pub const CauseReason = record.CauseReason;
pub const SpanIdentity = record.SpanIdentity;
pub const LogSpan = record.LogSpan;

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Runtime = struct {
    io: std.Io,
    allocator: Allocator,
    clock: Clock,
    redactor: journal.Redactor,
};

pub const SnapshotError = Allocator.Error || std.Io.Cancelable || error{ InvalidTimestamp, SnapshotTooLarge };

pub const Sink = struct {
    context: *anyopaque,
    write: *const fn (*anyopaque, std.Io, []const u8) anyerror!void,
};

pub const Logger = struct {
    runtime: Runtime,
    sink: Sink,
    minimum: Minimum = .{ .level = .info },

    pub fn log(logger: Logger, event: Log) anyerror!bool {
        if (!logger.minimum.admits(event.level)) return false;
        const bytes = try snapshot(logger.runtime, event, .structured, record.maximum_snapshot_bytes);
        defer logger.runtime.allocator.free(bytes);
        try logger.sink.write(logger.sink.context, logger.runtime.io, bytes);
        return true;
    }

    pub fn relay(logger: *Logger) otlp_relay.Services.Logger {
        return .{ .context = logger, .emit = emitRelay };
    }

    fn emitRelay(context: ?*anyopaque, io: std.Io, line: otlp_relay.Line) (std.Io.Cancelable || error{RelayLogFailed})!void {
        const logger: *const Logger = @ptrCast(@alignCast(context orelse return error.RelayLogFailed));
        var bound = logger.*;
        bound.runtime.io = io;
        _ = bound.log(.{ .level = line.level, .message = line.message orelse .null, .annotations = line.annotations }) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.RelayLogFailed,
        };
    }
};

pub const ConsoleLogger = struct {
    runtime: Runtime,
    sink: console.Sink,
    minimum: Minimum = .{ .level = .info },
    style: union(enum) { structured, pretty: console.Options } = .structured,

    pub fn log(logger: ConsoleLogger, event: Log) anyerror!bool {
        if (!logger.minimum.admits(event.level)) return false;
        const runtime = logger.runtime;
        const limit = record.maximum_snapshot_bytes;
        switch (logger.style) {
            .structured => {
                const bytes = try snapshot(runtime, event, .structured, limit);
                defer runtime.allocator.free(bytes);
                try logger.sink.write(logger.sink.context, runtime.io, .{ .method = .log, .arguments = &.{record.str(bytes)} });
            },
            .pretty => |options| {
                const now = runtime.clock.nowMillis(runtime.io);
                if (@abs(now) > 8_640_000_000_000_000) return error.InvalidTimestamp;
                var scratch: std.heap.ArenaAllocator = .init(runtime.allocator);
                defer scratch.deinit();
                const arena = scratch.allocator();
                const draft = try record.prettyValue(arena, event, now);
                const clean = switch (try protectedLog(runtime, arena, draft, limit)) {
                    .ready => |safe| try admitLog(arena, safe, limit),
                    .marker => |marker| ProtectedLog{ .marker = marker },
                };
                const calls = switch (clean) {
                    .ready => |safe| console.prepare(arena, safe, event, now, options, limit) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.InvalidRecord => try prettyFallback(arena, event, now, options, limit, record.unrenderable),
                        error.WriteFailed => try prettyFallback(arena, event, now, options, limit, record.truncated),
                    },
                    .marker => |marker| try prettyFallback(arena, event, now, options, limit, marker),
                };
                for (calls) |call| try logger.sink.write(logger.sink.context, runtime.io, call);
            },
        }
        return true;
    }
};

fn prettyFallback(arena: Allocator, event: Log, now: i64, options: console.Options, limit: usize, marker: []const u8) ![]const console.Event {
    const draft = try record.prettyValue(arena, .{ .level = event.level, .message = record.str(marker) }, now);
    return console.prepare(arena, draft, event, now, options, limit);
}

/// Returns independent bytes suitable for a deferred sink. The caller owns them.
pub fn snapshot(runtime: Runtime, event: Log, shape: record.Format, requested_limit: usize) SnapshotError![]u8 {
    const limit = @min(requested_limit, record.maximum_snapshot_bytes);
    const now = runtime.clock.nowMillis(runtime.io);
    var scratch = std.heap.ArenaAllocator.init(runtime.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const draft = try record.value(arena, event, now, shape);
    switch (try protectedLog(runtime, arena, draft, limit)) {
        .ready => |redacted| return encodeLog(runtime.allocator, redacted, shape, limit) catch |err| switch (err) {
            error.InvalidRecord => trimmed(runtime.allocator, arena, event, now, shape, limit, record.unrenderable),
            error.SnapshotTooLarge => trimmed(runtime.allocator, arena, event, now, shape, limit, record.truncated),
            else => |other| other,
        },
        .marker => |marker| return trimmed(runtime.allocator, arena, event, now, shape, limit, marker),
    }
}

const ProtectedLog = union(enum) { ready: Json, marker: []const u8 };

fn protectedLog(runtime: Runtime, arena: Allocator, draft: Json, limit: usize) SnapshotError!ProtectedLog {
    return switch (try admitLog(arena, draft, limit)) {
        .ready => |safe| .{ .ready = protect(arena, safe, runtime.redactor, limit) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |specific| return specific,
            else => return .{ .marker = record.unrenderable },
        } },
        .marker => |marker| .{ .marker = marker },
    };
}

fn admitLog(arena: Allocator, draft: Json, limit: usize) Allocator.Error!ProtectedLog {
    // Redaction can borrow admitted strings. Retain both in this log's arena.
    const admitted = try bounded_json.admit(arena, draft, .{
        .max_bytes = limit,
        .max_depth = record.maximum_snapshot_depth,
        .max_members = record.maximum_snapshot_members,
        .max_total_members = record.maximum_snapshot_members,
        .max_nodes = record.maximum_snapshot_members + 1,
    }, .{});
    return switch (admitted) {
        .ok => |safe| .{ .ready = safe.value },
        .refused => |refusal| .{ .marker = switch (refusal.code) {
            .depth, .nodes, .bytes, .array_length, .members => record.truncated,
            else => record.unrenderable,
        } },
    };
}

fn encodeLog(allocator: Allocator, draft: Json, shape: record.Format, limit: usize) (SnapshotError || error{InvalidRecord})![]u8 {
    if (shape == .durable) return encodeBounded(allocator, draft, limit);
    const buffer = try allocator.alloc(u8, limit);
    defer allocator.free(buffer);
    var writer: std.Io.Writer = .fixed(buffer);
    format.structured(allocator, &writer, draft, limit) catch |err| switch (err) {
        error.WriteFailed => return error.SnapshotTooLarge,
        else => |specific| return specific,
    };
    return allocator.dupe(u8, writer.buffered());
}

fn encodeBounded(allocator: Allocator, draft: Json, limit: usize) SnapshotError![]u8 {
    const buffer = try allocator.alloc(u8, limit);
    defer allocator.free(buffer);
    var writer: std.Io.Writer = .fixed(buffer);
    canonical.write(allocator, &writer, draft) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.SnapshotTooLarge,
    };
    return allocator.dupe(u8, writer.buffered());
}

fn trimmed(
    allocator: Allocator,
    arena: Allocator,
    event: Log,
    now: i64,
    shape: record.Format,
    limit: usize,
    marker: []const u8,
) SnapshotError![]u8 {
    const stripped: Log = .{
        .level = event.level,
        .message = record.str(marker),
        .fiber_id = event.fiber_id,
        .span = event.span,
    };
    const draft = try record.value(arena, stripped, now, shape);
    return encodeLog(allocator, draft, shape, limit) catch |err| switch (err) {
        error.InvalidRecord => error.SnapshotTooLarge,
        else => |specific| specific,
    };
}

pub const JournalDelivery = struct {
    context: *anyopaque,
    emit: *const fn (*anyopaque, std.Io, Event) anyerror!Receipt,

    pub const Event = struct {
        run_id: []const u8,
        source_id: []const u8 = "flows/observability/logger",
        event_type: []const u8 = "telemetry.log",
        payload_json: []const u8,
        version: u8 = 1,
        source: []const u8 = "/observability",
    };

    pub const Receipt = enum { accepted, duplicate, dropped };
};

pub const DurableJournalSink = struct {
    journal: journal.Journal,
    allocator: Allocator,
    fence: journal.Fence,

    pub fn delivery(adapter: *DurableJournalSink) JournalDelivery {
        return .{ .context = adapter, .emit = emit };
    }

    fn emit(context: *anyopaque, _: std.Io, event: JournalDelivery.Event) anyerror!JournalDelivery.Receipt {
        const adapter: *DurableJournalSink = @ptrCast(@alignCast(context));
        var scratch = std.heap.ArenaAllocator.init(adapter.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const payload = try std.json.parseFromSliceLeaky(Json, arena, event.payload_json, .{});
        var meta: std.json.ObjectMap = .empty;
        try meta.put(arena, "version", .{ .integer = event.version });
        try meta.put(arena, "source", record.str(event.source));
        const input: journal.Input = .{
            .run_id = event.run_id,
            .source_id = event.source_id,
            .event_type = event.event_type,
            .payload = payload,
            .meta = .{ .object = meta },
        };
        const receipt = switch (adapter.fence) {
            .owned => |owner| try adapter.journal.emitDurable(adapter.allocator, input, owner),
            .unfenced => try adapter.journal.emitDurableUnfenced(adapter.allocator, input),
        };
        return switch (receipt) {
            .accepted => .accepted,
            .duplicate => .duplicate,
        };
    }
};

pub const JournalLogger = struct {
    runtime: Runtime,
    downstream: JournalDelivery,
    metrics: *metric.Registry,
    options: Options,
    queue: Queue,
    worker: std.Io.Mutex = .init,

    pub const maximum_capacity = 65_536;
    pub const options_error_tag = "@smthrs/observability/InvalidJournalLoggerOptions";
    pub const Options = struct {
        run_id: []const u8,
        capacity: usize = 256,
        minimum: Minimum = .{ .level = .info },
        diagnostic: ?Diagnostic = null,
    };
    pub const Diagnostic = struct {
        context: *anyopaque,
        warn: *const fn (*anyopaque, []const u8, Code) void,

        pub const Code = enum { journal_forwarding_failed, journal_forwarding_defect };
    };
    pub const Offer = enum { accepted, filtered, dropped };
    pub const Drain = struct { attempted: usize = 0, accepted: usize = 0, dropped: usize = 0, busy: bool = false };

    pub fn init(
        runtime: Runtime,
        downstream: JournalDelivery,
        metrics: *metric.Registry,
        options: Options,
    ) (Allocator.Error || error{InvalidJournalLoggerOptions})!JournalLogger {
        if (options.capacity == 0 or options.capacity > maximum_capacity or options.run_id.len == 0 or
            !common.validText(options.run_id, 1024)) return error.InvalidJournalLoggerOptions;
        var captured = options;
        captured.run_id = try runtime.allocator.dupe(u8, options.run_id);
        errdefer runtime.allocator.free(captured.run_id);
        return .{
            .runtime = runtime,
            .downstream = downstream,
            .metrics = metrics,
            .options = captured,
            .queue = try Queue.init(runtime.allocator, options.capacity),
        };
    }

    /// Call after producers and drains have joined. Shutdown losses are counted explicitly.
    pub fn deinit(logger: *JournalLogger) void {
        const discarded = logger.queue.deinit(logger.runtime.allocator);
        logger.runtime.allocator.free(logger.options.run_id);
        _ = logger.metrics.add(.observability_log_dropped, discarded);
    }

    pub fn offer(logger: *JournalLogger, event: Log) SnapshotError!Offer {
        if (!logger.options.minimum.admits(event.level)) return .filtered;
        const slot = logger.queue.reserve(logger.runtime.io) orelse {
            _ = logger.metrics.add(.observability_log_dropped, 1);
            return .dropped;
        };
        const bytes = snapshot(logger.runtime, event, .durable, record.maximum_snapshot_bytes) catch |err| {
            logger.queue.finish(logger.runtime.io, slot, null);
            _ = logger.metrics.add(.observability_log_dropped, 1);
            return err;
        };
        logger.queue.finish(logger.runtime.io, slot, bytes);
        return .accepted;
    }

    /// Drives delivery on a caller-owned task or event loop. One worker drains at a time.
    pub fn drain(logger: *JournalLogger, limit: usize) std.Io.Cancelable!Drain {
        if (!logger.worker.tryLock()) return .{ .busy = true };
        defer logger.worker.unlock(logger.runtime.io);
        var result: Drain = .{};
        for (0..limit) |_| {
            const item = logger.queue.pop(logger.runtime.io);
            switch (item) {
                .vacant => break,
                .skipped => {},
                .ready => |bytes| {
                    defer logger.runtime.allocator.free(bytes);
                    result.attempted += 1;
                    const receipt = logger.downstream.emit(logger.downstream.context, logger.runtime.io, .{
                        .run_id = logger.options.run_id,
                        .payload_json = bytes,
                    }) catch |err| {
                        _ = logger.metrics.add(.observability_log_dropped, 1);
                        result.dropped += 1;
                        if (err == error.Canceled) return error.Canceled;
                        if (logger.options.diagnostic) |diag| {
                            const code: Diagnostic.Code = if (err == error.Defect)
                                .journal_forwarding_defect
                            else
                                .journal_forwarding_failed;
                            diag.warn(diag.context, logger.options.run_id, code);
                        }
                        continue;
                    };
                    if (receipt == .dropped) {
                        _ = logger.metrics.add(.observability_log_dropped, 1);
                        result.dropped += 1;
                    } else result.accepted += 1;
                },
            }
        }
        return result;
    }
};

/// The redactor outlives every exporter using the returned service.
pub fn exporterPrivacy(redactor: *const journal.Redactor) otlp.Privacy {
    return .{
        .context = @constCast(redactor),
        .encode = encodeTelemetry,
        .sensitive_key = journal_redaction.isSensitiveKey,
    };
}

fn encodeTelemetry(
    context: ?*anyopaque,
    allocator: Allocator,
    value: Json,
    limit: usize,
) otlp.Privacy.EncodeError![]u8 {
    const policy: *const journal.Redactor = @ptrCast(@alignCast(context orelse return error.InvalidTelemetry));
    var admitted = try bounded_json.admit(allocator, value, .{
        .max_bytes = @max(limit, otlp.max_request_bytes),
        .max_depth = record.maximum_snapshot_depth,
        .max_members = record.maximum_snapshot_members,
        .max_total_members = record.maximum_snapshot_members,
        .max_nodes = record.maximum_snapshot_members + 1,
    }, .{});
    defer admitted.deinit();
    const input = switch (admitted) {
        .ok => |safe| safe.value,
        .refused => |issue| return if (issue.code == .bytes) error.Oversized else error.InvalidTelemetry,
    };
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var walker: WireRedactor = .{
        .arena = arena.allocator(),
        .redactor = policy.*,
        .limit = otlp.max_request_bytes,
        .wire = true,
    };
    const safe = walker.walk(input, 0) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |specific| return specific,
        else => return error.InvalidTelemetry,
    };
    return encodeBounded(allocator, safe, limit) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |specific| specific,
        error.SnapshotTooLarge => error.Oversized,
        else => error.InvalidTelemetry,
    };
}

fn protect(arena: Allocator, value: Json, redactor: journal.Redactor, limit: usize) journal.JournalError!Json {
    var walker: WireRedactor = .{ .arena = arena, .redactor = redactor, .limit = limit };
    return redactor.apply(arena, try walker.walk(value, 0), limit);
}

const WireRedactor = struct {
    arena: Allocator,
    redactor: journal.Redactor,
    limit: usize,
    wire: bool = false,
    walked: usize = 0,

    fn walk(walker: *WireRedactor, value: Json, depth: usize) journal.JournalError!Json {
        if (depth > record.maximum_snapshot_depth or walker.walked >= record.maximum_snapshot_members) {
            return error.InvalidEvent;
        }
        walker.walked += 1;
        return switch (value) {
            .string => |text| walker.jsonText(text, depth),
            .object => |object| walker.keyValues(object, depth),
            .array => |array| walker.arrayValue(array, depth),
            else => value,
        };
    }

    fn arrayValue(walker: *WireRedactor, array: std.json.Array, depth: usize) journal.JournalError!Json {
        if (array.items.len > record.maximum_snapshot_members - walker.walked) return error.InvalidEvent;
        var out = try std.json.Array.initCapacity(walker.arena, array.items.len);
        var previous: Json = .null;
        for (array.items) |item| {
            var value = item;
            if (walker.wire and previous == .string and item == .string and
                std.mem.startsWith(u8, previous.string, "-") and journal_redaction.isSensitiveKey(previous.string))
            {
                var pair = try std.json.Array.initCapacity(walker.arena, 2);
                pair.appendAssumeCapacity(previous);
                pair.appendAssumeCapacity(item);
                const safe = try walker.redactor.apply(walker.arena, .{ .array = pair }, walker.limit);
                if (safe != .array or safe.array.items.len != 2) return error.InvalidEvent;
                value = safe.array.items[1];
            }
            out.appendAssumeCapacity(try walker.walk(value, depth + 1));
            previous = item;
        }
        return .{ .array = out };
    }

    fn jsonText(walker: *WireRedactor, text: []const u8, depth: usize) journal.JournalError!Json {
        const trimmed_text = std.mem.trimStart(u8, text, " \t\r\n");
        if (trimmed_text.len == 0 or (trimmed_text[0] != '{' and trimmed_text[0] != '[')) return walker.plainText(text);
        const value = std.json.parseFromSliceLeaky(Json, walker.arena, trimmed_text, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return walker.plainText(text),
        };
        const wire_mode = walker.wire;
        walker.wire = false;
        defer walker.wire = wire_mode;
        const safe = try walker.redactor.apply(walker.arena, try walker.walk(value, depth + 1), walker.limit);
        const original = try encodeEmbeddedJson(walker.arena, value);
        const sanitized = try encodeEmbeddedJson(walker.arena, safe);
        // The upstream wire redactor retains an unchanged embedded JSON
        // string, including its whitespace and precision.
        return record.str(if (std.mem.eql(u8, original, sanitized)) text else sanitized);
    }

    fn plainText(walker: *WireRedactor, text: []const u8) journal.JournalError!Json {
        const value = record.str(text);
        return if (walker.wire) walker.redactor.apply(walker.arena, value, walker.limit) else value;
    }

    fn keyValues(walker: *WireRedactor, object: std.json.ObjectMap, depth: usize) journal.JournalError!Json {
        if (object.count() > record.maximum_snapshot_members - walker.walked) return error.InvalidEvent;
        const name = object.get("key") orelse .null;
        const attr = object.get("value") orelse .null;
        const key_value = walker.wire and name == .string and object.count() == 2 and recognizedAnyValue(attr);
        const secret = name == .string and try walker.isSecretAttribute(name.string, attr);
        var out: std.json.ObjectMap = .empty;
        for (object.keys(), object.values()) |key, item| {
            if (secret and std.mem.eql(u8, key, "value")) {
                var replacement: std.json.ObjectMap = .empty;
                try replacement.put(walker.arena, "stringValue", record.str(journal_redaction.placeholder));
                try out.put(walker.arena, key, .{ .object = replacement });
                continue;
            }
            // OTLP uses the protocol member "key" for an attribute's name.
            // Redact that name as data. Ordinary object fields still use the
            // application's structured field policy.
            if (walker.wire and !key_value and journal_redaction.isSensitiveKey(key)) {
                var field: std.json.ObjectMap = .empty;
                try field.put(walker.arena, key, item);
                const safe = try walker.redactor.apply(walker.arena, .{ .object = field }, walker.limit);
                if (safe != .object or safe.object.count() != 1) return error.InvalidEvent;
                try out.put(walker.arena, safe.object.keys()[0], try walker.walk(safe.object.values()[0], depth + 1));
                continue;
            }
            const field_name = try walker.plainText(key);
            if (field_name != .string) return error.InvalidEvent;
            try out.put(walker.arena, field_name.string, try walker.walk(item, depth + 1));
        }
        return .{ .object = out };
    }

    fn isSecretAttribute(walker: *WireRedactor, name: []const u8, attribute: Json) journal.JournalError!bool {
        if (!journal_redaction.isSensitiveKey(name)) return false;
        if (attribute != .object or attribute.object.count() != 1) return true;
        const numeric = attribute.object.get("intValue") orelse attribute.object.get("doubleValue") orelse return true;
        const scalar: Json = if (numeric == .string) .{ .number_string = numeric.string } else numeric;
        var projected: std.json.ObjectMap = .empty;
        try projected.put(walker.arena, name, scalar);
        const structural = journal.Redactor.structural;
        const sanitized = structural.apply(walker.arena, .{ .object = projected }, walker.limit) catch |err| {
            return switch (err) {
                error.InvalidEvent => true,
                else => |specific| specific,
            };
        };
        const field = sanitized.object.get(name) orelse return true;
        return field == .string;
    }
};

fn recognizedAnyValue(value: Json) bool {
    if (value != .object or value.object.count() != 1) return false;
    const fields = [_][]const u8{ "stringValue", "boolValue", "intValue", "doubleValue", "bytesValue", "arrayValue", "kvlistValue" };
    for (fields) |field| if (value.object.contains(field)) return true;
    return false;
}

fn encodeEmbeddedJson(arena: Allocator, value: Json) journal.JournalError![]u8 {
    var encoded: std.Io.Writer.Allocating = .init(arena);
    defer encoded.deinit();
    format.writeJson(arena, &encoded.writer, value) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
        error.InvalidRecord => return error.InvalidEvent,
    };
    return encoded.toOwnedSlice();
}

test {
    _ = endpoint;
    _ = http_trace;
    _ = resource;
    _ = metric;
    _ = record;
    _ = otlp;
    _ = otlp_relay;
    _ = otlp_runtime;
    _ = trace;
}
test "OTLP relay feeds the configured logger and bounded counter registry" {
    const Probe = struct {
        lines: usize = 0,

        fn write(context: *anyopaque, _: std.Io, bytes: []const u8) anyerror!void {
            const probe: *@This() = @ptrCast(@alignCast(context));
            if (std.mem.find(u8, bytes, "\"message\":\"received\"") == null) return error.UnexpectedTelemetry;
            probe.lines += 1;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var probe: Probe = .{};
    var logger: Logger = .{
        .runtime = .{ .allocator = allocator, .io = io, .clock = .standard, .redactor = .structural },
        .sink = .{ .context = &probe, .write = Probe.write },
    };
    var counters: metric.Registry = .{};
    var body = std.Io.Reader.fixed(
        \\{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"received"}},{"body":{"stringValue":"extra"}}]}]}]}
    );
    const response = try otlp_relay.serve(allocator, io, .{ .max_records = 1 }, .{
        .method = "POST",
        .url = "/v1/logs",
        .body = &body,
    }, .{ .redactor = .structural, .logger = logger.relay(), .metrics = .registry(&counters) });
    try std.testing.expectEqual(.ok, response.status);
    try std.testing.expectEqual(1, probe.lines);
    try std.testing.expectEqual(1, counters.relayed[@backingInt(Signal.logs)].load(.monotonic));
    try std.testing.expectEqual(1, counters.relay_losses[@backingInt(Signal.logs)][@backingInt(metric.RelayLoss.over_limit)].load(.monotonic));
}

test "durable journal allocates a fresh sequence for repeated log messages" {
    try @import("observability/conformance.zig").durableSink(@This(), journal);
}

test "journal logger reserves capacity before redaction and preserves ordered cause reasons" {
    try @import("observability/conformance.zig").journalQueue(@This());
}

test "OTLP request splitting retries only the refused part and redacts encoded attributes" {
    try @import("observability/conformance.zig").otlpRetry(@This(), journal);
}

test "Effect JSON and pretty console channels match the pinned formatter" {
    try @import("observability/conformance.zig").effectPrinting(@This());
}

test "Effect console formats remain protected and honor the injected minimum" {
    try @import("observability/conformance.zig").effectPrivacy(@This());
}

test "scoped OTLP flush delivers each staged signal and a fresh metric snapshot" {
    try @import("observability/otlp_scope_conformance.zig").scopeLifecycle(@This(), journal);
}

test "scoped OTLP bounds capacity and cancels a stalled transport on shutdown" {
    try @import("observability/otlp_scope_conformance.zig").queuedBackpressure(@This(), journal);
}

test "scoped OTLP cadence and per-signal disable window use the injected monotonic clock" {
    try @import("observability/otlp_scope_conformance.zig").virtualInterval(@This(), journal);
}

test "tracing pairs explicit parent context and sampled children" {
    try @import("observability/trace_conformance.zig").samplingAndContext();
}

test "tracing closes scopes once and preserves bounded attributes" {
    try @import("observability/trace_conformance.zig").scopeAndCapacity();
}

test "tracing matches the pinned collector records and protects nested payloads" {
    try @import("observability/trace_conformance.zig").collectorOracle(@This(), journal);
}

test "tracing releases captured telemetry when an injected allocation fails" {
    try @import("observability/trace_conformance.zig").failureOwnership();
}

test "HTTP trace context matches the pinned Effect W3C and B3 propagation oracle" {
    try @import("observability/http_trace_conformance.zig").wireOracle();
}

test "HTTP trace context rejects ambiguous and unsafe carriers" {
    try @import("observability/http_trace_conformance.zig").ambiguousAndUnsafe();
}

test "HTTP trace context scopes client and server hops without transport effects" {
    try @import("observability/http_trace_conformance.zig").exchangeOracle();
}

test "HTTP trace header overlay releases ownership across allocation failures" {
    try @import("observability/http_trace_conformance.zig").overlayOwnership();
}

test "native OTLP runtime exports redacted scoped spans to a guarded loopback collector" {
    try @import("observability/otlp_runtime_conformance.zig").loopback(@This(), journal);
}

test "native OTLP runtime refuses bad policy and pins before opening a connection" {
    try @import("observability/otlp_runtime_conformance.zig").refusal(@This(), journal);
}

test "native OTLP transport closes redirects and stalled response heads without reading payloads" {
    try @import("observability/otlp_runtime_conformance.zig").redirectAndTimeout(@This(), journal);
}

test "native OTLP shutdown preserves HTTP 200 when the JSON body stalls" {
    try @import("observability/otlp_runtime_conformance.zig").shutdownDuringBody(@This(), journal);
}

test "native OTLP handles split partial successes and unreadable JSON responses once" {
    try @import("observability/otlp_runtime_conformance.zig").partialSuccess(@This(), journal);
}
