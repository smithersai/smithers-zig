//! Inert log records, including the journal's versioned ordered cause projection.
const std = @import("std");

const Json = std.json.Value;
const Allocator = std.mem.Allocator;
pub const maximum_snapshot_bytes = 1024 * 1024;
pub const maximum_snapshot_members = 4096;
pub const maximum_snapshot_depth = 64;
pub const truncated = "[Truncated]";
pub const unrenderable = "[Unrenderable]";

pub const Level = enum {
    trace,
    debug,
    info,
    warn,
    err,
    fatal,

    pub fn structured(level: Level) []const u8 {
        return switch (level) {
            .trace => "TRACE",
            .debug => "DEBUG",
            .info => "INFO",
            .warn => "WARN",
            .err => "ERROR",
            .fatal => "FATAL",
        };
    }

    pub fn durable(level: Level) []const u8 {
        return switch (level) {
            .trace => "Trace",
            .debug => "Debug",
            .info => "Info",
            .warn => "Warn",
            .err => "Error",
            .fatal => "Fatal",
        };
    }
};

pub const Minimum = union(enum) {
    all,
    none,
    level: Level,

    pub fn admits(minimum: Minimum, level: Level) bool {
        return switch (minimum) {
            .all => true,
            .none => false,
            .level => |threshold| @backingInt(level) >= @backingInt(threshold),
        };
    }
};

pub const SpanIdentity = struct { trace_id: [16]u8, span_id: [8]u8 };
pub const LogSpan = struct { label: []const u8, started_ms: i64 };
pub const CauseReason = union(enum) { fail: Json, die: Json, interrupt: ?u64 };

pub const Log = struct {
    level: Level,
    message: Json,
    /// Effect log arguments when available. `message` is a single value.
    message_parts: ?[]const Json = null,
    annotations: std.json.ObjectMap = .empty,
    cause: []const CauseReason = &.{},
    fiber_id: u64 = 0,
    span: ?SpanIdentity = null,
    spans: []const LogSpan = &.{},
    log_to_stderr: bool = false,
};

/// A logger as seen by the modules that write lines to it or pass them on.
pub const LogTarget = struct {
    context: *anyopaque,
    log: *const fn (*anyopaque, Log) anyerror!bool,

    /// Adapts a pointer to a logger with a `log` method. The logger outlives the target.
    pub fn of(logger: anytype) LogTarget {
        const Pointer = @TypeOf(logger);
        const Adapter = struct {
            fn log(context: *anyopaque, event: Log) anyerror!bool {
                const target: Pointer = @ptrCast(@alignCast(context));
                return target.log(event);
            }
        };
        return .{ .context = logger, .log = Adapter.log };
    }
};

pub const Format = enum { structured, durable };

pub fn value(arena: Allocator, event: Log, now: i64, format: Format) (Allocator.Error || error{InvalidTimestamp})!Json {
    var record: std.json.ObjectMap = .empty;
    const timestamp = try timestampText(arena, now);
    const fiber = @min(event.fiber_id, (1 << 53) - 1);
    try record.put(arena, "message", try messageValue(arena, event, format == .structured));
    try record.put(arena, "level", str(if (format == .structured) event.level.structured() else event.level.durable()));
    try record.put(arena, "timestamp", str(timestamp));
    var annotations = event.annotations;
    if (format == .structured) {
        if (event.cause.len != 0) try record.put(arena, "cause", try reasons(arena, event.cause));
        if (event.span) |ids| annotations = try annotatedSpans(arena, event.annotations, ids);
        try record.put(arena, "annotations", .{ .object = annotations });
        try record.put(arena, "spans", .{ .object = try elapsedSpans(arena, event.spans, now) });
        try record.put(arena, "fiberId", str(try std.fmt.allocPrint(arena, "#{d}", .{fiber})));
    } else {
        try record.put(arena, "version", .{ .integer = 1 });
        try record.put(arena, "fiberId", .{ .integer = @intCast(fiber) });
        if (event.span) |ids| {
            try record.put(arena, "traceId", try hex(arena, &ids.trace_id));
            try record.put(arena, "spanId", try hex(arena, &ids.span_id));
        }
        try record.put(arena, "cause", try reasons(arena, event.cause));
        try record.put(arena, "annotations", .{ .object = annotations });
    }
    return .{ .object = record };
}

pub fn prettyValue(arena: Allocator, event: Log, now: i64) Allocator.Error!Json {
    var out: std.json.ObjectMap = .empty;
    const message = if (event.message_parts != null) try messageValue(arena, event, false) else blk: {
        var argument: std.json.Array = .init(arena);
        try argument.append(event.message);
        break :blk Json{ .array = argument };
    };
    try out.put(arena, "message", message);
    const count = @min(event.spans.len, maximum_snapshot_members);
    var spans = try std.json.Array.initCapacity(arena, count);
    for (event.spans[0..count]) |span| {
        var row: std.json.ObjectMap = .empty;
        try row.put(arena, "label", str(span.label));
        try row.put(arena, "elapsed", .{ .integer = now -| span.started_ms });
        spans.appendAssumeCapacity(.{ .object = row });
    }
    try out.put(arena, "spans", .{ .array = spans });
    try out.put(arena, "annotations", .{ .object = event.annotations });
    if (event.cause.len != 0) try out.put(arena, "cause", try reasons(arena, event.cause));
    return .{ .object = out };
}

pub fn messageValue(arena: Allocator, event: Log, flatten: bool) Allocator.Error!Json {
    const parts = event.message_parts orelse return event.message;
    if (flatten and parts.len == 1) return parts[0];
    const count = @min(parts.len, maximum_snapshot_members + 1);
    var copy = try std.json.Array.initCapacity(arena, count);
    copy.appendSliceAssumeCapacity(parts[0..count]);
    return .{ .array = copy };
}

fn annotatedSpans(
    arena: Allocator,
    annotations: std.json.ObjectMap,
    ids: SpanIdentity,
) Allocator.Error!std.json.ObjectMap {
    if (annotations.count() >= maximum_snapshot_members) return annotations;
    var out: std.json.ObjectMap = .empty;
    try out.put(arena, "trace_id", annotations.get("trace_id") orelse try hex(arena, &ids.trace_id));
    try out.put(arena, "span_id", annotations.get("span_id") orelse try hex(arena, &ids.span_id));
    for (annotations.keys(), annotations.values()) |key, val| try out.put(arena, key, val);
    return out;
}

fn elapsedSpans(arena: Allocator, spans: []const LogSpan, now: i64) Allocator.Error!std.json.ObjectMap {
    var out: std.json.ObjectMap = .empty;
    for (spans[0..@min(spans.len, maximum_snapshot_members)]) |span| {
        try out.put(arena, span.label, .{ .integer = now -| span.started_ms });
    }
    return out;
}

pub fn reasons(arena: Allocator, cause: []const CauseReason) Allocator.Error!Json {
    const count = @min(cause.len, maximum_snapshot_members);
    var items = try std.json.Array.initCapacity(arena, count);
    for (cause[0..count]) |reason| {
        var item: std.json.ObjectMap = .empty;
        switch (reason) {
            .fail => |failure| {
                try item.put(arena, "_tag", str("Fail"));
                try item.put(arena, "error", failure);
            },
            .die => |defect| {
                try item.put(arena, "_tag", str("Die"));
                try item.put(arena, "defect", defect);
            },
            .interrupt => |id| {
                try item.put(arena, "_tag", str("Interrupt"));
                const fiber: Json = if (id) |n| .{ .integer = @intCast(@min(n, (1 << 53) - 1)) } else .null;
                try item.put(arena, "fiberId", fiber);
            },
        }
        items.appendAssumeCapacity(.{ .object = item });
    }
    var out: std.json.ObjectMap = .empty;
    try out.put(arena, "version", .{ .integer = 1 });
    try out.put(arena, "reasons", .{ .array = items });
    return .{ .object = out };
}

pub fn str(text: []const u8) Json {
    return .{ .string = text };
}

fn hex(arena: Allocator, bytes: anytype) Allocator.Error!Json {
    return str(try arena.dupe(u8, &std.fmt.bytesToHex(bytes.*, .lower)));
}

fn timestampText(arena: Allocator, millis: i64) (Allocator.Error || error{InvalidTimestamp})![]const u8 {
    if (@abs(millis) > 8_640_000_000_000_000) return error.InvalidTimestamp;
    const date = dateParts(millis);
    const hour: u8 = @intCast(@mod(@divFloor(millis, 3_600_000), 24));
    const min: u8 = @intCast(@mod(@divFloor(millis, 60_000), 60));
    const sec: u8 = @intCast(@mod(@divFloor(millis, 1_000), 60));
    const remainder: u16 = @intCast(@mod(millis, 1_000));
    var buf: [8]u8 = undefined;
    const year = if (date.year >= 0 and date.year < 10_000)
        std.fmt.bufPrint(&buf, "{d:0>4}", .{@as(u16, @intCast(date.year))}) catch return error.InvalidTimestamp
    else
        std.fmt.bufPrint(&buf, "{c}{d:0>6}", .{ @as(u8, if (date.year < 0) '-' else '+'), @abs(date.year) }) catch
            return error.InvalidTimestamp;
    return std.fmt.allocPrint(arena, "{s}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}Z", .{
        year, @as(u8, @intCast(date.month)), @as(u8, @intCast(date.day)), hour, min, sec, remainder,
    });
}

fn dateParts(ms: i64) struct { year: i64, month: i64, day: i64 } {
    const days = @divFloor(ms, 86_400_000) + 719_468;
    const era = @divFloor(days, 146_097);
    const within = days - era * 146_097;
    const adjusted = within - @divFloor(within, 1460) + @divFloor(within, 36_524) - @divFloor(within, 146_096);
    const year = @divFloor(adjusted, 365);
    const remaining = within - (365 * year + @divFloor(year, 4) - @divFloor(year, 100));
    const shifted_month = @divFloor(5 * remaining + 2, 153);
    const day = remaining - @divFloor(153 * shifted_month + 2, 5) + 1;
    const month = shifted_month + @as(i64, if (shifted_month < 10) 3 else -9);
    return .{ .year = year + era * 400 + @intFromBool(month <= 2), .month = month, .day = day };
}

test "log timestamps use ISO UTC across epoch and leap day" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqualStrings("1969-12-31T23:59:59.999Z", try timestampText(arena.allocator(), -1));
    const leap_day = try timestampText(arena.allocator(), 951_782_400_000);
    try std.testing.expectEqualStrings("2000-02-29T00:00:00.000Z", leap_day);
}
