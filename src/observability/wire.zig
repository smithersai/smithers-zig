//! Native telemetry DTOs for the OTLP encoder and any injected exporter.
const std = @import("std");
const metric = @import("metric.zig");
const record = @import("record.zig");
const format = @import("format.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const Error = Allocator.Error || error{ InvalidTimestamp, InvalidTelemetry };
pub const AttributeError = Allocator.Error || error{InvalidTelemetry};

pub const MetricTimes = struct { start_ms: i64, now_ms: i64 };

/// Builds one metric per instrument, with one point for each typed dimension combination.
pub fn metrics(arena: Allocator, snapshot: []const metric.Point, times: MetricTimes) Error![]const Json {
    const timestamp = try nanos(arena, times.now_ms);
    const start = try nanos(arena, times.start_ms);
    if (times.start_ms > times.now_ms) return error.InvalidTimestamp;
    var instruments: std.StringArrayHashMapUnmanaged(Instrument) = .empty;
    for (snapshot) |point| {
        const slot = try instruments.getOrPut(arena, point.name);
        if (!slot.found_existing) slot.value_ptr.* = .{ .kind = point.kind, .description = point.description };
        if (slot.value_ptr.kind != point.kind) return error.InvalidTelemetry;
        const sample = try metricPoint(arena, point, timestamp, start);
        try slot.value_ptr.points.append(arena, sample);
    }
    const output = try arena.alloc(Json, instruments.count());
    for (instruments.keys(), instruments.values(), output) |name, instrument, *value| {
        var data: std.json.ObjectMap = .empty;
        const points = std.json.Array.fromOwnedSlice(arena, instrument.points.items);
        try data.put(arena, "dataPoints", .{ .array = points });
        if (instrument.kind == .counter) {
            try data.put(arena, "isMonotonic", .{ .bool = true });
            try data.put(arena, "aggregationTemporality", .{ .integer = 2 });
        }
        var instrument_value: std.json.ObjectMap = .empty;
        try instrument_value.put(arena, "name", text(name));
        if (instrument.description) |description| try instrument_value.put(arena, "description", text(description));
        try instrument_value.put(arena, if (instrument.kind == .counter) "sum" else "gauge", .{ .object = data });
        value.* = .{ .object = instrument_value };
    }
    return output;
}

const Instrument = struct {
    kind: @FieldType(metric.Point, "kind"),
    description: ?[]const u8,
    points: std.ArrayList(Json) = .empty,
};

fn metricPoint(arena: Allocator, point: metric.Point, timestamp: Json, start: Json) Error!Json {
    var data: std.json.ObjectMap = .empty;
    try data.put(arena, "timeUnixNano", timestamp);
    if (point.kind == .counter) try data.put(arena, "startTimeUnixNano", start);
    if (std.math.cast(i64, point.value)) |integer| {
        try data.put(arena, "asInt", try integerText(arena, integer));
    } else {
        try data.put(arena, "asDouble", .{ .float = @floatFromInt(point.value) });
    }
    var labels = std.json.Array.init(arena);
    if (point.signal) |signal| {
        try labels.append(try keyValue(arena, "signal", try field(arena, "stringValue", text(@tagName(signal)))));
    }
    if (point.reason) |reason| {
        try labels.append(try keyValue(arena, "reason", try field(arena, "stringValue", text(@tagName(reason)))));
    }
    for (point.labels) |label| {
        try labels.append(try keyValue(arena, label.name, try field(arena, "stringValue", text(label.value))));
    }
    try data.put(arena, "attributes", .{ .array = labels });
    return .{ .object = data };
}

pub fn logRecord(arena: Allocator, log: record.Log, now_ms: i64) Error!Json {
    var out: std.json.ObjectMap = .empty;
    const stamp = try nanos(arena, now_ms);
    try out.put(arena, "timeUnixNano", stamp);
    try out.put(arena, "observedTimeUnixNano", stamp);
    try out.put(arena, "severityNumber", .{ .integer = 1 + @as(i64, @backingInt(log.level)) * 4 });
    try out.put(arena, "severityText", text(log.level.structured()));
    var encoder: AnyValue = .{ .arena = arena };
    try out.put(arena, "body", try encoder.value(try record.messageValue(arena, log, true), 0));
    try out.put(arena, "attributes", .{ .array = try encoder.attributes(try logAttributes(arena, log, now_ms), 0) });
    if (log.span) |ids| {
        try out.put(arena, "traceId", text(try arena.dupe(u8, &std.fmt.bytesToHex(ids.trace_id, .lower))));
        try out.put(arena, "spanId", text(try arena.dupe(u8, &std.fmt.bytesToHex(ids.span_id, .lower))));
    }
    return .{ .object = out };
}

/// The annotations of a line and what else Effect's OTLP logger says about it.
/// Those names win over an annotation that uses one.
fn logAttributes(arena: Allocator, log: record.Log, now_ms: i64) Allocator.Error!std.json.ObjectMap {
    var attributes = try log.annotations.clone(arena);
    // Effect numbers fibers from one, so zero is a line written outside a fiber.
    if (log.fiber_id != 0) {
        try attributes.put(arena, "effect.fiberId", .{ .integer = @intCast(@min(log.fiber_id, (1 << 53) - 1)) });
    }
    for (log.spans[0..@min(log.spans.len, record.maximum_snapshot_members)]) |span| {
        const name = try std.mem.concat(arena, u8, &.{ "effect.log_span.", span.label });
        try attributes.put(arena, name, .{ .integer = now_ms -| span.started_ms });
    }
    if (log.cause.len == 0) return attributes;
    // A cause that cannot be rendered must not cost the collector the line itself.
    const header = format.errorHeader(arena, log.cause) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
        error.InvalidRecord => format.ErrorHeader{ .name = "Error", .message = record.unrenderable },
    };
    const stack = format.causeText(arena, try record.reasons(arena, log.cause), record.maximum_snapshot_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.WriteFailed => record.truncated,
        error.InvalidRecord => record.unrenderable,
    };
    try attributes.put(arena, "exception.type", text(header.name));
    try attributes.put(arena, "exception.message", text(header.message));
    try attributes.put(arena, "exception.stacktrace", text(stack));
    return attributes;
}

pub fn spanAttribute(arena: Allocator, key: []const u8, value: Json) AttributeError!Json {
    var encoder: AnyValue = .{ .arena = arena, .effect_span = true };
    return keyValue(arena, key, try encoder.value(value, 0));
}

pub fn spanAttributes(arena: Allocator, object: std.json.ObjectMap) AttributeError!std.json.Array {
    var encoder: AnyValue = .{ .arena = arena, .effect_span = true };
    return encoder.attributes(object, 0);
}

const AnyValue = struct {
    arena: Allocator,
    count: usize = 0,
    effect_span: bool = false,

    fn value(encoder: *AnyValue, input: Json, depth: usize) AttributeError!Json {
        if (depth > record.maximum_snapshot_depth or encoder.count >= record.maximum_snapshot_members) {
            return error.InvalidTelemetry;
        }
        encoder.count += 1;
        return switch (input) {
            .string => |s| field(encoder.arena, "stringValue", text(s)),
            .null => field(encoder.arena, "stringValue", text("null")),
            .bool => |b| field(encoder.arena, "boolValue", .{ .bool = b }),
            .integer => |n| encoder.integer(n),
            .float => |n| blk: {
                if (!std.math.isFinite(n)) return error.InvalidTelemetry;
                if (encoder.effect_span and n >= -0x1p63 and n < 0x1p63 and @trunc(n) == n) {
                    break :blk try encoder.integer(@intFromFloat(n));
                }
                break :blk field(encoder.arena, "doubleValue", .{ .float = n });
            },
            .number_string => |s| field(encoder.arena, "stringValue", text(s)),
            .object => |obj| blk: {
                if (encoder.effect_span) {
                    var output: std.Io.Writer.Allocating = .init(encoder.arena);
                    defer output.deinit();
                    format.writeJson(encoder.arena, &output.writer, input) catch |err| switch (err) {
                        error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
                        error.InvalidRecord => return error.InvalidTelemetry,
                    };
                    break :blk try field(encoder.arena, "stringValue", text(try output.toOwnedSlice()));
                }
                const items = try encoder.attributes(obj, depth + 1);
                const dict = try field(encoder.arena, "values", .{ .array = items });
                break :blk field(encoder.arena, "kvlistValue", dict);
            },
            .array => |array| blk: {
                if (array.items.len > record.maximum_snapshot_members - encoder.count) return error.InvalidTelemetry;
                var values = try std.json.Array.initCapacity(encoder.arena, array.items.len);
                for (array.items) |item| values.appendAssumeCapacity(try encoder.value(item, depth + 1));
                const result = try field(encoder.arena, "values", .{ .array = values });
                break :blk field(encoder.arena, "arrayValue", result);
            },
        };
    }

    fn integer(encoder: *AnyValue, number: i64) AttributeError!Json {
        const max_safe_integer = 9_007_199_254_740_991;
        const encoded: Json = if (encoder.effect_span and @abs(number) <= max_safe_integer)
            .{ .integer = number }
        else
            try integerText(encoder.arena, number);
        return field(encoder.arena, "intValue", encoded);
    }

    fn attributes(encoder: *AnyValue, input: std.json.ObjectMap, depth: usize) AttributeError!std.json.Array {
        if (input.count() > record.maximum_snapshot_members - encoder.count) return error.InvalidTelemetry;
        var items = try std.json.Array.initCapacity(encoder.arena, input.count());
        for (input.keys(), input.values()) |key, data| {
            items.appendAssumeCapacity(try keyValue(encoder.arena, key, try encoder.value(data, depth)));
        }
        return items;
    }
};

fn field(arena: Allocator, key: []const u8, value: Json) Allocator.Error!Json {
    var out: std.json.ObjectMap = .empty;
    try out.put(arena, key, value);
    return .{ .object = out };
}

fn keyValue(arena: Allocator, key: []const u8, value: Json) Allocator.Error!Json {
    var out: std.json.ObjectMap = .empty;
    try out.put(arena, "key", text(key));
    try out.put(arena, "value", value);
    return .{ .object = out };
}

fn integerText(arena: Allocator, value: anytype) Allocator.Error!Json {
    return text(try std.fmt.allocPrint(arena, "{d}", .{value}));
}

fn text(value: []const u8) Json {
    return .{ .string = value };
}

fn nanos(arena: Allocator, millis: i64) Error!Json {
    const positive = std.math.cast(u64, millis) orelse return error.InvalidTimestamp;
    const n = std.math.mul(u64, positive, std.time.ns_per_ms) catch return error.InvalidTimestamp;
    return integerText(arena, n);
}

fn expectLogRecord(log: record.Log, body: []const u8, attributes: []const u8) !void {
    var scratch = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const projected = (try logRecord(arena, log, 5)).object;
    try std.testing.expectEqualStrings(body, try std.json.Stringify.valueAlloc(arena, projected.get("body").?, .{}));
    var output: std.Io.Writer.Allocating = .init(arena);
    for (projected.get("attributes").?.array.items) |attribute| {
        const value = attribute.object.get("value").?.object;
        try output.writer.print("{s}={s}\n", .{ attribute.object.get("key").?.string, value.values()[0].string });
    }
    try std.testing.expectEqualStrings(attributes, output.written());
}

// Expected attributes and bodies come from the log records the pinned Otlp.layer
// posts for the same lines, without the engine's stack frames
// (@smthrs/observability at 22e35152356d4d1a9f46e8e93a26be620af7a1a6).
test "OTLP log records carry every argument, fiber, log span and cause like the pin" {
    var scratch = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const x: Json = text("x");
    try expectLogRecord(.{ .level = .warn, .message = .null, .message_parts = &.{text("only")} }, "{\"stringValue\":\"only\"}", "");
    try expectLogRecord(.{ .level = .warn, .message = .null, .message_parts = &.{} }, "{\"arrayValue\":{\"values\":[]}}", "");
    try expectLogRecord(.{ .level = .warn, .message = .null, .message_parts = &.{ text("a"), text("b") } },
        \\{"arrayValue":{"values":[{"stringValue":"a"},{"stringValue":"b"}]}}
    , "");
    var annotations: std.json.ObjectMap = .empty;
    for ([_][2][]const u8{ .{ "k", "v" }, .{ "effect.fiberId", "mine" }, .{ "effect.log_span.outer", "mine" }, .{ "z", "last" } }) |pair| {
        try annotations.put(arena, pair[0], text(pair[1]));
    }
    try expectLogRecord(.{
        .level = .info,
        .message = x,
        .annotations = annotations,
        .fiber_id = 101,
        .spans = &.{ .{ .label = "inner", .started_ms = 3 }, .{ .label = "outer", .started_ms = 0 }, .{ .label = "s", .started_ms = 3 }, .{ .label = "s", .started_ms = 0 } },
    }, "{\"stringValue\":\"x\"}",
        \\k=v
        \\effect.fiberId=101
        \\effect.log_span.outer=5
        \\z=last
        \\effect.log_span.inner=2
        \\effect.log_span.s=5
        \\
    );
    try std.testing.expectEqualStrings("mine", annotations.get("effect.fiberId").?.string);

    const causes = [_]struct { []const u8, []const u8, []const u8 }{
        .{ "\"text\"", "Error", "text" },
        .{ "7", "Error", "7" },
        .{ "null", "Error", "Unknown error: null" },
        .{ "{\"_tag\":\"Refused\",\"message\":\"no\"}", "Error", "no" },
        .{ "{\"a\":1}", "Error", "{\"a\":1}" },
        .{ "{\"name\":\"Custom\",\"b\":[1]}", "Custom", "{\"name\":\"Custom\",\"b\":[1]}" },
        .{ "[\"Refused\"]", "Error", "[\"Refused\"]" },
        .{ "{\"name\":\"RangeProblem\",\"message\":\"made up\"}", "RangeProblem", "made up" },
    };
    for (causes) |case| {
        const detail = try std.json.parseFromSliceLeaky(Json, arena, case[0], .{});
        const expected = try std.fmt.allocPrint(arena, "exception.type={s}\nexception.message={s}\nexception.stacktrace={s}: {s}\n", .{ case[1], case[2], case[1], case[2] });
        for ([_]record.CauseReason{ .{ .fail = detail }, .{ .die = detail } }) |reason| {
            try expectLogRecord(.{ .level = .err, .message = x, .cause = &.{reason} }, "{\"stringValue\":\"x\"}", expected);
        }
    }
    try expectLogRecord(.{ .level = .err, .message = x, .cause = &.{ .{ .interrupt = 4 }, .{ .fail = text("first") }, .{ .die = text("second") } } }, "{\"stringValue\":\"x\"}",
        \\exception.type=Error
        \\exception.message=first
        \\exception.stacktrace=Error: first
        \\Error: second
        \\
    );
    try expectLogRecord(.{ .level = .err, .message = x, .cause = &.{.{ .interrupt = 4 }} }, "{\"stringValue\":\"x\"}",
        \\exception.type=InterruptError
        \\exception.message=All fibers interrupted without error
        \\exception.stacktrace=InterruptError: All fibers interrupted without error {
        \\  [cause]: InterruptCause: The fiber was interrupted by:
        \\      at fiber (#4)
        \\}
        \\
    );
}

test "OTLP log record survives a cause that cannot be rendered" {
    const unreadable = [_]record.CauseReason{.{ .fail = .{ .float = std.math.nan(f64) } }};
    try expectLogRecord(.{ .level = .err, .message = text("x"), .cause = &unreadable }, "{\"stringValue\":\"x\"}",
        \\exception.type=Error
        \\exception.message=[Unrenderable]
        \\exception.stacktrace=[Unrenderable]
        \\
    );
    const oversized = try std.testing.allocator.alloc(u8, record.maximum_snapshot_bytes);
    defer std.testing.allocator.free(oversized);
    @memset(oversized, 'x');
    var scratch = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer scratch.deinit();
    const projected = try logRecord(scratch.allocator(), .{ .level = .err, .message = .null, .cause = &.{.{ .fail = text(oversized) }} }, 5);
    const attributes = projected.object.get("attributes").?.array.items;
    try std.testing.expectEqualStrings("[Truncated]", attributes[2].object.get("value").?.object.get("stringValue").?.string);
}

test "typed metric series and log records project to OTLP field names" {
    var scratch = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var registry: metric.Registry = .{};
    registry.addRelayLoss(.logs, .over_limit, 2);
    const snapshot = registry.snapshot();
    const series = try metrics(arena, &snapshot, .{ .start_ms = 1, .now_ms = 2 });
    try std.testing.expectEqual(@as(usize, 9), series.len);
    const dropped = series[series.len - 1].object.get("sum").?.object.get("dataPoints").?.array.items;
    try std.testing.expectEqual(@as(usize, 6), dropped.len);
    try std.testing.expectEqualStrings("2", dropped[dropped.len - 1].object.get("asInt").?.string);
    const projected = try logRecord(arena, .{ .level = .warn, .message = .{ .string = "test" } }, 3);
    try std.testing.expectEqual(@as(i64, 13), projected.object.get("severityNumber").?.integer);
    try std.testing.expectEqualStrings("3000000", projected.object.get("timeUnixNano").?.string);
}
