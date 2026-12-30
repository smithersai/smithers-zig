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
        if (!slot.found_existing) slot.value_ptr.* = .{ .kind = point.kind };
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
        try instrument_value.put(arena, if (instrument.kind == .counter) "sum" else "gauge", .{ .object = data });
        value.* = .{ .object = instrument_value };
    }
    return output;
}

const Instrument = struct {
    kind: @FieldType(metric.Point, "kind"),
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
    try data.put(arena, "attributes", .{ .array = labels });
    return .{ .object = data };
}

/// Project a detached record. Omit invalid span context without losing the log.
/// The result borrows strings from the input and uses the caller's arena.
pub fn logRecord(arena: Allocator, log: record.Log, now_ms: i64) Error!Json {
    var out: std.json.ObjectMap = .empty;
    const stamp = try nanos(arena, now_ms);
    try out.put(arena, "timeUnixNano", stamp);
    try out.put(arena, "observedTimeUnixNano", stamp);
    try out.put(arena, "severityNumber", .{ .integer = 1 + @as(i64, @backingInt(log.level)) * 4 });
    try out.put(arena, "severityText", text(log.level.structured()));
    var encoder: AnyValue = .{ .arena = arena };
    try out.put(arena, "body", try encoder.value(log.message, 0));
    try out.put(arena, "attributes", .{ .array = try encoder.attributes(log.annotations, 0) });
    if (log.span) |ids| {
        if (!ids.isValid()) return .{ .object = out };
        try out.put(arena, "traceId", text(try arena.dupe(u8, &std.fmt.bytesToHex(ids.trace_id, .lower))));
        try out.put(arena, "spanId", text(try arena.dupe(u8, &std.fmt.bytesToHex(ids.span_id, .lower))));
    }
    return .{ .object = out };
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

test "typed metric series and log records project to OTLP field names" {
    var scratch = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var registry: metric.Registry = .{};
    const cases = .{
        .{ metric.Counter.observability_otlp_records_dropped, "flows_observability_otlp_records_dropped", 7 },
        .{ metric.Counter.observability_otlp_rejected_spans, "flows_observability_otlp_rejected_spans", 8 },
        .{ metric.Counter.observability_otlp_rejected_log_records, "flows_observability_otlp_rejected_log_records", 9 },
        .{ metric.Counter.observability_otlp_rejected_data_points, "flows_observability_otlp_rejected_data_points", 10 },
        .{ metric.Counter.observability_otlp_unreadable_responses, "flows_observability_otlp_unreadable_responses", 11 },
    };
    inline for (cases) |case| _ = registry.add(case[0], case[2]);
    registry.addRelayLoss(.logs, .over_limit, 2);
    const snapshot = registry.snapshot();
    const series = try metrics(arena, &snapshot, .{ .start_ms = 1, .now_ms = 2 });
    // Each counter plus the seat gauge and the two grouped relay metrics.
    try std.testing.expectEqual(std.enums.values(metric.Counter).len + 3, series.len);
    inline for (cases) |case| {
        const records = series[@backingInt(case[0])];
        try std.testing.expectEqualStrings(case[1], records.object.get("name").?.string);
        const points = records.object.get("sum").?.object.get("dataPoints").?.array.items;
        try std.testing.expectEqual(@as(usize, 1), points.len);
        try std.testing.expectEqualStrings(std.fmt.comptimePrint("{d}", .{case[2]}), points[0].object.get("asInt").?.string);
    }
    const dropped = series[series.len - 1].object.get("sum").?.object.get("dataPoints").?.array.items;
    try std.testing.expectEqual(@as(usize, 6), dropped.len);
    try std.testing.expectEqualStrings("2", dropped[dropped.len - 1].object.get("asInt").?.string);
    const projected = try logRecord(arena, .{ .level = .warn, .message = .{ .string = "test" } }, 3);
    try std.testing.expectEqual(@as(i64, 13), projected.object.get("severityNumber").?.integer);
    try std.testing.expectEqualStrings("3000000", projected.object.get("timeUnixNano").?.string);
}

test "metric projection keeps counters cumulative and gauges instantaneous" {
    var scratch = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer scratch.deinit();
    const snapshot = [_]metric.Point{
        .{ .name = "loss", .kind = .counter, .value = std.math.maxInt(i64), .signal = .logs, .reason = .over_limit },
        .{ .name = "seats", .kind = .gauge, .value = 0 },
        .{ .name = "loss", .kind = .counter, .value = 1 << 63, .signal = .traces, .reason = .not_allowed },
    };
    const series = try metrics(scratch.allocator(), &snapshot, .{ .start_ms = 5, .now_ms = 8 });
    try std.testing.expectEqual(2, series.len);
    const sum = series[0].object.get("sum").?.object;
    try std.testing.expect(sum.get("isMonotonic").?.bool);
    try std.testing.expectEqual(2, sum.get("aggregationTemporality").?.integer);
    const losses = sum.get("dataPoints").?.array.items;
    try std.testing.expectEqual(2, losses.len);
    const first = losses[0].object;
    try std.testing.expectEqualStrings("5000000", first.get("startTimeUnixNano").?.string);
    try std.testing.expectEqualStrings("8000000", first.get("timeUnixNano").?.string);
    try std.testing.expectEqualStrings("9223372036854775807", first.get("asInt").?.string);
    try std.testing.expect(!first.contains("asDouble"));
    try std.testing.expectEqual(0x1p63, losses[1].object.get("asDouble").?.float);
    try std.testing.expect(!losses[1].object.contains("asInt"));
    const labels = losses[1].object.get("attributes").?.array.items;
    try std.testing.expectEqual(2, labels.len);
    try std.testing.expectEqualStrings("signal", labels[0].object.get("key").?.string);
    try std.testing.expectEqualStrings("traces", labels[0].object.get("value").?.object.get("stringValue").?.string);
    try std.testing.expectEqualStrings("reason", labels[1].object.get("key").?.string);
    try std.testing.expectEqualStrings("not_allowed", labels[1].object.get("value").?.object.get("stringValue").?.string);

    const gauge = series[1].object.get("gauge").?.object;
    try std.testing.expect(!gauge.contains("isMonotonic"));
    try std.testing.expect(!gauge.contains("aggregationTemporality"));
    const seats = gauge.get("dataPoints").?.array.items;
    try std.testing.expectEqual(1, seats.len);
    try std.testing.expect(!seats[0].object.contains("startTimeUnixNano"));
    try std.testing.expectEqualStrings("8000000", seats[0].object.get("timeUnixNano").?.string);
    try std.testing.expectEqualStrings("0", seats[0].object.get("asInt").?.string);
}

test "metric projection rejects ambiguous instruments and unrepresentable time ranges" {
    var scratch = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const snapshot = [_]metric.Point{
        .{ .name = "requests", .kind = .counter, .value = 1 },
        .{ .name = "requests", .kind = .gauge, .value = 2 },
    };
    try std.testing.expectError(error.InvalidTelemetry, metrics(arena, &snapshot, .{ .start_ms = 0, .now_ms = 1 }));
    const last_ms = std.math.maxInt(u64) / std.time.ns_per_ms;
    const one = snapshot[0..1];
    _ = try metrics(arena, one, .{ .start_ms = last_ms, .now_ms = last_ms });
    try std.testing.expectError(error.InvalidTimestamp, metrics(arena, one, .{ .start_ms = 0, .now_ms = last_ms + 1 }));
    try std.testing.expectError(error.InvalidTimestamp, metrics(arena, one, .{ .start_ms = -1, .now_ms = 0 }));
    try std.testing.expectError(error.InvalidTimestamp, metrics(arena, one, .{ .start_ms = 2, .now_ms = 1 }));
}

test "log projection keeps the message and omits both identifiers when either is zero" {
    var region = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer region.deinit();
    const arena = region.allocator();
    var ids: record.SpanIdentity = .{ .trace_id = @splat(0), .span_id = @splat(0) };
    // A valid ID can have leading zero bytes, including a padded 64-bit trace.
    ids.trace_id[15] = 0xab;
    ids.span_id[7] = 0xcd;
    const base: record.Log = .{ .level = .info, .message = text("ready") };
    var log = base;
    log.span = ids;
    const correlated = (try logRecord(arena, log, 42)).object;
    try std.testing.expectEqualStrings("000000000000000000000000000000ab", correlated.get("traceId").?.string);
    try std.testing.expectEqualStrings("00000000000000cd", correlated.get("spanId").?.string);

    const plain = (try logRecord(arena, base, 42)).object;
    try std.testing.expect(!plain.contains("traceId"));
    try std.testing.expect(!plain.contains("spanId"));
    for ([_]record.SpanIdentity{
        .{ .trace_id = @splat(0), .span_id = ids.span_id },
        .{ .trace_id = ids.trace_id, .span_id = @splat(0) },
        .{ .trace_id = @splat(0), .span_id = @splat(0) },
    }) |invalid| {
        log.span = invalid;
        const fields = (try logRecord(arena, log, 42)).object;
        try std.testing.expect(!fields.contains("traceId"));
        try std.testing.expect(!fields.contains("spanId"));
        try std.testing.expectEqualStrings("ready", fields.get("body").?.object.get("stringValue").?.string);
        try std.testing.expectEqualStrings("42000000", fields.get("observedTimeUnixNano").?.string);
        try std.testing.expectEqualStrings("INFO", fields.get("severityText").?.string);
        try std.testing.expectEqual(9, fields.get("severityNumber").?.integer);
    }
}
