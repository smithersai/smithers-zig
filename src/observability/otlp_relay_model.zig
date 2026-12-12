//! The pinned OTLP/JSON relay's admitted records and field projection.
const std = @import("std");
const redaction = @import("../journal/redaction.zig");
const text = @import("../text_decode.zig");
const common = @import("common.zig");
const log = @import("record.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Field = struct { key: []const u8, value: ?Json };
pub const Error = Allocator.Error || Io.Cancelable || error{InvalidOtlpJson};

pub const Draft = struct {
    level: log.Level,
    name: ?Json,
    fields: std.json.ObjectMap,
};

const Layout = struct { resources: []const u8, scopes: []const u8, records: []const u8 };
fn layout(signal: common.Signal) Layout {
    return switch (signal) {
        .logs => .{ .resources = "resourceLogs", .scopes = "scopeLogs", .records = "logRecords" },
        .traces => .{ .resources = "resourceSpans", .scopes = "scopeSpans", .records = "spans" },
        .metrics => .{ .resources = "resourceMetrics", .scopes = "scopeMetrics", .records = "metrics" },
    };
}

pub fn drafts(arena: Allocator, io: Io, signal: common.Signal, document: Json) Error![]const Draft {
    var output: std.ArrayList(Draft) = .empty;
    errdefer output.deinit(arena);
    const names = layout(signal);
    for (try items(document, names.resources)) |batch| {
        try io.checkCancel();
        const resource = try objectDefault(batch, "resource");
        const attributes = try items(resource, "attributes");
        try validateAttributes(attributes);
        const service = for (attributes) |entry| {
            if (equal(entry.object.get("key").?.string, "service.name"))
                break try plain(arena, entry.object.get("value") orelse empty_object);
        } else null;
        for (try items(batch, names.scopes)) |scope| {
            for (try items(scope, names.records)) |record| {
                try io.checkCancel();
                switch (signal) {
                    .logs => try output.append(arena, try logDraft(arena, record, service)),
                    .traces => try output.append(arena, try traceDraft(arena, record, service)),
                    .metrics => try metricDrafts(arena, io, &output, record, service),
                }
            }
        }
    }
    return output.toOwnedSlice(arena);
}

fn logDraft(arena: Allocator, record: Json, service: ?Json) Error!Draft {
    const severity = try optionalInteger(record, "severityNumber");
    const caption = try optionalString(record, "severityText");
    const name = if (try member(record, "body")) |body| named: {
        try validateValue(body);
        break :named try plain(arena, body);
    } else str("");
    return draft(arena, severityLevel(severity, caption), name, record, &.{
        .{ .key = "otlp.signal", .value = str("logs") },
        .{ .key = "service.name", .value = service },
        .{ .key = "otlp.severity", .value = if (caption) |label| str(label) else if (severity) |number| .{ .integer = number } else null },
        .{ .key = "trace_id", .value = stringValue(try optionalString(record, "traceId")) },
        .{ .key = "span_id", .value = stringValue(try optionalString(record, "spanId")) },
    });
}

fn traceDraft(arena: Allocator, record: Json, service: ?Json) Error!Draft {
    const name = (try optionalString(record, "name")) orelse return error.InvalidOtlpJson;
    const status = try objectDefault(record, "status");
    const code = (try optionalInteger(status, "code")) orelse 0;
    const start = (try optionalNumber(record, "startTimeUnixNano", .integer_wire)) orelse 0;
    const end = (try optionalNumber(record, "endTimeUnixNano", .integer_wire)) orelse 0;
    return draft(arena, if (code == 2) .err else .info, str(name), record, &.{
        .{ .key = "otlp.signal", .value = str("traces") },
        .{ .key = "service.name", .value = service },
        .{ .key = "trace_id", .value = stringValue(try optionalString(record, "traceId")) },
        .{ .key = "span_id", .value = stringValue(try optionalString(record, "spanId")) },
        .{ .key = "otlp.parent_span_id", .value = stringValue(try optionalString(record, "parentSpanId")) },
        .{ .key = "otlp.duration_ms", .value = .{ .float = (end - start) / 1e6 } },
        .{ .key = "otlp.status_message", .value = stringValue(try optionalString(status, "message")) },
    });
}

fn metricDrafts(arena: Allocator, io: Io, output: *std.ArrayList(Draft), record: Json, service: ?Json) Error!void {
    const name = (try optionalString(record, "name")) orelse return error.InvalidOtlpJson;
    const unit = stringValue(try optionalString(record, "unit"));
    const kinds = [_][]const u8{ "sum", "gauge", "histogram", "exponentialHistogram", "summary" };
    for (kinds) |kind| {
        const container = try objectDefault(record, kind);
        for (try items(container, "dataPoints")) |point| {
            try io.checkCancel();
            const real = try optionalNumber(point, "asDouble", .double_point);
            const integer = try optionalNumber(point, "asInt", .nullable_integer);
            try output.append(arena, try draft(arena, .info, str(name), point, &.{
                .{ .key = "otlp.signal", .value = str("metrics") },
                .{ .key = "service.name", .value = service },
                .{ .key = "otlp.metric_type", .value = str(kind) },
                .{ .key = "otlp.unit", .value = unit },
                .{ .key = "otlp.value", .value = numberValue(real orelse integer) },
                .{ .key = "otlp.count", .value = numberValue(try optionalNumber(point, "count", .integer_wire)) },
                .{ .key = "otlp.sum", .value = numberValue(try optionalNumber(point, "sum", .double_point)) },
            }));
        }
    }
}

fn draft(arena: Allocator, level: log.Level, name: ?Json, record: Json, fields: []const Field) Error!Draft {
    const attributes = try items(record, "attributes");
    try validateAttributes(attributes);
    var result: Draft = .{ .level = level, .name = name, .fields = .empty };
    try flatten(arena, attributes, &result.fields, "");
    for (fields) |field| {
        const value = field.value orelse continue;
        if (value == .string and value.string.len == 0) continue;
        try result.fields.put(arena, field.key, value);
    }
    return result;
}

fn flatten(arena: Allocator, attributes: []const Json, output: *std.json.ObjectMap, prefix: []const u8) Error!void {
    for (attributes) |entry| {
        const key = entry.object.get("key").?.string;
        const name = if (prefix.len == 0) key else try std.mem.concat(arena, u8, &.{ prefix, key });
        if (redaction.isSensitiveKey(name)) continue;
        const value = entry.object.get("value") orelse empty_object;
        if (value.object.get("kvlistValue")) |nested| {
            const next = try std.mem.concat(arena, u8, &.{ name, "." });
            try flatten(arena, try items(nested, "values"), output, next);
        } else if (try plain(arena, value)) |decoded| {
            try output.put(arena, name, decoded);
        } else {
            _ = output.orderedRemove(name);
        }
    }
}

fn validateAttributes(attributes: []const Json) Error!void {
    for (attributes) |entry| {
        _ = (try optionalString(entry, "key")) orelse return error.InvalidOtlpJson;
        if (try member(entry, "value")) |value| try validateValue(value);
    }
}

fn validateValue(value: Json) Error!void {
    _ = try optionalString(value, "stringValue");
    if (try member(value, "boolValue")) |flag| if (flag != .bool) return error.InvalidOtlpJson;
    _ = try optionalNumber(value, "intValue", .integer_wire);
    _ = try optionalNumber(value, "doubleValue", .number);
    _ = try optionalString(value, "bytesValue");
    if (try member(value, "arrayValue")) |array|
        for (try items(array, "values")) |item| try validateValue(item);
    if (try member(value, "kvlistValue")) |object|
        try validateAttributes(try items(object, "values"));
}

fn plain(arena: Allocator, value: Json) Error!?Json {
    if (try member(value, "arrayValue")) |array| {
        const values = try items(array, "values");
        var output = try std.json.Array.initCapacity(arena, values.len);
        for (values) |item| output.appendAssumeCapacity((try plain(arena, item)) orelse .null);
        return .{ .array = output };
    }
    if (try member(value, "kvlistValue")) |object| {
        var output: std.json.ObjectMap = .empty;
        for (try items(object, "values")) |entry| {
            const name = entry.object.get("key").?.string;
            if (try plain(arena, entry.object.get("value") orelse empty_object)) |decoded| {
                try output.put(arena, name, decoded);
            } else {
                _ = output.orderedRemove(name);
            }
        }
        return .{ .object = output };
    }
    if (try member(value, "stringValue")) |member_value| return member_value;
    if (try member(value, "boolValue")) |member_value| return member_value;
    if (try optionalNumber(value, "intValue", .integer_wire)) |number| return .{ .float = number };
    if (try optionalNumber(value, "doubleValue", .number)) |number| return .{ .float = number };
    return member(value, "bytesValue");
}

const empty_object: Json = .{ .object = .empty };

fn member(source: Json, key: []const u8) Error!?Json {
    if (source != .object) return error.InvalidOtlpJson;
    return source.object.get(key);
}

fn objectDefault(source: Json, key: []const u8) Error!Json {
    const value = (try member(source, key)) orelse return empty_object;
    if (value != .object) return error.InvalidOtlpJson;
    return value;
}

fn items(source: Json, key: []const u8) Error![]const Json {
    const value = (try member(source, key)) orelse return &.{};
    if (value != .array) return error.InvalidOtlpJson;
    return value.array.items;
}

fn optionalString(source: Json, key: []const u8) Error!?[]const u8 {
    const value = (try member(source, key)) orelse return null;
    if (value != .string) return error.InvalidOtlpJson;
    return value.string;
}

fn optionalInteger(source: Json, key: []const u8) Error!?i64 {
    const number = (try optionalNumber(source, key, .number)) orelse return null;
    if (!std.math.isFinite(number) or @abs(number) > (1 << 53) - 1 or @trunc(number) != number) return error.InvalidOtlpJson;
    return @intFromFloat(number);
}

const Number = enum { number, integer_wire, nullable_integer, double_point };

fn optionalNumber(source: Json, key: []const u8, profile: Number) Error!?f64 {
    const value = (try member(source, key)) orelse return null;
    return switch (value) {
        .integer => |number| @floatFromInt(number),
        .float => |number| number,
        .number_string => |lexeme| std.fmt.parseFloat(f64, lexeme) catch return error.InvalidOtlpJson,
        .string => |encoded| switch (profile) {
            .integer_wire, .nullable_integer => javascriptNumber(encoded),
            .double_point => if (equal(encoded, "NaN") or equal(encoded, "Infinity") or equal(encoded, "-Infinity")) null else error.InvalidOtlpJson,
            .number => error.InvalidOtlpJson,
        },
        .null => if (profile == .nullable_integer or profile == .double_point) null else error.InvalidOtlpJson,
        else => error.InvalidOtlpJson,
    };
}

fn javascriptNumber(encoded: []const u8) f64 {
    const input = text.trimWhitespace(encoded);
    if (equal(input, "Infinity") or equal(input, "+Infinity")) return std.math.inf(f64);
    if (equal(input, "-Infinity")) return -std.math.inf(f64);
    if (input.len == 0) return 0;
    if (input.len > 2 and input[0] == '0') {
        const width: u3 = switch (std.ascii.toLower(input[1])) {
            'b' => 1,
            'o' => 3,
            'x' => 4,
            else => 0,
        };
        if (width != 0) return radixNumber(input[2..], width);
    }
    for (input) |byte| {
        if (!std.ascii.isDigit(byte) and std.mem.findScalar(u8, "+-.eE", byte) == null)
            return std.math.nan(f64);
    }
    return std.fmt.parseFloat(f64, input) catch std.math.nan(f64);
}

fn radixNumber(digits: []const u8, width: u3) f64 {
    const base = @as(u8, 1) << width;
    var significant: u16 = 0;
    var mantissa: u64 = 0;
    var round = false;
    var sticky = false;
    for (digits) |byte| {
        const digit = std.fmt.charToDigit(byte, base) catch return std.math.nan(f64);
        var bit = width;
        while (bit != 0) {
            bit -= 1;
            const set = digit & (@as(u8, 1) << bit) != 0;
            if (!set and significant == 0) continue;
            significant +|= 1;
            if (significant <= 53) {
                mantissa = (mantissa << 1) | @intFromBool(set);
            } else if (significant == 54) {
                round = set;
            } else {
                sticky = sticky or set;
            }
        }
    }
    if (significant <= 53) return @floatFromInt(mantissa);
    if (significant > 1024) return std.math.inf(f64);
    if (round and (sticky or mantissa & 1 != 0)) mantissa += 1;
    return std.math.scalbn(@as(f64, @floatFromInt(mantissa)), @as(i32, significant) - 53);
}

pub fn severityLevel(number: ?i64, caption: ?[]const u8) log.Level {
    const levels: []const log.Level = &.{ .trace, .debug, .info, .warn, .err, .fatal };
    if (number) |value| {
        if (value > 0) return levels[@intCast(@min(@divTrunc(value - 1, 4), levels.len - 1))];
    }
    if (caption) |word| {
        for (levels) |level| {
            if (word.len >= level.durable().len and std.ascii.eqlIgnoreCase(word[0..level.durable().len], level.durable())) return level;
        }
    }
    return .info;
}

fn str(value: []const u8) Json {
    return .{ .string = value };
}

fn stringValue(value: ?[]const u8) ?Json {
    return if (value) |present| str(present) else null;
}

fn numberValue(value: ?f64) ?Json {
    const present = value orelse return null;
    return .{ .float = present };
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
