//! Portable JSON projection from the pinned testing Fixture schema.
const std = @import("std");
const route = @import("../model/route.zig");
const model_failure = @import("../model/failure.zig");
const recorded = @import("recorded_model.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Error = Allocator.Error || error{ InvalidFixture, UnsupportedFixtureEvent, UnsupportedFixtureNumber };

/// Build a temporary call. Strings borrow the decoded input. Event storage
/// belongs to the loader's scratch arena until Fixture.init snapshots it.
pub fn call(allocator: Allocator, input: Json, max_events: usize) Error!recorded.RecordedCall {
    if (input != .object) return error.InvalidFixture;
    const record = input.object;
    const request = record.get("request") orelse return error.InvalidFixture;
    const model = try decode([]const u8, allocator, record.get("model") orelse return error.InvalidFixture);
    if (request != .object) return error.InvalidFixture;
    const model_id = try decode([]const u8, allocator, request.object.get("modelId") orelse return error.InvalidFixture);
    if (!std.mem.eql(u8, model, model_id)) return error.InvalidFixture;
    const entries = record.get("events") orelse return error.InvalidFixture;
    if (entries != .array or entries.array.items.len > max_events) return error.InvalidFixture;
    const events = try allocator.alloc(route.ModelEvent, entries.array.items.len);
    for (entries.array.items, events) |entry, *event| event.* = try eventValue(allocator, entry);
    return .{
        .request = request,
        .model = model,
        .events = events,
        .failure = if (record.get("failure")) |value| try decode(model_failure.ModelError, allocator, value) else null,
    };
}

fn eventValue(allocator: Allocator, input: Json) Error!route.ModelEvent {
    if (input != .object) return error.InvalidFixture;
    const tag = try decode([]const u8, allocator, input.object.get("type") orelse return error.InvalidFixture);
    const shape = @typeInfo(route.ModelEvent).@"union";
    inline for (shape.field_names, shape.field_types) |name, Type| {
        if (std.mem.eql(u8, tag, name)) return @unionInit(route.ModelEvent, name, try decode(Type, allocator, input));
    }
    return error.InvalidFixture;
}

// Optional wire members may be absent. Explicit JSON null is not undefined.
// Unknown fields are projected out by the upstream Effect Struct schemas.
fn decode(comptime T: type, allocator: Allocator, value: Json) Error!T {
    switch (@typeInfo(T)) {
        .@"struct" => |shape| {
            if (value != .object) return error.InvalidFixture;
            var result: T = undefined;
            inline for (shape.field_names, shape.field_types, shape.field_attrs) |name, Field, attributes| {
                const input = value.object.get(name);
                if (@typeInfo(Field) == .optional) {
                    @field(result, name) = if (input) |member|
                        try decode(@typeInfo(Field).optional.child, allocator, member)
                    else
                        null;
                } else {
                    @field(result, name) = if (input) |member|
                        try decode(Field, allocator, member)
                    else
                        attributes.defaultValue(Field) orelse return error.InvalidFixture;
                }
            }
            return result;
        },
        .pointer => |shape| {
            if (shape.size == .one) {
                const result = try allocator.create(shape.child);
                errdefer allocator.destroy(result);
                result.* = try decode(shape.child, allocator, value);
                return result;
            }
            if (shape.child == u8) return if (value == .string) value.string else error.InvalidFixture;
            if (value != .array) return error.InvalidFixture;
            const list = try allocator.alloc(shape.child, value.array.items.len);
            for (list, value.array.items) |*output, entry| output.* = try decode(shape.child, allocator, entry);
            return list;
        },
        .@"enum" => return if (value == .string) std.meta.stringToEnum(T, value.string) orelse error.InvalidFixture else error.InvalidFixture,
        .bool => return if (value == .bool) value.bool else error.InvalidFixture,
        .float => return number(value),
        .int => {
            const numeral = try number(value);
            const lower = comptime @as(f64, @floatFromInt(std.math.minInt(T)));
            const upper = comptime @as(f64, @floatFromInt(@as(u128, std.math.maxInt(T)) + 1));
            if (numeral < lower or numeral >= upper or @trunc(numeral) != numeral) return error.UnsupportedFixtureNumber;
            if (T == i64 and @abs(numeral) > 9_007_199_254_740_991) return error.UnsupportedFixtureNumber;
            return @intFromFloat(numeral);
        },
        else => @compileError("unsupported fixture field type " ++ @typeName(T)),
    }
}

pub fn number(value: Json) Error!f64 {
    const actual = switch (value) {
        .integer => |integer| @as(f64, @floatFromInt(integer)),
        .float => |numeral| numeral,
        .number_string => |text| std.fmt.parseFloat(f64, text) catch return error.InvalidFixture,
        else => return error.InvalidFixture,
    };
    if (!std.math.isFinite(actual)) return error.UnsupportedFixtureNumber;
    return actual;
}
