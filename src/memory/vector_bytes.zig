//! Little-endian Float32 storage and scoring for semantic memory vectors.
const std = @import("std");
const model = @import("model.zig");
const Allocator = std.mem.Allocator;

pub const maximum_dimensions = 65_536;

pub fn encode(allocator: Allocator, vector: []const f64) model.Error![]u8 {
    if (vector.len == 0 or vector.len > maximum_dimensions) return error.InvalidArgument;
    const data = try allocator.alloc(u8, vector.len * 4);
    errdefer allocator.free(data);
    for (vector, 0..) |value, index| {
        if (!std.math.isFinite(value)) return error.InvalidArgument;
        const component: f32 = @floatCast(value);
        if (!std.math.isFinite(component) or (value != 0 and component == 0)) return error.InvalidArgument;
        std.mem.writeInt(u32, data[index * 4 ..][0..4], @bitCast(component), .little);
    }
    return data;
}

pub fn decode(allocator: Allocator, dimensions: usize, bytes: []const u8) model.Error![]f32 {
    if (dimensions == 0 or dimensions > maximum_dimensions or bytes.len != dimensions * 4) return error.Store;
    const vector = try allocator.alloc(f32, dimensions);
    errdefer allocator.free(vector);
    for (vector, 0..) |*component, index| {
        component.* = @bitCast(std.mem.readInt(u32, bytes[index * 4 ..][0..4], .little));
        if (!std.math.isFinite(component.*)) return error.Store;
    }
    return vector;
}

pub fn cosine(left: []const f64, right: []const f32) f64 {
    if (left.len != right.len or left.len == 0) return 0;
    var product: f64 = 0;
    var left_magnitude: f64 = 0;
    var right_magnitude: f64 = 0;
    for (left, right) |a, component| {
        const b: f64 = component;
        product += a * b;
        left_magnitude += a * a;
        right_magnitude += b * b;
    }
    if (left_magnitude == 0 or right_magnitude == 0) return 0;
    return product / @sqrt(left_magnitude * right_magnitude);
}

pub fn recency(updated_at_ms: i64, now_ms: i64, half_life_ms: f64) f64 {
    const age = @max(0, @as(i128, now_ms) - updated_at_ms);
    return @exp2(-@as(f64, @floatFromInt(age)) / half_life_ms);
}

test "vectors enforce finite Float32 with exact little-endian storage" {
    const allocator = std.testing.allocator;
    const bytes = try encode(allocator, &.{ 1, -2.5, -0.0 });
    defer allocator.free(bytes);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0x80, 0x3f, 0, 0, 0x20, 0xc0, 0, 0, 0, 0x80 }, bytes);
    const decoded = try decode(allocator, 3, bytes);
    defer allocator.free(decoded);
    try std.testing.expectEqualSlices(f32, &.{ 1, -2.5, -0.0 }, decoded);
    try std.testing.expectError(error.InvalidArgument, encode(allocator, &.{1.0e-100}));
    try std.testing.expectError(error.Store, decode(allocator, 1, &.{ 0, 0, 0x80, 0x7f }));
    try std.testing.expectEqual(@as(f64, 0.5), recency(5000, 5100, 100));
    try std.testing.expectEqual(@as(f64, 1), cosine(&.{ 1, 0 }, &.{ 2, 0 }));
}
