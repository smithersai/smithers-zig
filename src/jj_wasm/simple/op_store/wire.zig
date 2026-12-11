// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const model = @import("model.zig");
const proto = @import("../proto.zig");

pub const Decoder = proto.Decoder;
pub const Field = proto.Field;
pub const max_object_bytes = proto.max_message_bytes;
pub const max_entries = 65_536;
pub const Error = proto.Error || error{
    EvenNumberOfRefTargetTerms,
    InvalidHashLength,
    InvalidOpStoreOperation,
    InvalidOpStoreOrder,
    InvalidOpStoreWire,
    InvalidRefTarget,
    InvalidRemoteRefStateValue,
    InvalidUtf8,
    OpStoreObjectTooLarge,
    OpStoreTooManyEntries,
};

pub fn bytes(field: Field) Error![]const u8 {
    return switch (field.value) {
        .bytes => |value| value,
        else => error.InvalidOpStoreWire,
    };
}

pub fn text(field: Field) Error![]const u8 {
    const value = try bytes(field);
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidUtf8;
    return value;
}

pub fn number(field: Field) Error!u64 {
    return switch (field.value) {
        .varint => |value| value,
        else => error.InvalidOpStoreWire,
    };
}

pub fn signed32(field: Field) Error!i32 {
    return @bitCast(@as(u32, @truncate(try number(field))));
}

pub fn id(value: []const u8) error{InvalidHashLength}![model.ObjectIdLength]u8 {
    if (value.len != model.ObjectIdLength) return error.InvalidHashLength;
    return value[0..model.ObjectIdLength].*;
}

pub fn append(comptime T: type, allocator: std.mem.Allocator, list: *std.ArrayList(T), value: T) Error!void {
    if (list.items.len == max_entries) return error.OpStoreTooManyEntries;
    try list.append(allocator, value);
}

pub fn Map(comptime T: type) type {
    return struct {
        values: std.StringHashMapUnmanaged(T) = .empty,

        const Self = @This();

        pub fn put(map: *Self, allocator: std.mem.Allocator, key: []const u8, value: T) Error!void {
            const slot = try map.entry(allocator, key);
            slot.* = value;
        }

        fn entry(map: *Self, allocator: std.mem.Allocator, key: []const u8) Error!*T {
            if (map.values.count() == max_entries) return map.values.getPtr(key) orelse error.OpStoreTooManyEntries;
            const result = try map.values.getOrPut(allocator, key);
            return result.value_ptr;
        }

        pub fn getOrPut(map: *Self, allocator: std.mem.Allocator, key: []const u8, initial: T) Error!*T {
            if (map.values.getPtr(key)) |value| return value;
            const slot = try map.entry(allocator, key);
            slot.* = initial;
            return slot;
        }

        pub fn sorted(map: Self, allocator: std.mem.Allocator) std.mem.Allocator.Error![]const model.Entry(T) {
            const entries = try allocator.alloc(model.Entry(T), map.values.count());
            var iterator = map.values.iterator();
            var index: usize = 0;
            while (iterator.next()) |item| : (index += 1) {
                entries[index] = .{ .name = item.key_ptr.*, .value = item.value_ptr.* };
            }
            std.mem.sortUnstable(model.Entry(T), entries, {}, lessThan);
            return entries;
        }

        fn lessThan(_: void, a: model.Entry(T), b: model.Entry(T)) bool {
            return std.mem.lessThan(u8, a.name, b.name);
        }
    };
}
