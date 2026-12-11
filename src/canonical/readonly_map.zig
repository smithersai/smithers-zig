//! A copied, insertion-ordered read-only view of key and value handles.
const std = @import("std");

pub fn ReadonlyMap(comptime Map: type) type {
    return opaque {
        const Self = @This();
        const Key = std.meta.Child(@TypeOf(@as(Map, .empty).keys()));
        const Value = std.meta.Child(@TypeOf(@as(Map, .empty).values()));
        pub const Entry = struct { key: Key, value: Value };
        pub const Iterator = struct {
            keys: []const Key,
            values: []const Value,
            index: usize = 0,

            pub fn next(cursor: *Iterator) ?Entry {
                const index = cursor.index;
                if (index == cursor.keys.len) return null;
                cursor.index += 1;
                return .{ .key = cursor.keys[index], .value = cursor.values[index] };
            }
        };

        /// Copies entries. Duplicate keys keep their first position and last value.
        pub fn init(allocator: std.mem.Allocator, input: []const Entry) std.mem.Allocator.Error!*const Self {
            const entries = try allocator.create(Map);
            errdefer allocator.destroy(entries);
            entries.* = .empty;
            errdefer entries.deinit(allocator);
            for (input) |entry| try entries.put(allocator, entry.key, entry.value);
            return @ptrCast(entries);
        }

        pub fn deinit(map: *const Self, allocator: std.mem.Allocator) void {
            const entries: *Map = @ptrCast(@alignCast(@constCast(map)));
            entries.deinit(allocator);
            allocator.destroy(entries);
        }

        pub fn count(map: *const Self) usize {
            return map.backing().count();
        }

        pub fn get(map: *const Self, key: Key) ?Value {
            return map.backing().get(key);
        }

        pub fn has(map: *const Self, key: Key) bool {
            return map.backing().contains(key);
        }

        pub fn keys(map: *const Self) []const Key {
            return map.backing().keys();
        }

        pub fn values(map: *const Self) []const Value {
            return map.backing().values();
        }

        pub fn iterator(map: *const Self) Iterator {
            return .{ .keys = map.keys(), .values = map.values() };
        }

        fn backing(map: *const Self) *const Map {
            return @ptrCast(@alignCast(map));
        }
    };
}
