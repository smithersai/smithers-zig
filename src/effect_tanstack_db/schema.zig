//! Typed admission and scalar collection keys.
const std = @import("std");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
pub const CodecError = Allocator.Error || error{InvalidRow};
pub const Key = union(enum) {
    string: []const u8,
    number: f64,

    pub fn valid(key: Key) bool {
        return switch (key) {
            .string => |value| std.unicode.utf8ValidateSlice(value),
            .number => |value| std.math.isFinite(value),
        };
    }

    pub fn equal(key: Key, other: Key) bool {
        return switch (key) {
            .string => |value| other == .string and std.mem.eql(u8, value, other.string),
            .number => |value| other == .number and value == other.number,
        };
    }

    pub const Context = struct {
        pub fn hash(_: Context, key: Key) u32 {
            return switch (key) {
                .string => |value| @truncate(std.hash.Wyhash.hash(0, value)),
                .number => |value| {
                    const normalized: f64 = if (value == 0) 0 else value;
                    return @truncate(std.hash.Wyhash.hash(1, std.mem.asBytes(&normalized)));
                },
            };
        }
        pub fn eql(_: Context, left: Key, right: Key, _: usize) bool {
            return left.equal(right);
        }
    };
};

/// Callbacks allocate all row storage in the supplied allocator. A key may
/// borrow from its decoded row. Encoder output must also use its allocator.
pub fn Codec(comptime Row: type) type {
    return struct {
        context: ?*const anyopaque = null,
        decode: *const fn (?*const anyopaque, Allocator, []const u8) CodecError!Row,
        encode: *const fn (?*const anyopaque, Allocator, Row) CodecError![]const u8,
        get_key: *const fn (?*const anyopaque, Row) Key,
    };
}

/// Wire JSON with Effect's default struct behavior of stripping extra fields.
/// Refine supplies the schema checks in addition to structural decoding.
pub fn JsonCodec(comptime Row: type, comptime keyOf: fn (Row) Key, comptime refine: fn (Row) bool) Codec(Row) {
    return .{
        .decode = struct {
            fn run(_: ?*const anyopaque, allocator: Allocator, raw: []const u8) CodecError!Row {
                const doc = json.parse(allocator, raw, .{}) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidRow,
                };
                errdefer doc.deinit();
                if (!shape(Row, doc.value)) return error.InvalidRow;
                const row = std.json.parseFromValueLeaky(Row, doc.arena.allocator(), doc.value, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidRow,
                };
                if (!refine(row)) return error.InvalidRow;
                return row;
            }
        }.run,
        .encode = struct {
            fn run(_: ?*const anyopaque, allocator: Allocator, row: Row) CodecError![]const u8 {
                if (!refine(row)) return error.InvalidRow;
                return std.json.Stringify.valueAlloc(allocator, row, .{});
            }
        }.run,
        .get_key = struct {
            fn run(_: ?*const anyopaque, row: Row) Key {
                return keyOf(row);
            }
        }.run,
    };
}

fn shape(comptime T: type, value: std.json.Value) bool {
    return switch (@typeInfo(T)) {
        .bool => value == .bool,
        .int => if (json.integer(value)) |_| true else |_| false,
        .float => value == .integer or value == .float or value == .number_string,
        .@"enum" => value == .string,
        .optional => |optional| value == .null or shape(optional.child, value),
        .pointer => |pointer| if (pointer.size == .slice) children(pointer.child, value) else shape(pointer.child, value),
        .array => |array| children(array.child, value),
        .@"struct" => |fields| struct_shape: {
            if (value != .object or fields.is_tuple) break :struct_shape false;
            inline for (fields.field_names, fields.field_types) |name, Field| {
                if (value.object.get(name)) |field| {
                    if (!shape(Field, field)) break :struct_shape false;
                }
            }
            break :struct_shape true;
        },
        else => @compileError("use an injected codec for " ++ @typeName(T)),
    };
}

fn children(comptime Child: type, value: std.json.Value) bool {
    if (Child == u8) return value == .string;
    if (value != .array) return false;
    for (value.array.items) |item| if (!shape(Child, item)) return false;
    return true;
}
