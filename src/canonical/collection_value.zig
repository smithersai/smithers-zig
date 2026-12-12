//! Native values for durable collection ordering. Containers use explicit
//! references so aliases and cycles can survive normalization.
const std = @import("std");

pub const Scalar = union(enum) {
    undefined_value,
    null,
    boolean: bool,
    number: f64,
    string: []const u8,
    bigint: []const u8,
    symbol: Symbol,
    function: NamedIdentity,
};

pub const NamedIdentity = struct {
    name: []const u8,
    identity: ?*const anyopaque = null,
};

pub const Symbol = struct {
    description: []const u8,
    identity: ?*const anyopaque = null,
};

pub const Value = union(enum) {
    scalar: Scalar,
    node: *const Node,
};

pub const Entry = struct { key: Value, value: Value };
pub const Property = struct {
    key: union(enum) { text: []const u8, symbol: Symbol },
    slot: union(enum) { data: Value, accessor: ?*const anyopaque },
    enumerable: bool = true,
    configurable: bool = true,
    writable: bool = true,
};

pub const Node = struct {
    kind: Kind,
    properties: []const Property = &.{},
    /// Optional stable name supplied by a native codec for the source type.
    constructor: ?[]const u8 = null,
    integrity: enum { extensible, non_extensible, sealed, frozen } = .extensible,

    pub const Box = union(enum) { number: f64, string: []const u8, boolean: bool, bigint: []const u8 };
    pub const Slots = union(enum) {
        date: f64,
        regexp: struct { pattern: []const u8, flags: []const u8 },
        url: []const u8,
        array_buffer: []const u8,
        view: struct { name: []const u8, bytes: []const u8 },
        weak_map,
        weak_set,
        promise,
        uninspectable,
    };
    pub const Kind = union(enum) {
        record,
        array: []const ?Value,
        set: []const Value,
        map: []const Entry,
        boxed: Box,
        slotted: Slots,
    };

    pub fn typeName(node: *const Node) []const u8 {
        return node.constructor orelse switch (node.kind) {
            .record => "Object",
            .array => "Array",
            .set => "Set",
            .map => "Map",
            .boxed => |box| switch (box) {
                .number => "Number",
                .string => "String",
                .boolean => "Boolean",
                .bigint => "BigInt",
            },
            .slotted => |slots| switch (slots) {
                .date => "Date",
                .regexp => "RegExp",
                .url => "URL",
                .array_buffer => "ArrayBuffer",
                .view => |view| view.name,
                .promise => "Promise",
                .weak_map => "WeakMap",
                .weak_set => "WeakSet",
                .uninspectable => "",
            },
        };
    }

    pub const Children = struct {
        node: *const Node,
        at: usize = 0,
        property: usize = 0,

        pub fn next(cursor: *Children) ?Value {
            switch (cursor.node.kind) {
                .slotted => return null,
                .record, .boxed => {},
                .array => |items| while (cursor.at < items.len) {
                    const item = items[cursor.at];
                    cursor.at += 1;
                    if (item) |child| return child;
                },
                .set => |items| if (cursor.at < items.len) {
                    defer cursor.at += 1;
                    return items[cursor.at];
                },
                .map => |items| if (cursor.at / 2 < items.len) {
                    const entry = items[cursor.at / 2];
                    defer cursor.at += 1;
                    return if (cursor.at % 2 == 0) entry.key else entry.value;
                },
            }
            while (cursor.property < cursor.node.properties.len) {
                const property = cursor.node.properties[cursor.property];
                cursor.property += 1;
                if (property.slot == .data) return property.slot.data;
            }
            return null;
        }
    };

    pub fn children(node: *const Node) Children {
        return .{ .node = node };
    }
};

test "collection graph edges preserve map pair order, own data, and slotted leaves" {
    const key: Value = .{ .scalar = .{ .string = "key" } };
    const value: Value = .{ .scalar = .{ .string = "value" } };
    const property: Value = .{ .scalar = .{ .string = "own" } };
    const fields: []const Property = &.{
        .{ .key = .{ .text = "getter" }, .slot = .{ .accessor = null } },
        .{ .key = .{ .symbol = .{ .description = "own symbol" } }, .slot = .{ .data = property }, .enumerable = false },
    };
    const node: Node = .{ .kind = .{ .map = &.{.{ .key = key, .value = value }} }, .properties = fields };
    var cursor = node.children();
    try std.testing.expectEqualStrings("Map", node.typeName());
    try std.testing.expectEqualStrings("key", cursor.next().?.scalar.string);
    try std.testing.expectEqualStrings("value", cursor.next().?.scalar.string);
    try std.testing.expectEqualStrings("own", cursor.next().?.scalar.string);
    try std.testing.expectEqual(null, cursor.next());
    const date: Node = .{ .kind = .{ .slotted = .{ .date = 1 } }, .properties = fields };
    var leaf = date.children();
    try std.testing.expectEqual(null, leaf.next());
}
