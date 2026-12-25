//! Immutable annotations under caller-defined typed keys.
//! `markdown.Annotations` holds the four keys the planner reads. Everything
//! here is advisory metadata and never enters a plan or its key material.
const std = @import("std");

const Allocator = std.mem.Allocator;

/// An annotation identified by `key_name`. Two keys with one name address the
/// same annotation, and the latest value replaces the earlier one.
pub fn Key(comptime key_name: []const u8, comptime T: type) type {
    return Declared(key_name, T, null);
}

/// A key that supplies `fallback` while a bag holds no value for it.
pub fn Reference(comptime key_name: []const u8, comptime T: type, comptime fallback: T) type {
    return Declared(key_name, T, fallback);
}

fn Declared(comptime key_name: []const u8, comptime T: type, comptime fallback: ?T) type {
    if (key_name.len == 0) @compileError("an annotation key needs a name");
    for ([_][]const u8{
        "@smthrs/plan/Placement",
        "@smthrs/plan/Effects/Envelope",
        "@smthrs/flow/Flow/Capabilities",
        "flows/core/Annotations/Priority",
    }) |planned| {
        if (std.mem.eql(u8, key_name, planned)) @compileError(key_name ++ " is a field of markdown.Annotations");
    }
    requireCopyable(T);
    return struct {
        pub const name = key_name;
        pub const Value = T;
        pub const default: ?T = fallback;
    };
}

pub const Bag = struct {
    entries: []const Entry = &.{},

    pub const empty: Bag = .{};

    const Entry = struct {
        name: []const u8,
        type: *const anyopaque,
        value: *const anyopaque,
        copy: *const fn (Allocator, *const anyopaque) Allocator.Error!*const anyopaque,
    };

    /// Returns a new bag and leaves `bag` unchanged. The arena owns the entries
    /// and a deep copy of `value`. Other values stay shared with `bag`.
    pub fn add(bag: Bag, arena: Allocator, comptime K: type, value: K.Value) Allocator.Error!Bag {
        const Erased = struct {
            fn copy(target: Allocator, source: *const anyopaque) Allocator.Error!*const anyopaque {
                const typed: *const K.Value = @ptrCast(@alignCast(source));
                const slot = try target.create(K.Value);
                slot.* = try copyValue(target, K.Value, typed.*);
                return @ptrCast(slot);
            }
        };
        return bag.with(arena, &.{.{
            .name = K.name,
            .type = typeId(K.Value),
            .value = try Erased.copy(arena, @ptrCast(&value)),
            .copy = Erased.copy,
        }});
    }

    /// Child values replace parent values with the same key. The arena owns
    /// the entries, and the values stay shared with both bags.
    pub fn merge(parent: Bag, arena: Allocator, child: Bag) Allocator.Error!Bag {
        return parent.with(arena, child.entries);
    }

    /// Borrows from the bag. A value stored under the same name with another
    /// type reads as absent.
    pub fn getOption(bag: Bag, comptime K: type) ?K.Value {
        for (bag.entries) |entry| {
            if (!std.mem.eql(u8, entry.name, K.name)) continue;
            if (entry.type != typeId(K.Value)) break;
            const typed: *const K.Value = @ptrCast(@alignCast(entry.value));
            return typed.*;
        }
        return K.default;
    }

    /// Deep-copies every value into the arena.
    pub fn clone(bag: Bag, arena: Allocator) Allocator.Error!Bag {
        const entries = try arena.dupe(Entry, bag.entries);
        for (entries) |*entry| entry.value = try entry.copy(arena, entry.value);
        return .{ .entries = entries };
    }

    fn with(bag: Bag, arena: Allocator, additions: []const Entry) Allocator.Error!Bag {
        var entries: std.ArrayList(Entry) = try .initCapacity(arena, bag.entries.len + additions.len);
        entries.appendSliceAssumeCapacity(bag.entries);
        for (additions) |addition| {
            for (entries.items) |*entry| {
                if (!std.mem.eql(u8, entry.name, addition.name)) continue;
                entry.* = addition;
                break;
            } else entries.appendAssumeCapacity(addition);
        }
        return .{ .entries = entries.items };
    }
};

/// The address of a variable that exists once for each type.
fn typeId(comptime T: type) *const anyopaque {
    const Unique = struct {
        const Of = T;
        var byte: u8 = 0;
    };
    return &Unique.byte;
}

fn requireCopyable(comptime T: type) void {
    switch (@typeInfo(T)) {
        .bool, .int, .float, .@"enum", .void => {},
        .optional => |optional| requireCopyable(optional.child),
        .array => |array| requireCopyable(array.child),
        .pointer => |pointer| {
            if (pointer.size != .slice or !pointer.attrs.@"const" or pointer.sentinel() != null)
                @compileError("annotation values hold constant slices without sentinels, not " ++ @typeName(T));
            requireCopyable(pointer.child);
        },
        .@"struct" => |shape| for (shape.field_types) |Field| requireCopyable(Field),
        .@"union" => |shape| {
            if (shape.tag_type == null) @compileError("annotation values need tagged unions, not " ++ @typeName(T));
            for (shape.field_types) |Field| requireCopyable(Field);
        },
        else => @compileError("annotation values cannot hold " ++ @typeName(T)),
    }
}

fn copyValue(arena: Allocator, comptime T: type, value: T) Allocator.Error!T {
    switch (@typeInfo(T)) {
        .optional => |optional| return if (value) |present| try copyValue(arena, optional.child, present) else null,
        .array => |array| {
            var copy: T = undefined;
            for (value, &copy) |item, *slot| slot.* = try copyValue(arena, array.child, item);
            return copy;
        },
        .pointer => |pointer| {
            const copy = try arena.alloc(pointer.child, value.len);
            for (value, copy) |item, *slot| slot.* = try copyValue(arena, pointer.child, item);
            return copy;
        },
        .@"struct" => |shape| {
            var copy: T = undefined;
            inline for (shape.field_names, shape.field_types) |name, Field|
                @field(copy, name) = try copyValue(arena, Field, @field(value, name));
            return copy;
        },
        .@"union" => switch (value) {
            inline else => |payload, tag| return @unionInit(T, @tagName(tag), try copyValue(arena, @TypeOf(payload), payload)),
        },
        else => return value,
    }
}

const testing = std.testing;

const Retries = Key("t/A", u32);
const Label = Key("t/B", []const u8);
const Attempts = Reference("t/R", u32, 7);

fn expectBag(bag: Bag, retries: ?u32, label: ?[]const u8, attempts: u32) !void {
    try testing.expectEqual(retries, bag.getOption(Retries));
    try testing.expectEqualDeep(label, bag.getOption(Label));
    try testing.expectEqual(attempts, bag.getOption(Attempts).?);
}

// Expected values come from the pinned Annotations.add, merge and getOption at
// smithers 22e35152356d4d1a9f46e8e93a26be620af7a1a6.
test "annotation bags replace by key, prefer the child and leave their sources unchanged" {
    var storage: std.heap.ArenaAllocator = .init(testing.allocator);
    defer storage.deinit();
    const arena = storage.allocator();
    const parent = try (try Bag.empty.add(arena, Retries, 1)).add(arena, Label, "p");
    const child = try (try Bag.empty.add(arena, Retries, 2)).add(arena, Attempts, 9);
    const replaced = try parent.add(arena, Retries, 3);

    try expectBag(.empty, null, null, 7);
    try expectBag(replaced, 3, "p", 7);
    try expectBag(try parent.merge(arena, child), 2, "p", 9);
    try expectBag(try child.merge(arena, parent), 1, "p", 9);
    try expectBag(try Bag.empty.merge(arena, child), 2, null, 9);
    try expectBag(try child.merge(arena, .empty), 2, null, 9);
    try expectBag(parent, 1, "p", 7);
    try expectBag(child, 2, null, 9);
    try testing.expectEqual(@as(usize, 2), replaced.entries.len);
}

test "a key with the same name and another type reads as absent" {
    var storage: std.heap.ArenaAllocator = .init(testing.allocator);
    defer storage.deinit();
    const arena = storage.allocator();
    const bag = try Bag.empty.add(arena, Retries, 1);
    // A separately declared key with the same name and type is the same key.
    try testing.expectEqual(@as(?u32, 1), bag.getOption(Key("t/A", u32)));
    try testing.expectEqual(null, bag.getOption(Key("t/A", i32)));
    try testing.expectEqual(@as(?u8, 4), bag.getOption(Reference("t/A", u8, 4)));
    const retyped = try bag.add(arena, Key("t/A", bool), true);
    try testing.expectEqual(null, retyped.getOption(Retries));
    try testing.expectEqual(@as(usize, 1), retyped.entries.len);
}

const Policy = struct {
    bank: []const u8,
    scopes: []const []const u8 = &.{},
    limit: union(enum) { none, items: u32, named: []const u8 } = .none,
    parent: ?[2]f64 = null,
};

test "annotation values are detached from caller memory on add and clone" {
    const Fixture = struct {
        fn run(allocator: Allocator) !void {
            const PolicyKey = Key("t/Policy", Policy);
            var source: std.heap.ArenaAllocator = .init(allocator);
            var source_open = true;
            defer if (source_open) source.deinit();
            var target: std.heap.ArenaAllocator = .init(allocator);
            defer target.deinit();

            var bank = "one".*;
            var scopes = [_][]const u8{&bank};
            const original = try Bag.empty.add(source.allocator(), PolicyKey, .{
                .bank = &bank,
                .scopes = &scopes,
                .limit = .{ .named = &bank },
                .parent = .{ 0.5, 1 },
            });
            bank = "two".*;
            scopes[0] = "three";
            const copy = try original.clone(target.allocator());
            source.deinit();
            source_open = false;
            try testing.expectEqualDeep(Policy{
                .bank = "one",
                .scopes = &.{"one"},
                .limit = .{ .named = "one" },
                .parent = .{ 0.5, 1 },
            }, copy.getOption(PolicyKey).?);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Fixture.run, .{});
}
