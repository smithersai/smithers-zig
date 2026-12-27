//! Operational pattern boundary. Services return typed JSON evidence in the run arena.
const std = @import("std");
const canonical = @import("../canonical.zig");

pub const Allocator = std.mem.Allocator;
pub const Json = std.json.Value;
pub const max_safe_integer = 9_007_199_254_740_991;

pub const PatternErrorCode = enum {
    missing_slot,
    recursion_bound,
    envelope_conflict,
    invalid_decorator,
    invalid_input,
    exhausted,
    stalled,
    quarantined,
    compensation_failed,
};

pub const PatternError = struct {
    code: PatternErrorCode,
    message: []const u8,
    cause: ?Json = null,

    pub const tag = "flows/patterns/PatternError";

    pub fn toValue(failure: PatternError, arena: Allocator) Allocator.Error!Json {
        var value = try object(arena, &.{
            .{ .name = "_tag", .value = .{ .string = tag } },
            .{ .name = "code", .value = .{ .string = @tagName(failure.code) } },
            .{ .name = "message", .value = .{ .string = failure.message } },
        });
        if (failure.cause) |cause| try value.object.put(arena, "cause", cause);
        return value;
    }
};

pub const Exit = union(enum) {
    success: Json,
    failure: Json,
    defect: Json,
    interrupted,
    pattern_error: PatternError,
    schema_error: SchemaError,

    pub const SchemaError = struct { expected: []const u8, actual: Json };
};

pub const MemberError = Allocator.Error || std.Io.Cancelable;

pub fn typedFailure(exit: Exit, arena: Allocator) Allocator.Error!?Json {
    return switch (exit) {
        .failure => |value| value,
        .pattern_error => |value| try value.toValue(arena),
        .schema_error => |value| try object(arena, &.{
            .{ .name = "_tag", .value = .{ .string = "SchemaError" } },
            .{ .name = "expected", .value = .{ .string = value.expected } },
            .{ .name = "actual", .value = value.actual },
        }),
        else => null,
    };
}

pub fn Member(comptime Input: type) type {
    return struct {
        context: ?*anyopaque = null,
        run: *const fn (?*anyopaque, Allocator, std.Io, Input) MemberError!Exit,

        /// Allocations that survive the callback use `arena`. Borrowed values must live through the result.
        pub fn call(member: @This(), arena: Allocator, io: std.Io, input: Input) Allocator.Error!Exit {
            io.checkCancel() catch return .interrupted;
            return member.run(member.context, arena, io, input) catch |err| switch (err) {
                error.Canceled => .interrupted,
                error.OutOfMemory => error.OutOfMemory,
            };
        }
    };
}

pub const Runtime = struct { allocator: Allocator, io: std.Io };

/// An owned result. Nested containers and their allocators remain live when the value is moved.
pub const Run = struct {
    storage: *Storage,
    exit: Exit,

    pub fn init(runtime: Runtime) Allocator.Error!Run {
        const storage = try runtime.allocator.create(Storage);
        storage.* = .{ .arena = .init(runtime.allocator), .io = runtime.io };
        return .{ .storage = storage, .exit = .interrupted };
    }

    pub fn deinit(result: *Run) void {
        const storage = result.storage;
        const parent = storage.arena.child_allocator;
        storage.arena.deinit();
        parent.destroy(storage);
        result.* = undefined;
    }

    pub fn allocator(result: *const Run) Allocator {
        return .{ .ptr = result.storage, .vtable = &Storage.vtable };
    }
};

const Storage = struct {
    arena: std.heap.ArenaAllocator,
    io: std.Io,
    lock: std.Io.Mutex = .init,

    const vtable: Allocator.VTable = .{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };

    fn alloc(ptr: *anyopaque, len: usize, align_: std.mem.Alignment, ret: usize) ?[*]u8 {
        const storage: *Storage = @ptrCast(@alignCast(ptr));
        storage.lock.lockUncancelable(storage.io);
        defer storage.lock.unlock(storage.io);
        return storage.arena.allocator().rawAlloc(len, align_, ret);
    }

    fn resize(ptr: *anyopaque, old: []u8, align_: std.mem.Alignment, len: usize, ret: usize) bool {
        const storage: *Storage = @ptrCast(@alignCast(ptr));
        storage.lock.lockUncancelable(storage.io);
        defer storage.lock.unlock(storage.io);
        return storage.arena.allocator().rawResize(old, align_, len, ret);
    }

    fn remap(ptr: *anyopaque, old: []u8, align_: std.mem.Alignment, len: usize, ret: usize) ?[*]u8 {
        const storage: *Storage = @ptrCast(@alignCast(ptr));
        storage.lock.lockUncancelable(storage.io);
        defer storage.lock.unlock(storage.io);
        return storage.arena.allocator().rawRemap(old, align_, len, ret);
    }

    fn free(ptr: *anyopaque, slice: []u8, align_: std.mem.Alignment, ret: usize) void {
        const storage: *Storage = @ptrCast(@alignCast(ptr));
        storage.lock.lockUncancelable(storage.io);
        defer storage.lock.unlock(storage.io);
        storage.arena.allocator().rawFree(slice, align_, ret);
    }
};

pub fn refuse(comptime code: PatternErrorCode, message: []const u8) Exit {
    return .{ .pattern_error = .{ .code = code, .message = message } };
}

pub const Field = struct { name: []const u8, value: Json };

pub fn object(arena: Allocator, fields: []const Field) Allocator.Error!Json {
    var values: std.json.ObjectMap = .empty;
    try values.ensureTotalCapacity(arena, fields.len);
    for (fields) |field| values.putAssumeCapacity(field.name, field.value);
    return .{ .object = values };
}

pub fn get(value: Json, name: []const u8) ?Json {
    return if (value == .object) value.object.get(name) else null;
}

pub fn isString(value: Json, expected: []const u8) bool {
    return value == .string and std.mem.eql(u8, expected, value.string);
}

pub fn accepted(value: Json) bool {
    return isBool(value, true) or isString(value, "approved") or
        isBool(get(value, "approved") orelse .null, true) or isBool(get(value, "accepted") orelse .null, true);
}

pub fn isBool(value: Json, expected: bool) bool {
    return value == .bool and value.bool == expected;
}

pub fn isPositive(value: usize) bool {
    return value > 0 and value <= max_safe_integer;
}

/// ECMAScript array index keys precede the other keys in a named record.
pub fn keyIndex(key: []const u8) ?u32 {
    if (key.len == 0 or key.len > 10 or (key.len > 1 and key[0] == '0')) return null;
    for (key) |byte| if (!std.ascii.isDigit(byte)) return null;
    const parsed = std.fmt.parseInt(u32, key, 10) catch return null;
    return if (parsed < std.math.maxInt(u32)) parsed else null;
}

/// Declaration indices in ECMAScript own-key order, or null when two names collide.
pub fn keyOrder(arena: Allocator, names: []const []const u8) Allocator.Error!?[]usize {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    const order = try arena.alloc(usize, names.len);
    for (names, order, 0..) |name, *slot, index| {
        if ((try seen.getOrPut(arena, name)).found_existing) return null;
        slot.* = index;
    }
    std.mem.sortUnstable(usize, order, names, keyLess);
    return order;
}

fn keyLess(names: []const []const u8, left: usize, right: usize) bool {
    const a = keyIndex(names[left]) orelse std.math.maxInt(u32);
    const b = keyIndex(names[right]) orelse std.math.maxInt(u32);
    return if (a != b) a < b else left < right;
}

/// Builds a named record whose keys enumerate in ECMAScript order. Names must be unique.
pub fn record(arena: Allocator, names: []const []const u8, values: []const Json) Allocator.Error!Json {
    const order = (try keyOrder(arena, names)) orelse unreachable;
    var fields: std.json.ObjectMap = .empty;
    try fields.ensureTotalCapacity(arena, names.len);
    for (order) |index| fields.putAssumeCapacity(try arena.dupe(u8, names[index]), values[index]);
    return .{ .object = fields };
}

pub fn strings(arena: Allocator, items: []const []const u8) Allocator.Error!Json {
    var list = std.json.Array.init(arena);
    try list.ensureTotalCapacityPrecise(items.len);
    for (items) |item| list.appendAssumeCapacity(.{ .string = try arena.dupe(u8, item) });
    return .{ .array = list };
}

pub fn array(arena: Allocator, items: []const Json) Allocator.Error!Json {
    var list = std.json.Array.init(arena);
    try list.appendSlice(items);
    return .{ .array = list };
}

/// The binary64 value a JavaScript member would read, or null for anything but a number.
pub fn number(value: Json) ?f64 {
    return switch (value) {
        .integer => |int| @floatFromInt(int),
        .float => |float| float,
        .number_string => |lexeme| std.fmt.parseFloat(f64, lexeme) catch null,
        else => null,
    };
}

/// Integral safe values use the integer form, which is what parsing their JSON text yields.
pub fn numeric(value: f64) Json {
    if (@abs(value) <= max_safe_integer and @trunc(value) == value) return .{ .integer = @intFromFloat(value) };
    return .{ .float = value };
}

/// Renders a refused value the way a JavaScript template literal does. An absent value is `undefined`.
pub fn text(arena: Allocator, value: ?Json) Allocator.Error![]const u8 {
    const root = value orelse return "undefined";
    if (root != .array) return scalarText(arena, root);
    var output: std.ArrayList(u8) = .empty;
    var pending: std.ArrayList(Json) = .empty;
    try pending.append(arena, root);
    var first = true;
    while (pending.pop()) |item| {
        if (item == .array and item.array.items.len > 0) {
            var index = item.array.items.len;
            while (index > 0) : (index -= 1) try pending.append(arena, item.array.items[index - 1]);
            continue;
        }
        if (!first) try output.append(arena, ',');
        first = false;
        if (item != .array and item != .null) try output.appendSlice(arena, try scalarText(arena, item));
    }
    return output.items;
}

fn scalarText(arena: Allocator, value: Json) Allocator.Error![]const u8 {
    switch (value) {
        .null => return "null",
        .bool => |flag| return if (flag) "true" else "false",
        .string => |bytes| return arena.dupe(u8, bytes),
        .object => return "[object Object]",
        .integer, .float, .number_string => {},
        .array => unreachable,
    }
    const float = number(value) orelse std.math.nan(f64);
    if (std.math.isNan(float)) return "NaN";
    if (std.math.isInf(float)) return if (float > 0) "Infinity" else "-Infinity";
    var output: std.Io.Writer.Allocating = .init(arena);
    canonical.writeNumber(&output.writer, float) catch return error.OutOfMemory;
    return output.written();
}

pub fn utf16Less(_: void, left: []const u8, right: []const u8) bool {
    const left_view = std.unicode.Utf8View.init(left) catch {
        return !std.unicode.utf8ValidateSlice(right) and std.mem.lessThan(u8, left, right);
    };
    const right_view = std.unicode.Utf8View.init(right) catch return true;
    var a = left_view.iterator();
    var b = right_view.iterator();
    while (a.nextCodepoint()) |point| {
        const other = b.nextCodepoint() orelse return false;
        if (point != other) return utf16Rank(point) < utf16Rank(other);
    }
    return b.nextCodepoint() != null;
}

fn utf16Rank(point: u21) u22 {
    if (point >= 0x10000) return @as(u22, point) - 0x10000 + 0xd800;
    if (point >= 0xe000) return @as(u22, point) + 0x100000;
    return point;
}

test "record keys follow ECMAScript order and a refused value renders as a template literal" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    try std.testing.expectEqualSlices(usize, &.{ 3, 1, 0, 2 }, (try keyOrder(arena, &.{ "z", "10", "01", "2" })).?);
    try std.testing.expectEqual(null, try keyOrder(arena, &.{ "same", "other", "same" }));
    const nested = try std.json.parseFromSliceLeaky(Json, arena, "[1,[2,[],null],[[\"x\"]],{\"a\":1},1e21]", .{});
    try std.testing.expectEqualStrings("1,2,,,x,[object Object],1e+21", try text(arena, nested));
    try std.testing.expectEqualStrings("", try text(arena, .{ .array = .init(arena) }));
    try std.testing.expectEqualStrings("undefined", try text(arena, null));
    try std.testing.expectEqualStrings("-Infinity", try text(arena, .{ .float = -std.math.inf(f64) }));
    try std.testing.expectEqual(Json{ .integer = -3 }, numeric(-3));
    try std.testing.expectEqual(Json{ .integer = 0 }, numeric(-0.0));
}
