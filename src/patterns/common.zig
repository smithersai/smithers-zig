//! Operational pattern boundary. Services return typed JSON evidence in the run arena.
const std = @import("std");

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
