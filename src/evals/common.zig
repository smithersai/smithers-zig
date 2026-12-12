//! Evaluation errors, arena ownership, and report-safe text.
const std = @import("std");
const canonical = @import("../canonical.zig");

pub const Allocator = std.mem.Allocator;
pub const Json = std.json.Value;
pub const Error = Allocator.Error || std.Io.Cancelable;

pub const Code = enum {
    invalid_suite,
    invalid_run_options,
    invalid_baseline,
    invalid_tolerance,
    invalid_trials,
    executor,
    ambiguous_score_job,
    scorer_protocol,
    scorer_unavailable,
    no_scores,
    target_not_reached,
};

pub const EvalError = struct {
    code: Code,
    message: []const u8,
    path: ?[]const u8 = null,
    cause: ?Json = null,

    pub const tag = "flows/evals/EvalError";

    pub fn jsonStringify(failure: EvalError, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        try writer.objectField("_tag");
        try writer.write(tag);
        try writer.objectField("code");
        try writer.write(failure.code);
        try writer.objectField("message");
        try writer.write(failure.message);
        if (failure.path) |path| {
            try writer.objectField("path");
            try writer.write(path);
        }
        if (failure.cause) |cause| {
            try writer.objectField("cause");
            try writer.write(cause);
        }
        try writer.endObject();
    }
};

pub fn Result(comptime T: type) type {
    return union(enum) { ok: T, refused: EvalError };
}

pub fn Owned(comptime T: type) type {
    return struct {
        arena: *std.heap.ArenaAllocator,
        result: Result(T),
        const Self = @This();

        pub fn init(allocator: Allocator) Allocator.Error!Self {
            const arena = try allocator.create(std.heap.ArenaAllocator);
            arena.* = .init(allocator);
            return .{ .arena = arena, .result = undefined };
        }

        pub fn deinit(owned: *Self) void {
            const allocator = owned.arena.child_allocator;
            owned.arena.deinit();
            allocator.destroy(owned.arena);
            owned.* = undefined;
        }
    };
}

pub fn errorAt(comptime code: Code, message: []const u8, at: ?[]const u8) EvalError {
    return .{ .code = code, .message = message, .path = at };
}

fn whitespace(point: u21) bool {
    return switch (point) {
        0x09...0x0d, ' ', 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

pub fn trim(source: []const u8) ?[]const u8 {
    var iterator = (std.unicode.Utf8View.init(source) catch return null).iterator();
    var begin: ?usize = null;
    var last: usize = 0;
    while (true) {
        const offset = iterator.i;
        const point = iterator.nextCodepoint() orelse break;
        if (whitespace(point)) continue;
        if (begin == null) begin = offset;
        last = iterator.i;
    }
    return source[begin orelse last .. last];
}

pub fn utf16Len(source: []const u8) ?usize {
    var iterator = (std.unicode.Utf8View.init(source) catch return null).iterator();
    var count: usize = 0;
    while (iterator.nextCodepoint()) |point| count += if (point > 0xffff) @as(usize, 2) else 1;
    return count;
}

pub fn validIdentity(value: []const u8) bool {
    return std.unicode.utf8ValidateSlice(value) and firstControl(value) == null;
}

pub fn firstControl(value: []const u8) ?u21 {
    var iterator = (std.unicode.Utf8View.init(value) catch return null).iterator();
    while (iterator.nextCodepoint()) |point| if (isControl(point)) return point;
    return null;
}

pub fn isControl(point: u21) bool {
    return switch (point) {
        0...0x1f, 0x7f...0x9f, 0x061c, 0x200e, 0x200f, 0x202a...0x202e, 0x2066...0x2069 => true,
        else => false,
    };
}

pub fn flatten(arena: Allocator, value: []const u8) Allocator.Error![]const u8 {
    const view = std.unicode.Utf8View.init(value) catch return "Invalid UTF-8";
    if (validIdentity(value)) return value;
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(arena);
    var iterator = view.iterator();
    while (true) {
        const at = iterator.i;
        const point = iterator.nextCodepoint() orelse break;
        if (isControl(point)) {
            try output.append(arena, ' ');
        } else try output.appendSlice(arena, value[at..iterator.i]);
    }
    return output.toOwnedSlice(arena);
}

pub fn compareText(left: []const u8, right: []const u8) std.math.Order {
    const view_left = std.unicode.Utf8View.init(left) catch {
        if (std.unicode.utf8ValidateSlice(right)) return .gt;
        return std.mem.order(u8, left, right);
    };
    const view_right = std.unicode.Utf8View.init(right) catch return .lt;
    var a = view_left.iterator();
    var b = view_right.iterator();
    while (a.nextCodepoint()) |point| {
        const other = b.nextCodepoint() orelse return .gt;
        if (point != other) return std.math.order(utf16Rank(point), utf16Rank(other));
    }
    return if (b.nextCodepoint() == null) .eq else .lt;
}

fn utf16Rank(point: u21) u22 {
    if (point >= 0x10000) return @as(u22, point) - 0x10000 + 0xd800;
    if (point >= 0xe000) return @as(u22, point) + 0x100000;
    return point;
}

pub fn label(arena: Allocator, scorer: []const u8, name: ?[]const u8) Allocator.Error![]const u8 {
    const full_name = name orelse return scorer;
    if (full_name.len == 0) return scorer;
    var offset: usize = 0;
    if (std.unicode.Utf8View.init(scorer)) |view| {
        var iter = view.iterator();
        var units: usize = 0;
        while (iter.nextCodepoint()) |point| {
            units += if (point > 0xffff) @as(usize, 2) else 1;
            if (units > 8) break;
            offset = iter.i;
        }
    } else |_| return scorer;
    return std.fmt.allocPrint(arena, "{s} ({s})", .{ full_name, scorer[0..offset] });
}

pub fn tupleKey(arena: Allocator, items: []const []const u8) Allocator.Error![]u8 {
    return std.json.Stringify.valueAlloc(arena, items, .{});
}

pub fn durationText(arena: Allocator, millis: u64) Allocator.Error![]const u8 {
    if (millis == 0) return "0";
    var output: std.Io.Writer.Allocating = .init(arena);
    defer output.deinit();
    var remaining = millis;
    const units = [_]struct { millis: u64, suffix: []const u8 }{
        .{ .millis = 86_400_000, .suffix = "d" },
        .{ .millis = 3_600_000, .suffix = "h" },
        .{ .millis = 60_000, .suffix = "m" },
        .{ .millis = 1_000, .suffix = "s" },
        .{ .millis = 1, .suffix = "ms" },
    };
    for (units) |unit| {
        const count = remaining / unit.millis;
        if (count == 0) continue;
        remaining %= unit.millis;
        if (output.written().len != 0) output.writer.writeByte(' ') catch return error.OutOfMemory;
        output.writer.print("{d}{s}", .{ count, unit.suffix }) catch return error.OutOfMemory;
    }
    return output.toOwnedSlice();
}

pub fn numberText(arena: Allocator, value: f64) Allocator.Error![]const u8 {
    if (std.math.isNan(value)) return "NaN";
    if (!std.math.isFinite(value)) return if (value < 0) "-Infinity" else "Infinity";
    var output: std.Io.Writer.Allocating = .init(arena);
    defer output.deinit();
    canonical.writeNumber(&output.writer, value) catch return error.OutOfMemory;
    return output.toOwnedSlice();
}

pub fn string(value: Json) ?[]const u8 {
    if (value != .string or !std.unicode.utf8ValidateSlice(value.string)) return null;
    return value.string;
}

pub fn lookup(object: Json, key: []const u8) ?Json {
    return if (object == .object) object.object.get(key) else null;
}

pub fn score(value: Json) ?f64 {
    const result: f64 = switch (value) {
        .integer => @floatFromInt(value.integer),
        .float => value.float,
        else => return null,
    };
    return if (validScore(result)) result else null;
}

pub fn validScore(value: f64) bool {
    return std.math.isFinite(value) and value >= 0 and value <= 1;
}
