//! UTF-16 ranks shared by collection entries. Branches hold the text in
//! pieces so a shared subtree does not expand into repeated rank strings.
const std = @import("std");
const canonical = @import("../canonical.zig");
const unicode = @import("unicode.zig");
const model = @import("collection_value.zig");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

pub const Error = Allocator.Error || error{CanonicalUnsupportedValue};
pub const Rank = union(enum) {
    text: []const u16,
    branch: *const Branch,

    pub fn depth(rank: Rank) usize {
        return if (rank == .branch) rank.branch.depth else 0;
    }

    fn same(left: Rank, right: Rank) bool {
        return switch (left) {
            .branch => |node| right == .branch and node == right.branch,
            .text => |text| right == .text and text.ptr == right.text.ptr and text.len == right.text.len,
        };
    }
};

pub const Branch = struct { parts: []const Rank, depth: usize };

/// The caller supplies a scoped allocator for retained rank text and branches.
pub const Storage = struct {
    allocator: Allocator,
    branches: std.HashMapUnmanaged([]const Rank, *const Branch, BranchContext, std.hash_map.default_max_load_percentage) = .empty,

    pub fn text(storage: *Storage, bytes: []const u8) Error!Rank {
        const units = std.unicode.utf8ToUtf16LeAlloc(storage.allocator, bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.CanonicalUnsupportedValue,
        };
        for (units) |*unit| unit.* = std.mem.littleToNative(u16, unit.*);
        return .{ .text = units };
    }

    pub fn join(storage: *Storage, parts: []const Rank) Allocator.Error!Rank {
        if (parts.len == 0) return .{ .text = &.{} };
        if (parts.len == 1) return parts[0];
        var size: usize = 0;
        var depth: usize = 0;
        for (parts) |part| switch (part) {
            .text => |units| size +|= units.len,
            .branch => |branch| depth = @max(depth, branch.depth),
        };
        if (depth == 0 and size <= 1024) {
            const units = try storage.allocator.alloc(u16, size);
            var at: usize = 0;
            for (parts) |part| {
                @memcpy(units[at..][0..part.text.len], part.text);
                at += part.text.len;
            }
            return .{ .text = units };
        }
        if (storage.branches.get(parts)) |known| return .{ .branch = known };
        const copy = try storage.allocator.dupe(Rank, parts);
        errdefer storage.allocator.free(copy);
        const branch = try storage.allocator.create(Branch);
        errdefer storage.allocator.destroy(branch);
        branch.* = .{ .parts = copy, .depth = depth + 1 };
        try storage.branches.put(storage.allocator, copy, branch);
        return .{ .branch = branch };
    }
};

const BranchContext = struct {
    pub fn hash(_: BranchContext, parts: []const Rank) u64 {
        var state = std.hash.Wyhash.init(0);
        for (parts) |part| switch (part) {
            .text => |units| {
                state.update(&.{0});
                const length = units.len;
                state.update(std.mem.asBytes(&length));
                state.update(std.mem.sliceAsBytes(units));
            },
            .branch => |branch| {
                state.update(&.{1});
                const address = @intFromPtr(branch);
                state.update(std.mem.asBytes(&address));
            },
        };
        return state.final();
    }

    pub fn eql(_: BranchContext, left: []const Rank, right: []const Rank) bool {
        if (left.len != right.len) return false;
        for (left, right) |a, b| {
            if (a.same(b)) continue;
            if (a != .text or b != .text or !std.mem.eql(u16, a.text, b.text)) return false;
        }
        return true;
    }
};

pub const Frame = struct { parts: []const Rank, at: usize = 0 };
const Cursor = struct {
    stack: []Frame,
    top: usize = 1,
    units: []const u16 = &.{},

    fn start(stack: []Frame, root: []const Rank) Cursor {
        stack[0] = .{ .parts = root };
        return .{ .stack = stack };
    }

    fn next(cursor: *Cursor) ?Rank {
        while (cursor.top != 0) {
            const frame = &cursor.stack[cursor.top - 1];
            if (frame.at < frame.parts.len) {
                defer frame.at += 1;
                return frame.parts[frame.at];
            }
            cursor.top -= 1;
        }
        return null;
    }

    fn load(cursor: *Cursor, rank: Rank) void {
        switch (rank) {
            .text => |units| cursor.units = units,
            .branch => |branch| {
                cursor.stack[cursor.top] = .{ .parts = branch.parts };
                cursor.top += 1;
            },
        }
    }
};

/// Each scratch stack needs one more frame than its operand's rank depth.
pub fn order(left: Rank, right: Rank, left_stack: []Frame, right_stack: []Frame) std.math.Order {
    if (left.same(right)) return .eq;
    if (left == .text and right == .text) return std.mem.order(u16, left.text, right.text);
    const left_parts = [_]Rank{left};
    const right_parts = [_]Rank{right};
    var a = Cursor.start(left_stack, &left_parts);
    var b = Cursor.start(right_stack, &right_parts);
    while (true) {
        if (a.units.len == 0 and b.units.len == 0) {
            const part_a = a.next();
            const part_b = b.next();
            if (part_a == null and part_b == null) return .eq;
            if (part_a != null and part_b != null and part_a.?.same(part_b.?)) continue;
            if (part_a) |part| a.load(part);
            if (part_b) |part| b.load(part);
        } else if (a.units.len == 0) {
            a.load(a.next() orelse return .lt);
        } else if (b.units.len == 0) {
            b.load(b.next() orelse return .gt);
        }
        const count = @min(a.units.len, b.units.len);
        const compared = std.mem.order(u16, a.units[0..count], b.units[0..count]);
        if (compared != .eq) return compared;
        a.units = a.units[count..];
        b.units = b.units[count..];
    }
}

pub fn writeScalar(writer: *Writer, value: model.Scalar) Error!void {
    switch (value) {
        .null => try emit(writer, "z"),
        .undefined_value => try emit(writer, "u"),
        .boolean => |truth| try emit(writer, if (truth) "t" else "f"),
        .number => |number| {
            try emit(writer, "n");
            try writeNumber(writer, number);
        },
        .bigint => |number| {
            if (number.len == 0) return error.CanonicalUnsupportedValue;
            const start: usize = @intFromBool(number[0] == '-');
            if (start == number.len or (number[start] == '0' and number.len != 1)) return error.CanonicalUnsupportedValue;
            for (number[start..]) |byte| if (!std.ascii.isDigit(byte)) return error.CanonicalUnsupportedValue;
            try emit(writer, "b");
            try emit(writer, number);
        },
        .string => |text| {
            try emit(writer, "s");
            try writeQuoted(writer, text);
        },
        .symbol => |symbol| {
            try emit(writer, "y");
            try writeQuoted(writer, symbol.description);
        },
        .function => |value_fn| {
            try emit(writer, "F");
            try writeQuoted(writer, value_fn.name);
        },
    }
}

pub fn writeQuoted(writer: *Writer, text: []const u8) Error!void {
    const encoding = unicode.kind(text);
    if (encoding == .invalid) return error.CanonicalUnsupportedValue;
    unicode.writeString(writer, text, encoding) catch return error.OutOfMemory;
}

pub fn writeNumber(writer: *Writer, number: f64) Error!void {
    if (std.math.isNan(number)) return emit(writer, "NaN");
    if (!std.math.isFinite(number)) return emit(writer, if (number < 0) "-Infinity" else "Infinity");
    canonical.writeNumber(writer, number) catch |err| switch (err) {
        error.WriteFailed, error.OutOfMemory => return error.OutOfMemory,
        else => return error.CanonicalUnsupportedValue,
    };
}

pub fn emit(writer: *Writer, bytes: []const u8) Allocator.Error!void {
    writer.writeAll(bytes) catch return error.OutOfMemory;
}

test "rank readers compare UTF-16 and skip shared portions larger than a materialized string" {
    const allocator = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    var storage: Storage = .{ .allocator = arena.allocator() };
    const left = try storage.text("😀");
    const right = try storage.text("\u{e000}");
    try std.testing.expectEqual(.lt, order(left, right, &.{}, &.{}));
    const large = try arena.allocator().alloc(u8, 1024);
    @memset(large, 'a');
    var shared = try storage.join(&.{ try storage.text(large), try storage.text("end") });
    for (0..60) |_| shared = try storage.join(&.{ shared, shared });
    const a = try storage.join(&.{ shared, left });
    const b = try storage.join(&.{ shared, right });
    const aa = try storage.join(&.{ shared, left });
    try std.testing.expect(a.same(aa));
    var stack_a: [64]Frame = undefined;
    var stack_b: [64]Frame = undefined;
    try std.testing.expectEqual(.lt, order(a, b, &stack_a, &stack_b));
    try std.testing.expectEqual(.gt, order(b, a, &stack_b, &stack_a));
}

test "rank leaves preserve pinned text syntax and IEEE number spellings" {
    var output: Writer.Allocating = .init(std.testing.allocator);
    defer output.deinit();
    for ([_]model.Scalar{
        .{ .number = -0.0 },                .{ .number = 1e21 },           .{ .number = std.math.nan(f64) },
        .{ .number = -std.math.inf(f64) },  .{ .string = "\xed\xa0\x80" }, .{ .bigint = "-42" },
        .{ .function = .{ .name = "fn" } },
    }) |value| {
        try writeScalar(&output.writer, value);
        try output.writer.writeByte('|');
    }
    try std.testing.expectEqualStrings("n0|n1e+21|nNaN|n-Infinity|s\"\\ud800\"|b-42|F\"fn\"|", output.written());
    try std.testing.expectError(error.CanonicalUnsupportedValue, writeScalar(&output.writer, .{ .bigint = "01" }));
}
