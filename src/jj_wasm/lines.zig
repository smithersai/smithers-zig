//! Bounded shortest-edit scripts for materialized text files.
const std = @import("std");
const Allocator = std.mem.Allocator;
const max_lines = 1_048_576;
const max_trace_cells = 2_097_152;
const max_comparisons = 8_388_608;
pub const Error = Allocator.Error || error{DiffComplexityExceeded};
pub const Edit = struct {
    kind: enum { keep, remove, add },
    line: []const u8,
};

/// Output borrows the file contents and uses the caller's scratch allocator.
pub fn edits(allocator: Allocator, before: []const u8, after: []const u8) Error![]Edit {
    const left = try split(allocator, before);
    defer allocator.free(left);
    const right = try split(allocator, after);
    defer allocator.free(right);
    var prefix: usize = 0;
    while (prefix < @min(left.len, right.len) and std.mem.eql(u8, left[prefix], right[prefix])) prefix += 1;
    var suffix: usize = 0;
    while (suffix < @min(left.len, right.len) - prefix and
        std.mem.eql(u8, left[left.len - suffix - 1], right[right.len - suffix - 1])) suffix += 1;

    var output: std.ArrayList(Edit) = .empty;
    defer output.deinit(allocator);
    try output.ensureTotalCapacity(allocator, left.len + right.len);
    for (left[0..prefix]) |line| output.appendAssumeCapacity(.{ .kind = .keep, .line = line });
    const a = left[prefix .. left.len - suffix];
    const b = right[prefix .. right.len - suffix];
    if (a.len == 0 or b.len == 0) appendChanged(&output, a, b) else try assemble(allocator, &output, a, b);
    for (left[left.len - suffix ..]) |line| output.appendAssumeCapacity(.{ .kind = .keep, .line = line });
    return output.toOwnedSlice(allocator);
}

fn split(allocator: Allocator, content: []const u8) Error![][]const u8 {
    var count = std.mem.count(u8, content, "\n");
    if (content.len != 0 and content[content.len - 1] != '\n') count += 1;
    if (count > max_lines) return error.DiffComplexityExceeded;
    const lines = try allocator.alloc([]const u8, count);
    var at: usize = 0;
    for (lines) |*line| {
        const end = if (std.mem.indexOfScalarPos(u8, content, at, '\n')) |newline| newline + 1 else content.len;
        line.* = content[at..end];
        at = end;
    }
    return lines;
}

fn intern(allocator: Allocator, left: [][]const u8, right: [][]const u8, ids: []u32) Error!bool {
    var seen: std.StringHashMapUnmanaged(u32) = .empty;
    defer seen.deinit(allocator);
    for (left, ids[0..left.len]) |line, *id| {
        const slot = try seen.getOrPut(allocator, line);
        if (!slot.found_existing) slot.value_ptr.* = seen.count();
        id.* = slot.value_ptr.*;
    }
    const left_unique = seen.count();
    var shared = false;
    for (right, ids[left.len..]) |line, *id| {
        const slot = try seen.getOrPut(allocator, line);
        if (!slot.found_existing) slot.value_ptr.* = seen.count();
        id.* = slot.value_ptr.*;
        if (id.* <= left_unique) shared = true;
    }
    return shared;
}

fn appendChanged(output: *std.ArrayList(Edit), left: [][]const u8, right: [][]const u8) void {
    for (left) |line| output.appendAssumeCapacity(.{ .kind = .remove, .line = line });
    for (right) |line| output.appendAssumeCapacity(.{ .kind = .add, .line = line });
}

fn assemble(allocator: Allocator, output: *std.ArrayList(Edit), left: [][]const u8, right: [][]const u8) Error!void {
    const ids = try allocator.alloc(u32, left.len + right.len);
    defer allocator.free(ids);
    if (!try intern(allocator, left, right, ids)) return appendChanged(output, left, right);
    const before = ids[0..left.len];
    const after = ids[left.len..];
    var trace: std.ArrayList([]i32) = .empty;
    defer trace.deinit(allocator);
    defer for (trace.items) |row| allocator.free(row);
    var remaining: usize = max_trace_cells;
    var comparisons: usize = max_comparisons;
    const width: i32 = @intCast(left.len);
    const height: i32 = @intCast(right.len);

    for (0..ids.len + 1) |distance| {
        const rowsize = distance + 1;
        if (rowsize > remaining) return error.DiffComplexityExceeded;
        remaining -= rowsize;
        try trace.ensureUnusedCapacity(allocator, 1);
        const row = try allocator.alloc(i32, rowsize);
        trace.appendAssumeCapacity(row);
        for (row, 0..) |*endpoint, index| {
            const diagonal = diagonalAt(distance, index);
            var x = if (distance == 0) 0 else choose(trace.items[distance - 1], index, diagonal, width, height).x;
            if (x < 0) {
                endpoint.* = -1;
                continue;
            }
            var y = x - diagonal;
            while (x < width and y < height) {
                if (comparisons == 0) return error.DiffComplexityExceeded;
                comparisons -= 1;
                if (before[@intCast(x)] != after[@intCast(y)]) break;
                x += 1;
                y += 1;
            }
            endpoint.* = x;
            if (x == width and y == height) {
                rewind(output, left, right, trace.items, index);
                return;
            }
        }
    }
    return error.DiffComplexityExceeded;
}

const Previous = struct { x: i32, deleted: bool };

fn choose(prior: []const i32, index: usize, diagonal: i32, width: i32, height: i32) Previous {
    var insertion: i32 = -1;
    if (index < prior.len) {
        const x = prior[index];
        if (x >= 0 and x - diagonal <= height) insertion = x;
    }
    var deletion: i32 = -1;
    if (index > 0) {
        const x = prior[index - 1];
        if (x >= 0 and x < width) deletion = x + 1;
    }
    return if (deletion >= insertion) .{ .x = deletion, .deleted = true } else .{ .x = insertion, .deleted = false };
}

fn diagonalAt(distance: usize, index: usize) i32 {
    return 2 * @as(i32, @intCast(index)) - @as(i32, @intCast(distance));
}

fn rewind(output: *std.ArrayList(Edit), left: [][]const u8, right: [][]const u8, trace: [][]i32, last_index: usize) void {
    const start = output.items.len;
    const width: i32 = @intCast(left.len);
    const height: i32 = @intCast(right.len);
    var x = width;
    var y = height;
    var distance = trace.len - 1;
    var index = last_index;
    while (distance > 0) : (distance -= 1) {
        const diagonal = diagonalAt(distance, index);
        const previous = choose(trace[distance - 1], index, diagonal, width, height);
        while (x > previous.x) {
            x -= 1;
            y -= 1;
            output.appendAssumeCapacity(.{ .kind = .keep, .line = left[@intCast(x)] });
        }
        if (previous.deleted) {
            x -= 1;
            index -= 1;
            output.appendAssumeCapacity(.{ .kind = .remove, .line = left[@intCast(x)] });
        } else {
            y -= 1;
            output.appendAssumeCapacity(.{ .kind = .add, .line = right[@intCast(y)] });
        }
    }
    while (x > 0) {
        x -= 1;
        output.appendAssumeCapacity(.{ .kind = .keep, .line = left[@intCast(x)] });
    }
    std.mem.reverse(Edit, output.items[start..]);
}

test "bounded shortest edit scripts reconstruct repeated lines and attain the LCS distance" {
    const allocator = std.testing.allocator;
    for (1..64) |first| for (1..64) |second| {
        var before: [10]u8 = undefined;
        var after: [10]u8 = undefined;
        const left_len = std.math.log2_int(usize, first);
        const right_len = std.math.log2_int(usize, second);
        for (0..left_len) |index| {
            before[index * 2] = 'a' + @as(u8, @intCast((first >> @intCast(index)) & 1));
            before[index * 2 + 1] = '\n';
        }
        for (0..right_len) |index| {
            after[index * 2] = 'a' + @as(u8, @intCast((second >> @intCast(index)) & 1));
            after[index * 2 + 1] = '\n';
        }
        var common: [6][6]u8 = @splat(@splat(0));
        for (0..left_len) |left| for (0..right_len) |right| {
            common[left + 1][right + 1] = if (before[left * 2] == after[right * 2])
                common[left][right] + 1
            else
                @max(common[left + 1][right], common[left][right + 1]);
        };

        const script = try edits(allocator, before[0 .. left_len * 2], after[0 .. right_len * 2]);
        defer allocator.free(script);
        var x: usize = 0;
        var y: usize = 0;
        var changed: usize = 0;
        for (script) |edit| {
            if (edit.kind != .add) {
                try std.testing.expect(x < left_len);
                try std.testing.expectEqualSlices(u8, before[x * 2 ..][0..2], edit.line);
                x += 1;
            }
            if (edit.kind != .remove) {
                try std.testing.expect(y < right_len);
                try std.testing.expectEqualSlices(u8, after[y * 2 ..][0..2], edit.line);
                y += 1;
            }
            if (edit.kind != .keep) changed += 1;
        }
        try std.testing.expectEqual(left_len, x);
        try std.testing.expectEqual(right_len, y);
        try std.testing.expectEqual(left_len + right_len - 2 * @as(usize, common[left_len][right_len]), changed);
    };
}
