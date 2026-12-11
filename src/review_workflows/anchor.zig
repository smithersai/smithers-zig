//! Anchor findings against the captured unified diff.
const std = @import("std");
const model = @import("model.zig");
const text = @import("text.zig");
const Allocator = std.mem.Allocator;
const Error = model.Error;

const safe_integer = 9_007_199_254_740_991;
const Line = struct { number: u64, content: []const u8 };
const Hunk = struct { old: std.ArrayList(Line) = .empty, new: std.ArrayList(Line) = .empty };
const Cursor = struct { old: u64, new: u64 };
const Match = struct { start: u64, end: u64 };

pub const Diff = struct {
    hunks: []const Hunk,

    /// The lines borrow from the immutable prepared diff.
    pub fn parse(arena: Allocator, input: []const u8) Error!Diff {
        if (!std.unicode.utf8ValidateSlice(input)) return error.InvalidDiff;
        var output: std.ArrayList(Hunk) = .empty;
        var position: Cursor = .{ .old = 0, .new = 0 };
        var lines = std.mem.splitScalar(u8, input, '\n');
        while (lines.next()) |line| {
            if (try header(line)) |starts| {
                position = starts;
                try output.append(arena, .{});
                continue;
            }
            if (output.items.len == 0 or line.len == 0) continue;
            const hunk = &output.items[output.items.len - 1];
            const content = code(line[1..]);
            if (line[0] == ' ' or line[0] == '-') {
                if (position.old > safe_integer) return error.InvalidDiff;
                try hunk.old.append(arena, .{ .number = position.old, .content = content });
                position.old += 1;
            }
            if (line[0] == ' ' or line[0] == '+') {
                if (position.new > safe_integer) return error.InvalidDiff;
                try hunk.new.append(arena, .{ .number = position.new, .content = content });
                position.new += 1;
            }
        }
        return .{ .hunks = output.items };
    }

    pub fn finding(diff: Diff, allocator: Allocator, comparisons: *usize, comment: model.Comment) Error!model.Comment {
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        var target: std.ArrayList([]const u8) = .empty;
        var lines = std.mem.splitScalar(u8, comment.existingCode, '\n');
        while (lines.next()) |raw| {
            const line = code(raw);
            if (line.len > 0) try target.append(arena, line);
        }
        var new: Matches = .{};
        var old: Matches = .{};
        if (target.items.len > 0) {
            const table = try failureTable(arena, comparisons, target.items);
            for (diff.hunks) |hunk| {
                new = try collect(comparisons, hunk.new.items, target.items, table, new, 2);
                if (new.count >= 2) break;
            }
            if (new.count == 0) {
                for (diff.hunks) |hunk| {
                    old = try collect(comparisons, hunk.old.items, target.items, table, old, 1);
                    if (old.count > 0) return located(comment, 0, 0);
                }
            }
        }
        const start = if (comment.startLine > 0) comment.startLine else comment.endLine;
        const end = @max(comment.endLine, start);
        if (start > 0) {
            for (diff.hunks) |hunk| {
                const side = hunk.new.items;
                if (side.len == 0 or side[0].number == 0) continue;
                if (start >= @as(f64, @floatFromInt(side[0].number)) and end <= @as(f64, @floatFromInt(side[side.len - 1].number)))
                    return located(comment, start, end);
            }
        }
        if (new.count == 1) return located(comment, @floatFromInt(new.match.start), @floatFromInt(new.match.end));
        return located(comment, 0, 0);
    }
};

fn located(comment: model.Comment, start: f64, end: f64) model.Comment {
    var output = comment;
    output.startLine = start;
    output.endLine = end;
    return output;
}

fn code(line: []const u8) []const u8 {
    const clean = text.trim(line);
    if (clean.len > 0 and (clean[0] == '+' or clean[0] == '-')) return text.trim(clean[1..]);
    return clean;
}

fn header(line: []const u8) Error!?Cursor {
    if (!std.mem.startsWith(u8, line, "@@ -")) return null;
    var rest = line[4..];
    const old = (try count(&rest)) orelse return null;
    if (!stripCount(&rest) or !std.mem.startsWith(u8, rest, " +")) return null;
    rest = rest[2..];
    const new = (try count(&rest)) orelse return null;
    if (!stripCount(&rest) or !std.mem.startsWith(u8, rest, " @@")) return null;
    return .{ .old = old, .new = new };
}

fn numeral(rest: *[]const u8) []const u8 {
    const size = for (rest.*, 0..) |byte, index| {
        if (!std.ascii.isDigit(byte)) break index;
    } else rest.len;
    const consumed = rest.*[0..size];
    rest.* = rest.*[size..];
    return consumed;
}

fn count(rest: *[]const u8) Error!?u64 {
    const digits = numeral(rest);
    if (digits.len == 0) return null;
    const number = std.fmt.parseInt(u64, digits, 10) catch return error.InvalidDiff;
    if (number > safe_integer) return error.InvalidDiff;
    return number;
}

fn stripCount(rest: *[]const u8) bool {
    if (!std.mem.startsWith(u8, rest.*, ",")) return true;
    rest.* = rest.*[1..];
    return numeral(rest).len > 0;
}

const Matches = struct { count: u8 = 0, match: Match = undefined };

fn same(comparisons: *usize, left: []const u8, right: []const u8) Error!bool {
    const cost = 1 + @min(left.len, right.len) / 16;
    if (cost > comparisons.*) return error.ReviewLimit;
    comparisons.* -= cost;
    return std.mem.eql(u8, left, right);
}

fn failureTable(arena: Allocator, comparisons: *usize, target: []const []const u8) Error![]usize {
    const table = try arena.alloc(usize, target.len);
    table[0] = 0;
    var matched: usize = 0;
    for (1..target.len) |index| {
        while (matched > 0 and !(try same(comparisons, target[index], target[matched]))) {
            matched = table[matched - 1];
        }
        if (try same(comparisons, target[index], target[matched])) matched += 1;
        table[index] = matched;
    }
    return table;
}

fn collect(
    comparisons: *usize,
    side: []const Line,
    target: []const []const u8,
    table: []const usize,
    previous: Matches,
    limit: u8,
) Error!Matches {
    var output = previous;
    var matched: usize = 0;
    for (side, 0..) |line, index| {
        while (matched > 0 and !(try same(comparisons, line.content, target[matched]))) {
            matched = table[matched - 1];
        }
        if (try same(comparisons, line.content, target[matched])) matched += 1;
        if (matched == target.len) {
            output.match = .{ .start = side[index + 1 - target.len].number, .end = line.number };
            output.count += 1;
            if (output.count == limit) break;
            matched = table[matched - 1];
        }
    }
    return output;
}
