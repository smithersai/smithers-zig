//! Slack, Markdown and bare link scanning without a runtime regex dependency.
const std = @import("std");
const text = @import("text.zig");

const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || error{InvalidText};
pub const Link = struct { url: []const u8, label: ?[]const u8 = null };

const Found = struct { link: Link, start: usize, end: usize, consumed: usize, bare: bool = false };

const Cursor = struct {
    input: []const u8,
    at: usize = 0,

    fn next(cursor: *Cursor) ?Found {
        while (cursor.at < cursor.input.len) {
            const start = cursor.at;
            const rest = cursor.input[start..];
            cursor.at += 1;
            const found = (switch (rest[0]) {
                '<' => slack(rest),
                '[' => markdown(rest),
                'h', 'H' => bare(cursor.input, start),
                else => null,
            }) orelse continue;
            cursor.at = start + found.consumed;
            var result = found;
            result.start = start;
            result.end += start;
            return result;
        }
        return null;
    }
};

/// The slice is owned by the caller. The link strings borrow input.
pub fn links(allocator: Allocator, input: []const u8) Error![]Link {
    var cursor = try scan(input);
    var found: std.StringArrayHashMapUnmanaged(?[]const u8) = .empty;
    defer found.deinit(allocator);
    while (cursor.next()) |match| {
        const entry = try found.getOrPut(allocator, match.link.url);
        if (!entry.found_existing or entry.value_ptr.* == null) entry.value_ptr.* = match.link.label;
    }
    const result = try allocator.alloc(Link, found.count());
    for (result, found.keys(), found.values()) |*link, url, label| link.* = .{ .url = url, .label = label };
    return result;
}

pub const Projection = enum { prose, words, outside_links };

/// The caller owns the projected bytes. Link labels remain prose.
pub fn project(allocator: Allocator, input: []const u8, mode: Projection) Error![]u8 {
    var cursor = try scan(input);
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    var at: usize = 0;
    while (cursor.next()) |match| {
        try output.appendSlice(allocator, input[at..match.start]);
        try output.append(allocator, ' ');
        if (mode != .outside_links and !match.bare) {
            if (match.link.label) |label| try output.appendSlice(allocator, label);
            try output.append(allocator, ' ');
        } else if (mode == .words and match.bare) {
            try output.appendSlice(allocator, "link ");
        }
        at = match.end;
    }
    try output.appendSlice(allocator, input[at..]);
    return output.toOwnedSlice(allocator);
}

fn scan(input: []const u8) Error!Cursor {
    if (!std.unicode.utf8ValidateSlice(input)) return error.InvalidText;
    return .{ .input = input };
}

pub fn schemeEnd(input: []const u8) ?usize {
    if (input.len == 0 or !std.ascii.isAlphabetic(input[0])) return null;
    for (input[1..], 1..) |char, index| {
        if (char == ':') return index + 1;
        if (!std.ascii.isAlphanumeric(char) and std.mem.findScalar(u8, "+.-", char) == null) return null;
    }
    return null;
}

fn slack(rest: []const u8) ?Found {
    const scheme = 1 + (schemeEnd(rest[1..]) orelse return null);
    const end = extend(rest, scheme, "|<>");
    if (end == scheme or end == rest.len) return null;
    const url = rest[1..end];
    if (rest[end] == '>') return .{ .link = .{ .url = url }, .start = 0, .end = end + 1, .consumed = end + 1 };
    if (rest[end] != '|') return null;
    const close = std.mem.findAnyPos(u8, rest, end + 1, "<>") orelse return null;
    if (rest[close] != '>') return null;
    return .{ .link = .{ .url = url, .label = trimLabel(rest[end + 1 .. close]) }, .start = 0, .end = close + 1, .consumed = close + 1 };
}

fn markdown(rest: []const u8) ?Found {
    const close = std.mem.findAnyPos(u8, rest, 1, "[]") orelse return null;
    if (rest[close] != ']' or rest.len - close <= 2 or rest[close + 1] != '(') return null;
    const start = close + 2;
    var at = start;
    while (at < rest.len) {
        at = extend(rest, at, "()[");
        if (at == rest.len) return null;
        if (rest[at] == ')' and at != start) {
            return .{
                .link = .{ .url = rest[start..at], .label = trimLabel(rest[1..close]) },
                .start = 0,
                .end = at + 1,
                .consumed = at + 1,
            };
        }
        if (rest[at] != '(') return null;
        at = extend(rest, at + 1, "()[");
        if (at == rest.len or rest[at] != ')') return null;
        at += 1;
    }
    return null;
}

fn bare(input: []const u8, start: usize) ?Found {
    const rest = input[start..];
    const prefix: usize =
        if (std.ascii.startsWithIgnoreCase(rest, "https://")) 8 else if (std.ascii.startsWithIgnoreCase(rest, "http://")) 7 else return null;
    const consume = extend(rest, prefix, "<>");
    if (consume == prefix) return null;
    const end = trimBare(input, start, rest[0..consume]);
    return .{ .link = .{ .url = rest[0..end] }, .start = 0, .end = end, .consumed = consume, .bare = true };
}

fn extend(input: []const u8, start: usize, forbidden: []const u8) usize {
    var iter = std.unicode.Utf8View.initUnchecked(input[start..]).iterator();
    while (true) {
        const point_start = iter.i;
        const point = iter.nextCodepoint() orelse return input.len;
        if (text.whitespace(point) or (point < 128 and std.mem.findScalar(u8, forbidden, @intCast(point)) != null)) return start + point_start;
    }
}

fn trimLabel(input: []const u8) ?[]const u8 {
    const useful = text.trim(input) orelse return null;
    return if (useful.len == 0) null else useful;
}

fn trimBare(input: []const u8, start: usize, raw: []const u8) usize {
    var open: isize = 0;
    for (raw) |char| {
        if (char == '(') open += 1;
        if (char == ')') open -= 1;
    }
    var first = start;
    while (first > 0 and std.mem.findScalar(u8, "`*_{", input[first - 1]) != null) first -= 1;
    const wrappers = input[first..start];
    var matching: usize = 0;
    var end = raw.len;
    while (end > 0) {
        const last = raw[end - 1];
        const wrapper = if (std.mem.findScalar(u8, "`*_}", last) != null)
            std.mem.findScalarPos(u8, wrappers, matching, if (last == '}') '{' else last)
        else
            null;
        if (wrapper == null and !(last == ')' and open < 0) and std.mem.findScalar(u8, ".,;:!?'\"]", last) == null) break;
        if (wrapper) |position| matching = position + 1;
        if (last == ')') open += 1;
        end -= 1;
    }
    return end;
}
