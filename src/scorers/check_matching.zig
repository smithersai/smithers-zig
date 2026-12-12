//! Unicode literal phrases and the host port for regular-expression matches.
const std = @import("std");
const unicode = @import("check_unicode.zig");
const text = @import("text.zig");

const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || error{ InvalidText, InvalidMatch };

pub const Range = struct {
    start: usize,
    end: usize,

    pub fn view(range: Range, input: []const u8) []const u8 {
        return input[range.start..range.end];
    }
};

pub const Match = struct { whole: Range, capture: ?Range = null };
pub const Matcher = struct {
    context: ?*anyopaque,
    display: []const u8,
    find: *const fn (?*anyopaque, Allocator, []const u8, usize) Error!?Match,
};
pub const Pattern = union(enum) { literal: []const u8, matcher: Matcher };
pub const Mode = enum { whole, substring, start };

/// Its byte offsets refer to the typography-folded source.
pub const Source = struct {
    bytes: []const u8,
    units: []const u21,
    offsets: []const usize,

    pub fn init(arena: Allocator, input: []const u8) Error!Source {
        const bytes = try foldTypography(arena, input);
        var units: std.ArrayList(u21) = .empty;
        defer units.deinit(arena);
        var offsets: std.ArrayList(usize) = .empty;
        defer offsets.deinit(arena);
        var iterator = std.unicode.Wtf8View.initUnchecked(bytes).iterator();
        var whitespace = false;
        while (true) {
            const start = iterator.i;
            const point = iterator.nextCodepoint() orelse break;
            const spacing = text.whitespace(point);
            if (!spacing or !whitespace) {
                try units.append(arena, if (spacing) ' ' else point);
                try offsets.append(arena, start);
            }
            whitespace = spacing;
        }
        try offsets.append(arena, bytes.len);
        const points = try units.toOwnedSlice(arena);
        errdefer arena.free(points);
        return .{ .bytes = bytes, .units = points, .offsets = try offsets.toOwnedSlice(arena) };
    }

    pub fn opener(source: Source) usize {
        var start: usize = 0;
        while (start < source.units.len and (source.units[start] == ' ' or unicode.isLeading(source.units[start]))) : (start += 1) {}
        return start;
    }
};

pub const Search = struct {
    source: Source,
    needle: union(enum) { literal: Literal, matcher: Matcher },
    at: usize = 0,
    finished: bool = false,

    pub fn init(arena: Allocator, source: Source, pattern: Pattern, mode: Mode) Error!Search {
        switch (pattern) {
            .matcher => |matcher| return .{ .source = source, .needle = .{ .matcher = matcher } },
            .literal => |literal| {
                const adjusted = if (mode == .whole) literal else trim(literal) orelse return error.InvalidText;
                const normalized = try Source.init(arena, adjusted);
                const points = try arena.alloc(u21, normalized.units.len);
                for (points, normalized.units) |*out, point| out.* = unicode.fold(point);
                const failure = try arena.alloc(usize, points.len);
                prefixTable(points, failure);
                const first = if (normalized.units.len == 0) 0 else normalized.units[0];
                const last = if (normalized.units.len == 0) 0 else normalized.units[normalized.units.len - 1];
                return .{
                    .source = source,
                    .needle = .{ .literal = .{
                        .points = points,
                        .failure = failure,
                        .mode = mode,
                        .word_start = mode == .whole and first <= 0xffff and wordChar(first),
                        .word_end = mode == .start or (mode == .whole and last <= 0xffff and wordChar(last)),
                    } },
                    .at = if (mode == .start) source.opener() else 0,
                };
            },
        }
    }

    pub fn next(search: *Search, allocator: Allocator) Error!?Match {
        if (search.finished) return null;
        switch (search.needle) {
            .matcher => |matcher| {
                const result = try find(matcher, allocator, search.source.bytes, search.at) orelse return null;
                search.finished = result.whole.start == search.source.bytes.len;
                search.at = advance(search.source.bytes, result.whole);
                return result;
            },
            .literal => |literal| {
                if (literal.points.len == 0) return null;
                const result = literal.next(search.source, search.at) orelse return null;
                search.at = result.end;
                search.finished = literal.mode == .start;
                return .{ .whole = .{ .start = search.source.offsets[result.start], .end = search.source.offsets[result.end] } };
            },
        }
    }
};

pub fn find(matcher: Matcher, allocator: Allocator, input: []const u8, start: usize) Error!?Match {
    if (start > input.len) return null;
    const match = try matcher.find(matcher.context, allocator, input, start) orelse return null;
    if (!validRange(input, match.whole) or match.whole.start < start) return error.InvalidMatch;
    if (match.capture) |capture| {
        if (!validRange(input, capture)) return error.InvalidMatch;
    }
    return match;
}

pub fn advance(input: []const u8, range: Range) usize {
    if (range.end != range.start) return range.end;
    if (range.end == input.len) return input.len + 1;
    var next = range.end + 1;
    while (next < input.len and input[next] & 0xc0 == 0x80) next += 1;
    return next;
}

fn validRange(input: []const u8, range: Range) bool {
    return range.start <= range.end and range.end <= input.len and
        (range.start == input.len or input[range.start] & 0xc0 != 0x80) and
        (range.end == input.len or input[range.end] & 0xc0 != 0x80);
}

const Literal = struct {
    points: []const u21,
    failure: []const usize,
    mode: Mode,
    word_start: bool,
    word_end: bool,

    fn next(literal: Literal, source: Source, from: usize) ?Range {
        if (source.units.len - from < literal.points.len) return null;
        if (literal.mode == .start) {
            const end = from + literal.points.len;
            for (source.units[from..end], literal.points) |point, expected| {
                if (unicode.fold(point) != expected) return null;
            }
            if (!literal.boundaries(source.units, from, end)) return null;
            return .{ .start = from, .end = end };
        }
        var matched: usize = 0;
        for (source.units[from..], from + 1..) |rune, end| {
            const point = unicode.fold(rune);
            while (matched > 0 and point != literal.points[matched]) matched = literal.failure[matched - 1];
            if (point != literal.points[matched]) continue;
            matched += 1;
            if (matched != literal.points.len) continue;
            const start = end - matched;
            if (literal.boundaries(source.units, start, end)) return .{ .start = start, .end = end };
            matched = literal.failure[matched - 1];
        }
        return null;
    }

    fn boundaries(literal: Literal, units: []const u21, start: usize, end: usize) bool {
        return (!literal.word_start or start == 0 or !wordChar(unicode.fold(units[start - 1]))) and
            (!literal.word_end or end == units.len or !wordChar(unicode.fold(units[end])));
    }
};

fn prefixTable(points: []const u21, failure: []usize) void {
    if (points.len == 0) return;
    failure[0] = 0;
    var matched: usize = 0;
    for (points[1..], 1..) |point, index| {
        while (matched > 0 and point != points[matched]) matched = failure[matched - 1];
        if (point == points[matched]) matched += 1;
        failure[index] = matched;
    }
}

fn wordChar(point: u21) bool {
    return point == '_' or unicode.isLetterOrNumber(point);
}

fn foldTypography(allocator: Allocator, bytes: []const u8) Error![]u8 {
    var cursor = (std.unicode.Wtf8View.init(bytes) catch return error.InvalidText).iterator();
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(allocator);
    while (cursor.nextCodepointSlice()) |slice| {
        const point = std.unicode.wtf8Decode(slice) catch return error.InvalidText;
        switch (point) {
            0x2018, 0x2019, 0x02bc => try output.append(allocator, '\''),
            0x201c, 0x201d => try output.append(allocator, '"'),
            else => try output.appendSlice(allocator, slice),
        }
    }
    return output.toOwnedSlice(allocator);
}

fn trim(bytes: []const u8) ?[]const u8 {
    var cursor = (std.unicode.Wtf8View.init(bytes) catch return null).iterator();
    var first: ?usize = null;
    var end: usize = 0;
    while (true) {
        const start = cursor.i;
        const point = cursor.nextCodepoint() orelse break;
        if (text.whitespace(point)) continue;
        first = first orelse start;
        end = cursor.i;
    }
    return bytes[first orelse end .. end];
}
