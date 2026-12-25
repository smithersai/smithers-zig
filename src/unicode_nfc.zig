//! Unicode Normalization Form C using pinned UCD tables and algorithmic Hangul.
const std = @import("std");
const ucd = @import("unicode_nfc/ucd.zig");
const search_ucd = @import("unicode_nfc/search_ucd.zig");
const Allocator = std.mem.Allocator;

pub const version = "16.0.0";
pub const Error = Allocator.Error || error{InvalidText};

const Point = struct {
    value: u21,
    class: u8,

    fn lessThan(_: void, lhs: Point, rhs: Point) bool {
        return lhs.class < rhs.class;
    }
};

const syllable_base = 0xac00;
const leading_base = 0x1100;
const vowel_base = 0x1161;
const trailing_base = 0x11a7;
const leading_count = 19;
const vowel_count = 21;
const trailing_count = 28;
const syllables_per_initial = vowel_count * trailing_count;
const syllable_count = leading_count * syllables_per_initial;

pub fn normalize(allocator: Allocator, text: []const u8) Error![]u8 {
    return normalizeForm(allocator, text, .canonical, combiningClass);
}

/// Canonical composition with caller-supplied combining classes, for callers
/// pinned to a later Unicode version whose decompositions are unchanged.
pub fn normalizeWithClasses(allocator: Allocator, text: []const u8, comptime classOf: fn (u21) u8) Error![]u8 {
    return normalizeForm(allocator, text, .canonical, classOf);
}

pub fn normalizeCompatibility(allocator: Allocator, text: []const u8) Error![]u8 {
    return normalizeForm(allocator, text, .compatibility, combiningClass);
}

const Form = enum { canonical, compatibility };

fn normalizeForm(allocator: Allocator, text: []const u8, comptime form: Form, comptime classOf: fn (u21) u8) Error![]u8 {
    for (text) |byte| {
        if (!std.ascii.isAscii(byte)) break;
    } else return allocator.dupe(u8, text);
    const view = std.unicode.Utf8View.init(text) catch return error.InvalidText;
    var cursor = view.iterator();
    var points: std.ArrayList(Point) = .empty;
    defer points.deinit(allocator);
    while (cursor.nextCodepoint()) |character| {
        if (form == .compatibility) {
            if (std.sort.binarySearch(search_ucd.Mapping, &search_ucd.mappings, character, compareMapping)) |index| {
                const entry = search_ucd.mappings[index];
                for (search_ucd.points[entry.offset..][0..entry.len]) |component| {
                    try points.append(allocator, .{ .value = component, .class = classOf(component) });
                }
                continue;
            }
        }
        try decompose(allocator, &points, character, classOf);
    }

    var start: usize = 0;
    for (points.items, 0..) |point, i| {
        if (point.class != 0) continue;
        std.mem.sort(Point, points.items[start..i], {}, Point.lessThan);
        start = i + 1;
    }
    std.mem.sort(Point, points.items[start..], {}, Point.lessThan);
    points.items.len = compose(points.items);

    var result: std.ArrayList(u8) = .empty;
    defer result.deinit(allocator);
    for (points.items) |point| {
        var bytes: [4]u8 = undefined;
        const len = std.unicode.utf8Encode(point.value, &bytes) catch return error.InvalidText;
        try result.appendSlice(allocator, bytes[0..len]);
    }
    return result.toOwnedSlice(allocator);
}

fn decompose(allocator: Allocator, points: *std.ArrayList(Point), character: u21, comptime classOf: fn (u21) u8) Allocator.Error!void {
    if (character >= syllable_base and character < syllable_base + syllable_count) {
        const syllable = character - syllable_base;
        const initial = leading_base + syllable / syllables_per_initial;
        const medial = vowel_base + (syllable % syllables_per_initial) / trailing_count;
        const final = syllable % trailing_count;
        try points.append(allocator, .{ .value = initial, .class = 0 });
        try points.append(allocator, .{ .value = medial, .class = 0 });
        if (final != 0) try points.append(allocator, .{ .value = trailing_base + final, .class = 0 });
        return;
    }
    if (std.sort.binarySearch(ucd.Decomposition, &ucd.decompositions, character, compareDecomposition)) |index| {
        const decomposition = ucd.decompositions[index];
        for (decomposition.parts[0..decomposition.len]) |component|
            try points.append(allocator, .{ .value = component, .class = classOf(component) });
        return;
    }
    try points.append(allocator, .{ .value = character, .class = classOf(character) });
}

fn compose(points: []Point) usize {
    var starter: ?usize = null;
    var last_class: u8 = 0;
    var written: usize = 0;
    for (points) |point| {
        if (starter) |position| {
            if (last_class == 0 or last_class < point.class) {
                if (composePair(points[position].value, point.value)) |replacement| {
                    points[position].value = replacement;
                    continue;
                }
            }
        }
        if (point.class == 0) starter = written;
        last_class = point.class;
        points[written] = point;
        written += 1;
    }
    return written;
}

fn composePair(left: u21, right: u21) ?u21 {
    if (left >= leading_base and left < leading_base + leading_count and
        right >= vowel_base and right < vowel_base + vowel_count)
    {
        return syllable_base + (left - leading_base) * syllables_per_initial + (right - vowel_base) * trailing_count;
    }
    if (left >= syllable_base and left < syllable_base + syllable_count and
        (left - syllable_base) % trailing_count == 0 and
        right > trailing_base and right < trailing_base + trailing_count)
    {
        return left + right - trailing_base;
    }
    const pair = (@as(u42, left) << 21) | @as(u42, right);
    const index = std.sort.binarySearch(ucd.Composition, &ucd.compositions, pair, comparePair) orelse return null;
    return ucd.compositions[index].point;
}

pub fn combiningClass(character: u21) u8 {
    const index = std.sort.binarySearch(ucd.Class, &ucd.classes, character, compareClass) orelse return 0;
    return ucd.classes[index].value;
}

fn compareClass(key: u21, entry: ucd.Class) std.math.Order {
    return std.math.order(key, entry.point);
}

fn compareDecomposition(key: u21, entry: ucd.Decomposition) std.math.Order {
    return std.math.order(key, entry.point);
}

fn compareMapping(key: u21, entry: search_ucd.Mapping) std.math.Order {
    return std.math.order(key, entry.point);
}

pub fn isLetterOrNumber(point: u21) bool {
    return std.sort.binarySearch(search_ucd.Range, &search_ucd.letters_and_numbers, point, compareRange) != null;
}

fn compareRange(point: u21, entry: search_ucd.Range) std.math.Order {
    if (point < entry.first) return .lt;
    if (point > entry.last) return .gt;
    return .eq;
}

fn comparePair(key: u42, entry: ucd.Composition) std.math.Order {
    return std.math.order(key, entry.pair);
}

test "normalization reorders marks, preserves equal-class blocking, and composes Hangul" {
    const allocator = std.testing.allocator;
    for ([_][]const u8{ "e\u{0301}", "A\u{0315}\u{0300}", "\u{1100}\u{1161}\u{11a8}", "Q\u{030c}", "\u{0344}", "A\u{0301}\u{030a}" }, [_][]const u8{ "é", "À\u{0315}", "각", "Q\u{030c}", "\u{0308}\u{0301}", "Á\u{030a}" }) |original, expected| {
        const normalized = try normalize(allocator, original);
        defer allocator.free(normalized);
        try std.testing.expectEqualStrings(expected, normalized);
    }
    try std.testing.expectError(error.InvalidText, normalize(allocator, "\xed\xa0\x80"));
}

test "compatibility normalization expands formatting variants and selects Unicode letter and number categories" {
    const allocator = std.testing.allocator;
    const normalized = try normalizeCompatibility(allocator, "ℌＡﬃ ｶﾞ ① \u{00a0}e\u{0301}");
    defer allocator.free(normalized);
    try std.testing.expectEqualStrings("HAffi ガ 1  é", normalized);
    try std.testing.expect(isLetterOrNumber(0x00e9));
    try std.testing.expect(isLetterOrNumber(0x2163));
    try std.testing.expect(!isLetterOrNumber(0x0301));
    try std.testing.expect(!isLetterOrNumber(0x1f600));
}
