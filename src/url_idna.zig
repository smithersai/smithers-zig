//! UTS #46 nontransitional ToASCII for non-strict HTTP URL host validation.
const std = @import("std");
const unicode_nfc = @import("unicode_nfc.zig");
const data = @import("url_idna/data.zig");
const punycode = @import("url_idna/punycode.zig");
const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || error{InvalidDomain};
pub const max_input_bytes = 6144;

comptime {
    if (!std.mem.eql(u8, data.version, unicode_nfc.version)) @compileError("IDNA and NFC must use the same Unicode release");
}

/// Returns owned ASCII. The URL parser separately checks forbidden host
/// bytes and the numeric host grammar. This profile omits DNS length and
/// hyphen checks, and enables ContextJ and Bidi checks.
pub fn toAscii(allocator: Allocator, domain: []const u8) Error![]u8 {
    if (domain.len > max_input_bytes) return error.InvalidDomain;
    var mapped: std.ArrayList(u8) = .empty;
    defer mapped.deinit(allocator);
    const view = std.unicode.Utf8View.init(domain) catch return error.InvalidDomain;
    var iterator = view.iterator();
    while (iterator.nextCodepoint()) |point| {
        const entry = mapping(point);
        switch (entry.status) {
            .ignored => {},
            .valid, .disallowed => try appendPoint(allocator, &mapped, point),
            .mapped => for (data.mapped[entry.offset..][0..entry.len]) |replacement| try appendPoint(allocator, &mapped, replacement),
        }
    }
    const normalized = try normalize(allocator, mapped.items);
    defer allocator.free(normalized);
    var result: std.ArrayList(u8) = .empty;
    defer result.deinit(allocator);
    var labels = std.mem.splitScalar(u8, normalized, '.');
    var bidi: BidiDomain = .{};
    while (labels.next()) |label| {
        if (std.mem.startsWith(u8, label, "xn--")) {
            const points = try punycode.decode(allocator, label[4..]);
            defer allocator.free(points);
            if (!containsNonAscii(points)) return error.InvalidDomain;
            try checkDecodedNfc(allocator, points);
            try appendLabel(allocator, &result, points, &bidi);
        } else if (label.len != 0) {
            var decoded: std.ArrayList(u21) = .empty;
            defer decoded.deinit(allocator);
            var chars = std.unicode.Utf8View.initUnchecked(label).iterator();
            while (chars.nextCodepoint()) |point| try decoded.append(allocator, point);
            try appendLabel(allocator, &result, decoded.items, &bidi);
        }
        if (labels.index != null) try result.append(allocator, '.');
    }
    if (bidi.has_rtl and bidi.invalid_label) return error.InvalidDomain;
    return result.toOwnedSlice(allocator);
}

fn checkDecodedNfc(allocator: Allocator, points: []const u21) Error!void {
    var decoded: std.ArrayList(u8) = .empty;
    defer decoded.deinit(allocator);
    for (points) |point| try appendPoint(allocator, &decoded, point);
    const normalized = try normalize(allocator, decoded.items);
    defer allocator.free(normalized);
    if (!std.mem.eql(u8, normalized, decoded.items)) return error.InvalidDomain;
}

fn normalize(allocator: Allocator, bytes: []const u8) Error![]u8 {
    return unicode_nfc.normalize(allocator, bytes) catch |err| switch (err) {
        error.InvalidText => error.InvalidDomain,
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn appendLabel(allocator: Allocator, result: *std.ArrayList(u8), points: []const u21, bidi: *BidiDomain) Error!void {
    if (std.mem.startsWith(u21, points, &.{ 'x', 'n', '-', '-' })) return error.InvalidDomain;
    if (std.sort.binarySearch(data.Interval, &data.marks, points[0], compareInterval) != null) return error.InvalidDomain;
    var previous_join: data.Join = .other;
    var previous: u21 = 0;
    var direction: BidiLabel = .{ .first = bidiClass(points[0]) };
    for (points, 0..) |point, index| {
        if (point == '.' or mapping(point).status != .valid) return error.InvalidDomain;
        if (point == 0x200c or point == 0x200d) {
            if (unicode_nfc.combiningClass(previous) != 9 and
                (point == 0x200d or !validJoin(previous_join, points[index + 1 ..]))) return error.InvalidDomain;
        }
        const join = joining(point);
        if (join != .t) previous_join = join;
        previous = point;
        direction.add(bidiClass(point));
    }
    bidi.has_rtl = bidi.has_rtl or direction.has_rtl;
    bidi.invalid_label = bidi.invalid_label or !direction.valid();
    if (containsNonAscii(points)) {
        try result.appendSlice(allocator, "xn--");
        try punycode.encode(allocator, result, points);
    } else {
        for (points) |point| try result.append(allocator, @intCast(point));
    }
}

fn validJoin(before: data.Join, after: []const u21) bool {
    if (before != .l and before != .d) return false;
    for (after) |point| {
        const join = joining(point);
        if (join != .t) return join == .r or join == .d;
    }
    return false;
}

const BidiDomain = struct { has_rtl: bool = false, invalid_label: bool = false };
const BidiLabel = struct {
    first: data.Bidi,
    last: data.Bidi = .other,
    has_rtl: bool = false,
    has_l: bool = false,
    has_en: bool = false,
    has_an: bool = false,
    has_other: bool = false,

    fn add(label: *BidiLabel, class: data.Bidi) void {
        switch (class) {
            .r, .al => label.has_rtl = true,
            .an => {
                label.has_rtl = true;
                label.has_an = true;
            },
            .en => label.has_en = true,
            .l => label.has_l = true,
            .other => label.has_other = true,
            else => {},
        }
        if (class != .nsm) label.last = class;
    }

    fn valid(label: BidiLabel) bool {
        if (label.has_other) return false;
        return switch (label.first) {
            .r, .al => !label.has_l and !(label.has_en and label.has_an) and switch (label.last) {
                .r, .al, .en, .an => true,
                else => false,
            },
            .l => !label.has_rtl and (label.last == .l or label.last == .en),
            else => false,
        };
    }
};

fn appendPoint(allocator: Allocator, list: *std.ArrayList(u8), point: u21) Error!void {
    var bytes: [4]u8 = undefined;
    const width = std.unicode.utf8Encode(point, &bytes) catch return error.InvalidDomain;
    try list.appendSlice(allocator, bytes[0..width]);
}

fn containsNonAscii(points: []const u21) bool {
    for (points) |point| if (point >= 128) return true;
    return false;
}

fn mapping(point: u21) data.Map {
    var lo: usize = 0;
    var hi: usize = data.mapping.len;
    while (lo + 1 < hi) {
        const mid = lo + (hi - lo) / 2;
        const entry: data.Map = @bitCast(data.mapping[mid]);
        if (entry.first <= point) lo = mid else hi = mid;
    }
    return @bitCast(data.mapping[lo]);
}

fn compareInterval(point: u21, entry: data.Interval) std.math.Order {
    return compareRange(point, entry.first, entry.last);
}

fn compareBidi(point: u21, entry: data.BidiRange) std.math.Order {
    return compareRange(point, entry.first, entry.last);
}

fn compareJoin(point: u21, entry: data.JoinRange) std.math.Order {
    return compareRange(point, entry.first, entry.last);
}

fn compareRange(point: u21, first: u21, last: u21) std.math.Order {
    if (point < first) return .lt;
    if (point > last) return .gt;
    return .eq;
}

fn bidiClass(point: u21) data.Bidi {
    const index = std.sort.binarySearch(data.BidiRange, &data.bidi, point, compareBidi) orelse return .l;
    return data.bidi[index].value;
}

fn joining(point: u21) data.Join {
    const index = std.sort.binarySearch(data.JoinRange, &data.joining, point, compareJoin) orelse return .other;
    return data.joining[index].value;
}

test "URL IDNA applies mappings, supports nontransitional labels, and validates A-labels" {
    const allocator = std.testing.allocator;
    const cases = [_][2][]const u8{
        .{ "ｗｗｗ。example", "www.example" },
        .{ "faß.de", "xn--fa-hia.de" },
        .{ "☕.EXAMPLE", "xn--53h.example" },
        .{ "e\u{301}", "xn--9ca" },
        .{ "XN--FA-HIA.de.", "xn--fa-hia.de." },
        .{ "a\u{ad}b", "ab" },
    };
    for (cases) |pair| {
        const ascii = try toAscii(allocator, pair[0]);
        defer allocator.free(ascii);
        try std.testing.expectEqualStrings(pair[1], ascii);
    }
    for ([_][]const u8{ "xn--", "xn--8i7caa", "xn--a-", "a\u{200d}b", "\u{301}a", "\u{e000}", "ب1٢", "1.עברית" }) |domain| {
        try std.testing.expectError(error.InvalidDomain, toAscii(allocator, domain));
    }
}

test "URL ToASCII matches pinned Unicode 16 nontransitional conformance vectors" {
    const allocator = std.testing.allocator;
    var lines = std.mem.tokenizeScalar(u8, @embedFile("url_idna/IdnaTestV2.jsonl"), '\n');
    var tested: usize = 0;
    while (lines.next()) |line| : (tested += 1) {
        const parsed = try std.json.parseFromSlice([2]?[]const u8, allocator, line, .{});
        defer parsed.deinit();
        const original = parsed.value[0].?;
        if (parsed.value[1]) |expected| {
            const actual = toAscii(allocator, original) catch |err| {
                std.log.err("Unicode IDNA vector {d} unexpectedly refused: {s}", .{ tested + 1, line });
                return err;
            };
            defer allocator.free(actual);
            try std.testing.expectEqualStrings(expected, actual);
            const fixed = try toAscii(allocator, actual);
            defer allocator.free(fixed);
            try std.testing.expectEqualStrings(actual, fixed);
        } else if (toAscii(allocator, original)) |actual| {
            defer allocator.free(actual);
            std.log.err("Unicode IDNA vector {d} unexpectedly admitted: {s}", .{ tested + 1, line });
            return error.InvalidVectorResult;
        } else |err| {
            try std.testing.expectEqual(error.InvalidDomain, err);
        }
    }
    try std.testing.expectEqual(@as(usize, 6387), tested);
}
