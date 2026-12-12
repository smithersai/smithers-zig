//! Source membership and prior-writer overlap for measured plan inputs.
const std = @import("std");
const nfc = @import("../unicode_nfc.zig");
const files = @import("file_set.zig");
const uppercase = @import("unicode_upper_data.zig");

const Allocator = std.mem.Allocator;
pub const Error = nfc.Error;

pub fn matchesGlob(allocator: Allocator, glob: files.Glob, path: []const u8) Error!bool {
    if (!try matchesAny(allocator, glob.include, path, false)) return false;
    return !try matchesAny(allocator, glob.exclude orelse &.{}, path, false);
}

pub fn contains(allocator: Allocator, scope: files.Entry, path: []const u8) Error!bool {
    const target = try canonical(allocator, path);
    defer allocator.free(target);
    return switch (scope) {
        .path, .tree_artifact => |name| match: {
            const source = try canonical(allocator, name);
            defer allocator.free(source);
            break :match exactOrDescendant(source, target, scope == .tree_artifact);
        },
        .glob => |glob| matchesGlob(allocator, glob, target),
    };
}

/// Prior writer scopes ignore excludes when testing case and spelling aliases.
pub fn overlapsPath(allocator: Allocator, writer: files.Entry, path: []const u8) Error!bool {
    const target = try folded(allocator, path);
    defer allocator.free(target);
    return switch (writer) {
        .path, .tree_artifact => |name| match: {
            const source = try folded(allocator, name);
            defer allocator.free(source);
            break :match exactOrDescendant(source, target, writer == .tree_artifact);
        },
        .glob => |glob| matchesAny(allocator, glob.include, target, true),
    };
}

pub fn overlaps(allocator: Allocator, left: files.Entry, right: files.Entry) Error!bool {
    if (right == .path) return overlapsPath(allocator, left, right.path);
    if (left == .path) return overlapsPath(allocator, right, left.path);
    if (left == .glob or right == .glob) return true;
    if (try overlapsPath(allocator, left, right.tree_artifact)) return true;
    return overlapsPath(allocator, right, left.tree_artifact);
}

fn exactOrDescendant(source: []const u8, target: []const u8, descend: bool) bool {
    if (std.mem.eql(u8, source, target)) return true;
    return descend and source.len < target.len and
        std.mem.startsWith(u8, target, source) and target[source.len] == '/';
}

fn matchesAny(allocator: Allocator, patterns: []const []const u8, path: []const u8, fold: bool) Error!bool {
    for (patterns) |pattern| {
        // The path stays as supplied. For actual glob membership, a backslash
        // in a measured path is a literal code unit, even though it is an
        // authoring separator in the pattern.
        const normalized = if (fold) try folded(allocator, pattern) else try canonical(allocator, pattern);
        defer allocator.free(normalized);
        if (try files.matchPattern(allocator, normalized, path, false)) return true;
    }
    return false;
}

fn canonical(allocator: Allocator, path: []const u8) Error![]u8 {
    const normalized = try nfc.normalize(allocator, path);
    for (normalized) |*byte| if (byte.* == '\\') {
        byte.* = '/';
    };
    return normalized;
}

fn folded(allocator: Allocator, path: []const u8) Error![]u8 {
    for (path) |byte| {
        if (byte >= 0x80) break;
    } else {
        const upper = try allocator.alloc(u8, path.len);
        for (upper, path) |*slot, byte| slot.* = if (byte == '\\') '/' else std.ascii.toUpper(byte);
        return upper;
    }
    const normalized = try canonical(allocator, path);
    defer allocator.free(normalized);
    const view = std.unicode.Utf8View.initUnchecked(normalized);
    var cursor = view.iterator();
    var upper: std.ArrayList(u8) = .empty;
    defer upper.deinit(allocator);
    try upper.ensureTotalCapacity(allocator, normalized.len);
    while (cursor.nextCodepoint()) |point| {
        if (std.sort.binarySearch(uppercase.Expansion, &uppercase.expansions, point, compareExpansion)) |index| {
            const expansion = uppercase.expansions[index];
            for (expansion.parts[0..expansion.len]) |value| try append(allocator, &upper, value);
            continue;
        }
        var scalar = point;
        if (std.sort.binarySearch(uppercase.Range, &uppercase.ranges, point, compareRange)) |index| {
            const range = uppercase.ranges[index];
            if ((point - range.first) % range.step == 0)
                scalar = std.math.cast(u21, @as(i32, point) + range.shift) orelse return error.InvalidText;
        }
        try append(allocator, &upper, scalar);
    }
    return nfc.normalize(allocator, upper.items);
}

fn append(allocator: Allocator, upper: *std.ArrayList(u8), scalar: u21) Error!void {
    var encoded: [4]u8 = undefined;
    const n = std.unicode.utf8Encode(scalar, &encoded) catch return error.InvalidText;
    try upper.appendSlice(allocator, encoded[0..n]);
}

fn compareExpansion(point: u21, entry: uppercase.Expansion) std.math.Order {
    return std.math.order(point, entry.point);
}

fn compareRange(point: u21, range: uppercase.Range) std.math.Order {
    if (point < range.first) return .lt;
    if (point > range.last) return .gt;
    return .eq;
}

test "measured glob membership and writer overlap preserve exact spelling and Unicode aliases" {
    const allocator = std.testing.allocator;
    const glob: files.Glob = .{ .include = &.{"e\u{0301}\\**/*.zig"}, .exclude = &.{"é/private/**"} };
    try std.testing.expect(try matchesGlob(allocator, glob, "é/λ.zig"));
    try std.testing.expect(!try matchesGlob(allocator, glob, "e\u{0301}/λ.zig"));
    try std.testing.expect(!try matchesGlob(allocator, glob, "É/λ.zig"));
    try std.testing.expect(!try matchesGlob(allocator, glob, "é\\λ.zig"));
    try std.testing.expect(!try matchesGlob(allocator, glob, "é/private/λ.zig"));
    try std.testing.expect(try overlapsPath(allocator, .{ .glob = glob }, "É\\private/λ.zig"));
    try std.testing.expect(try overlapsPath(allocator, .{ .tree_artifact = "Straße" }, "STRASSE/λ.zig"));
    try std.testing.expect(try overlapsPath(allocator, .{ .path = "é/σ/ß" }, "e\u{0301}/ς/SS"));
    try std.testing.expect(!try overlapsPath(allocator, .{ .path = "é/α" }, "é/β"));
}
