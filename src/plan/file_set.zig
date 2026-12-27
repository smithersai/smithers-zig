//! Workspace-relative paths and conservative declarations used by planning.
const std = @import("std");
const nfc = @import("../unicode_nfc.zig");
const uppercase = @import("unicode_upper_data.zig");
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || error{InvalidPath};
pub const BoundaryMode = enum { hard, expected };

pub const Glob = struct {
    include: []const []const u8,
    exclude: ?[]const []const u8 = null,
};

pub const Entry = union(enum) {
    path: []const u8,
    glob: Glob,
    tree_artifact: []const u8,

    pub fn describe(entry: Entry, allocator: Allocator) Allocator.Error![]const u8 {
        return switch (entry) {
            .path, .tree_artifact => |path| path,
            .glob => |glob| std.mem.join(allocator, ",", glob.include),
        };
    }

    /// Every name in `folded` form. Exclusions are dropped, because an excluded spelling may alias an included one.
    pub fn fold(entry: Entry, arena: Allocator) nfc.Error!Entry {
        return switch (entry) {
            .path => |path| .{ .path = try folded(arena, path) },
            .tree_artifact => |path| .{ .tree_artifact = try folded(arena, path) },
            .glob => |glob| blk: {
                const include = try arena.alloc([]const u8, glob.include.len);
                for (glob.include, include) |pattern, *slot| slot.* = try folded(arena, pattern);
                break :blk .{ .glob = .{ .include = include } };
            },
        };
    }

    fn snapshot(entry: Entry, allocator: Allocator, read: bool) Error!Entry {
        return switch (entry) {
            .path => |path| .{ .path = try clonePath(allocator, path) },
            .tree_artifact => |path| blk: {
                if (read) return error.InvalidPath;
                break :blk .{ .tree_artifact = try clonePath(allocator, path) };
            },
            .glob => |glob| blk: {
                if (glob.include.len == 0) return error.InvalidPath;
                break :blk .{ .glob = .{
                    .include = try clonePaths(allocator, glob.include),
                    .exclude = if (glob.exclude) |exclude| try clonePaths(allocator, exclude) else null,
                } };
            },
        };
    }
};

pub const Filegroup = struct { name: []const u8, entries: []const Entry };

pub const Declaration = union(enum) {
    path: []const u8,
    glob: Glob,
    tree_artifact: []const u8,
    filegroup: Filegroup,

    pub fn snapshot(declaration: Declaration, allocator: Allocator, read: bool) Error!Declaration {
        const entry: Entry = switch (declaration) {
            .path => |path| .{ .path = path },
            .glob => |glob| .{ .glob = glob },
            .tree_artifact => |path| .{ .tree_artifact = path },
            .filegroup => |group| {
                if (group.name.len == 0 or !std.unicode.utf8ValidateSlice(group.name)) return error.InvalidPath;
                const entries = try allocator.alloc(Entry, group.entries.len);
                for (entries, group.entries) |*out, item| out.* = try item.snapshot(allocator, read);
                return .{ .filegroup = .{ .name = try allocator.dupe(u8, group.name), .entries = entries } };
            },
        };
        return switch (try entry.snapshot(allocator, read)) {
            .path => |path| .{ .path = path },
            .glob => |glob| .{ .glob = glob },
            .tree_artifact => |path| .{ .tree_artifact = path },
        };
    }

    pub fn expand(declaration: Declaration, buffer: *[1]Entry) []const Entry {
        buffer[0] = switch (declaration) {
            .path => |path| .{ .path = path },
            .glob => |glob| .{ .glob = glob },
            .tree_artifact => |path| .{ .tree_artifact = path },
            .filegroup => |group| return group.entries,
        };
        return buffer;
    }
};

/// The caller supplies the plan arena, which owns all cloned path storage.
pub fn clonePaths(arena: Allocator, paths: []const []const u8) Error![]const []const u8 {
    const cloned = try arena.alloc([]const u8, paths.len);
    for (paths, cloned) |path, *slot| slot.* = try clonePath(arena, path);
    return cloned;
}

fn clonePath(allocator: Allocator, path: []const u8) Error![]const u8 {
    if (!workspaceRelative(path)) return error.InvalidPath;
    return allocator.dupe(u8, path);
}

pub fn workspaceRelative(path: []const u8) bool {
    if (!std.unicode.utf8ValidateSlice(path)) return false;
    for (path) |c| if (c < 0x20 or c == 0x7f) return false;
    var iter = std.mem.splitAny(u8, path, "/\\");
    const first = iter.next() orelse return false;
    if (!validSegment(first) or first[first.len - 1] == ':') return false;
    if (first.len > 1 and std.ascii.isAlphabetic(first[0]) and first[1] == ':') return false;
    // NFC turns the Kelvin sign into `K`, the only spelling of a drive letter outside ASCII.
    if (std.mem.startsWith(u8, first, "\u{212a}:")) return false;
    while (iter.next()) |segment| if (!validSegment(segment)) return false;
    return true;
}

fn validSegment(segment: []const u8) bool {
    return segment.len != 0 and !std.mem.eql(u8, segment, ".") and !std.mem.eql(u8, segment, "..");
}

/// One spelling per workspace path: `/` separators and NFC text.
pub fn canonical(allocator: Allocator, path: []const u8) nfc.Error![]u8 {
    const normalized = try nfc.normalize(allocator, path);
    for (normalized) |*byte| if (byte.* == '\\') {
        byte.* = '/';
    };
    return normalized;
}

/// `canonical` with letter case folded, so names a case-insensitive filesystem aliases compare equal.
pub fn folded(allocator: Allocator, path: []const u8) nfc.Error![]u8 {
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

fn append(allocator: Allocator, upper: *std.ArrayList(u8), scalar: u21) nfc.Error!void {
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

/// Reports whether two declarations may name one file on some supported filesystem. False is a proof.
pub fn overlaps(allocator: Allocator, left: Entry, right: Entry) Allocator.Error!bool {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const a = left.fold(arena) catch |err| return conservative(err);
    const b = right.fold(arena) catch |err| return conservative(err);
    return overlapsFolded(arena, a, b);
}

// Malformed text never reaches a compiled declaration. Outside one it cannot prove disjointness.
fn conservative(err: nfc.Error) Allocator.Error!bool {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidText => true,
    };
}

/// `overlaps` for entries that `Entry.fold` returned, so a caller comparing many pairs folds each once.
pub fn overlapsFolded(allocator: Allocator, left: Entry, right: Entry) Allocator.Error!bool {
    return switch (left) {
        .path => |left_path| switch (right) {
            .path => |right_path| std.mem.eql(u8, left_path, right_path),
            .tree_artifact => |tree| beneath(tree, left_path),
            .glob => |glob| mayMatchGlob(allocator, glob, left_path),
        },
        .tree_artifact => |tree| switch (right) {
            .path => |path| beneath(tree, path),
            .tree_artifact => |other| beneath(tree, other) or beneath(other, tree),
            .glob => true,
        },
        .glob => |glob| switch (right) {
            .path => |path| mayMatchGlob(allocator, glob, path),
            .glob, .tree_artifact => true,
        },
    };
}

fn beneath(tree: []const u8, path: []const u8) bool {
    if (!std.mem.startsWith(u8, path, tree)) return false;
    return path.len == tree.len or path[tree.len] == '/';
}

fn mayMatchGlob(allocator: Allocator, glob: Glob, path: []const u8) Allocator.Error!bool {
    for (glob.include) |pattern| if (try matchPattern(allocator, pattern, path, false)) return true;
    return false;
}

fn foldByte(c: u8) u8 {
    return if (c == '\\') '/' else std.ascii.toUpper(c);
}

pub fn matchPattern(allocator: Allocator, pattern: []const u8, path: []const u8, fold_case: bool) Allocator.Error!bool {
    const segments = try split(allocator, pattern, "/\\");
    defer allocator.free(segments);
    const parts = try split(allocator, path, if (fold_case) "/\\" else "/");
    defer allocator.free(parts);
    const columns = parts.len + 1;
    const cells = try allocator.alloc(bool, columns * 2);
    defer allocator.free(cells);
    var next = cells[0..columns];
    var current = cells[columns..];
    @memset(next, false);
    next[parts.len] = true;
    var i = segments.len;
    while (i > 0) {
        i -= 1;
        current[parts.len] = false;
        var p = parts.len;
        while (p > 0) {
            p -= 1;
            current[p] = if (std.mem.eql(u8, segments[i], "**"))
                i == segments.len - 1 or next[p] or (parts[p].len != 0 and current[p + 1])
            else
                next[p + 1] and segmentMatches(segments[i], parts[p], fold_case);
        }
        std.mem.swap([]bool, &next, &current);
    }
    return next[0];
}

fn split(allocator: Allocator, text: []const u8, separators: []const u8) Allocator.Error![][]const u8 {
    var pieces: std.ArrayList([]const u8) = .empty;
    defer pieces.deinit(allocator);
    var iterator = std.mem.splitAny(u8, text, separators);
    while (iterator.next()) |part| try pieces.append(allocator, part);
    return pieces.toOwnedSlice(allocator);
}

fn segmentMatches(pattern: []const u8, part: []const u8, fold_case: bool) bool {
    var prefix: usize = 0;
    var offset: usize = 0;
    var star: ?usize = null;
    var consumed: usize = 0;
    while (offset < part.len) {
        if (prefix < pattern.len and pattern[prefix] == '*') {
            star = prefix;
            prefix += 1;
            consumed = offset;
        } else if (prefix < pattern.len and sameByte(pattern[prefix], part[offset], fold_case)) {
            prefix += 1;
            offset += 1;
        } else if (star) |index| {
            prefix = index + 1;
            consumed += 1;
            offset = consumed;
        } else return false;
    }
    while (prefix < pattern.len and pattern[prefix] == '*') prefix += 1;
    return prefix == pattern.len;
}

fn sameByte(a: u8, b: u8, fold_case: bool) bool {
    return if (fold_case) foldByte(a) == foldByte(b) else a == b;
}

test "workspace declarations preserve literal stars and fence aliases" {
    const allocator = std.testing.allocator;
    try std.testing.expect(!workspaceRelative("C:relative"));
    try std.testing.expect(!workspaceRelative("src\\..\\file"));
    try std.testing.expect(!workspaceRelative("src//file"));
    try std.testing.expect(try overlaps(allocator, .{ .path = "src\\A" }, .{ .path = "SRC/a" }));
    try std.testing.expect(!try overlaps(allocator, .{ .path = "src/*" }, .{ .path = "src/a" }));
    try std.testing.expect(try overlaps(allocator, .{ .glob = .{ .include = &.{"SRC/*"} } }, .{ .path = "src/a" }));
    try std.testing.expect(!try overlaps(allocator, .{ .glob = .{ .include = &.{"src/**"} } }, .{ .path = "src" }));
    try std.testing.expect(try overlaps(allocator, .{ .tree_artifact = "Src" }, .{ .path = "src/a" }));
}

test "names outside ASCII alias by case and normalization only" {
    const allocator = std.testing.allocator;
    // The Kelvin sign composes to K, so it spells a drive letter.
    try std.testing.expect(!workspaceRelative("\u{212a}:a"));
    try std.testing.expect(workspaceRelative("\u{212a}/a"));
    try std.testing.expect(try overlaps(allocator, .{ .path = "e\u{301}" }, .{ .path = "É" }));
    try std.testing.expect(!try overlaps(allocator, .{ .path = "é" }, .{ .path = "è" }));
    try std.testing.expect(!try overlaps(allocator, .{ .tree_artifact = "é" }, .{ .path = "è/a" }));
    try std.testing.expect(try overlaps(allocator, .{ .glob = .{ .include = &.{"é*"} } }, .{ .path = "E\u{301}x" }));
    try std.testing.expect(!try overlaps(allocator, .{ .glob = .{ .include = &.{"é*"} } }, .{ .path = "ex" }));
    // Text without a folded form stays fenced off.
    try std.testing.expect(try overlaps(allocator, .{ .path = "\xff" }, .{ .path = "a" }));
}
