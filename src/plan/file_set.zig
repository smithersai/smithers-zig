//! Workspace-relative paths and conservative declarations used by planning.
const std = @import("std");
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
    while (iter.next()) |segment| if (!validSegment(segment)) return false;
    return true;
}

fn validSegment(segment: []const u8) bool {
    return segment.len != 0 and !std.mem.eql(u8, segment, ".") and !std.mem.eql(u8, segment, "..");
}

pub fn overlaps(allocator: Allocator, left: Entry, right: Entry) Allocator.Error!bool {
    return switch (left) {
        .path => |left_path| switch (right) {
            .path => |right_path| equalFolded(left_path, right_path),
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

fn nonAscii(s: []const u8) bool {
    for (s) |c| if (c >= 0x80) return true;
    return false;
}

fn foldByte(c: u8) u8 {
    return if (c == '\\') '/' else std.ascii.toUpper(c);
}

fn startsFolded(path: []const u8, prefix: []const u8) bool {
    if (path.len < prefix.len) return false;
    for (path[0..prefix.len], prefix) |a, b| if (foldByte(a) != foldByte(b)) return false;
    return true;
}

fn equalFolded(a: []const u8, b: []const u8) bool {
    // Until Unicode case folding is available, preserve ordering for spellings
    // that could alias on a case-insensitive filesystem.
    if (nonAscii(a) or nonAscii(b)) return true;
    return a.len == b.len and startsFolded(a, b);
}

fn beneath(tree: []const u8, path: []const u8) bool {
    if (nonAscii(tree) or nonAscii(path)) return true;
    if (!startsFolded(path, tree)) return false;
    return path.len == tree.len or foldByte(path[tree.len]) == '/';
}

fn mayMatchGlob(allocator: Allocator, glob: Glob, path: []const u8) Allocator.Error!bool {
    for (glob.include) |pattern| {
        if (nonAscii(pattern) or nonAscii(path) or try matchPattern(allocator, pattern, path, true)) return true;
    }
    return false;
}

pub fn matchPattern(allocator: Allocator, pattern: []const u8, path: []const u8, folded: bool) Allocator.Error!bool {
    const segments = try split(allocator, pattern, "/\\");
    defer allocator.free(segments);
    const parts = try split(allocator, path, if (folded) "/\\" else "/");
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
                next[p + 1] and segmentMatches(segments[i], parts[p], folded);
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

fn segmentMatches(pattern: []const u8, part: []const u8, folded: bool) bool {
    var prefix: usize = 0;
    var offset: usize = 0;
    var star: ?usize = null;
    var consumed: usize = 0;
    while (offset < part.len) {
        if (prefix < pattern.len and pattern[prefix] == '*') {
            star = prefix;
            prefix += 1;
            consumed = offset;
        } else if (prefix < pattern.len and sameByte(pattern[prefix], part[offset], folded)) {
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

fn sameByte(a: u8, b: u8, folded: bool) bool {
    return if (folded) foldByte(a) == foldByte(b) else a == b;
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
