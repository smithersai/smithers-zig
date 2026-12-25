//! Source membership and prior-writer overlap for measured plan inputs.
const std = @import("std");
const nfc = @import("../unicode_nfc.zig");
const files = @import("file_set.zig");

const Allocator = std.mem.Allocator;
pub const Error = nfc.Error;
const canonical = files.canonical;
const folded = files.folded;

pub fn matchesGlob(allocator: Allocator, glob: files.Glob, path: []const u8) Error!bool {
    if (!try matchesAny(allocator, glob.include, path, false)) return false;
    return !try matchesAny(allocator, glob.exclude orelse &.{}, path, false);
}

/// Establishes authority over a path, so a name outside the workspace is inside no scope, not even `**`.
pub fn contains(allocator: Allocator, scope: files.Entry, path: []const u8) Error!bool {
    const target = try canonical(allocator, path);
    defer allocator.free(target);
    if (!files.workspaceRelative(path)) return false;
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

test "a path outside the workspace is inside no scope" {
    const allocator = std.testing.allocator;
    const everything: files.Entry = .{ .glob = .{ .include = &.{"**"} } };
    try std.testing.expect(try contains(allocator, everything, "src/a"));
    for ([_][]const u8{ "../a", "/a", "a//b", "a/./b", "C:/a", "\u{212a}:a", "a\n" }) |path| {
        try std.testing.expect(!try contains(allocator, everything, path));
    }
}
