//! Workspace labels and recursive package patterns.
const std = @import("std");
const text = @import("../capability/resource.zig");

const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || error{ LabelPrefixRequired, InvalidTargetLabel, EmptyTargetName, InvalidPackagePath, OutsideWorkspace };

pub const Pattern = struct {
    kind: enum { exact, subtree },
    package_path: []const u8,
    /// Borrows the label string passed to parse.
    target: ?[]const u8,

    pub fn deinit(pattern: *Pattern, allocator: Allocator) void {
        allocator.free(pattern.package_path);
        pattern.* = undefined;
    }

    pub fn isWildcard(pattern: Pattern) bool {
        return switch (pattern.kind) {
            .subtree => pattern.target == null,
            .exact => if (pattern.target) |name| std.mem.eql(u8, name, "*") else false,
        };
    }
};

pub fn parse(allocator: Allocator, value: []const u8, current_package: []const u8) Error!Pattern {
    if (!validText(value)) return error.InvalidTargetLabel;
    if (std.mem.startsWith(u8, value, ":")) {
        const name = value[1..];
        if (name.len == 0 or std.mem.indexOfScalar(u8, name, ':') != null) return error.InvalidTargetLabel;
        return .{ .kind = .exact, .package_path = try normalizePackage(allocator, current_package), .target = name };
    }
    if (!std.mem.startsWith(u8, value, "//")) return error.LabelPrefixRequired;
    const body = value[2..];
    const colon = std.mem.indexOfScalar(u8, body, ':') orelse body.len;
    const target: ?[]const u8 = if (colon < body.len) body[colon + 1 ..] else null;
    if (target) |name| {
        if (name.len == 0) return error.EmptyTargetName;
        if (std.mem.indexOfScalar(u8, name, ':') != null) return error.InvalidTargetLabel;
    }
    const head = body[0..colon];
    if (std.mem.eql(u8, head, "...")) return .{ .kind = .subtree, .package_path = try allocator.dupe(u8, ""), .target = target };
    if (std.mem.endsWith(u8, head, "/...")) {
        return .{ .kind = .subtree, .package_path = try normalizePackage(allocator, head[0 .. head.len - 4]), .target = target };
    }
    return .{ .kind = .exact, .package_path = try normalizePackage(allocator, head), .target = target };
}

pub fn format(allocator: Allocator, package_path: []const u8, name: []const u8) Error![]u8 {
    const normalized = try normalizePackage(allocator, package_path);
    defer allocator.free(normalized);
    return std.mem.concat(allocator, u8, &.{ "//", normalized, ":", name });
}

pub fn normalizePackage(allocator: Allocator, value: []const u8) Error![]u8 {
    if (!validText(value)) return error.InvalidPackagePath;
    const trimmed = std.mem.trim(u8, value, "/\\");
    if (trimmed.len == 0 or std.mem.eql(u8, trimmed, ".")) return allocator.dupe(u8, "");
    var parts = std.mem.splitAny(u8, trimmed, "/\\");
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return error.InvalidPackagePath;
    }
    const path = try allocator.dupe(u8, trimmed);
    for (path) |*char| if (char.* == '\\') {
        char.* = '/';
    };
    return path;
}

pub fn currentPackageOrUndefined(allocator: Allocator, workspace_root: []const u8, cwd: []const u8) Error!?[]u8 {
    if (!validText(workspace_root) or !validText(cwd) or !std.fs.path.isAbsolute(workspace_root) or !std.fs.path.isAbsolute(cwd)) return error.InvalidPackagePath;
    const path = try std.fs.path.relativeAlloc(allocator, workspace_root, null, workspace_root, cwd);
    defer allocator.free(path);
    if (std.fs.path.isAbsolute(path)) return null;
    const end = std.mem.indexOfScalar(u8, path, std.fs.path.sep) orelse path.len;
    if (std.mem.eql(u8, path[0..end], "..")) return null;
    return try normalizePackage(allocator, path);
}

pub fn currentPackage(allocator: Allocator, workspace_root: []const u8, cwd: []const u8) Error![]u8 {
    return (try currentPackageOrUndefined(allocator, workspace_root, cwd)) orelse error.OutsideWorkspace;
}

pub fn validKey(name: []const u8) bool {
    if (name.len == 0 or (!std.ascii.isAlphabetic(name[0]) and name[0] != '_')) return false;
    for (name[1..]) |char| {
        if (!std.ascii.isAlphanumeric(char) and char != '_' and char != '-' and char != '.') return false;
    }
    return true;
}

pub fn validDependencySelector(pattern: []const u8, target: []const u8) bool {
    if (pattern.len > 4096 or target.len > 256 or !dependencyName(target)) return false;
    if (std.mem.eql(u8, pattern, "//...")) return true;
    if (pattern.len < 7 or !std.mem.startsWith(u8, pattern, "//") or !std.mem.endsWith(u8, pattern, "/...")) return false;
    var segments = std.mem.splitScalar(u8, pattern[2 .. pattern.len - 4], '/');
    while (segments.next()) |part| if (!dependencyName(part)) return false;
    return true;
}

fn dependencyName(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |char| {
        if (!std.ascii.isAlphanumeric(char) and std.mem.indexOfScalar(u8, "_@+=,.-", char) == null) return false;
    }
    return true;
}

pub fn validText(value: []const u8) bool {
    return std.unicode.utf8ValidateSlice(value) and std.mem.indexOfScalar(u8, value, 0) == null;
}

pub const order = text.utf16Order;

/// Safe to display without terminal controls or bidirectional overrides.
pub fn displayable(value: []const u8) bool {
    const view = std.unicode.Utf8View.init(value) catch return false;
    var cursor = view.iterator();
    while (cursor.nextCodepoint()) |point| {
        switch (point) {
            0...31, 0x7f...0x9f, 0x061c, 0x200e, 0x200f, 0x202a...0x202e, 0x2066...0x2069 => return false,
            else => {},
        }
    }
    return true;
}
