//! POSIX checkpoint paths shared by host and guest relocation.
const std = @import("std");

const Allocator = std.mem.Allocator;

pub fn trimRoot(root: []const u8) []const u8 {
    if (root.len == 0) return root;
    return root[0 .. 1 + std.mem.trimEnd(u8, root[1..], "/").len];
}

pub fn validRoot(root: []const u8) bool {
    if (!std.mem.startsWith(u8, root, "/") or !validRelativeBytes(root)) return false;
    var components = std.mem.tokenizeScalar(u8, root, '/');
    while (components.next()) |part| {
        if (std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    }
    return true;
}

pub fn validRelativeBytes(path: []const u8) bool {
    return std.mem.findAny(u8, path, "\x00\\") == null and
        !(path.len >= 2 and std.ascii.isAlphabetic(path[0]) and path[1] == ':');
}

/// Return the relative suffix of an absolute path when it lies under root.
/// The suffix still needs lexical normalization.
pub fn suffix(root: []const u8, absolute: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, root, trimRoot(absolute))) return "";
    if (std.mem.eql(u8, root, "/")) {
        return if (std.mem.startsWith(u8, absolute, "/")) absolute[1..] else null;
    }
    if (!std.mem.startsWith(u8, absolute, root) or absolute.len <= root.len) return null;
    return if (absolute[root.len] == '/') absolute[root.len + 1 ..] else null;
}

pub fn contained(path: []const u8) bool {
    if (!validRelativeBytes(path)) return false;
    var components = std.mem.tokenizeScalar(u8, path, '/');
    var depth: usize = 0;
    while (components.next()) |part| {
        if (std.mem.eql(u8, part, ".")) continue;
        if (std.mem.eql(u8, part, "..")) {
            if (depth == 0) return false;
            depth -= 1;
            continue;
        }
        depth += 1;
    }
    return true;
}

/// The caller has already verified that path is contained.
pub fn normalize(allocator: Allocator, path: []const u8) Allocator.Error![]const u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    defer parts.deinit(allocator);
    var components = std.mem.tokenizeScalar(u8, path, '/');
    while (components.next()) |part| {
        if (std.mem.eql(u8, part, ".")) continue;
        if (std.mem.eql(u8, part, "..")) {
            _ = parts.pop();
            continue;
        }
        try parts.append(allocator, part);
    }
    return std.mem.join(allocator, "/", parts.items);
}

pub fn join(allocator: Allocator, root: []const u8, path: []const u8) Allocator.Error![]const u8 {
    if (root.len == 0) return allocator.dupe(u8, path);
    if (path.len == 0) return allocator.dupe(u8, root);
    const separator = if (std.mem.endsWith(u8, root, "/")) "" else "/";
    return std.mem.concat(allocator, u8, &.{ root, separator, path });
}
