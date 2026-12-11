//! Shared input and path contracts for inert repository target declarations.
const std = @import("std");
const targets = @import("../targets.zig");
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || std.Io.Cancelable || error{
    InvalidPath,
    InvalidWorkspace,
    DuplicateMember,
    InvalidManifest,
    UnknownWorkspacePackage,
    InvalidTargetOptions,
    InvalidReviewOptions,
    Filesystem,
    LimitExceeded,
};

pub const Input = union(enum) {
    file: []const u8,
    glob: Glob,

    pub const Glob = struct {
        pattern: []const u8,
        exclude: []const []const u8 = &.{},
        allow_empty: bool = false,
    };

    pub fn path(input: Input) []const u8 {
        return switch (input) {
            .file => |file| file,
            .glob => |glob| glob.pattern,
        };
    }

    pub fn fromPattern(pattern: []const u8) Input {
        return if (hasGlob(pattern)) .{ .glob = .{ .pattern = pattern } } else .{ .file = pattern };
    }

    pub fn copy(input: Input, allocator: Allocator, cwd: []const u8) Error!Input {
        const resolved = try resolve(allocator, cwd, input.path());
        defer allocator.free(resolved);
        return switch (input) {
            .file => |file| .{ .file = try allocator.dupe(u8, file) },
            .glob => |glob| blk: {
                const exclusions = try allocator.alloc([]const u8, glob.exclude.len);
                errdefer allocator.free(exclusions);
                var written: usize = 0;
                errdefer for (exclusions[0..written]) |part| allocator.free(part);
                for (glob.exclude, exclusions) |exclusion, *destination| {
                    const anchored = try resolve(allocator, cwd, exclusion);
                    defer allocator.free(anchored);
                    destination.* = try allocator.dupe(u8, exclusion);
                    written += 1;
                }
                break :blk .{ .glob = .{
                    .pattern = try allocator.dupe(u8, glob.pattern),
                    .exclude = exclusions,
                    .allow_empty = glob.allow_empty,
                } };
            },
        };
    }
};

pub fn hasGlob(pattern: []const u8) bool {
    return std.mem.indexOfAny(u8, pattern, "*?{[") != null;
}

pub fn validText(value: []const u8) bool {
    return value.len > 0 and targets.label.validText(value);
}

/// Admits a canonical repository-relative directory, with "." naming the root.
pub fn directory(allocator: Allocator, path: []const u8) Error![]const u8 {
    if (std.mem.eql(u8, path, ".") or path.len == 0) return allocator.dupe(u8, "");
    try checkPath(path, false);
    return allocator.dupe(u8, path);
}

pub fn checkPath(path: []const u8, glob: bool) Error!void {
    if (!validText(path) or std.mem.indexOfAny(u8, path, ":\\") != null or
        (!glob and hasGlob(path))) return error.InvalidPath;
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, ".."))
            return error.InvalidPath;
    }
}

/// Resolves an authored file or glob under the workspace. "//" is workspace
/// root and a lone leading slash is refused, as are escaping parent paths.
pub fn resolve(allocator: Allocator, cwd: []const u8, value: []const u8) Error![]u8 {
    if (!validText(value) or std.mem.indexOfAny(u8, value, ":\\") != null) return error.InvalidPath;
    const rooted = std.mem.startsWith(u8, value, "//");
    const path = if (rooted) value[2..] else value;
    if (std.mem.startsWith(u8, path, "/")) return error.InvalidPath;
    var components: std.ArrayList([]const u8) = .empty;
    defer components.deinit(allocator);
    if (!rooted and cwd.len > 0 and !std.mem.eql(u8, cwd, ".")) {
        try checkPath(cwd, false);
        var base = std.mem.splitScalar(u8, cwd, '/');
        while (base.next()) |part| try components.append(allocator, part);
    }
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".")) continue;
        if (std.mem.eql(u8, part, "..")) {
            if (components.pop() == null) return error.InvalidPath;
        } else {
            try components.append(allocator, part);
        }
    }
    if (components.items.len == 0) return allocator.dupe(u8, ".");
    return std.mem.join(allocator, "/", components.items);
}

pub fn dependencies(arena: Allocator, source: []const targets.Dependency) Error![]const targets.Dependency {
    const copy = try arena.alloc(targets.Dependency, source.len);
    for (source, copy) |value, *destination| {
        destination.* = value;
        destination.pattern = try arena.dupe(u8, value.pattern);
        if (value.target) |target| destination.target = try arena.dupe(u8, target);
    }
    return copy;
}
