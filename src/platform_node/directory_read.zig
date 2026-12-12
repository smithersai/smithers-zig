//! Bounded directory listings over pinned, no-follow directory descriptors.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const kernel = @import("../kernel.zig");
const metadata = @import("metadata.zig");
const publication = @import("publication.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;

pub const Error = kernel.HostError || error{Busy};
pub const max_listing_entries = 100_000;
pub const max_listing_depth = 512;
pub const max_listing_bytes = 24 * 1024 * 1024;

pub const Options = struct {
    recursive: bool = false,
    max_entries: usize = max_listing_entries,
    max_depth: usize = max_listing_depth,
    /// Maximum compact JSON byte length of the result array.
    max_bytes: usize = max_listing_bytes,

    pub fn validate(options: Options) Error!void {
        if (options.max_entries > max_listing_entries or options.max_depth > max_listing_depth or
            options.max_bytes < 2 or options.max_bytes > max_listing_bytes) return error.ResourceLimit;
    }
};

pub const Listing = struct {
    arena: std.heap.ArenaAllocator,
    paths: []const []const u8,

    pub fn deinit(listing: *Listing) void {
        listing.arena.deinit();
        listing.* = undefined;
    }
};

pub const Entries = struct {
    arena: std.heap.ArenaAllocator,
    items: []const Entry,

    pub const Entry = struct { name: []const u8, kind: Io.File.Kind };

    pub fn deinit(entries: *Entries) void {
        entries.arena.deinit();
        entries.* = undefined;
    }
};

/// The caller supplies and continues to own a directory opened for iteration.
pub fn read(allocator: Allocator, io: Io, dir: Dir, expected: metadata.Info, probe: metadata.Probe, options: Options) Error!Listing {
    try options.validate();
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    var walker: Walker = .{ .allocator = allocator, .arena = arena.allocator(), .io = io, .probe = probe, .options = options };
    defer walker.deinit();
    try walker.enter(dir, "", "", expected);
    while (walker.frames.items.len != 0) {
        try io.checkCancel();
        const level = walker.frames.items.len - 1;
        const frame = &walker.frames.items[level];
        if (frame.next == frame.children.items.len) {
            try walker.leave(level);
            continue;
        }
        const child = frame.children.items[frame.next];
        frame.next += 1;
        try walker.paths.append(walker.arena, child.path);
        if (!options.recursive or child.info.kind != .directory) continue;
        if (level == options.max_depth) return error.ResourceLimit;
        const child_dir = frame.dir.openDir(io, child.name, .{ .follow_symlinks = false, .iterate = true }) catch |err| switch (err) {
            error.FileNotFound, error.NotDir, error.SymLinkLoop => return error.Busy,
            else => return publication.ioError(err),
        };
        errdefer child_dir.close(io);
        try walker.enter(child_dir, child.path, child.name, child.info);
    }
    return .{ .arena = arena, .paths = walker.paths.items };
}

pub fn sameDirectory(before: metadata.Info, after: metadata.Info) bool {
    return before.kind == .directory and after.kind == .directory and
        before.identity.device == after.identity.device and before.identity.inode == after.identity.inode and
        before.mtime_ns == after.mtime_ns and before.ctime_ns == after.ctime_ns and before.nlink == after.nlink;
}

const Child = struct {
    name: []const u8,
    path: []const u8,
    info: metadata.Info,

    fn less(_: void, first: Child, second: Child) bool {
        return std.mem.order(u8, first.name, second.name) == .lt;
    }
};

const Frame = struct {
    dir: Dir,
    name: []const u8,
    info: metadata.Info,
    children: std.ArrayList(Child),
    next: usize = 0,
};

const Walker = struct {
    allocator: Allocator,
    arena: Allocator,
    io: Io,
    probe: metadata.Probe,
    options: Options,
    frames: std.ArrayList(Frame) = .empty,
    paths: std.ArrayList([]const u8) = .empty,
    entries: usize = 0,
    bytes: usize = 2,

    fn deinit(walker: *Walker) void {
        for (walker.frames.items, 0..) |*frame, index| {
            frame.children.deinit(walker.allocator);
            if (index != 0) frame.dir.close(walker.io);
        }
        walker.frames.deinit(walker.allocator);
    }

    fn enter(walker: *Walker, dir: Dir, prefix: []const u8, name: []const u8, expected: metadata.Info) Error!void {
        try walker.verify(dir, ".", expected);
        var children: std.ArrayList(Child) = .empty;
        errdefer children.deinit(walker.allocator);
        var iterator = dir.iterateAssumeFirstIteration();
        while (iterator.next(walker.io) catch |err| return publication.ioError(err)) |item| {
            try walker.io.checkCancel();
            if (item.name.len == 0 or std.mem.findAny(u8, item.name, "/\x00") != null or
                !std.unicode.utf8ValidateSlice(item.name)) return error.InvalidResource;
            if (std.mem.eql(u8, item.name, ".") or std.mem.eql(u8, item.name, "..")) continue;
            const path = try walker.recordPath(prefix, item.name);
            const leaf = std.posix.toPosixPath(item.name) catch return error.ResourceLimit;
            const info = (try walker.probe.stat(walker.probe.context, walker.io, dir, std.mem.sliceTo(&leaf, 0))) orelse return error.Busy;
            // Mount points may legitimately report a volume inode different
            // from the directory entry's inode.
            if (info.identity.device == expected.identity.device and item.inode != 0 and item.inode != info.identity.inode)
                return error.Busy;
            try children.append(walker.allocator, .{ .name = path[path.len - item.name.len ..], .path = path, .info = info });
        }
        try walker.verify(dir, ".", expected);
        std.mem.sortUnstable(Child, children.items, {}, Child.less);
        for (children.items, 0..) |child, index| {
            if (index != 0 and std.mem.eql(u8, children.items[index - 1].name, child.name)) return error.Busy;
        }
        try walker.frames.append(walker.allocator, .{ .dir = dir, .name = name, .info = expected, .children = children });
    }

    fn recordPath(walker: *Walker, prefix: []const u8, name: []const u8) Error![]const u8 {
        if (walker.entries == walker.options.max_entries) return error.ResourceLimit;
        const separator: []const u8 = if (prefix.len == 0) "" else "/";
        const comma: usize = if (walker.entries == 0) 0 else 1;
        const remaining = walker.options.max_bytes - walker.bytes -| comma;
        if (prefix.len + separator.len + name.len > remaining -| 2) return error.ResourceLimit;
        const path = try std.mem.concat(walker.arena, u8, &.{ prefix, separator, name });
        const encoded = bounded.encodedStringBytes(path, remaining) orelse return error.ResourceLimit;
        walker.entries += 1;
        walker.bytes += encoded + comma;
        return path;
    }

    fn leave(walker: *Walker, level: usize) Error!void {
        const frame = &walker.frames.items[level];
        try walker.verify(frame.dir, ".", frame.info);
        if (level != 0) {
            const parent = walker.frames.items[level - 1];
            const leaf = std.posix.toPosixPath(frame.name) catch return error.ResourceLimit;
            try walker.verify(parent.dir, std.mem.sliceTo(&leaf, 0), frame.info);
            frame.dir.close(walker.io);
        }
        frame.children.deinit(walker.allocator);
        walker.frames.items.len = level;
    }

    fn verify(walker: *Walker, dir: Dir, leaf: [:0]const u8, expected: metadata.Info) Error!void {
        const current = (try walker.probe.stat(walker.probe.context, walker.io, dir, leaf)) orelse return error.Busy;
        if (!sameDirectory(expected, current)) return error.Busy;
    }
};
