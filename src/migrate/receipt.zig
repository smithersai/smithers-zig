//! Whole-tree migration receipts, computed from bounded no-follow reads.
const std = @import("std");
const crypto = @import("../crypto.zig");
const model = @import("model.zig");

const Text = []const u8;
const Allocator = model.Allocator;
const Error = model.Error;

pub const unwalked = [_]Text{ ".git", ".jj", "node_modules" };
pub const generated = [_]Text{ "bun.lock", "bun.lockb", "package-lock.json", "pnpm-lock.yaml", "yarn.lock" };

pub const Observation = union(enum) {
    absent,
    directory,
    file: u64,
    link: Text,
    other,
};

pub const Reader = struct {
    context: ?*anyopaque,
    /// Paths are relative to a bound root, with the empty path for the root.
    /// The host lists directories and reads regular files without following links.
    list: *const fn (?*anyopaque, Allocator, std.Io, Text, usize) Error![]const Text,
    inspect: *const fn (?*anyopaque, Allocator, std.Io, Text) Error!Observation,
    read: *const fn (?*anyopaque, Allocator, std.Io, Text, usize) Error![]const u8,
};

pub const Limits = struct {
    max_paths: usize = 50_000,
    max_path_bytes: usize = 4096,
    max_file_bytes: usize = 64 * 1024 * 1024,
};

pub const Entry = struct {
    path: Text,
    digest: [64]u8,
    bytes: u64,
    kind: enum { file, link },
};

pub const Tree = struct {
    arena: *std.heap.ArenaAllocator,
    exclude: []const Text,
    files: []const Entry,

    pub fn deinit(tree: *Tree) void {
        model.release(tree.arena);
        tree.* = undefined;
    }
};

/// Captures the whole visited workspace independently of the unit's declared paths.
pub fn capture(
    allocator: Allocator,
    io: std.Io,
    reader: Reader,
    digest: crypto.Digest,
    exclude: []const Text,
    limits: Limits,
) Error!Tree {
    if (limits.max_paths == 0 or limits.max_path_bytes == 0 or limits.max_file_bytes == 0)
        return error.InvalidLayout;
    const arena = try model.own(allocator);
    errdefer model.release(arena);
    const owned = arena.allocator();
    const excluded = try ownExclusions(owned, exclude);

    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const work = scratch.allocator();
    var queue: std.ArrayList(Text) = .empty;
    try queue.append(work, "");
    var files: std.ArrayList(Entry) = .empty;
    var inspected: usize = 0;
    var next_dir: usize = 0;
    while (next_dir < queue.items.len) : (next_dir += 1) {
        try io.checkCancel();
        const directory = queue.items[next_dir];
        const listing = try reader.list(reader.context, work, io, directory, limits.max_paths - inspected);
        if (listing.len > limits.max_paths - inspected) return error.CheckpointFailed;
        var names: std.StringHashMapUnmanaged(void) = .empty;
        for (listing) |name| {
            try io.checkCancel();
            inspected += 1;
            try model.validatePath(name);
            if (std.mem.findScalar(u8, name, '/') != null or names.contains(name)) return error.CheckpointFailed;
            try names.put(work, name, {});
            if (includes(&unwalked, name)) continue;
            const path = if (directory.len == 0)
                name
            else
                try std.mem.concat(work, u8, &.{ directory, "/", name });
            if (path.len > limits.max_path_bytes) return error.CheckpointFailed;
            if (isExcluded(excluded, path)) continue;

            var temporary = std.heap.ArenaAllocator.init(allocator);
            defer temporary.deinit();
            const file_allocator = temporary.allocator();
            const observation = try reader.inspect(reader.context, file_allocator, io, path);
            switch (observation) {
                .absent => return error.Io,
                .directory => try queue.append(work, path),
                .other => {},
                .file => |size| {
                    if (size > limits.max_file_bytes) return error.CheckpointFailed;
                    const data = try reader.read(reader.context, file_allocator, io, path, limits.max_file_bytes);
                    if (data.len != size) return error.Io;
                    try files.append(owned, .{
                        .path = try owned.dupe(u8, path),
                        .digest = digest.digest(data) catch return error.CheckpointFailed,
                        .bytes = size,
                        .kind = .file,
                    });
                },
                .link => |target| {
                    if (target.len > limits.max_path_bytes) return error.CheckpointFailed;
                    const material = try std.mem.concat(file_allocator, u8, &.{ "symlink:", target });
                    try files.append(owned, .{
                        .path = try owned.dupe(u8, path),
                        .digest = digest.digest(material) catch return error.CheckpointFailed,
                        .bytes = target.len,
                        .kind = .link,
                    });
                },
            }
        }
    }
    std.mem.sort(Entry, files.items, {}, lessEntry);
    return .{ .arena = arena, .exclude = excluded, .files = try files.toOwnedSlice(owned) };
}

fn ownExclusions(allocator: Allocator, exclude: []const Text) Error![]const Text {
    const sorted = try allocator.alloc(Text, exclude.len);
    for (sorted, exclude) |*destination, path| {
        try model.validatePath(path);
        destination.* = try allocator.dupe(u8, path);
    }
    std.mem.sort(Text, sorted, {}, model.less);
    return sorted;
}

fn isExcluded(exclusions: []const Text, path: Text) bool {
    for (exclusions) |prefix| {
        if (!std.mem.startsWith(u8, path, prefix)) continue;
        if (path.len == prefix.len or path[prefix.len] == '/') return true;
    }
    return false;
}

fn includes(list: []const Text, value: Text) bool {
    for (list) |item| if (model.equal(item, value)) return true;
    return false;
}

fn lessEntry(_: void, left: Entry, right: Entry) bool {
    return model.less({}, left.path, right.path);
}

pub const Change = struct {
    path: Text,
    change: enum { added, modified, deleted },
    bytes: u64,

    /// The expected lockfile exceptions apply only at the project root.
    pub fn allowed(change: Change, sources: []const Text, targets: []const Text) bool {
        return includes(&generated, change.path) or includes(sources, change.path) or includes(targets, change.path);
    }
};

pub const Changes = struct {
    arena: *std.heap.ArenaAllocator,
    files: []const Change,

    pub fn deinit(changes: *Changes) void {
        model.release(changes.arena);
        changes.* = undefined;
    }
};

pub fn diff(allocator: Allocator, before: Tree, after: Tree) Error!Changes {
    try validateTree(before);
    try validateTree(after);
    if (before.exclude.len != after.exclude.len) return error.StalePlan;
    for (before.exclude, after.exclude) |first, second| {
        if (!model.equal(first, second)) return error.StalePlan;
    }
    const arena = try model.own(allocator);
    errdefer model.release(arena);
    const owned = arena.allocator();
    var files: std.ArrayList(Change) = .empty;
    var left: usize = 0;
    var right: usize = 0;
    while (left < before.files.len or right < after.files.len) {
        const order: std.math.Order = if (left == before.files.len)
            .gt
        else if (right == after.files.len)
            .lt
        else if (model.equal(before.files[left].path, after.files[right].path))
            .eq
        else if (lessEntry({}, before.files[left], after.files[right]))
            .lt
        else
            .gt;
        switch (order) {
            .lt => {
                const old = before.files[left];
                try files.append(owned, .{ .path = try owned.dupe(u8, old.path), .change = .deleted, .bytes = 0 });
                left += 1;
            },
            .gt => {
                const new = after.files[right];
                try files.append(owned, .{ .path = try owned.dupe(u8, new.path), .change = .added, .bytes = new.bytes });
                right += 1;
            },
            .eq => {
                const old = before.files[left];
                const new = after.files[right];
                if (old.kind != new.kind or !std.mem.eql(u8, &old.digest, &new.digest)) {
                    try files.append(owned, .{ .path = try owned.dupe(u8, new.path), .change = .modified, .bytes = new.bytes });
                }
                left += 1;
                right += 1;
            },
        }
    }
    return .{ .arena = arena, .files = try files.toOwnedSlice(owned) };
}

fn validateTree(tree: Tree) Error!void {
    var previous: ?Text = null;
    for (tree.files) |entry| {
        try model.validatePath(entry.path);
        if (previous) |path| {
            if (!model.less({}, path, entry.path)) return error.CheckpointFailed;
        }
        _ = crypto.parseDigest(&entry.digest) catch return error.CheckpointFailed;
        previous = entry.path;
    }
    for (tree.exclude) |path| try model.validatePath(path);
}
