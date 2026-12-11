// SPDX-License-Identifier: Apache-2.0
//! Build a deterministic SimpleBackend tree from a captured working-copy view.
const std = @import("std");
const object = @import("object.zig");
const repo_path = @import("repo_path.zig");
const working_copy = @import("working_copy.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const max_depth = 96;

pub const Error = object.Error || Io.Cancelable || error{ InvalidSnapshotPath, SnapshotLimit };
pub const Leaf = struct {
    /// A canonical Jujutsu internal path. The capture source selects which
    /// paths belong in this complete resolved snapshot.
    path: []const u8,
    data: []const u8,
    mtime_ms: i64,
    kind: union(enum) {
        file: struct { executable: bool = false, copy_id: []const u8 = &.{}, stat_size: ?u64 = null },
        /// The stat size can differ from the normalized symlink target length.
        symlink: struct { stat_size: u64 },
    },
};

pub const Staged = struct { kind: object.Kind, id: object.Id, bytes: []const u8 };
pub const Options = struct {
    sparse: []const working_copy.RepoPath = &.{working_copy.RepoPath.root},
    watchman: ?working_copy.WatchmanClock = null,
    max_bytes: usize = 64 * 1024 * 1024,
    max_paths: usize = working_copy.max_entries,
};

pub const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    state: working_copy.TreeState,
    objects: []const Staged,

    pub fn deinit(snapshot: *Snapshot) void {
        snapshot.arena.deinit();
        snapshot.* = undefined;
    }
};

/// Capture policy, link resolution, and read consistency are responsibilities
/// of the injected source. This step stages bytes and does not publish them.
pub fn build(allocator: Allocator, io: Io, leaves: []const Leaf, options: Options) Error!Snapshot {
    try io.checkCancel();
    const max_paths = @min(options.max_paths, working_copy.max_entries);
    if (leaves.len > max_paths or options.sparse.len > max_paths) return error.SnapshotLimit;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owner = arena.allocator();
    const sorted = try allocator.dupe(Leaf, leaves);
    defer allocator.free(sorted);
    std.mem.sortUnstable(Leaf, sorted, {}, lessThan);
    var builder: Builder = .{ .allocator = allocator, .owner = owner, .io = io, .remaining = options.max_bytes };
    defer builder.index.deinit(allocator);

    for (sorted, 0..) |leaf, index| {
        if (index % 256 == 0) try io.checkCancel();
        try validatePath(leaf.path, false);
        if (index != 0 and std.mem.eql(u8, sorted[index - 1].path, leaf.path)) return error.InvalidSnapshotPath;
        if (leaf.data.len > object.max_object_bytes) return error.ObjectTooLarge;
        try builder.spend(leaf.path.len + leaf.data.len);
    }
    const sparse = try owner.alloc(working_copy.RepoPath, options.sparse.len);
    for (options.sparse, sparse) |pattern, *slot| {
        try validatePath(pattern.value, true);
        try builder.spend(pattern.value.len);
        slot.* = .{ .value = try owner.dupe(u8, pattern.value) };
    }
    const clocks = options.watchman;
    const watchman: ?working_copy.WatchmanClock = if (clocks) |clock| switch (clock) {
        .string => |text| copied: {
            if (text.len > object.max_object_bytes or !std.unicode.utf8ValidateSlice(text)) return error.InvalidObject;
            try builder.spend(text.len);
            break :copied .{ .string = try owner.dupe(u8, text) };
        },
        else => clock,
    } else null;
    const root = try builder.tree(sorted, 0, 0);
    const roots = try owner.dupe(object.Id, &.{root});
    return .{
        .arena = arena,
        .state = .{
            .root = .{ .tree_ids = roots, .conflict_labels = &.{} },
            .file_states = builder.files.items,
            .sparse_patterns = sparse,
            .watchman_clock = watchman,
        },
        .objects = builder.objects.items,
    };
}

const Key = struct { kind: object.Kind, id: object.Id };
const Builder = struct {
    allocator: Allocator,
    owner: Allocator,
    io: Io,
    remaining: usize,
    index: std.AutoHashMapUnmanaged(Key, void) = .empty,
    files: std.ArrayList(working_copy.FileEntry) = .empty,
    objects: std.ArrayList(Staged) = .empty,

    fn tree(builder: *Builder, leaves: []const Leaf, prefix: usize, depth: usize) Error!object.Id {
        if (depth > max_depth) return error.SnapshotLimit;
        var rows: std.ArrayList(object.Entry) = .empty;
        defer rows.deinit(builder.allocator);
        var start: usize = 0;
        var previous: ?[]const u8 = null;
        while (start < leaves.len) {
            try builder.io.checkCancel();
            const suffix = leaves[start].path[prefix..];
            const split = std.mem.findScalar(u8, suffix, '/');
            const name = suffix[0 .. split orelse suffix.len];
            if (previous) |head| if (std.mem.order(u8, head, name) != .lt) return error.InvalidSnapshotPath;
            previous = name;
            var end = start + 1;
            const value: object.TreeValue = if (split) |offset| block: {
                const next = prefix + offset + 1;
                const directory = leaves[start].path[0..next];
                while (end < leaves.len and std.mem.startsWith(u8, leaves[end].path, directory)) : (end += 1) {}
                break :block .{ .tree = try builder.tree(leaves[start..end], next, depth + 1) };
            } else try builder.file(leaves[start]);
            try rows.append(builder.allocator, .{ .name = name, .value = value });
            start = end;
        }
        const result: object.Tree = .{ .entries = rows.items };
        const id = try result.contentHash();
        const bytes = try object.encodeTree(builder.allocator, result);
        defer builder.allocator.free(bytes);
        try builder.spend(bytes.len);
        try builder.stage(.tree, id, bytes);
        return id;
    }

    fn file(builder: *Builder, leaf: Leaf) Error!object.TreeValue {
        const id = object.blobId(leaf.data);
        var state: working_copy.FileState = .{ .mtime_millis_since_epoch = leaf.mtime_ms };
        const value: object.TreeValue = switch (leaf.kind) {
            .file => |data| regular: {
                try builder.stage(.file, id, leaf.data);
                state.size = data.stat_size orelse leaf.data.len;
                state.file_type = .{ .normal = .{ .executable = data.executable } };
                break :regular .{ .file = .{ .id = id, .executable = data.executable, .copy_id = data.copy_id } };
            },
            .symlink => |link| symbolic: {
                if (!std.unicode.utf8ValidateSlice(leaf.data) or std.mem.findScalar(u8, leaf.data, 0) != null)
                    return error.InvalidObject;
                try builder.stage(.symlink, id, leaf.data);
                state.size = link.stat_size;
                state.file_type = .symlink;
                break :symbolic .{ .symlink = id };
            },
        };
        const path = try builder.owner.dupe(u8, leaf.path);
        try builder.files.append(builder.owner, .{ .path = .{ .value = path }, .state = state });
        return value;
    }

    fn stage(builder: *Builder, kind: object.Kind, id: object.Id, bytes: []const u8) Error!void {
        const known = try builder.index.getOrPut(builder.allocator, .{ .kind = kind, .id = id });
        if (known.found_existing) return;
        try builder.objects.append(builder.owner, .{ .kind = kind, .id = id, .bytes = try builder.owner.dupe(u8, bytes) });
    }

    fn spend(builder: *Builder, bytes: usize) Error!void {
        if (bytes > builder.remaining) return error.SnapshotLimit;
        builder.remaining -= bytes;
    }
};

fn lessThan(_: void, lhs: Leaf, rhs: Leaf) bool {
    return repo_path.order(lhs.path, rhs.path) == .lt;
}

fn validatePath(path: []const u8, allow_root: bool) Error!void {
    if (path.len == 0 and allow_root) return;
    if (path.len > 65_536) return error.InvalidSnapshotPath;
    var parts = std.mem.splitScalar(u8, path, '/');
    var depth: usize = 0;
    while (parts.next()) |part| {
        depth += 1;
        if (depth > max_depth + 1) return error.SnapshotLimit;
        if (!repo_path.isCanonicalComponent(part) or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..") or
            std.mem.eql(u8, part, ".jj") or std.mem.eql(u8, part, ".git")) return error.InvalidSnapshotPath;
    }
}

test "resolved snapshot emits the pinned Jujutsu tree and raw blob bytes" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var snapshot = try build(allocator, io, &.{
        .{ .path = "notes.txt", .data = "alpha\n", .mtime_ms = -25, .kind = .{ .file = .{} } },
    }, .{});
    defer snapshot.deinit();
    const golden = @import("repository_golden.zig");
    try std.testing.expectEqual(@as(usize, 2), snapshot.objects.len);
    for (golden.rows) |row| switch (row.kind) {
        .tree, .file => {
            const got = snapshot.objects[if (row.kind == .file) 0 else 1];
            try std.testing.expectEqual(row.kind, got.kind);
            try std.testing.expectEqual(try object.parseId(row.id), got.id);
            var scratch: [512]u8 = undefined;
            try std.testing.expectEqualSlices(u8, try std.fmt.hexToBytes(&scratch, row.wire), got.bytes);
        },
        else => {},
    };
    try std.testing.expectEqualSlices(object.Id, &.{snapshot.objects[1].id}, snapshot.state.root.tree_ids);
    try std.testing.expectEqual(@as(i64, -25), snapshot.state.file_states[0].state.mtime_millis_since_epoch);
    try std.testing.expectEqual(@as(u64, 6), snapshot.state.file_states[0].state.size);
}

test "snapshot projection orders nested trees, deduplicates by kind and checks capture bounds" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const inputs = [_]Leaf{
        .{ .path = "dir-\x00FF", .data = "notes.txt", .mtime_ms = 30, .kind = .{ .symlink = .{ .stat_size = 12 } } },
        .{ .path = "notes.txt", .data = "alpha\n", .mtime_ms = 15, .kind = .{ .file = .{ .stat_size = 7 } } },
        .{ .path = "dir/exe", .data = "alpha\n", .mtime_ms = 10, .kind = .{ .file = .{ .executable = true } } },
    };
    var snapshot = try build(allocator, io, &inputs, .{});
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 4), snapshot.objects.len);
    try std.testing.expectEqualStrings("dir/exe", snapshot.state.file_states[0].path.value);
    try std.testing.expect(snapshot.state.file_states[0].state.file_type.normal.executable);
    try std.testing.expectEqual(@as(u64, 12), snapshot.state.file_states[1].state.size);
    try std.testing.expectEqual(@as(u64, 7), snapshot.state.file_states[2].state.size);
    try std.testing.expectError(error.SnapshotLimit, build(allocator, io, &inputs, .{ .max_bytes = 8 }));
    try std.testing.expectError(error.InvalidSnapshotPath, build(allocator, io, &.{ inputs[0], inputs[0] }, .{}));
    var collision = inputs[0];
    collision.path = "dir";
    try std.testing.expectError(error.InvalidSnapshotPath, build(allocator, io, &.{ collision, inputs[2] }, .{}));
    collision.path = "nested/.git";
    try std.testing.expectError(error.InvalidSnapshotPath, build(allocator, io, &.{collision}, .{}));
}
