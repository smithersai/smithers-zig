// SPDX-License-Identifier: Apache-2.0
//! Read-only metadata from Jujutsu's LocalWorkingCopy and SimpleWorkspaceStore
//! at 1d7ce38. Callers supply the bytes from their authorized checkout and repo.
const std = @import("std");
const object = @import("object.zig");
const proto = @import("proto.zig");
const repo_path = @import("repo_path.zig");
const Allocator = std.mem.Allocator;

pub const Error = proto.Error || error{
    DecodeCheckout,
    DecodeTreeState,
    DecodeWorkspaceIndex,
    InvalidRepoPath,
    BadPathEncoding,
    MetadataLimit,
};

pub const max_entries = 100_000;
pub const max_merge_terms = 4095;
pub const OperationId = [64]u8;
pub const TreeId = object.Id;

pub const WorkspaceName = struct {
    value: []const u8,

    pub const default: WorkspaceName = .{ .value = "default" };
};

/// Stored Jujutsu path. Segments with invalid source UTF-8 retain the pinned
/// NUL + uppercase-hex representation. This value is internal metadata.
pub const RepoPath = struct {
    value: []const u8,

    pub const root: RepoPath = .{ .value = "" };
};

pub const Checkout = struct {
    operation_id: OperationId,
    workspace_name: WorkspaceName,
};

pub const SnapshotRoot = struct {
    /// Nonempty with alternating positive and negative terms, starting and
    /// ending with positive terms. A single term is a resolved root.
    tree_ids: []const TreeId,
    /// Empty when unlabeled. Otherwise the labels correspond to all terms.
    conflict_labels: []const []const u8,
};

pub const FileType = union(enum) {
    normal: struct { executable: bool },
    symlink,
    git_submodule,
};

pub const MaterializedConflictData = struct {
    conflict_marker_len: u32 = 0,
};

pub const FileState = struct {
    mtime_millis_since_epoch: i64 = 0,
    size: u64 = 0,
    file_type: FileType = .{ .normal = .{ .executable = false } },
    materialized_conflict_data: ?MaterializedConflictData = null,
};

pub const FileEntry = struct {
    path: RepoPath,
    state: FileState,
};

pub const WatchmanClock = union(enum) {
    empty,
    string: []const u8,
    unix_timestamp: i64,
};

pub const TreeState = struct {
    root: SnapshotRoot,
    /// Sorted in Jujutsu RepoPath order and unique.
    file_states: []const FileEntry,
    sparse_patterns: []const RepoPath,
    watchman_clock: ?WatchmanClock,
};

pub const Snapshot = struct {
    checkout: Checkout,
    tree_state: TreeState,
};

pub const Workspace = struct {
    name: WorkspaceName,
    /// POSIX stores preserve raw filesystem path bytes. This can point
    /// outside the repository and is descriptive metadata.
    path: []const u8,
};

pub const WorkspaceIndex = struct {
    workspaces: []const Workspace,

    pub fn find(index: WorkspaceIndex, name: WorkspaceName) ?Workspace {
        for (index.workspaces) |workspace| {
            if (std.mem.eql(u8, workspace.name.value, name.value)) return workspace;
        }
        return null;
    }

    /// Applies Jujutsu's lexical POSIX path normalization. The result is
    /// owned by the caller and confers no authority to open the target.
    pub fn resolvePosix(index: WorkspaceIndex, allocator: Allocator, repo_root: []const u8, name: WorkspaceName) Error!?[]u8 {
        const workspace = index.find(name) orelse return null;
        if (!std.fs.path.isAbsolutePosix(repo_root)) return error.BadPathEncoding;
        try validateOsPath(repo_root);
        var path: std.ArrayList(u8) = .empty;
        defer path.deinit(allocator);
        try path.append(allocator, '/');
        if (!std.fs.path.isAbsolutePosix(workspace.path)) {
            try appendPosixPath(allocator, &path, repo_root);
        }
        try appendPosixPath(allocator, &path, workspace.path);
        return try path.toOwnedSlice(allocator);
    }
};

fn Owned(comptime Value: type) type {
    return struct {
        arena: std.heap.ArenaAllocator,
        value: Value,

        pub fn deinit(owned: *@This()) void {
            owned.arena.deinit();
            owned.* = undefined;
        }
    };
}

pub const OwnedCheckout = Owned(Checkout);
pub const OwnedTreeState = Owned(TreeState);
pub const OwnedSnapshot = Owned(Snapshot);
pub const OwnedWorkspaceIndex = Owned(WorkspaceIndex);

pub fn decodeCheckout(allocator: Allocator, bytes: []const u8) Error!OwnedCheckout {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const checkout = try parseCheckout(arena.allocator(), bytes);
    return .{ .arena = arena, .value = checkout };
}

pub fn decodeTreeState(allocator: Allocator, bytes: []const u8) Error!OwnedTreeState {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const tree_state = try parseTreeState(arena.allocator(), bytes);
    return .{ .arena = arena, .value = tree_state };
}

/// The adapter supplies both files from the intended read scope. There is no
/// attempt to create missing metadata or to read the snapshot's referenced tree.
pub fn decodeSnapshot(allocator: Allocator, checkout_bytes: []const u8, tree_state_bytes: []const u8) Error!OwnedSnapshot {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const checkout = try parseCheckout(arena.allocator(), checkout_bytes);
    const tree_state = try parseTreeState(arena.allocator(), tree_state_bytes);
    return .{ .arena = arena, .value = .{ .checkout = checkout, .tree_state = tree_state } };
}

pub fn decodeWorkspaceIndex(allocator: Allocator, bytes: []const u8) Error!OwnedWorkspaceIndex {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const owned = arena.allocator();
    var workspaces: std.ArrayList(Workspace) = .empty;
    var decoder: proto.Decoder = .{ .bytes = bytes };
    while (try decoder.next()) |field| {
        if (field.tag != 1) continue;
        if (workspaces.items.len >= max_entries) return error.MetadataLimit;
        const workspace = try parseWorkspace(owned, try wireBytes(field, error.DecodeWorkspaceIndex));
        try workspaces.append(owned, workspace);
    }
    return .{ .arena = arena, .value = .{ .workspaces = workspaces.items } };
}

fn parseCheckout(allocator: Allocator, bytes: []const u8) Error!Checkout {
    var operation: []const u8 = "";
    var name: []const u8 = "";
    var decoder: proto.Decoder = .{ .bytes = bytes };
    while (try decoder.next()) |field| switch (field.tag) {
        2 => operation = try wireBytes(field, error.DecodeCheckout),
        3 => name = try wireString(field, error.DecodeCheckout),
        else => {},
    };
    if (operation.len != @sizeOf(OperationId)) return error.DecodeCheckout;
    return .{
        .operation_id = operation[0..@sizeOf(OperationId)].*,
        .workspace_name = if (name.len == 0) WorkspaceName.default else .{ .value = try allocator.dupe(u8, name) },
    };
}

fn parseTreeState(allocator: Allocator, bytes: []const u8) Error!TreeState {
    var legacy: []const u8 = "";
    var files: std.ArrayList(FileEntry) = .empty;
    var sparse: std.ArrayList(RepoPath) = .empty;
    var sparse_present = false;
    var clock: ?WatchmanClock = null;
    var roots: std.ArrayList(TreeId) = .empty;
    var sorted = false;
    var labels: std.ArrayList([]const u8) = .empty;
    var decoder: proto.Decoder = .{ .bytes = bytes };
    while (try decoder.next()) |field| switch (field.tag) {
        1 => legacy = try wireBytes(field, error.DecodeTreeState),
        2 => {
            if (files.items.len >= max_entries) return error.MetadataLimit;
            const entry = try parseFileEntry(allocator, try wireBytes(field, error.DecodeTreeState));
            try files.append(allocator, entry);
        },
        3 => {
            sparse_present = true;
            try appendSparsePatterns(allocator, &sparse, try wireBytes(field, error.DecodeTreeState));
        },
        4 => clock = try parseWatchmanClock(clock orelse .empty, try wireBytes(field, error.DecodeTreeState)),
        5 => {
            if (roots.items.len >= max_merge_terms) return error.MetadataLimit;
            const id = try parseTreeId(try wireBytes(field, error.DecodeTreeState));
            try roots.append(allocator, id);
        },
        6 => sorted = try wireVarint(field, error.DecodeTreeState) != 0,
        7 => {
            if (labels.items.len >= max_merge_terms) return error.MetadataLimit;
            try labels.append(allocator, try wireString(field, error.DecodeTreeState));
        },
        else => {},
    };

    if (roots.items.len == 0) {
        try roots.append(allocator, try parseTreeId(legacy));
        labels.clearRetainingCapacity();
    } else {
        if (roots.items.len % 2 == 0) return error.DecodeTreeState;
        try ownConflictLabels(allocator, &labels, roots.items.len);
    }
    if (!sorted) std.mem.sortUnstable(FileEntry, files.items, {}, fileLessThan);
    if (files.items.len > 1) {
        for (files.items[0 .. files.items.len - 1], files.items[1..]) |prev, next| {
            if (!fileLessThan({}, prev, next)) return error.DecodeTreeState;
        }
    }
    // The last duplicate Watchman message can overwrite the selected string;
    // copy the surviving text once before returning the owned result.
    if (clock) |value| if (value == .string) {
        clock = .{ .string = try allocator.dupe(u8, value.string) };
    };
    return .{
        .root = .{ .tree_ids = roots.items, .conflict_labels = labels.items },
        .file_states = files.items,
        .sparse_patterns = if (sparse_present) sparse.items else &.{RepoPath.root},
        .watchman_clock = clock,
    };
}

fn ownConflictLabels(allocator: Allocator, labels: *std.ArrayList([]const u8), term_count: usize) Error!void {
    if (labels.items.len == 0) return;
    if (labels.items.len % 2 == 0) return error.DecodeTreeState;
    var labeled = false;
    for (labels.items) |label| labeled = labeled or label.len != 0;
    if (labels.items.len == 1 or !labeled) {
        labels.clearRetainingCapacity();
        return;
    }
    if (labels.items.len != term_count) return error.DecodeTreeState;
    for (labels.items) |*label| label.* = try allocator.dupe(u8, label.*);
}

fn parseFileEntry(allocator: Allocator, bytes: []const u8) Error!FileEntry {
    var path: []const u8 = "";
    var state: ?FileState = null;
    var decoder: proto.Decoder = .{ .bytes = bytes };
    while (try decoder.next()) |field| switch (field.tag) {
        1 => path = try wireString(field, error.DecodeTreeState),
        2 => state = try parseFileState(state orelse .{}, try wireBytes(field, error.DecodeTreeState)),
        else => {},
    };
    const value = state orelse return error.DecodeTreeState;
    if (path.len == 0) return error.InvalidRepoPath;
    return .{ .path = try ownRepoPath(allocator, path), .state = value };
}

fn parseFileState(previous: FileState, bytes: []const u8) Error!FileState {
    var state = previous;
    var decoder: proto.Decoder = .{ .bytes = bytes };
    while (try decoder.next()) |field| switch (field.tag) {
        1 => state.mtime_millis_since_epoch = @bitCast(try wireVarint(field, error.DecodeTreeState)),
        2 => state.size = try wireVarint(field, error.DecodeTreeState),
        3 => {
            const kind: u32 = @truncate(try wireVarint(field, error.DecodeTreeState));
            state.file_type = switch (kind) {
                1 => .symlink,
                2 => .{ .normal = .{ .executable = true } },
                4 => .git_submodule,
                // Includes the old Conflict value and the Prost default for
                // enum values a newer version may have added.
                else => .{ .normal = .{ .executable = false } },
            };
        },
        5 => state.materialized_conflict_data = try parseMaterializedConflictData(
            state.materialized_conflict_data orelse .{},
            try wireBytes(field, error.DecodeTreeState),
        ),
        else => {},
    };
    return state;
}

fn parseMaterializedConflictData(previous: MaterializedConflictData, bytes: []const u8) Error!MaterializedConflictData {
    var data = previous;
    var decoder: proto.Decoder = .{ .bytes = bytes };
    while (try decoder.next()) |field| {
        if (field.tag == 1) data.conflict_marker_len = @truncate(try wireVarint(field, error.DecodeTreeState));
    }
    return data;
}

fn appendSparsePatterns(allocator: Allocator, paths: *std.ArrayList(RepoPath), bytes: []const u8) Error!void {
    var decoder: proto.Decoder = .{ .bytes = bytes };
    while (try decoder.next()) |field| {
        if (field.tag != 1) continue;
        if (paths.items.len >= max_entries) return error.MetadataLimit;
        const path = try ownRepoPath(allocator, try wireString(field, error.DecodeTreeState));
        try paths.append(allocator, path);
    }
}

fn parseWatchmanClock(previous: WatchmanClock, bytes: []const u8) Error!WatchmanClock {
    var clock = previous;
    var decoder: proto.Decoder = .{ .bytes = bytes };
    while (try decoder.next()) |field| switch (field.tag) {
        1 => clock = .{ .string = try wireString(field, error.DecodeTreeState) },
        2 => clock = .{ .unix_timestamp = @bitCast(try wireVarint(field, error.DecodeTreeState)) },
        else => {},
    };
    return clock;
}

fn parseWorkspace(allocator: Allocator, bytes: []const u8) Error!Workspace {
    var name: []const u8 = "";
    var path: []const u8 = "";
    var decoder: proto.Decoder = .{ .bytes = bytes };
    while (try decoder.next()) |field| switch (field.tag) {
        1 => name = try wireString(field, error.DecodeWorkspaceIndex),
        2 => path = try wireBytes(field, error.DecodeWorkspaceIndex),
        else => {},
    };
    try validateOsPath(path);
    return .{
        .name = .{ .value = try allocator.dupe(u8, name) },
        .path = try allocator.dupe(u8, path),
    };
}

fn parseTreeId(bytes: []const u8) Error!TreeId {
    if (bytes.len != @sizeOf(TreeId)) return error.DecodeTreeState;
    return bytes[0..@sizeOf(TreeId)].*;
}

fn fileLessThan(_: void, lhs: FileEntry, rhs: FileEntry) bool {
    return repo_path.order(lhs.path.value, rhs.path.value) == .lt;
}

fn ownRepoPath(allocator: Allocator, value: []const u8) Error!RepoPath {
    if (value.len == 0) return RepoPath.root;
    var components = std.mem.splitScalar(u8, value, '/');
    while (components.next()) |component| {
        if (!repo_path.isCanonicalComponent(component)) return error.InvalidRepoPath;
        if (std.mem.eql(u8, component, ".") or std.mem.eql(u8, component, "..")) return error.InvalidRepoPath;
    }
    return .{ .value = try allocator.dupe(u8, value) };
}

fn validateOsPath(path: []const u8) Error!void {
    if (std.mem.findScalar(u8, path, 0) != null) return error.BadPathEncoding;
}

fn appendPosixPath(allocator: Allocator, path: *std.ArrayList(u8), source: []const u8) Allocator.Error!void {
    var components = std.mem.tokenizeScalar(u8, source, '/');
    while (components.next()) |component| {
        if (std.mem.eql(u8, component, ".")) continue;
        if (path.items.len > 1) {
            if (std.mem.eql(u8, component, "..")) {
                const separator = std.mem.findScalarLast(u8, path.items, '/') orelse 0;
                if (!std.mem.eql(u8, path.items[separator + 1 ..], "..")) {
                    path.shrinkRetainingCapacity(@max(1, separator));
                    continue;
                }
            }
            try path.append(allocator, '/');
        }
        try path.appendSlice(allocator, component);
    }
}

fn wireBytes(field: proto.Field, invalid: Error) Error![]const u8 {
    return switch (field.value) {
        .bytes => |bytes| bytes,
        else => invalid,
    };
}

fn wireString(field: proto.Field, invalid: Error) Error![]const u8 {
    const bytes = try wireBytes(field, invalid);
    if (!std.unicode.utf8ValidateSlice(bytes)) return invalid;
    return bytes;
}

fn wireVarint(field: proto.Field, invalid: Error) Error!u64 {
    return switch (field.value) {
        .varint => |value| value,
        else => invalid,
    };
}

test {
    _ = @import("working_copy/conformance.zig");
}
