// SPDX-License-Identifier: Apache-2.0
//! Pure planning of the pinned SimpleBackend's embedded workspace initialization.
const std = @import("std");
const commit = @import("commit.zig");
const object = @import("object.zig");
const op_store = @import("op_store.zig");
const op_model = @import("op_store/model.zig");
const proto = @import("proto.zig");
const working_copy = @import("working_copy.zig");
const working_copy_encode = @import("working_copy_encode.zig");

const Allocator = std.mem.Allocator;
const Id = object.Id;

pub const Error = object.Error || op_store.Error || working_copy_encode.Error || error{InvalidWorkspaceName};

pub const LayoutPolicy = enum {
    embedded_posix,
};

pub const TypeFile = struct { path: []const u8, bytes: []const u8 };

/// Paths are relative to the staged .jj metadata directory.
pub const Layout = struct {
    directories: []const []const u8,
    type_files: []const TypeFile,
    tree_store: []const u8,
    commit_store: []const u8,
    view_store: []const u8,
    operation_store: []const u8,
    operation_heads: []const u8,
    checkout: []const u8,
    tree_state: []const u8,
    workspace_index: []const u8,
    workspace_path_from_repo: []const u8,
};

pub const embedded_posix: Layout = .{
    .directories = &.{
        "repo",
        "repo/store",
        "repo/store/commits",
        "repo/store/trees",
        "repo/store/files",
        "repo/store/symlinks",
        "repo/store/conflicts",
        "repo/workspace_store",
        "repo/op_store",
        "repo/op_store/views",
        "repo/op_store/operations",
        "repo/op_heads",
        "repo/op_heads/heads",
        "repo/index",
        "repo/index/op_links",
        "repo/index/segments",
        "repo/index/changed_paths",
        "repo/submodule_store",
        "working_copy",
    },
    .type_files = &.{
        .{ .path = "repo/store/type", .bytes = "Simple" },
        .{ .path = "repo/workspace_store/type", .bytes = "simple_workspace_store" },
        .{ .path = "repo/op_store/type", .bytes = "simple_op_store" },
        .{ .path = "repo/op_heads/type", .bytes = "simple_op_heads_store" },
        .{ .path = "repo/index/type", .bytes = "default" },
        .{ .path = "repo/submodule_store/type", .bytes = "default" },
        .{ .path = "working_copy/type", .bytes = "local" },
    },
    .tree_store = "repo/store/trees",
    .commit_store = "repo/store/commits",
    .view_store = "repo/op_store/views",
    .operation_store = "repo/op_store/operations",
    .operation_heads = "repo/op_heads/heads",
    .checkout = "working_copy/checkout",
    .tree_state = "working_copy/tree_state",
    .workspace_index = "repo/workspace_store/index",
    .workspace_path_from_repo = "../..",
};

pub const OperationTiming = struct {
    start_time: op_model.Timestamp,
    end_time: op_model.Timestamp,
    hostname: []const u8,
    username: []const u8,
};

pub const Input = struct {
    change_id: object.ChangeId,
    signature: commit.Signature,
    operation: OperationTiming,
    workspace_name: working_copy.WorkspaceName = .default,
    layout: LayoutPolicy = .embedded_posix,
};

pub const EncodedObject = struct { id: Id, bytes: []const u8 };

pub const Plan = struct {
    arena: std.heap.ArenaAllocator,
    layout: Layout,
    empty_tree: EncodedObject,
    commit: EncodedObject,
    view: EncodedObject,
    operation: EncodedObject,
    checkout: []const u8,
    tree_state: []const u8,
    workspace_index: []const u8,
    root_commit_id: Id = object.root_commit,
    root_view_id: Id = op_store.root_view_id,
    root_operation_id: Id = op_store.root_operation_id,
    operation_head_id: Id,
    short_change_id: [12]u8,

    pub fn deinit(planned: *Plan) void {
        planned.arena.deinit();
        planned.* = undefined;
    }
};

/// Build the immutable initial state and the working-copy metadata from
/// caller-supplied entropy and time. The root commit, view and operation are
/// virtual. The new workspace operation becomes the sole operation head.
pub fn plan(allocator: Allocator, input: Input) Error!Plan {
    const name = input.workspace_name.value;
    if (!validWorkspaceName(name)) return error.InvalidWorkspaceName;
    const layout = switch (input.layout) {
        .embedded_posix => embedded_posix,
    };
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owner = arena.allocator();
    const tree: object.Tree = .{ .entries = &.{} };
    const tree_id = try tree.contentHash();
    const tree_bytes = try object.encodeTree(owner, tree);

    const initial: commit.Commit = .{
        .parents = &.{object.root_commit},
        .root_trees = &.{tree_id},
        .change_id = input.change_id,
        .author = input.signature,
        .committer = input.signature,
    };
    const commit_id = try initial.contentHash(owner);
    const commit_bytes = try commit.encode(owner, initial, true);
    const view: op_store.View = .{
        .head_ids = &.{&commit_id},
        .wc_commit_ids = &.{.{ .name = name, .value = &commit_id }},
    };
    const view_id = view.contentHash();
    const view_bytes = try op_store.encodeView(owner, view);
    const description = if (isSafeSymbol(name))
        try std.fmt.allocPrint(owner, "add workspace '{s}'", .{name})
    else
        try std.fmt.allocPrint(owner, "add workspace '\"{s}\"'", .{name});
    const operation: op_store.Operation = .{
        .view_id = view_id,
        .parents = &.{op_store.root_operation_id},
        .metadata = .{
            .start_time = input.operation.start_time,
            .end_time = input.operation.end_time,
            .description = description,
            .hostname = input.operation.hostname,
            .username = input.operation.username,
        },
        .commit_predecessors = &.{.{ .name = &commit_id, .value = &.{} }},
    };
    const operation_id = operation.contentHash();
    const operation_bytes = try op_store.encodeOperation(owner, operation);
    const checkout = try working_copy_encode.encodeCheckout(owner, .{
        .operation_id = operation_id,
        .workspace_name = input.workspace_name,
    });
    const tree_state = try working_copy_encode.encodeTreeState(owner, .{
        .root = .{ .tree_ids = &.{tree_id}, .conflict_labels = &.{} },
        .file_states = &.{},
        .sparse_patterns = &.{.root},
        .watchman_clock = null,
    });
    const workspace_index = try workspaceIndex(owner, name, layout.workspace_path_from_repo);
    return .{
        .arena = arena,
        .layout = layout,
        .empty_tree = .{ .id = tree_id, .bytes = tree_bytes },
        .commit = .{ .id = commit_id, .bytes = commit_bytes },
        .view = .{ .id = view_id, .bytes = view_bytes },
        .operation = .{ .id = operation_id, .bytes = operation_bytes },
        .checkout = checkout,
        .tree_state = tree_state,
        .workspace_index = workspace_index,
        .operation_head_id = operation_id,
        .short_change_id = initial.shortChangeId(),
    };
}

fn workspaceIndex(allocator: Allocator, name: []const u8, path: []const u8) Error![]u8 {
    var workspace: proto.Encoder = .init(allocator);
    defer workspace.deinit();
    try workspace.bytes(1, name);
    try workspace.bytes(2, path);
    var index: proto.Encoder = .init(allocator);
    defer index.deinit();
    try index.bytes(1, workspace.buffer.items);
    return index.finish();
}

fn validWorkspaceName(name: []const u8) bool {
    if (name.len == 0 or name[0] == '.') return false;
    for (name) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '.' and byte != '_' and byte != '-') return false;
    }
    return true;
}

fn isSafeSymbol(name: []const u8) bool {
    // Workspace names already passed the adapter's ASCII alphabet check.
    var parts = std.mem.splitAny(u8, name, ".-");
    while (parts.next()) |part| {
        if (part.len == 0) return false;
    }
    return true;
}

test {
    _ = @import("init_plan_conformance.zig");
}
