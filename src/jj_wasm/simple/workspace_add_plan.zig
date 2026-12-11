// SPDX-License-Identifier: Apache-2.0
//! The two immutable operations for Smithers WASI workspace_add and
//! Jujutsu init_workspace_with_existing_repo at 1d7ce38.
const std = @import("std");
const commits = @import("commit.zig");
const index = @import("commit_index.zig");
const init = @import("init_plan.zig");
const object = @import("object.zig");
const operations = @import("op_store.zig");
const model = @import("op_store/model.zig");
const snapshot = @import("snapshot_operation.zig");
const working = @import("working_copy.zig");
const encode = @import("working_copy_encode.zig");
const registry = @import("workspace_index_write.zig");
const Allocator = std.mem.Allocator;
const Id = object.Id;

pub const Error = object.Error || operations.Error || encode.Error || registry.Error || error{
    CheckoutNeedsRefresh,
    CommitAlreadyExists,
    CommitIndexMismatch,
    ChangeIdCollision,
    DestinationAlreadyRegistered,
    InvalidDestination,
    InvalidWorkingCopy,
    OperationHeadMismatch,
    ParentCommitMismatch,
    ParentCommitRequired,
    RequiresCommitHeadReconciliation,
    RequiresOperationReconciliation,
    RequiresResolvedParentTree,
    RequiresResolvedWorkingTree,
    RequiresSingleParent,
    WorkspaceCommitMismatch,
};

pub const Commit = snapshot.Parent;
pub const StepInput = struct {
    change_id: object.ChangeId,
    signature: commits.Signature,
    timing: init.OperationTiming,
};

pub const Input = struct {
    operation_id: Id,
    operation: operations.Operation,
    view: operations.View,
    operation_heads: []const Id,
    source_checkout: working.Checkout,
    source_working: Commit,
    parent: ?Commit = null,
    /// Validated through the association of operation_id.
    commit_index: *const index.Segment,
    workspace_index: working.WorkspaceIndex,
    name: working.WorkspaceName,
    /// Normalized absolute POSIX paths admitted by the host. Destination
    /// identity, symlink resolution and emptiness are host responsibilities.
    repo_path: []const u8,
    destination: []const u8,
    registration: StepInput,
    initial: StepInput,
};

pub const Boundary = struct {
    commit: snapshot.EncodedObject,
    view: snapshot.EncodedObject,
    operation: snapshot.EncodedObject,
    tree_id: Id,
    change_id: object.ChangeId,
    parent_positions: [1]index.Position,
    checkout: working.Checkout,
    checkout_bytes: []const u8,
    /// A known empty tree can be encoded immediately. Other file states
    /// require metadata from materialization at the actual destination.
    tree_state_bytes: ?[]const u8,
};

pub const Plan = struct {
    arena: std.heap.ArenaAllocator,
    base_operation_id: Id,
    source_commit_id: Id,
    workspace_name: working.WorkspaceName,
    repo_pointer_bytes: []const u8,
    workspace_index_bytes: []const u8,
    registration: Boundary,
    initial: Boundary,

    pub fn deinit(planned: *Plan) void {
        planned.arena.deinit();
        planned.* = undefined;
    }
};

/// Stages the initial root child and the later sibling of the source working
/// commit. The second view drops the disposable placeholder head.
pub fn plan(allocator: Allocator, input: Input) Error!Plan {
    try validatePath(input.repo_path, false);
    try validatePath(input.destination, true);
    try validateBase(allocator, input);

    const current = input.source_working.commit;
    const parent_id = current.parents[0];
    const parent = try selectParent(allocator, input, parent_id);
    const graph = input.commit_index;
    const root_id = object.root_commit;
    const root = try verifyIndexed(graph, .{ .id = root_id, .commit = commits.Commit.root });
    const parent_row = try verifyIndexed(graph, .{ .id = parent_id, .commit = parent });

    if (input.view.workspaceCommit(input.name.value) != null) return error.WorkspaceAlreadyExists;
    if (input.workspace_index.find(input.name) != null) return error.WorkspaceAlreadyExists;
    try checkDestination(allocator, input);
    try verifyFreshChange(graph, input.registration.change_id);
    try verifyFreshChange(graph, input.initial.change_id);
    if (std.mem.eql(u8, &input.registration.change_id, &input.initial.change_id)) return error.ChangeIdCollision;

    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owner = arena.allocator();
    const name: working.WorkspaceName = .{ .value = try owner.dupe(u8, input.name.value) };
    const target_jj = try std.mem.concat(owner, u8, &.{ input.destination, "/.jj" });
    const repo_pointer = try registry.relativePath(owner, target_jj, input.repo_path);
    const workspace_bytes = try registry.add(owner, input.workspace_index, name, input.repo_path, input.destination);
    const empty = object.empty_tree;
    const empty_state = try encode.encodeTreeState(owner, .{
        .root = .{ .tree_ids = &.{empty}, .conflict_labels = &.{} },
        .file_states = &.{},
        .sparse_patterns = &.{.root},
        .watchman_clock = null,
    });

    const registration_description = if (unquoted(name.value))
        try std.fmt.allocPrint(owner, "add workspace '{s}'", .{name.value})
    else
        try std.fmt.allocPrint(owner, "add workspace '\"{s}\"'", .{name.value});
    const registration = try buildBoundary(owner, input.view, graph, name, .{
        .requested = input.registration,
        .base = input.operation_id,
        .parent_id = root_id,
        .parent_position = root.position,
        .tree_id = empty,
        .description = registration_description,
        .tree_state = empty_state,
    });
    const initial_description = try std.fmt.allocPrint(owner, "create initial working-copy commit in workspace {s}", .{name.value});
    const initial = try buildBoundary(owner, input.view, graph, name, .{
        .requested = input.initial,
        .base = registration.operation.id,
        .parent_id = parent_id,
        .parent_position = parent_row.position,
        .tree_id = parent.root_trees[0],
        .description = initial_description,
        .tree_state = if (same(parent.root_trees[0], empty)) empty_state else null,
    });
    if (same(initial.commit.id, registration.commit.id)) return error.CommitAlreadyExists;
    return .{
        .arena = arena,
        .base_operation_id = input.operation_id,
        .source_commit_id = input.source_working.id,
        .workspace_name = name,
        .repo_pointer_bytes = repo_pointer,
        .workspace_index_bytes = workspace_bytes,
        .registration = registration,
        .initial = initial,
    };
}

const Step = struct {
    requested: StepInput,
    base: Id,
    parent_id: Id,
    parent_position: index.Position,
    tree_id: Id,
    description: []const u8,
    tree_state: ?[]const u8,
};

fn buildBoundary(
    owner: Allocator,
    base_view: operations.View,
    graph: *const index.Segment,
    name: working.WorkspaceName,
    step: Step,
) Error!Boundary {
    const created: commits.Commit = .{
        .parents = &.{step.parent_id},
        .root_trees = &.{step.tree_id},
        .change_id = step.requested.change_id,
        .author = step.requested.signature,
        .committer = step.requested.signature,
    };
    const commit_id = try created.contentHash(owner);
    if (same(commit_id, object.root_commit) or graph.entryById(commit_id) != null or
        referencesCommit(base_view.local_bookmarks, commit_id) or referencesCommit(base_view.local_tags, commit_id))
        return error.CommitAlreadyExists;
    const commit_bytes = try commits.encode(owner, created, true);

    const heads = try owner.alloc([]const u8, base_view.head_ids.len + 1);
    @memcpy(heads[0..base_view.head_ids.len], base_view.head_ids);
    heads[base_view.head_ids.len] = &commit_id;
    std.mem.sortUnstable([]const u8, heads, {}, bytesLess);
    const workspaces = try owner.alloc(model.Entry([]const u8), base_view.wc_commit_ids.len + 1);
    @memcpy(workspaces[0..base_view.wc_commit_ids.len], base_view.wc_commit_ids);
    workspaces[base_view.wc_commit_ids.len] = .{ .name = name.value, .value = &commit_id };
    std.mem.sortUnstable(model.Entry([]const u8), workspaces, {}, workspaceLess);
    var view = base_view;
    view.head_ids = heads;
    view.wc_commit_ids = workspaces;
    const view_id = view.contentHash();
    const view_bytes = try operations.encodeView(owner, view);

    const timing = step.requested.timing;
    const operation: operations.Operation = .{
        .parents = &.{step.base},
        .view_id = view_id,
        .metadata = .{
            .start_time = timing.start_time,
            .end_time = timing.end_time,
            .description = step.description,
            .hostname = timing.hostname,
            .username = timing.username,
        },
        .commit_predecessors = &.{.{ .name = &commit_id, .value = &.{} }},
    };
    const operation_id = operation.contentHash();
    const operation_bytes = try operations.encodeOperation(owner, operation);
    const checkout: working.Checkout = .{ .operation_id = operation_id, .workspace_name = name };
    return .{
        .commit = .{ .id = commit_id, .bytes = commit_bytes },
        .view = .{ .id = view_id, .bytes = view_bytes },
        .operation = .{ .id = operation_id, .bytes = operation_bytes },
        .tree_id = step.tree_id,
        .change_id = step.requested.change_id,
        .parent_positions = .{step.parent_position},
        .checkout = checkout,
        .checkout_bytes = try encode.encodeCheckout(owner, checkout),
        .tree_state_bytes = step.tree_state,
    };
}

fn validateBase(allocator: Allocator, input: Input) Error!void {
    if (input.operation_heads.len != 1) return error.RequiresOperationReconciliation;
    if (!same(input.operation_heads[0], input.operation_id)) return error.OperationHeadMismatch;
    if (!same(input.source_checkout.operation_id, input.operation_id)) return error.CheckoutNeedsRefresh;
    if (input.operation.synthetic_root or !same(input.operation.contentHash(), input.operation_id) or
        !same(input.view.contentHash(), input.operation.view_id)) return error.ObjectIdentityMismatch;
    const wc_id = input.view.workspaceCommit(input.source_checkout.workspace_name.value) orelse return error.WorkspaceNotFound;
    if (!std.mem.eql(u8, wc_id, &input.source_working.id)) return error.WorkspaceCommitMismatch;
    const source = input.source_working;
    if (same(source.id, object.root_commit)) return error.InvalidWorkingCopy;
    if (source.commit.root_trees.len != 1) return error.RequiresResolvedWorkingTree;
    if (source.commit.parents.len != 1) return error.RequiresSingleParent;
    if (!same(try source.commit.contentHash(allocator), source.id)) return error.ObjectIdentityMismatch;
    _ = try verifyIndexed(input.commit_index, source);
    try validateVisibility(allocator, input.commit_index, input.view);
}

fn validateVisibility(allocator: Allocator, graph: *const index.Segment, view: operations.View) Error!void {
    if (view.head_ids.len == 0) return error.RequiresCommitHeadReconciliation;
    var heads = try std.DynamicBitSetUnmanaged.initEmpty(allocator, graph.numCommits());
    defer heads.deinit(allocator);
    var visible = try std.DynamicBitSetUnmanaged.initEmpty(allocator, graph.numCommits());
    defer visible.deinit(allocator);
    for (view.head_ids) |raw| {
        const id = object.exact(Id, raw) catch return error.CommitIndexMismatch;
        if (same(id, object.root_commit)) return error.RequiresCommitHeadReconciliation;
        const entry = graph.entryById(id) orelse return error.CommitIndexMismatch;
        if (heads.isSet(entry.position)) return error.RequiresCommitHeadReconciliation;
        heads.set(entry.position);
        visible.set(entry.position);
    }
    var position = graph.numCommits();
    while (position != 0) {
        position -= 1;
        if (!visible.isSet(position)) continue;
        const entry = graph.entryByPosition(position) orelse return error.CommitIndexMismatch;
        for (0..entry.parents.count()) |offset| {
            const parent = entry.parents.at(@intCast(offset)) orelse return error.CommitIndexMismatch;
            if (parent >= position) return error.CommitIndexMismatch;
            if (heads.isSet(parent)) return error.RequiresCommitHeadReconciliation;
            visible.set(parent);
        }
    }
    for (view.wc_commit_ids) |workspace| {
        const id = object.exact(Id, workspace.value) catch return error.CommitIndexMismatch;
        const entry = graph.entryById(id) orelse return error.CommitIndexMismatch;
        if (!visible.isSet(entry.position)) return error.RequiresCommitHeadReconciliation;
    }
}

fn selectParent(allocator: Allocator, input: Input, parent_id: Id) Error!commits.Commit {
    const parent = input.parent orelse {
        if (same(parent_id, object.root_commit)) return commits.Commit.root;
        return error.ParentCommitRequired;
    };
    if (!same(parent.id, parent_id)) return error.ParentCommitMismatch;
    if (parent.commit.root_trees.len != 1) return error.RequiresResolvedParentTree;
    const expected = if (same(parent_id, object.root_commit))
        try commits.Commit.root.contentHash(allocator)
    else
        parent_id;
    if (!same(try parent.commit.contentHash(allocator), expected)) return error.ParentCommitMismatch;
    return parent.commit;
}

fn verifyIndexed(graph: *const index.Segment, commit: Commit) Error!index.Entry {
    const row = graph.entryById(commit.id) orelse return error.CommitIndexMismatch;
    if (!std.mem.eql(u8, &row.change_id, &commit.commit.change_id) or row.parents.count() != commit.commit.parents.len)
        return error.CommitIndexMismatch;
    for (commit.commit.parents, 0..) |id, offset| {
        const position = row.parents.at(@intCast(offset)) orelse return error.CommitIndexMismatch;
        const parent = graph.entryByPosition(position) orelse return error.CommitIndexMismatch;
        if (!same(id, parent.commit_id)) return error.CommitIndexMismatch;
    }
    return row;
}

fn verifyFreshChange(graph: *const index.Segment, change: object.ChangeId) Error!void {
    const hex = std.fmt.bytesToHex(change, .lower);
    const match = graph.resolveChangePrefix(&hex, .hex) catch return error.CommitIndexMismatch;
    if (match != .no_match) return error.ChangeIdCollision;
}

fn checkDestination(allocator: Allocator, input: Input) Error!void {
    if (input.workspace_index.workspaces.len > working.max_entries) return error.MetadataLimit;
    for (input.workspace_index.workspaces) |entry| {
        const single: working.WorkspaceIndex = .{ .workspaces = &.{entry} };
        const path = (single.resolvePosix(allocator, input.repo_path, entry.name) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.BadPathEncoding,
        }) orelse return error.BadPathEncoding;
        defer allocator.free(path);
        if (std.mem.eql(u8, path, input.destination)) return error.DestinationAlreadyRegistered;
    }
}

fn validatePath(path: []const u8, destination: bool) Error!void {
    if (path.len < 2 or path.len > 65_536 or !std.fs.path.isAbsolutePosix(path) or std.mem.findScalar(u8, path, 0) != null)
        return error.InvalidDestination;
    var components = std.mem.splitScalar(u8, path[1..], '/');
    while (components.next()) |component| {
        if (component.len == 0 or std.mem.eql(u8, component, ".") or std.mem.eql(u8, component, "..")) return error.InvalidDestination;
        if (destination and (std.ascii.eqlIgnoreCase(component, ".jj") or std.ascii.eqlIgnoreCase(component, ".git")))
            return error.InvalidDestination;
    }
}

fn referencesCommit(entries: []const model.Entry(operations.RefTarget), id: Id) bool {
    for (entries) |entry| {
        var offset: usize = 0;
        while (offset < entry.value.terms.len) : (offset += 2) {
            const term = entry.value.terms[offset] orelse continue;
            if (std.mem.eql(u8, term, &id)) return true;
        }
    }
    return false;
}

fn unquoted(name: []const u8) bool {
    // The registry writer has already validated the Smithers ASCII alphabet.
    var parts = std.mem.splitAny(u8, name, ".-");
    while (parts.next()) |part| if (part.len == 0) return false;
    return true;
}

fn same(left: Id, right: Id) bool {
    return std.mem.eql(u8, &left, &right);
}

fn bytesLess(_: void, left: []const u8, right: []const u8) bool {
    return std.mem.order(u8, left, right) == .lt;
}

fn workspaceLess(_: void, left: model.Entry([]const u8), right: model.Entry([]const u8)) bool {
    return bytesLess({}, left.name, right.name);
}

test {
    _ = @import("workspace_add_plan/conformance.zig");
}
