// SPDX-License-Identifier: Apache-2.0
//! Plan the immutable objects for a pinned SimpleBackend snapshot rewrite.
const std = @import("std");
const commits = @import("commit.zig");
const commit_index = @import("commit_index.zig");
const object = @import("object.zig");
const op_store = @import("op_store.zig");
const op_model = @import("op_store/model.zig");
const working_copy = @import("working_copy.zig");

const Allocator = std.mem.Allocator;
const Id = object.Id;

pub const Error = object.Error || op_store.Error || error{
    CheckoutNeedsRefresh,
    CommitAlreadyExists,
    CommitIndexMismatch,
    InvalidWorkspace,
    OperationHeadMismatch,
    ParentCommitMismatch,
    ParentCommitRequired,
    RequiresBookmarkMerge,
    RequiresCommitHeadReconciliation,
    RequiresMultiWorkspaceRewrite,
    RequiresOperationReconciliation,
    RequiresParentTreeMerge,
    RewriteRootCommit,
    WorkingCopyNotHead,
    WorkspaceCommitMismatch,
    WorkspaceNotFound,
};

pub const Metadata = struct {
    committer: commits.Signature,
    start_time: op_model.Timestamp,
    end_time: op_model.Timestamp,
    hostname: []const u8,
    username: []const u8,
};

pub const Parent = struct {
    id: Id,
    commit: commits.Commit,
};

pub const CommitIndex = struct {
    context: ?*const anyopaque,
    /// Membership in the current complete commit index, including hidden commits.
    contains: *const fn (?*const anyopaque, Id) bool,
    graph: ?*const commit_index.Segment = null,

    pub fn fromSegment(graph: *const commit_index.Segment) CommitIndex {
        return .{ .context = graph, .contains = containsCommit, .graph = graph };
    }

    fn containsCommit(context: ?*const anyopaque, id: Id) bool {
        const graph: *const commit_index.Segment = @ptrCast(@alignCast(context orelse return false));
        return graph.entryById(id) != null;
    }
};

pub const Input = struct {
    operation_id: Id,
    operation: op_store.Operation,
    view: op_store.View,
    operation_heads: []const Id,
    checkout: working_copy.Checkout,
    working_commit_id: Id,
    working_commit: commits.Commit,
    candidate_tree: Id,
    metadata: Metadata,
    commit_index: CommitIndex,
    /// Needed for an author timestamp reset when the sole parent is non-root.
    parent: ?Parent = null,
};

pub const Current = struct {
    operation_id: Id,
    view_id: Id,
    commit_id: Id,
    short_change_id: [12]u8,
};

pub const EncodedObject = struct {
    id: Id,
    bytes: []const u8,
};

pub const Replacement = struct {
    arena: std.heap.ArenaAllocator,
    commit: EncodedObject,
    view: EncodedObject,
    operation: EncodedObject,
    short_change_id: [12]u8,

    pub fn deinit(replacement: *Replacement) void {
        replacement.arena.deinit();
        replacement.* = undefined;
    }
};

pub const Result = union(enum) {
    unchanged: Current,
    rewritten: Replacement,

    pub fn deinit(result: *Result) void {
        if (result.* == .rewritten) result.rewritten.deinit();
        result.* = undefined;
    }
};

pub const RewriteKind = enum { snapshot, restore };

/// Plan against an immutable observation of the operation heads and checkout.
/// Publishing requires the caller to recheck that observation under its locks.
pub fn plan(allocator: Allocator, input: Input) Error!Result {
    return planWithKind(allocator, input, .snapshot);
}

pub fn planWithKind(allocator: Allocator, input: Input, kind: RewriteKind) Error!Result {
    const workspace = try validateBase(allocator, input);
    const original = input.working_commit;
    if (original.root_trees.len == 1 and equal(original.root_trees[0], input.candidate_tree)) {
        return .{ .unchanged = .{
            .operation_id = input.operation_id,
            .view_id = input.operation.view_id,
            .commit_id = input.working_commit_id,
            .short_change_id = original.shortChangeId(),
        } };
    }
    const index = input.commit_index;
    const old = &input.working_commit_id;
    for (input.view.wc_commit_ids) |entry| {
        if (!std.mem.eql(u8, entry.name, workspace) and std.mem.eql(u8, entry.value, old))
            return error.RequiresMultiWorkspaceRewrite;
    }
    if (input.view.head_ids.len != 1 or input.view.wc_commit_ids.len != 1) {
        const graph = index.graph orelse return error.RequiresCommitHeadReconciliation;
        try graph.validateView(allocator, input.view);
    }
    for (input.view.head_ids) |head| {
        if (std.mem.eql(u8, head, old)) break;
    } else return error.WorkingCopyNotHead;
    if (!index.contains(index.context, input.working_commit_id)) return error.CommitIndexMismatch;
    for (original.parents) |parent_id| {
        if (!index.contains(index.context, parent_id)) return error.CommitIndexMismatch;
    }

    const author = try rewriteAuthor(allocator, input);
    const old_ids: [1]Id = .{input.working_commit_id};
    const new_trees: [1]Id = .{input.candidate_tree};
    var rewritten = original;
    rewritten.root_trees = &new_trees;
    rewritten.conflict_labels = &.{};
    rewritten.predecessors = &old_ids;
    rewritten.author = author;
    rewritten.committer = input.metadata.committer;
    // The pinned WASI settings use the "none" signing backend.
    rewritten.secure_signature = null;

    const new_commit_id = try rewritten.contentHash(allocator);
    if (equal(new_commit_id, input.working_commit_id) or equal(new_commit_id, object.root_commit))
        return error.CommitAlreadyExists;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owner = arena.allocator();
    const commit_bytes = try commits.encode(owner, rewritten, true);

    const heads = try owner.dupe([]const u8, input.view.head_ids);
    for (heads) |*head| {
        if (std.mem.eql(u8, head.*, old)) head.* = &new_commit_id;
    }
    std.mem.sort([]const u8, heads, {}, lessThan);
    const workspaces = try owner.dupe(op_model.Entry([]const u8), input.view.wc_commit_ids);
    for (workspaces) |*entry| {
        if (std.mem.eql(u8, entry.name, workspace)) entry.value = &new_commit_id;
    }
    const targets: [1]?[]const u8 = .{&new_commit_id};
    var view = input.view;
    view.head_ids = heads;
    view.wc_commit_ids = workspaces;
    view.local_bookmarks = try rewriteBookmarks(owner, input.view.local_bookmarks, input.working_commit_id, &targets);
    const view_bytes = try op_store.encodeView(owner, view);
    const view_id = view.contentHash();

    const operation_parents: [1]Id = .{input.operation_id};
    const predecessor_ids: [1][]const u8 = .{&input.working_commit_id};
    const predecessors: [1]op_model.Entry([]const []const u8) = .{.{
        .name = &new_commit_id,
        .value = &predecessor_ids,
    }};
    const description = switch (kind) {
        .snapshot => "snapshot working copy",
        .restore => blk: {
            const hex = object.hex(input.working_commit_id);
            break :blk try std.fmt.allocPrint(owner, "restore into commit {s}", .{&hex});
        },
    };
    const operation: op_store.Operation = .{
        .view_id = view_id,
        .parents = &operation_parents,
        .metadata = .{
            .start_time = input.metadata.start_time,
            .end_time = input.metadata.end_time,
            .description = description,
            .hostname = input.metadata.hostname,
            .username = input.metadata.username,
            .is_snapshot = kind == .snapshot,
        },
        .commit_predecessors = &predecessors,
    };
    const operation_bytes = try op_store.encodeOperation(owner, operation);
    return .{ .rewritten = .{
        .arena = arena,
        .commit = .{ .id = new_commit_id, .bytes = commit_bytes },
        .view = .{ .id = view_id, .bytes = view_bytes },
        .operation = .{ .id = operation.contentHash(), .bytes = operation_bytes },
        .short_change_id = rewritten.shortChangeId(),
    } };
}

fn validateBase(allocator: Allocator, input: Input) Error![]const u8 {
    if (input.operation_heads.len != 1) return error.RequiresOperationReconciliation;
    if (!equal(input.operation_heads[0], input.operation_id)) return error.OperationHeadMismatch;
    if (!equal(input.checkout.operation_id, input.operation_id)) return error.CheckoutNeedsRefresh;
    if (input.operation.synthetic_root or !equal(input.operation_id, input.operation.contentHash()) or
        !equal(input.operation.view_id, input.view.contentHash()))
        return error.ObjectIdentityMismatch;
    const workspace = input.checkout.workspace_name.value;
    if (workspace.len == 0 or !std.unicode.utf8ValidateSlice(workspace)) return error.InvalidWorkspace;
    const working = input.view.workspaceCommit(workspace) orelse return error.WorkspaceNotFound;
    if (!std.mem.eql(u8, working, &input.working_commit_id)) return error.WorkspaceCommitMismatch;
    if (equal(input.working_commit_id, object.root_commit)) return error.RewriteRootCommit;
    if (input.working_commit.parents.len == 0) return error.InvalidObject;
    const actual = try input.working_commit.contentHash(allocator);
    if (!equal(actual, input.working_commit_id)) return error.ObjectIdentityMismatch;
    return workspace;
}

fn rewriteAuthor(allocator: Allocator, input: Input) Error!commits.Signature {
    const original = input.working_commit;
    const committer = input.metadata.committer;
    var author = original.author;
    if (author.name.len == 0) author.name = committer.name;
    if (author.email.len == 0) author.email = committer.email;
    if (original.description.len != 0 or !std.mem.eql(u8, author.name, committer.name) or
        !std.mem.eql(u8, author.email, committer.email))
        return author;

    if (original.parents.len != 1) return error.RequiresParentTreeMerge;
    const parent_id = original.parents[0];
    const parent_trees = if (equal(parent_id, object.root_commit))
        commits.Commit.root.root_trees
    else blk: {
        const parent = input.parent orelse return error.ParentCommitRequired;
        if (!equal(parent_id, parent.id) or !equal(parent_id, try parent.commit.contentHash(allocator)))
            return error.ParentCommitMismatch;
        break :blk parent.commit.root_trees;
    };
    if (std.mem.eql(Id, original.root_trees, parent_trees)) author.timestamp = committer.timestamp;
    return author;
}

fn rewriteBookmarks(
    allocator: Allocator,
    bookmarks: []const op_model.Entry(op_store.RefTarget),
    old_id: Id,
    replacement: []const ?[]const u8,
) Error![]const op_model.Entry(op_store.RefTarget) {
    var changed: ?[]op_model.Entry(op_store.RefTarget) = null;
    for (bookmarks, 0..) |bookmark, index| {
        var term_index: usize = 0;
        while (term_index < bookmark.value.terms.len) : (term_index += 2) {
            const id = bookmark.value.terms[term_index] orelse continue;
            if (!std.mem.eql(u8, id, &old_id)) continue;
            if (bookmark.value.terms.len != 1) return error.RequiresBookmarkMerge;
            if (changed == null) changed = try allocator.dupe(op_model.Entry(op_store.RefTarget), bookmarks);
            if (changed) |items| items[index].value = .{ .terms = replacement };
        }
    }
    return if (changed) |items| items else bookmarks;
}

fn equal(left: Id, right: Id) bool {
    return std.mem.eql(u8, &left, &right);
}

fn lessThan(_: void, left: []const u8, right: []const u8) bool {
    return std.mem.order(u8, left, right) == .lt;
}

test {
    _ = @import("snapshot_operation_conformance.zig");
}
