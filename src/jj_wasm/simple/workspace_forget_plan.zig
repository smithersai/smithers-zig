// SPDX-License-Identifier: Apache-2.0
//! Embedded workspace-forget planning for Smithers 22e35152356d and
//! Jujutsu 1d7ce38. All repository evidence is supplied by the caller.
const std = @import("std");
const object = @import("object.zig");
const commit = @import("commit.zig");
const index = @import("commit_index.zig");
const op_store = @import("op_store.zig");
const op_model = @import("op_store/model.zig");
const registry = @import("workspace_index_write.zig");
const working = @import("working_copy.zig");
const Allocator = std.mem.Allocator;
const Id = object.Id;

pub const Error = object.Error || op_store.Error || registry.Error || working.Error || error{
    CannotForgetCurrentWorkspace,
    CommitEvidenceRequired,
    CommitIndexMismatch,
    HeadNormalizationLimit,
    OperationHeadMismatch,
    ParentCommitMismatch,
    ParentCommitRequired,
    RequiresChangedPathEvidence,
    RequiresOperationReconciliation,
    RequiresParentTreeMerge,
    RewriteRootCommit,
};

pub const Metadata = struct {
    start_time: op_model.Timestamp = .{},
    end_time: op_model.Timestamp = .{},
    hostname: []const u8 = "",
    username: []const u8 = "",
};

pub const Evidence = struct {
    /// Borrow a complete, decoded view of the relevant commit index.
    index: *const index.Segment,
    target_commit: commit.Commit,
    parent_commit: ?commit.Commit = null,
    has_changed_path_index: bool = false,
    /// Caller-proven result of changed_paths_in_commit when available.
    changed_paths_empty: ?bool = null,
};

pub const max_head_walk = 100_000;
pub const Input = struct {
    operation_id: Id,
    operation: op_store.Operation,
    view: op_store.View,
    operation_heads: []const Id,
    current_workspace: working.WorkspaceName,
    target: working.WorkspaceName,
    registry_bytes: []const u8,
    metadata: Metadata = .{},
    evidence: ?Evidence = null,
    head_walk_budget: usize = max_head_walk,
};

pub const EncodedObject = struct { id: Id, bytes: []const u8 };
pub const Changed = struct {
    arena: std.heap.ArenaAllocator,
    view: EncodedObject,
    operation: EncodedObject,
    registry_bytes: []const u8,
    abandoned_commit: ?Id,

    pub fn deinit(changed: *Changed) void {
        changed.arena.deinit();
        changed.* = undefined;
    }
};

pub const Result = union(enum) {
    unchanged,
    changed: Changed,

    pub fn deinit(result: *Result) void {
        if (result.* == .changed) result.changed.deinit();
        result.* = undefined;
    }
};

pub fn selfRefusalMessage(allocator: Allocator, name: working.WorkspaceName) Allocator.Error![]u8 {
    return std.fmt.allocPrint(allocator, "workspace '{s}' is the one at this root; forgetting it would leave no working copy for any operation", .{name.value});
}

/// The caller publishes under the same operation-head observation. A changed
/// result has no new commits, so its index association reuses the prior graph.
pub fn plan(allocator: Allocator, input: Input) Error!Result {
    try validateTarget(input.target);
    if (input.operation_heads.len != 1) return error.RequiresOperationReconciliation;
    if (!equal(input.operation_heads[0], input.operation_id)) return error.OperationHeadMismatch;
    if (input.operation.synthetic_root or !equal(input.operation.contentHash(), input.operation_id) or
        !equal(input.view.contentHash(), input.operation.view_id)) return error.ObjectIdentityMismatch;
    if (std.mem.eql(u8, input.current_workspace.value, input.target.value)) return error.CannotForgetCurrentWorkspace;
    const target = try object.exact(Id, input.view.workspaceCommit(input.target.value) orelse return .unchanged);
    if (equal(target, object.root_commit)) return error.RewriteRootCommit;
    const evidence = input.evidence orelse return error.CommitEvidenceRequired;
    try verifyTarget(allocator, target, evidence);

    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    var budget: usize = @min(input.head_walk_budget, max_head_walk);
    var candidates: std.ArrayList(Id) = .empty;
    defer candidates.deinit(temporary);
    if (input.view.head_ids.len > budget) return error.HeadNormalizationLimit;
    for (input.view.head_ids) |head| try candidates.append(temporary, try object.exact(Id, head));
    var heads = try normalizeHeads(temporary, evidence.index, candidates.items, &budget);
    const abandon = hasId(heads, target) and !isReferenced(input.view, input.target, target) and
        try isDiscardable(allocator, evidence);
    if (abandon) {
        // Normalized heads prove that no visible descendant needs rewriting.
        // The rebase revset also names the abandoned commit itself, so other
        // hidden descendants in the broader index are outside its domain.
        candidates.clearRetainingCapacity();
        for (heads) |head| {
            if (!equal(head, target)) try candidates.append(temporary, head);
        }
        try candidates.appendSlice(temporary, evidence.target_commit.parents);
        heads = try normalizeHeads(temporary, evidence.index, candidates.items, &budget);
    }
    const head_ids = try temporary.alloc([]const u8, heads.len);
    defer temporary.free(head_ids);
    for (heads, head_ids) |*head, *id| id.* = head;
    var view = input.view;
    view.head_ids = head_ids;
    view.wc_commit_ids = try withoutWorkspace([]const u8, temporary, view.wc_commit_ids, input.target);
    view.git_heads = try withoutWorkspace(op_store.RefTarget, temporary, view.git_heads, input.target);

    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owner = arena.allocator();
    var previous = try working.decodeWorkspaceIndex(temporary, input.registry_bytes);
    defer previous.deinit();
    const registry_bytes = registry.forget(owner, previous.value, input.target) catch |err| switch (err) {
        error.WorkspaceNotFound => try registry.encode(owner, previous.value),
        else => |other| return other,
    };
    const view_bytes = try op_store.encodeView(owner, view);
    const view_id = view.contentHash();
    const symbol = if (isSafeSymbol(input.target.value))
        input.target.value
    else
        try std.fmt.allocPrint(temporary, "\"{s}\"", .{input.target.value});
    const description = try std.fmt.allocPrint(temporary, "forget workspace {s}", .{symbol});
    const operation: op_store.Operation = .{
        .view_id = view_id,
        .parents = &.{input.operation_id},
        .metadata = .{
            .start_time = input.metadata.start_time,
            .end_time = input.metadata.end_time,
            .description = description,
            .hostname = input.metadata.hostname,
            .username = input.metadata.username,
        },
        // Transaction::write stores Some(empty) if no commit was rewritten.
        // record_abandoned_commit updates parent mapping only.
        .commit_predecessors = &.{},
    };
    const operation_bytes = try op_store.encodeOperation(owner, operation);
    return .{ .changed = .{
        .arena = arena,
        .view = .{ .id = view_id, .bytes = view_bytes },
        .operation = .{ .id = operation.contentHash(), .bytes = operation_bytes },
        .registry_bytes = registry_bytes,
        .abandoned_commit = if (abandon) target else null,
    } };
}

fn verifyTarget(allocator: Allocator, target: Id, evidence: Evidence) Error!void {
    if (!equal(target, try evidence.target_commit.contentHash(allocator))) return error.ObjectIdentityMismatch;
    const entry = evidence.index.entryById(target) orelse return error.CommitIndexMismatch;
    const parents = evidence.target_commit.parents;
    if (parents.len == 0 or parents.len != entry.parents.count() or
        !std.mem.eql(u8, &entry.change_id, &evidence.target_commit.change_id)) return error.CommitIndexMismatch;
    for (parents, 0..) |parent, offset| {
        const position = entry.parents.at(@intCast(offset)) orelse return error.CommitIndexMismatch;
        const indexed = evidence.index.entryByPosition(position) orelse return error.CommitIndexMismatch;
        if (!equal(parent, indexed.commit_id)) return error.CommitIndexMismatch;
    }
}

fn isDiscardable(allocator: Allocator, evidence: Evidence) Error!bool {
    const target = evidence.target_commit;
    if (target.description.len != 0) return false;
    if (evidence.has_changed_path_index) return evidence.changed_paths_empty orelse error.RequiresChangedPathEvidence;
    if (target.parents.len != 1) return error.RequiresParentTreeMerge;
    const parent_id = target.parents[0];
    const parent = if (equal(parent_id, object.root_commit)) commit.Commit.root else blk: {
        const provided = evidence.parent_commit orelse return error.ParentCommitRequired;
        if (!equal(try provided.contentHash(allocator), parent_id)) return error.ParentCommitMismatch;
        break :blk provided;
    };
    return std.mem.eql(Id, target.root_trees, parent.root_trees);
}

fn isReferenced(view: op_store.View, target_workspace: working.WorkspaceName, id: Id) bool {
    for (view.wc_commit_ids) |row| {
        if (!std.mem.eql(u8, row.name, target_workspace.value) and std.mem.eql(u8, row.value, &id)) return true;
    }
    return hasPositiveRef(view.local_bookmarks, id) or hasPositiveRef(view.local_tags, id);
}

fn hasPositiveRef(entries: []const op_model.Entry(op_store.RefTarget), id: Id) bool {
    for (entries) |entry| {
        var term: usize = 0;
        while (term < entry.value.terms.len) : (term += 2) {
            const present = entry.value.terms[term] orelse continue;
            if (std.mem.eql(u8, present, &id)) return true;
        }
    }
    return false;
}

fn withoutWorkspace(
    comptime Value: type,
    allocator: Allocator,
    entries: []const op_model.Entry(Value),
    workspace: working.WorkspaceName,
) Error![]const op_model.Entry(Value) {
    var matched: ?usize = null;
    for (entries, 0..) |entry, offset| {
        if (!std.mem.eql(u8, entry.name, workspace.value)) continue;
        if (matched != null) return error.InvalidObject;
        matched = offset;
    }
    const at = matched orelse return entries;
    const filtered = try allocator.alloc(op_model.Entry(Value), entries.len - 1);
    @memcpy(filtered[0..at], entries[0..at]);
    @memcpy(filtered[at..], entries[at + 1 ..]);
    return filtered;
}

fn normalizeHeads(allocator: Allocator, graph: *const index.Segment, input: []const Id, budget: *usize) Error![]Id {
    if (input.len > budget.*) return error.HeadNormalizationLimit;
    budget.* -= input.len;
    if (input.len == 0) {
        if (graph.entryById(object.root_commit) == null) return error.CommitIndexMismatch;
        return allocator.dupe(Id, &.{object.root_commit});
    }
    const sorted = try allocator.dupe(Id, input);
    std.mem.sort(Id, sorted, {}, lessId);
    var count: usize = 0;
    for (sorted) |id| {
        if (count != 0 and equal(sorted[count - 1], id)) continue;
        sorted[count] = id;
        count += 1;
    }
    const start: usize = @intFromBool(count > 1 and equal(sorted[0], object.root_commit));
    const heads = sorted[start..count];
    if (heads.len == 1) {
        if (graph.entryById(heads[0]) == null) return error.CommitIndexMismatch;
        return heads;
    }

    var walk: HeadWalk = .{ .allocator = allocator, .graph = graph, .budget = budget };
    defer walk.deinit();
    const positions = try allocator.alloc(index.Position, heads.len);
    defer allocator.free(positions);
    for (heads, positions) |id, *position| {
        const entry = graph.entryById(id) orelse return error.CommitIndexMismatch;
        position.* = entry.position;
        walk.floor = @min(walk.floor, entry.position);
    }
    for (positions) |position| try walk.queueParents(position);
    while (walk.pending.pop()) |position| try walk.queueParents(position);
    count = 0;
    for (heads, positions) |id, position| {
        if (walk.seen.contains(position)) continue;
        heads[count] = id;
        count += 1;
    }
    return heads[0..count];
}

const HeadWalk = struct {
    allocator: Allocator,
    graph: *const index.Segment,
    budget: *usize,
    floor: index.Position = std.math.maxInt(index.Position),
    pending: std.ArrayList(index.Position) = .empty,
    seen: std.AutoHashMapUnmanaged(index.Position, void) = .empty,

    fn deinit(walk: *HeadWalk) void {
        walk.seen.deinit(walk.allocator);
        walk.pending.deinit(walk.allocator);
    }

    fn queueParents(walk: *HeadWalk, position: index.Position) Error!void {
        if (position <= walk.floor) return;
        const entry = walk.graph.entryByPosition(position) orelse return error.CommitIndexMismatch;
        if (entry.parents.count() > walk.budget.*) return error.HeadNormalizationLimit;
        walk.budget.* -= entry.parents.count();
        for (0..entry.parents.count()) |offset| {
            const parent = entry.parents.at(@intCast(offset)) orelse return error.CommitIndexMismatch;
            if (parent >= position) return error.CommitIndexMismatch;
            if (parent < walk.floor) continue;
            const seen = try walk.seen.getOrPut(walk.allocator, parent);
            if (!seen.found_existing) try walk.pending.append(walk.allocator, parent);
        }
    }
};

fn hasId(ids: []const Id, wanted: Id) bool {
    for (ids) |id| if (equal(id, wanted)) return true;
    return false;
}

fn lessId(_: void, left: Id, right: Id) bool {
    return std.mem.order(u8, &left, &right) == .lt;
}

fn equal(left: Id, right: Id) bool {
    return std.mem.eql(u8, &left, &right);
}

fn validateTarget(name: working.WorkspaceName) Error!void {
    if (name.value.len == 0 or name.value[0] == '.') return error.InvalidWorkspaceName;
    for (name.value) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '.' and byte != '_' and byte != '-') return error.InvalidWorkspaceName;
    }
}

fn isSafeSymbol(name: []const u8) bool {
    // validateTarget has already checked the alphabet.
    var parts = std.mem.splitAny(u8, name, ".-");
    while (parts.next()) |part| if (part.len == 0) return false;
    return true;
}

test {
    _ = @import("workspace_forget_plan_conformance.zig");
}
