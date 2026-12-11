// SPDX-License-Identifier: Apache-2.0
//! Stage and recover native Jujutsu restore transactions for one pinned workspace.
const std = @import("std");
const capture = @import("workspace_capture.zig");
const checkout = @import("checkout_plan.zig");
const checkout_apply = @import("checkout_apply.zig");
const commits = @import("commit.zig");
const directory = @import("directory.zig");
const index = @import("reader_index.zig");
const index_append = @import("index_append.zig");
const ancestry = @import("op_ancestry.zig");
const journal = @import("checkout_journal.zig");
const object = @import("object.zig");
const op_restore = @import("op_restore_plan.zig");
const op_store = @import("op_store.zig");
const publication = @import("publication.zig");
const restore = @import("restore_plan.zig");
const simple = @import("../simple.zig");
const snapshot = @import("snapshot_engine.zig");
const state = @import("snapshot_intent.zig");
const storage = @import("store.zig");
const tree = @import("snapshot_tree.zig");
const tx = @import("checkout_transaction.zig");
const wc = @import("working_copy.zig");
const encode = @import("working_copy_encode.zig");
const writer = @import("working_write.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const Id = object.Id;
pub const Error = tx.Error || snapshot.Error || checkout.Error || op_restore.Error || restore.Error ||
    index.Error || publication.Error || directory.OperationPrefixError || ancestry.Error;
pub const Request = union(enum) { change: []const u8, operation: []const u8 };
pub const Refusal = union(enum) {
    revision: simple.Archive.RevisionIssue,
    invalid_operation_id,
    operation_not_found,
    ambiguous_operation,
};
pub const Result = union(enum) { restored, unchanged, invalid_ref: Refusal };

pub const Restorer = struct {
    driver: snapshot.Snapshotter,
    workspace: []const u8,
    rename: checkout_apply.Rename = .{},
    sync: checkout_apply.SyncDirectory = .{},

    pub fn recover(restorer: *Restorer, allocator: Allocator) Error!void {
        var session = try restorer.acquire(allocator);
        defer session.deinit();
        const bytes = (try session.readCheckoutIntent(allocator)) orelse return;
        const intent = try journal.Intent.decode(&bytes);
        try restorer.verifyIntent(allocator, intent);
        if (intent.origin == .forgotten) {
            const heads = try session.readHeads(allocator);
            defer allocator.free(heads);
            if (heads.len == 1 and same(heads[0], intent.before_head)) {
                const local = try session.readMetadata(allocator);
                defer writer.freeMetadata(allocator, local);
                var checked = try wc.decodeSnapshot(allocator, local.checkout, local.tree);
                defer checked.deinit();
                try restorer.verifyForgotten(allocator, intent.before_head, checked.value);
            }
        }
        var planned = try checkout.plan(allocator, restorer.driver.reader.io, restorer.store(), &.{intent.before_tree}, &.{intent.after_tree});
        defer planned.deinit();
        try tx.resumeCheckout(session, allocator, restorer.driver.workspace, bytes, planned, restorer.materializer());
    }

    pub fn run(restorer: *Restorer, allocator: Allocator, request: Request, capture_time: restore.Metadata, mutation_time: restore.Metadata) Error!Result {
        if (request == .operation and !operationPrefix(request.operation)) return .{ .invalid_ref = .invalid_operation_id };
        try restorer.recover(allocator);
        var driver = restorer.driver;
        driver.workspace_name = restorer.workspace;
        const start: ?snapshot.Result = driver.snapshot(allocator, capture_time) catch |err| switch (err) {
            error.WorkspaceNotFound => if (request == .operation) null else return err,
            else => return err,
        };

        var session = try restorer.acquire(allocator);
        defer session.deinit();
        const heads = try session.readHeads(allocator);
        defer allocator.free(heads);
        if (heads.len != 1) return error.CheckoutDiverged;
        if (start) |anchored| if (!same(heads[0], anchored.operation_id)) return error.CheckoutDiverged;
        const bytes = try session.readMetadata(allocator);
        defer writer.freeMetadata(allocator, bytes);
        var observed = try wc.decodeSnapshot(allocator, bytes.checkout, bytes.tree);
        defer observed.deinit();
        if (!std.mem.eql(u8, observed.value.checkout.workspace_name.value, restorer.workspace))
            return error.CheckoutDiverged;
        var current = try History.open(allocator, restorer.driver.reader.io, restorer.store(), restorer.driver.reader, heads[0], restorer.workspace);
        defer current.deinit();
        const roots = observed.value.tree_state.root.tree_ids;
        if (roots.len != 1) return error.CheckoutDiverged;
        if (current.working) |active| {
            if (start == null or !same(observed.value.checkout.operation_id, heads[0]) or
                active.commit.value.root_trees.len != 1 or !same(roots[0], active.commit.value.root_trees[0])) return error.CheckoutDiverged;
        } else {
            if (start != null or request != .operation) return error.CheckoutDiverged;
            try restorer.verifyForgotten(allocator, heads[0], observed.value);
        }
        const base: state.Base = .{ .head = heads[0], .metadata = bytes };
        return switch (request) {
            .change => |revision| restorer.restoreChange(allocator, session, base, &current, observed.value.checkout, revision, mutation_time),
            .operation => |revision| restorer.restoreOperation(allocator, session, base, &current, observed.value.checkout, roots[0], revision, mutation_time),
        };
    }

    fn acquire(restorer: *Restorer, allocator: Allocator) Error!writer.Session {
        return writer.Session.acquire(allocator, restorer.driver.reader, restorer.driver.working_copy, .{
            .digest = restorer.driver.digest,
            .sync = restorer.driver.sync,
            .verify = .{ .context = restorer, .target = verifyMetadata },
        });
    }

    fn store(restorer: Restorer) storage.Store {
        return simple.fromDirectory(restorer.driver.reader, restorer.driver.limits);
    }

    fn verifyForgotten(restorer: *Restorer, allocator: Allocator, head: Id, local: wc.Snapshot) Error!void {
        const tree_state = local.tree_state;
        const stale = local.checkout.operation_id;
        if (!std.mem.eql(u8, local.checkout.workspace_name.value, restorer.workspace) or
            tree_state.root.tree_ids.len != 1 or tree_state.sparse_patterns.len != 1 or
            tree_state.sparse_patterns[0].value.len != 0 or tree_state.watchman_clock != null or
            same(stale, head)) return error.CheckoutDiverged;
        const io = restorer.driver.reader.io;
        const repo = restorer.store();
        if (!try ancestry.isAncestor(allocator, io, repo, stale, head, .{})) return error.CheckoutDiverged;
        const commit_id = try repo.workspaceCommit(allocator, io, stale, restorer.workspace);
        var previous = try repo.readCommit(allocator, io, commit_id);
        defer previous.deinit();
        if (previous.value.root_trees.len != 1 or !same(previous.value.root_trees[0], tree_state.root.tree_ids[0]))
            return error.CheckoutDiverged;
    }

    fn restoreChange(restorer: *Restorer, allocator: Allocator, locked: writer.Session, base: state.Base, current: *const History, captured: wc.Checkout, reference: []const u8, timing: restore.Metadata) Error!Result {
        const io = restorer.driver.reader.io;
        const repo = restorer.store();
        const working = current.working orelse return error.WorkspaceNotFound;
        const resolved = try current.indexed.resolve(allocator, io, reference, working.id, current.view.value.head_ids);
        if (resolved != .found) return .{ .invalid_ref = .{ .revision = simple.Archive.revisionIssue(resolved) } };
        var source = try repo.readCommit(allocator, io, resolved.found);
        defer source.deinit();

        const parents = working.commit.value.parents;
        var parent = if (parents.len == 1 and !same(parents[0], object.root_commit))
            try repo.readCommit(allocator, io, parents[0])
        else
            null;
        defer if (parent) |*value| value.deinit();
        var planned = try restore.plan(allocator, .{
            .operation_id = base.head,
            .operation = current.operation.value,
            .view = current.view.value,
            .operation_heads = &.{base.head},
            .checkout = captured,
            .working = .{ .id = working.id, .commit = working.commit.value },
            .source = .{ .id = resolved.found, .commit = source.value },
            .metadata = timing,
            .commit_index = current.indexed.segment,
            .parent = if (parent) |value| .{ .id = parents[0], .commit = value.value } else null,
        });
        defer planned.deinit();
        if (planned.transaction != .rewritten) return .unchanged;
        const replacement = planned.transaction.rewritten;
        var files = try checkout.plan(allocator, io, repo, &.{planned.before.tree_id}, &.{planned.after.tree_id});
        defer files.deinit();
        var committed = try snapshot.prepareIndex(allocator, current.indexed, replacement.commit.id, planned.change_id, planned.parent_positions);
        defer committed.deinit();
        try restorer.publish(allocator, .commit, replacement.commit.id, replacement.commit.bytes);
        try restorer.publish(allocator, .view, replacement.view.id, replacement.view.bytes);
        try restorer.publish(allocator, .operation, replacement.operation.id, replacement.operation.bytes);
        try restorer.publishIndex(allocator, current.indexed, replacement.operation.id, &committed);
        try tx.start(locked, allocator, restorer.driver.workspace, base, replacement.operation.id, files, restorer.materializer());
        return .restored;
    }

    fn restoreOperation(restorer: *Restorer, allocator: Allocator, locked: writer.Session, base: state.Base, current: *const History, captured: wc.Checkout, captured_tree: Id, reference: []const u8, timing: restore.Metadata) Error!Result {
        const reader = restorer.driver.reader;
        const io = reader.io;
        const repo = restorer.store();
        const target_id = switch (try reader.resolveOperationPrefix(reference, 100_000)) {
            .found => |id| id,
            .no_match => return .{ .invalid_ref = .operation_not_found },
            .ambiguous => return .{ .invalid_ref = .ambiguous_operation },
        };
        var target = try History.open(allocator, io, repo, reader, target_id, restorer.workspace);
        defer target.deinit();
        var planned = try op_restore.plan(allocator, io, .{
            .current = current.forRestore(base.head),
            .target = target.forRestore(target_id),
            .operation_heads = &.{base.head},
            .checkout = captured,
            .metadata = .{ .start_time = timing.start_time, .end_time = timing.end_time, .hostname = timing.hostname, .username = timing.username },
        });
        defer planned.deinit();
        const previous = planned.previous_root orelse captured_tree;
        const origin: journal.Origin = if (planned.previous_root == null) .forgotten else .attached;
        if (origin == .forgotten) {
            const exact = try recordCheckout(restorer, allocator, io, restorer.driver.workspace, previous);
            allocator.free(exact);
        }
        var files = try checkout.plan(allocator, io, repo, &.{previous}, &.{planned.target_root});
        defer files.deinit();
        const indexed = current.indexed.segment.entryById(planned.workspace_commit) orelse return error.RequiresIndexMerge;
        const parents = try allocator.alloc(u32, indexed.parents.count());
        defer allocator.free(parents);
        for (parents, 0..) |*parent, offset| parent.* = indexed.parents.at(@intCast(offset)) orelse return error.RequiresIndexMerge;
        var link = try snapshot.prepareIndex(allocator, current.indexed, planned.workspace_commit, indexed.change_id, parents);
        defer link.deinit();
        try restorer.publish(allocator, .view, planned.view.id, planned.view.bytes);
        try restorer.publish(allocator, .operation, planned.operation.id, planned.operation.bytes);
        try restorer.publishIndex(allocator, current.indexed, planned.operation.id, &link);
        try tx.startWithOrigin(locked, allocator, restorer.driver.workspace, base, planned.operation.id, files, restorer.materializer(), origin);
        return .restored;
    }

    fn publish(restorer: *Restorer, allocator: Allocator, kind: object.Kind, id: Id, bytes: []const u8) Error!void {
        const reader = restorer.driver.reader;
        _ = try publication.publish(allocator, reader.io, reader.repo, kind, id, bytes, restorer.driver.publication_options);
    }

    fn publishIndex(restorer: *Restorer, allocator: Allocator, current: index.Index, id: Id, appended: *const index_append.OwnedAppend) Error!void {
        const reader = restorer.driver.reader;
        _ = try publication.publishIndex(allocator, reader.io, reader.repo, current.segment, id, appended, restorer.driver.publication_options);
    }

    fn materializer(restorer: *Restorer) tx.Materializer {
        return .{ .context = restorer, .apply = applyAction, .finish = recordCheckout };
    }

    fn verifyIntent(restorer: *Restorer, allocator: Allocator, intent: journal.Intent) Error!void {
        const repo = restorer.store();
        const reader = restorer.driver.reader;
        const io = reader.io;
        var before = try History.open(allocator, io, repo, reader, intent.before_head, restorer.workspace);
        defer before.deinit();
        var after = try History.open(allocator, io, repo, reader, intent.after_head, restorer.workspace);
        defer after.deinit();
        const operation = after.operation.value;
        if (operation.parents.len != 1 or !same(operation.parents[0], intent.before_head) or operation.metadata.is_snapshot)
            return error.InvalidSnapshotTarget;
        const attached = after.working orelse return error.InvalidSnapshotTarget;
        const next = attached.commit.value.root_trees;
        if (next.len != 1 or !same(next[0], intent.after_tree)) return error.InvalidSnapshotTarget;
        if (before.working) |active| {
            const prior = active.commit.value.root_trees;
            if (intent.origin != .attached or prior.len != 1 or !same(prior[0], intent.before_tree)) return error.InvalidSnapshotTarget;
        } else if (intent.origin != .forgotten) return error.InvalidSnapshotTarget;
        const description = operation.metadata.description;
        const prefixes = .{ "restore into commit ", "restore to operation " };
        if (std.mem.startsWith(u8, description, prefixes[0])) {
            const prior = before.working orelse return error.InvalidSnapshotTarget;
            const prior_hex = object.hex(prior.id);
            if (!std.mem.eql(u8, description[prefixes[0].len..], &prior_hex)) return error.InvalidSnapshotTarget;
        } else if (std.mem.startsWith(u8, description, prefixes[1])) {
            const target = object.parseId(description[prefixes[1].len..]) catch return error.InvalidSnapshotTarget;
            const expected = try repo.workspaceCommit(allocator, io, target, restorer.workspace);
            if (!same(expected, attached.id)) return error.InvalidSnapshotTarget;
        } else return error.InvalidSnapshotTarget;
    }

    fn verifyMetadata(context: ?*anyopaque, allocator: Allocator, io: Io, intent: state.Intent) writer.Error!void {
        const restorer: *Restorer = @ptrCast(@alignCast(context orelse return error.InvalidSnapshotTarget));
        const reader = restorer.driver.reader;
        const bytes = try directory.readRegular(allocator, io, reader.options.openers, restorer.driver.working_copy, writer.checkout_intent_name, @sizeOf(journal.Bytes));
        defer allocator.free(bytes);
        const expected = try journal.Intent.decode(bytes);
        if (!same(expected.before_head, intent.before_head) or !same(expected.after_head, intent.after_head) or expected.cursor != expected.actions)
            return error.InvalidSnapshotTarget;
        restorer.verifyIntent(allocator, expected) catch |err| return verifyError(err);
        var after = try wc.decodeSnapshot(allocator, intent.after.checkout, intent.after.tree);
        defer after.deinit();
        const roots = after.value.tree_state.root.tree_ids;
        if (roots.len != 1 or !same(roots[0], expected.after_tree) or
            !std.mem.eql(u8, after.value.checkout.workspace_name.value, restorer.workspace))
            return error.InvalidSnapshotTarget;
    }
};

const History = struct {
    operation: op_store.DecodedOperation,
    view: op_store.DecodedView,
    working: ?Working,
    indexed: index.Index,

    const Working = struct { id: Id, commit: commits.OwnedCommit };

    fn open(allocator: Allocator, io: Io, repo: storage.Store, reader: *const directory.Reader, id: Id, workspace: []const u8) Error!History {
        var operation = try repo.readOperation(allocator, io, id);
        errdefer operation.deinit();
        var view = try repo.readView(allocator, io, operation.value.view_id);
        errdefer view.deinit();
        var working: ?Working = if (view.value.workspaceCommit(workspace)) |raw| found: {
            const commit_id = try object.exact(Id, raw);
            break :found .{ .id = commit_id, .commit = try repo.readCommit(allocator, io, commit_id) };
        } else null;
        errdefer if (working) |*active| active.commit.deinit();
        const indexed = try index.Index.open(allocator, reader, id);
        return .{ .operation = operation, .view = view, .working = working, .indexed = indexed };
    }

    fn deinit(history: *History) void {
        history.indexed.deinit();
        if (history.working) |*active| active.commit.deinit();
        history.view.deinit();
        history.operation.deinit();
    }

    fn forRestore(history: *const History, id: Id) op_restore.History {
        return .{ .id = id, .operation = history.operation.value, .view = history.view.value, .index = history.indexed.segment, .working = if (history.working) |active| active.commit.value else null };
    }
};

fn applyAction(context: ?*anyopaque, allocator: Allocator, io: Io, workspace: Dir, staging: Dir, action: checkout.Action) tx.Error!void {
    const restorer: *const Restorer = @ptrCast(@alignCast(context orelse return error.CheckoutActionFailed));
    _ = checkout_apply.apply(allocator, io, workspace, action, .{
        .staging = staging,
        .openers = restorer.driver.capture_options.openers,
        .metadata = restorer.driver.capture_options.metadata,
        .rename = restorer.rename,
        .directory_sync = restorer.sync,
    }) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.OutOfMemory => return error.OutOfMemory,
        error.PreimageMismatch => return error.PreimageMismatch,
        error.ConcurrentCheckout => return error.ConcurrentCheckout,
        error.RecoveryRequired => return error.RecoveryRequired,
        error.UnsafePath => return error.UnsafePath,
        else => return error.CheckoutActionFailed,
    };
}

fn recordCheckout(context: ?*anyopaque, allocator: Allocator, io: Io, workspace: Dir, root: Id) tx.Error![]u8 {
    const restorer: *const Restorer = @ptrCast(@alignCast(context orelse return error.CheckoutPostimageMismatch));
    return recordTree(restorer, allocator, io, workspace, root) catch |err| switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.WorkspaceChanged => error.ConcurrentCheckout,
        else => error.CheckoutPostimageMismatch,
    };
}

fn recordTree(restorer: *const Restorer, allocator: Allocator, io: Io, workspace: Dir, root: Id) Error![]u8 {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var tracked: snapshot.Tracked = .{ .remaining = restorer.driver.limits };
    try tracked.collect(restorer.store(), scratch, io, root, "", 0);
    var options = restorer.driver.capture_options;
    options.tracked_paths = tracked.paths.items;
    options.tracked_only = true;
    options.max_bytes = @min(options.max_bytes, restorer.driver.limits.bytes);
    var captured = try capture.capture(allocator, io, workspace, options);
    defer captured.deinit();
    if (captured.leaves.len != tracked.paths.items.len) return error.CheckoutPostimageMismatch;
    const leaves = try scratch.dupe(tree.Leaf, captured.leaves);
    for (leaves) |*entry| {
        if (entry.kind == .file) entry.kind.file.copy_id = tracked.copy_ids.get(entry.path) orelse &.{};
    }
    var projected = try tree.build(allocator, io, leaves, .{ .max_bytes = restorer.driver.limits.bytes });
    defer projected.deinit();
    if (!same(root, projected.state.root.tree_ids[0])) return error.CheckoutPostimageMismatch;
    return encode.encodeTreeState(allocator, projected.state);
}

fn verifyError(err: Error) writer.Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidSnapshotTarget,
    };
}

fn operationPrefix(prefix: []const u8) bool {
    if (prefix.len == 0 or prefix.len > 128) return false;
    for (prefix) |byte| switch (byte) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

fn same(left: Id, right: Id) bool {
    return std.mem.eql(u8, &left, &right);
}
