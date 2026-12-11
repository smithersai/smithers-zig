// SPDX-License-Identifier: Apache-2.0
//! Native workspace add and replay from caller-pinned source and destination.
const std = @import("std");
const builtin = @import("builtin");
const crypto = @import("../../crypto.zig");
const ancestry = @import("op_ancestry.zig");
const capture = @import("workspace_capture.zig");
const checkout = @import("checkout_plan.zig");
const apply_checkout = @import("checkout_apply.zig");
const directory = @import("directory.zig");
const index = @import("reader_index.zig");
const object = @import("object.zig");
const linked = @import("linked_workspace_publish.zig");
const planner = @import("workspace_add_plan.zig");
const publication = @import("publication.zig");
const lock = @import("repo_lock.zig");
const registry = @import("workspace_index_publish.zig");
const snapshot = @import("snapshot_engine.zig");
const storage = @import("store.zig");
const tree = @import("snapshot_tree.zig");
const working = @import("working_copy.zig");
const encode = @import("working_copy_encode.zig");
const journal = @import("workspace_add_intent.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Id = object.Id;

pub const intent_name = journal.filename;
pub const Error = planner.Error || journal.Error || snapshot.Error || registry.Error ||
    apply_checkout.Error || linked.Error || storage.Error || ancestry.Error ||
    Dir.RealPathError || Dir.CreateFileAtomicError || File.Atomic.LinkError || File.Atomic.ReplaceError ||
    error{ WorkspaceAddRecoveryRequired, OtherWorkspaceRecoveryRequired, WorkspaceAddCommitUncertain, DestinationNotEmpty, CheckoutPostimageMismatch };

pub const Destination = struct {
    dir: Dir,
    /// The caller's admitted absolute physical workspace path.
    path: []const u8,
};
pub const Seeds = struct { registration: planner.StepInput, initial: planner.StepInput };
pub const Result = struct { registration_id: Id, operation_id: Id, commit_id: Id };
pub const Sync = struct {
    context: ?*anyopaque = null,
    directory: *const fn (?*anyopaque, Io, Dir) File.SyncError!void = syncDirectory,
};
pub const Options = struct {
    digest: crypto.Digest = .standard,
    locks: lock.Open = .{},
    sync: Sync = .{},
    registry_sync: registry.Sync = .{},
    publication: publication.Options = .{},
    linked: linked.Options = .{},
    metadata: capture.StatReader = .{},
    rename: apply_checkout.Rename = .{},
    checkout_sync: apply_checkout.SyncDirectory = .{},
    limits: storage.Limits = .{},
};

pub const Engine = struct {
    reader: *const directory.Reader,
    working: Dir,
    destination: Destination,
    /// The physical path of reader.repo. Never used to open a directory.
    repo_path: []const u8,
    options: Options = .{},

    /// The source must already have been snapshotted. This engine owns the
    /// following two operations and only the caller-granted destination.
    pub fn add(engine: Engine, allocator: Allocator, name: working.WorkspaceName, seeds: Seeds) Error!Result {
        var session = try Session.acquire(allocator, engine);
        defer session.deinit();
        if (try session.recover(allocator, name)) |resumed| return resumed;

        const heads = try session.readHeads(allocator);
        defer allocator.free(heads);
        if (heads.len != 1) return error.RequiresOperationReconciliation;
        const before_registry = try session.registry_lock.read(allocator);
        defer allocator.free(before_registry);
        var prepared = try engine.prepare(allocator, heads[0], name, before_registry, seeds);
        defer prepared.deinit();
        try engine.requireEmpty();

        const intent: journal.Intent = .{
            .before = heads[0],
            .registration = prepared.plan.registration.operation.id,
            .initial = prepared.plan.initial.operation.id,
            .source_checkout = prepared.checkout_hash,
            .destination_identity = try engine.destinationIdentity(),
            .actions = @intCast(prepared.checkout.actions.len),
            .workspace = name.value,
            .destination = engine.destination.path,
            .repo_pointer = prepared.plan.repo_pointer_bytes,
            .registry_before = before_registry,
            .registry_after = prepared.plan.workspace_index_bytes,
        };
        const bytes = try intent.encode(allocator);
        defer allocator.free(bytes);
        try engine.boundaries(allocator, &prepared, true);
        try session.write(session.repo, intent_name, bytes, false);
        try session.apply(allocator, &prepared, intent, bytes);
        return result(&prepared.plan);
    }

    /// Recovery requires the same independently granted destination handle.
    /// The persisted path is checked for equality and never used as authority.
    pub fn recover(engine: Engine, allocator: Allocator) Error!?Result {
        var session = try Session.acquire(allocator, engine);
        defer session.deinit();
        return session.recover(allocator, null);
    }

    fn prepare(engine: Engine, allocator: Allocator, head: Id, name: working.WorkspaceName, before_registry: []const u8, seeds: Seeds) Error!Prepared {
        const reader = engine.reader;
        const io = reader.io;
        const repo = engine.store();
        const openers = reader.options.openers;
        const checkout_bytes = try directory.readRegular(allocator, io, openers, engine.working, "checkout", object.max_object_bytes);
        defer allocator.free(checkout_bytes);
        const checkout_hash = try engine.options.digest.hash(checkout_bytes);
        const state_bytes = try directory.readRegular(allocator, io, openers, engine.working, "tree_state", object.max_object_bytes);
        defer allocator.free(state_bytes);
        var state = try working.decodeSnapshot(allocator, checkout_bytes, state_bytes);
        defer state.deinit();
        var operation = try repo.readOperation(allocator, io, head);
        defer operation.deinit();
        var view = try repo.readView(allocator, io, operation.value.view_id);
        defer view.deinit();
        const source_id = try object.exact(Id, view.value.workspaceCommit(state.value.checkout.workspace_name.value) orelse return error.WorkspaceNotFound);
        var source = try repo.readCommit(allocator, io, source_id);
        defer source.deinit();
        const roots = state.value.tree_state.root.tree_ids;
        if (roots.len != 1 or source.value.root_trees.len != 1 or !same(roots[0], source.value.root_trees[0]) or
            state.value.tree_state.sparse_patterns.len != 1 or state.value.tree_state.sparse_patterns[0].value.len != 0 or
            state.value.tree_state.watchman_clock != null) return error.WorkspaceAddDiverged;
        var source_checkout = state.value.checkout;
        if (!same(source_checkout.operation_id, head)) {
            if (!try ancestry.isAncestor(allocator, io, repo, source_checkout.operation_id, head, .{})) return error.CheckoutNeedsRefresh;
            source_checkout.operation_id = head;
        }
        var parent = if (source.value.parents.len == 1 and !same(source.value.parents[0], object.root_commit))
            try repo.readCommit(allocator, io, source.value.parents[0])
        else
            null;
        defer if (parent) |*item| item.deinit();
        var indexed = try index.Index.open(allocator, reader, head);
        errdefer indexed.deinit();
        var registry_before = try working.decodeWorkspaceIndex(allocator, before_registry);
        defer registry_before.deinit();
        var planned = try planner.plan(allocator, .{
            .operation_id = head,
            .operation = operation.value,
            .view = view.value,
            .operation_heads = &.{head},
            .source_checkout = source_checkout,
            .source_working = .{ .id = source_id, .commit = source.value },
            .parent = if (parent) |item| .{ .id = source.value.parents[0], .commit = item.value } else null,
            .commit_index = indexed.segment,
            .workspace_index = registry_before.value,
            .name = name,
            .repo_path = engine.repo_path,
            .destination = engine.destination.path,
            .registration = seeds.registration,
            .initial = seeds.initial,
        });
        errdefer planned.deinit();
        var files = try checkout.plan(allocator, io, repo, &.{object.empty_tree}, &.{planned.initial.tree_id});
        errdefer files.deinit();
        if (files.actions.len > journal.max_actions) return error.TraversalLimit;
        const prefix = stageName(planned.initial.operation.id, 0);
        for (files.actions) |action| {
            if (std.mem.startsWith(u8, action.posix_path, prefix[0 .. prefix.len - 8])) return error.UnsafePath;
        }
        return .{ .plan = planned, .checkout = files, .indexed = indexed, .checkout_hash = checkout_hash };
    }

    fn boundaries(engine: Engine, allocator: Allocator, prepared: *const Prepared, publish: bool) Error!void {
        var registered = try engine.boundary(allocator, prepared.indexed, prepared.plan.registration, publish);
        defer registered.deinit();
        var initialized = try engine.boundary(allocator, registered, prepared.plan.initial, publish);
        defer initialized.deinit();
    }

    fn boundary(engine: Engine, allocator: Allocator, before: index.Index, step: planner.Boundary, publish: bool) Error!index.Index {
        const reader = engine.reader;
        const io = reader.io;
        var options = engine.options.publication;
        options.openers = reader.options.openers;
        const objects = [_]struct { kind: object.Kind, encoded: @TypeOf(step.commit) }{
            .{ .kind = .commit, .encoded = step.commit },
            .{ .kind = .view, .encoded = step.view },
            .{ .kind = .operation, .encoded = step.operation },
        };
        for (objects) |item| {
            if (publish) {
                _ = try publication.publish(allocator, io, reader.repo, item.kind, item.encoded.id, item.encoded.bytes, options);
            }
            const stored = try reader.read(allocator, item.kind, item.encoded.id);
            defer allocator.free(stored);
            if (!std.mem.eql(u8, stored, item.encoded.bytes)) return error.InvalidWorkspaceAddIntent;
        }
        var built_index = try snapshot.prepareIndex(allocator, before, step.commit.id, step.change_id, &step.parent_positions);
        defer built_index.deinit();
        if (publish) _ = try publication.publishIndex(allocator, io, reader.repo, before.segment, step.operation.id, &built_index, options);
        const association = try reader.readIndexLink(allocator, step.operation.id);
        defer allocator.free(association);
        if (!std.mem.eql(u8, association, &built_index.association_bytes)) return error.InvalidWorkspaceAddIntent;
        return index.Index.open(allocator, reader, step.operation.id);
    }

    fn destinationIdentity(engine: Engine) Error![32]u8 {
        const io = engine.reader.io;
        try verifyPath(io, engine.destination.dir, engine.destination.path);
        try verifyPath(io, engine.reader.repo, engine.repo_path);
        const metadata = engine.options.metadata;
        const st = try metadata.stat(metadata.context, io, engine.destination.dir.handle, null);
        if (st.kind != .directory) return error.UnsafePath;
        var fields: [24]u8 = undefined;
        std.mem.writeInt(u64, fields[0..8], st.device, .little);
        std.mem.writeInt(u64, fields[8..16], st.mount, .little);
        std.mem.writeInt(u64, fields[16..24], st.inode, .little);
        return engine.options.digest.hash(&fields);
    }

    fn requireEmpty(engine: Engine) Error!void {
        const reader = engine.reader;
        const io = reader.io;
        const openers = reader.options.openers;
        const cursor = try openers.iterable_directory(openers.context, io, engine.destination.dir, ".");
        defer cursor.close(io);
        var iterator = cursor.iterateAssumeFirstIteration();
        while (try iterator.next(io)) |entry| {
            if (!std.mem.eql(u8, entry.name, ".") and !std.mem.eql(u8, entry.name, "..")) return error.DestinationNotEmpty;
        }
    }

    fn recordTree(engine: Engine, allocator: Allocator, root: Id) Error![]u8 {
        const io = engine.reader.io;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var tracked: snapshot.Tracked = .{ .remaining = engine.options.limits };
        try tracked.collect(engine.store(), scratch, io, root, "", 0);
        var captured = try capture.capture(allocator, io, engine.destination.dir, .{
            .tracked_paths = tracked.paths.items,
            .tracked_only = true,
            .max_bytes = engine.options.limits.bytes,
            .openers = engine.reader.options.openers,
            .metadata = engine.options.metadata,
        });
        defer captured.deinit();
        if (captured.leaves.len != tracked.paths.items.len) return error.CheckoutPostimageMismatch;
        const leaves = try scratch.dupe(tree.Leaf, captured.leaves);
        for (leaves) |*entry| {
            if (entry.kind == .file) entry.kind.file.copy_id = tracked.copy_ids.get(entry.path) orelse &.{};
        }
        var projected = try tree.build(allocator, io, leaves, .{ .max_bytes = engine.options.limits.bytes });
        defer projected.deinit();
        if (!same(root, projected.state.root.tree_ids[0])) return error.CheckoutPostimageMismatch;
        return encode.encodeTreeState(allocator, projected.state);
    }

    fn store(engine: Engine) storage.Store {
        return .{ .source = .{ .context = @constCast(engine.reader), .read = readObject }, .limits = engine.options.limits };
    }
};

const Prepared = struct {
    plan: planner.Plan,
    checkout: checkout.Plan,
    indexed: index.Index,
    checkout_hash: [32]u8,

    fn deinit(prepared: *Prepared) void {
        prepared.checkout.deinit();
        prepared.plan.deinit();
        prepared.indexed.deinit();
    }
};

fn result(plan: *const planner.Plan) Result {
    return .{ .operation_id = plan.initial.operation.id, .registration_id = plan.registration.operation.id, .commit_id = plan.initial.commit.id };
}

const Session = struct {
    engine: Engine,
    repo: Dir,
    working_dir: Dir,
    heads: Dir,
    working_lock: lock.Lock,
    heads_lock: lock.Lock,
    registry_lock: registry.Session,

    fn acquire(allocator: Allocator, engine: Engine) Error!Session {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
        _ = try engine.destinationIdentity();
        const reader = engine.reader;
        const openers = reader.options.openers;
        const io = reader.io;
        const repo = try openers.iterable_directory(openers.context, io, reader.repo, ".");
        errdefer repo.close(io);
        const working_dir = try openers.iterable_directory(openers.context, io, engine.working, ".");
        errdefer working_dir.close(io);
        var working_lock = try lock.Lock.acquire(io, working_dir, .working_copy, engine.options.locks);
        errdefer working_lock.release();
        try requireAbsent(io, working_dir, "smithers-checkout-intent.v1");
        try requireAbsent(io, working_dir, "smithers-snapshot-intent.v1");
        const head_store = try openers.directory(openers.context, io, repo, "op_heads");
        defer head_store.close(io);
        try checkNamedDirectory(io, repo, "op_heads", head_store);
        const marker = try directory.readRegular(allocator, io, openers, head_store, "type", 32);
        defer allocator.free(marker);
        if (!std.mem.eql(u8, marker, "simple_op_heads_store")) return error.UnsupportedStore;
        const heads = try openers.iterable_directory(openers.context, io, head_store, "heads");
        errdefer heads.close(io);
        try checkNamedDirectory(io, head_store, "heads", heads);
        var heads_lock = try lock.Lock.acquire(io, heads, .operation_heads, engine.options.locks);
        errdefer heads_lock.release();
        try requireAbsent(io, repo, "smithers-workspace-forget-intent.v1");
        const registry_lock = try registry.Session.acquire(allocator, io, repo, .{
            .openers = openers,
            .lock_opener = engine.options.locks,
            .sync = engine.options.registry_sync,
        });
        return .{
            .engine = engine,
            .repo = repo,
            .working_dir = working_dir,
            .heads = heads,
            .working_lock = working_lock,
            .heads_lock = heads_lock,
            .registry_lock = registry_lock,
        };
    }

    fn deinit(session: *Session) void {
        const io = session.engine.reader.io;
        session.registry_lock.deinit();
        session.heads_lock.release();
        session.heads.close(io);
        session.working_lock.release();
        session.working_dir.close(io);
        session.repo.close(io);
    }

    fn readHeads(session: *Session, allocator: Allocator) Error![]Id {
        const reader = session.engine.reader;
        const openers = reader.options.openers;
        const cursor = try openers.iterable_directory(openers.context, reader.io, session.heads, ".");
        defer cursor.close(reader.io);
        const heads = try directory.readHeadNames(reader.io, allocator, cursor, reader.options.max_head_entries);
        errdefer allocator.free(heads);
        if (heads.len > 2) return error.RequiresOperationReconciliation;
        for (heads) |id| {
            const name = object.hex(id);
            const bytes = try directory.readRegular(allocator, reader.io, openers, session.heads, &name, 0);
            allocator.free(bytes);
        }
        return heads;
    }

    fn readIntent(session: *Session, allocator: Allocator) Error!?[]u8 {
        const reader = session.engine.reader;
        return directory.readRegular(allocator, reader.io, reader.options.openers, session.repo, intent_name, journal.max_bytes) catch |err| switch (err) {
            error.ObjectNotFound => null,
            else => |other| return other,
        };
    }

    fn recover(session: *Session, allocator: Allocator, name: ?working.WorkspaceName) Error!?Result {
        const bytes = (try session.readIntent(allocator)) orelse return null;
        defer allocator.free(bytes);
        const intent = try journal.Intent.decode(bytes);
        const engine = session.engine;
        if (name) |requested| {
            if (!std.mem.eql(u8, requested.value, intent.workspace)) return error.WorkspaceAddRecoveryRequired;
        }
        const identity = try engine.destinationIdentity();
        if (!std.mem.eql(u8, intent.destination, engine.destination.path) or
            !std.mem.eql(u8, &identity, &intent.destination_identity)) return error.WorkspaceAddDiverged;
        const workspace: working.WorkspaceName = .{ .value = intent.workspace };
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const seeds: Seeds = .{
            .registration = try session.readStep(scratch, intent.registration, workspace),
            .initial = try session.readStep(scratch, intent.initial, workspace),
        };
        var prepared = try engine.prepare(allocator, intent.before, workspace, intent.registry_before, seeds);
        defer prepared.deinit();
        if (!same(intent.registration, prepared.plan.registration.operation.id) or
            !same(intent.initial, prepared.plan.initial.operation.id) or
            !std.mem.eql(u8, intent.repo_pointer, prepared.plan.repo_pointer_bytes) or
            !std.mem.eql(u8, intent.registry_after, prepared.plan.workspace_index_bytes) or
            !std.mem.eql(u8, &intent.source_checkout, &prepared.checkout_hash) or
            intent.actions != prepared.checkout.actions.len) return error.InvalidWorkspaceAddIntent;
        try engine.boundaries(allocator, &prepared, false);
        try session.apply(allocator, &prepared, intent, bytes);
        return result(&prepared.plan);
    }

    fn readStep(session: *Session, allocator: Allocator, id: Id, name: working.WorkspaceName) Error!planner.StepInput {
        const repo = session.engine.store();
        const io = session.engine.reader.io;
        var op = try repo.readOperation(allocator, io, id);
        defer op.deinit();
        const commit_id = try repo.workspaceCommit(allocator, io, id, name.value);
        var commit = try repo.readCommit(allocator, io, commit_id);
        defer commit.deinit();
        const signature = commit.value.committer;
        const author_name = try allocator.dupe(u8, signature.name);
        const email = try allocator.dupe(u8, signature.email);
        const host = try allocator.dupe(u8, op.value.metadata.hostname);
        const user = try allocator.dupe(u8, op.value.metadata.username);
        return .{
            .change_id = commit.value.change_id,
            .signature = .{ .name = author_name, .email = email, .timestamp = signature.timestamp },
            .timing = .{ .start_time = op.value.metadata.start_time, .end_time = op.value.metadata.end_time, .hostname = host, .username = user },
        };
    }

    fn apply(session: *Session, allocator: Allocator, prepared: *const Prepared, initial: journal.Intent, original_bytes: []const u8) Error!void {
        var intent = initial;
        var bytes = try allocator.dupe(u8, original_bytes);
        defer allocator.free(bytes);
        const engine = session.engine;
        const reader = engine.reader;
        const io = reader.io;
        const destination = engine.destination.dir;
        const linked_options = engine.options.linked;
        const final = prepared.plan.initial;
        var final_state: ?[]u8 = null;
        defer if (final_state) |state| allocator.free(state);

        try session.checkIntent(allocator, bytes);
        try session.sync(session.repo);
        if (intent.cursor != 0) try session.removeStage(intent.initial, intent.cursor - 1);
        for (0..@as(usize, intent.actions) + 8) |_| {
            try io.checkCancel();
            try session.checkIntent(allocator, bytes);
            const checkout_bytes = try directory.readRegular(allocator, io, reader.options.openers, session.working_dir, "checkout", object.max_object_bytes);
            defer allocator.free(checkout_bytes);
            const heads = try session.readHeads(allocator);
            defer allocator.free(heads);
            const registry_bytes = try session.registry_lock.read(allocator);
            defer allocator.free(registry_bytes);
            const identity = try engine.destinationIdentity();
            var payload: ?linked.Prepared = null;
            if (intent.cursor == intent.actions) {
                if (final_state == null and final.tree_state_bytes == null) final_state = try engine.recordTree(allocator, final.tree_id);
                payload = .{
                    .repo_pointer = prepared.plan.repo_pointer_bytes,
                    .checkout = final.checkout_bytes,
                    .tree_state = final.tree_state_bytes orelse final_state.?,
                    .workspace_name = prepared.plan.workspace_name,
                    .operation_id = final.operation.id,
                    .tree_id = final.tree_id,
                };
            }
            const ready = if (payload) |value|
                try linked.verify(allocator, io, destination, value, linked_options)
            else blk: {
                if (try present(io, destination, ".jj")) return error.WorkspaceAddDiverged;
                break :blk false;
            };
            switch (try journal.stage(intent, .{
                .heads = heads,
                .registry = registry_bytes,
                .source_checkout = try engine.options.digest.hash(checkout_bytes),
                .destination_identity = identity,
                .destination_ready = ready,
            })) {
                .materialize => |cursor| {
                    {
                        const stage = try session.openStage(intent.initial, cursor);
                        defer stage.close(io);
                        _ = try apply_checkout.apply(allocator, io, destination, prepared.checkout.actions[cursor], .{
                            .staging = stage,
                            .openers = reader.options.openers,
                            .metadata = engine.options.metadata,
                            .rename = engine.options.rename,
                            .directory_sync = engine.options.checkout_sync,
                        });
                    }
                    intent = try intent.confirmed(cursor);
                    const next = updated: {
                        const written = try intent.encode(allocator);
                        errdefer allocator.free(written);
                        try session.checkIntent(allocator, bytes);
                        try session.write(session.repo, intent_name, written, true);
                        break :updated written;
                    };
                    allocator.free(bytes);
                    bytes = next;
                    try session.removeStage(intent.initial, cursor);
                },
                .publish_destination => _ = try linked.publish(allocator, io, destination, payload orelse return error.InvalidWorkspaceAddIntent, linked_options),
                .install_registry => {
                    try linked_options.directory_sync.sync(linked_options.directory_sync.context, io, destination);
                    _ = try session.registry_lock.compareAndSwap(allocator, intent.registry_before, intent.registry_after);
                },
                .publish_registration => {
                    // A prior attempt may have replaced the registry before
                    // its directory sync completed.
                    _ = try session.registry_lock.compareAndSwap(allocator, intent.registry_after, intent.registry_after);
                    try session.publishHead(intent.registration);
                },
                .retire_before => try session.retireHead(intent.before),
                .publish_initial => try session.publishHead(intent.initial),
                .retire_registration => try session.retireHead(intent.registration),
                .complete => {
                    try session.checkIntent(allocator, bytes);
                    try session.sync(session.heads);
                    try session.repo.deleteFile(io, intent_name);
                    try session.sync(session.repo);
                    return;
                },
            }
        }
        return error.WorkspaceAddCommitUncertain;
    }

    fn checkIntent(session: *Session, allocator: Allocator, expected: []const u8) Error!void {
        const actual = (try session.readIntent(allocator)) orelse return error.WorkspaceAddDiverged;
        defer allocator.free(actual);
        if (!std.mem.eql(u8, actual, expected)) return error.WorkspaceAddDiverged;
    }

    fn openStage(session: *Session, id: Id, cursor: u32) Error!Dir {
        const name = stageName(id, cursor);
        const dir = session.engine.destination.dir;
        const io = session.engine.reader.io;
        dir.createDir(io, &name, .fromMode(0o700)) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => |other| return other,
        };
        const openers = session.engine.reader.options.openers;
        const stage = try openers.iterable_directory(openers.context, io, dir, &name);
        errdefer stage.close(io);
        try checkNamedDirectory(io, dir, &name, stage);
        if ((try stage.stat(io)).permissions.toMode() & 0o777 != 0o700) return error.UnsafePath;
        try session.sync(dir);
        return stage;
    }

    fn removeStage(session: *Session, id: Id, cursor: u32) Error!void {
        const name = stageName(id, cursor);
        const dir = session.engine.destination.dir;
        const io = session.engine.reader.io;
        const pin = dir.statFile(io, &name, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return,
            else => |other| return other,
        };
        if (pin.kind != .directory or pin.permissions.toMode() & 0o777 != 0o700) return error.UnsafePath;
        dir.deleteDir(io, &name) catch |err| switch (err) {
            error.FileNotFound => return,
            error.DirNotEmpty => return error.WorkspaceAddRecoveryRequired,
            else => |other| return other,
        };
        try session.sync(dir);
    }

    fn publishHead(session: *Session, head: Id) Error!void {
        const name = object.hex(head);
        try session.sync(session.repo);
        try session.write(session.heads, &name, "", false);
    }

    fn retireHead(session: *Session, head: Id) Error!void {
        const name = object.hex(head);
        try session.sync(session.heads);
        try session.heads.deleteFile(session.engine.reader.io, &name);
        try session.sync(session.heads);
    }

    fn write(session: *Session, dir: Dir, name: []const u8, bytes: []const u8, replace: bool) Error!void {
        const io = session.engine.reader.io;
        var atomic = try dir.createFileAtomic(io, name, .{ .permissions = .fromMode(0o600), .replace = replace });
        defer atomic.deinit(io);
        try atomic.file.writePositionalAll(io, bytes, 0);
        try atomic.file.sync(io);
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        if (replace) {
            try atomic.replace(io);
        } else {
            atomic.link(io) catch |err| switch (err) {
                error.PathAlreadyExists => return error.WorkspaceAddRecoveryRequired,
                else => |other| return other,
            };
        }
        try session.sync(dir);
    }

    fn sync(session: *Session, dir: Dir) Error!void {
        const reader = session.engine.reader;
        const io = reader.io;
        const openers = reader.options.openers;
        const pinned = try openers.iterable_directory(openers.context, io, dir, ".");
        defer pinned.close(io);
        try checkNamedDirectory(io, dir, ".", pinned);
        const port = session.engine.options.sync;
        port.directory(port.context, io, pinned) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.WorkspaceAddCommitUncertain,
        };
    }
};

const stage_prefix = ".smithers-workspace-add-";
fn stageName(id: Id, cursor: u32) [stage_prefix.len + 128 + 1 + 8]u8 {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, cursor, .big);
    return stage_prefix.* ++ object.hex(id) ++ "-".* ++ std.fmt.bytesToHex(bytes, .lower);
}

fn requireAbsent(io: Io, dir: Dir, name: []const u8) Error!void {
    if (try present(io, dir, name)) return error.OtherWorkspaceRecoveryRequired;
}

fn present(io: Io, dir: Dir, name: []const u8) Error!bool {
    _ = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => |other| return other,
    };
    return true;
}

fn verifyPath(io: Io, dir: Dir, expected: []const u8) Error!void {
    var buffer: [Dir.max_path_bytes]u8 = undefined;
    const len = try dir.realPath(io, &buffer);
    if (!std.mem.eql(u8, buffer[0..len], expected)) return error.UnsafePath;
}

fn checkNamedDirectory(io: Io, parent: Dir, name: []const u8, child: Dir) Error!void {
    const named = try parent.statFile(io, name, .{ .follow_symlinks = false });
    const pin = try child.stat(io);
    if (named.kind != .directory or pin.kind != .directory or named.inode != pin.inode) return error.UnsafePath;
}

fn readObject(context: ?*anyopaque, allocator: Allocator, _: Io, kind: object.Kind, id: Id) storage.ReadError![]u8 {
    const reader: *const directory.Reader = @ptrCast(@alignCast(context orelse return error.ReadFailed));
    return reader.read(allocator, kind, id);
}

fn syncDirectory(_: ?*anyopaque, io: Io, dir: Dir) File.SyncError!void {
    const file: File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
    return file.sync(io);
}

fn same(left: Id, right: Id) bool {
    return std.mem.eql(u8, &left, &right);
}

test {
    _ = @import("workspace_add_engine/conformance.zig");
}
