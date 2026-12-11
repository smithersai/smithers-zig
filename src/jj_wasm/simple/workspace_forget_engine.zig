// SPDX-License-Identifier: Apache-2.0
//! Native workspace forget under pinned Jujutsu metadata directories.
const std = @import("std");
const builtin = @import("builtin");
const crypto = @import("../../crypto.zig");
const simple = @import("../simple.zig");
const object = @import("object.zig");
const op_store = @import("op_store.zig");
const storage = @import("store.zig");
const directory = @import("directory.zig");
const index = @import("reader_index.zig");
const repo_lock = @import("repo_lock.zig");
const working = @import("working_copy.zig");
const publication = @import("publication.zig");
const index_append = @import("index_append.zig");
const planner = @import("workspace_forget_plan.zig");
const registry = @import("workspace_index_publish.zig");
const journal = @import("workspace_forget_engine_intent.zig");
const add_intent = @import("workspace_add_intent.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Id = object.Id;
pub const intent_name = "smithers-workspace-forget-intent.v1";

pub const Error = planner.Error || registry.Error || directory.HeadsError || storage.Error ||
    index.Error || publication.Error || journal.Error || File.Atomic.LinkError ||
    error{ WorkspaceForgetDiverged, WorkspaceForgetRecoveryRequired, OtherWorkspaceRecoveryRequired, WorkspaceForgetCommitUncertain };

pub const Outcome = union(enum) { unchanged, changed: Id };
pub const Sync = struct {
    context: ?*anyopaque = null,
    directory: *const fn (?*anyopaque, Io, Dir) File.SyncError!void = syncDirectory,
};
pub const Options = struct {
    digest: crypto.Digest = .standard,
    lock_opener: repo_lock.Open = .{},
    registry_sync: registry.Sync = .{},
    publication: publication.Options = .{},
    sync: Sync = .{},
};

pub const Engine = struct {
    reader: *const directory.Reader,
    /// Caller-pinned .jj/working_copy of the selected workspace.
    working: Dir,
    options: Options = .{},

    pub fn forget(self: Engine, allocator: Allocator, name: working.WorkspaceName, metadata: planner.Metadata) Error!Outcome {
        var session = try Session.acquire(allocator, self);
        defer session.deinit();
        const checkout_bytes = try session.readCheckout(allocator);
        defer allocator.free(checkout_bytes);
        var checkout = try working.decodeCheckout(allocator, checkout_bytes);
        defer checkout.deinit();
        const checkout_hash = try self.options.digest.hash(checkout_bytes);
        _ = try session.recover(allocator, checkout.value.workspace_name, checkout_hash);

        const heads = try session.readHeads(allocator);
        defer allocator.free(heads);
        if (heads.len != 1) return error.RequiresOperationReconciliation;
        const before = try session.workspace_registry.read(allocator);
        defer allocator.free(before);
        var prepared = try self.planAt(allocator, heads[0], checkout.value.workspace_name, name, before, metadata);
        defer prepared.deinit();
        const changed = switch (prepared.plan) {
            .unchanged => return .unchanged,
            .changed => |change| change,
        };
        const observed: journal.Intent = .{
            .before_head = heads[0],
            .after_head = changed.operation.id,
            .checkout_hash = checkout_hash,
            .target = name.value,
            .registry_before = before,
        };
        const intent = try observed.encode(allocator, self.options.digest);
        defer allocator.free(intent);

        // All referenced immutable data and the reused commit-index link must
        // survive independently of the registry and operation-head updates.
        const io = self.reader.io;
        var options = self.options.publication;
        options.openers = self.reader.options.openers;
        _ = try publication.publish(allocator, io, self.reader.repo, .view, changed.view.id, changed.view.bytes, options);
        _ = try publication.publish(allocator, io, self.reader.repo, .operation, changed.operation.id, changed.operation.bytes, options);
        const indexed = prepared.indexed orelse return error.InvalidWorkspaceForgetIntent;
        const segment = indexed.segment;
        const association: index_append.OwnedAppend = .{
            .allocator = allocator,
            .segment_id = segment.id,
            .segment_bytes = null,
            .association_bytes = indexLink(segment.id),
            .position = prepared.position,
        };
        _ = try publication.publishIndex(allocator, io, self.reader.repo, segment, changed.operation.id, &association, options);
        try session.createChecked(session.repo, intent_name, intent);
        try session.apply(allocator, observed, intent, changed.registry_bytes);
        return .{ .changed = changed.operation.id };
    }

    pub fn recover(self: Engine, allocator: Allocator) Error!?Id {
        var session = try Session.acquire(allocator, self);
        defer session.deinit();
        const checkout_bytes = try session.readCheckout(allocator);
        defer allocator.free(checkout_bytes);
        var checkout = try working.decodeCheckout(allocator, checkout_bytes);
        defer checkout.deinit();
        return session.recover(allocator, checkout.value.workspace_name, try self.options.digest.hash(checkout_bytes));
    }

    fn planAt(
        self: Engine,
        allocator: Allocator,
        operation_id: Id,
        selected: working.WorkspaceName,
        target: working.WorkspaceName,
        registry_before: []const u8,
        metadata: planner.Metadata,
    ) Error!Prepared {
        var reader = self.reader.*;
        const repo = simple.fromDirectory(&reader, .{});
        const io = self.reader.io;
        var operation = try repo.readOperation(allocator, io, operation_id);
        defer operation.deinit();
        var view = try repo.readView(allocator, io, operation.value.view_id);
        defer view.deinit();
        var input: planner.Input = .{
            .operation_id = operation_id,
            .operation = operation.value,
            .view = view.value,
            .operation_heads = &.{operation_id},
            .current_workspace = selected,
            .target = target,
            .registry_bytes = registry_before,
            .metadata = metadata,
        };
        if (planner.plan(allocator, input)) |plan| {
            return .{ .plan = plan };
        } else |err| switch (err) {
            error.CommitEvidenceRequired => {},
            else => |other| return other,
        }
        const target_id = try object.exact(Id, view.value.workspaceCommit(target.value) orelse return error.WorkspaceForgetDiverged);
        var indexed = try index.Index.open(allocator, self.reader, operation_id);
        errdefer indexed.deinit();
        if (indexed.has_changed_path_index) return error.UnsupportedIndexAssociation;
        const entry = indexed.segment.entryById(target_id) orelse return error.CommitIndexMismatch;
        var commit = try repo.readCommit(allocator, io, target_id);
        defer commit.deinit();
        var parent = if (commit.value.parents.len == 1 and !equal(commit.value.parents[0], object.root_commit))
            try repo.readCommit(allocator, io, commit.value.parents[0])
        else
            null;
        defer if (parent) |*value| value.deinit();
        input.evidence = .{
            .index = indexed.segment,
            .target_commit = commit.value,
            .parent_commit = if (parent) |value| value.value else null,
        };
        return .{ .plan = try planner.plan(allocator, input), .indexed = indexed, .position = entry.position };
    }
};

const Prepared = struct {
    plan: planner.Result,
    indexed: ?index.Index = null,
    position: u32 = 0,

    fn deinit(self: *Prepared) void {
        self.plan.deinit();
        if (self.indexed) |*indexed| indexed.deinit();
        self.* = undefined;
    }
};

const Session = struct {
    engine: Engine,
    repo: Dir,
    working_dir: Dir,
    heads: Dir,
    working_lock: repo_lock.Lock,
    heads_lock: repo_lock.Lock,
    workspace_registry: registry.Session,

    fn acquire(allocator: Allocator, engine: Engine) Error!Session {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
        const io = engine.reader.io;
        const openers = engine.reader.options.openers;
        const repo = try openers.iterable_directory(openers.context, io, engine.reader.repo, ".");
        errdefer repo.close(io);
        const working_dir = try openers.iterable_directory(openers.context, io, engine.working, ".");
        errdefer working_dir.close(io);
        var working_lock = try repo_lock.Lock.acquire(io, working_dir, .working_copy, engine.options.lock_opener);
        errdefer working_lock.release();
        try refuseOtherIntent(io, working_dir, "smithers-snapshot-intent.v1");
        try refuseOtherIntent(io, working_dir, "smithers-checkout-intent.v1");
        const head_store = try openers.directory(openers.context, io, repo, "op_heads");
        defer head_store.close(io);
        try verifyDirectoryName(io, head_store, "op_heads");
        const marker = try directory.readRegular(allocator, io, openers, head_store, "type", 32);
        defer allocator.free(marker);
        if (!std.mem.eql(u8, marker, "simple_op_heads_store")) return error.UnsupportedStore;
        const heads = try openers.iterable_directory(openers.context, io, head_store, "heads");
        errdefer heads.close(io);
        try verifyDirectoryName(io, heads, "heads");
        var heads_lock = try repo_lock.Lock.acquire(io, heads, .operation_heads, engine.options.lock_opener);
        errdefer heads_lock.release();
        try refuseOtherIntent(io, repo, add_intent.filename);
        const workspace_registry = try registry.Session.acquire(allocator, io, repo, .{
            .openers = openers,
            .lock_opener = engine.options.lock_opener,
            .sync = engine.options.registry_sync,
        });
        return .{
            .engine = engine,
            .repo = repo,
            .working_dir = working_dir,
            .heads = heads,
            .working_lock = working_lock,
            .heads_lock = heads_lock,
            .workspace_registry = workspace_registry,
        };
    }

    fn deinit(self: *Session) void {
        const io = self.engine.reader.io;
        self.workspace_registry.deinit();
        self.heads_lock.release();
        self.heads.close(io);
        self.working_lock.release();
        self.working_dir.close(io);
        self.repo.close(io);
        self.* = undefined;
    }

    fn readCheckout(self: Session, allocator: Allocator) Error![]u8 {
        const reader = self.engine.reader;
        return directory.readRegular(allocator, reader.io, reader.options.openers, self.working_dir, "checkout", reader.options.max_object_bytes);
    }

    fn readHeads(self: Session, allocator: Allocator) Error![]Id {
        const reader = self.engine.reader;
        const openers = reader.options.openers;
        const cursor = try openers.iterable_directory(openers.context, reader.io, self.heads, ".");
        defer cursor.close(reader.io);
        return directory.readHeadNames(reader.io, allocator, cursor, reader.options.max_head_entries);
    }

    fn readIntent(self: Session, allocator: Allocator) Error!?[]u8 {
        const reader = self.engine.reader;
        const bytes = directory.readRegular(allocator, reader.io, reader.options.openers, self.repo, intent_name, journal.max_bytes) catch |err| switch (err) {
            error.ObjectNotFound => return null,
            else => |other| return other,
        };
        errdefer allocator.free(bytes);
        try self.verifyLeafName(self.repo, intent_name);
        return bytes;
    }

    fn recover(self: Session, allocator: Allocator, selected: working.WorkspaceName, checkout_hash: [32]u8) Error!?Id {
        const bytes = (try self.readIntent(allocator)) orelse return null;
        defer allocator.free(bytes);
        const observed = try journal.Intent.decode(bytes, self.engine.options.digest);
        if (!std.mem.eql(u8, &observed.checkout_hash, &checkout_hash)) return error.WorkspaceForgetDiverged;
        const io = self.engine.reader.io;
        var reader = self.engine.reader.*;
        const repo = simple.fromDirectory(&reader, .{});
        var operation = try repo.readOperation(allocator, io, observed.after_head);
        defer operation.deinit();
        const metadata = operation.value.metadata;
        var prepared = try self.engine.planAt(allocator, observed.before_head, selected, .{ .value = observed.target }, observed.registry_before, .{
            .start_time = metadata.start_time,
            .end_time = metadata.end_time,
            .hostname = metadata.hostname,
            .username = metadata.username,
        });
        defer prepared.deinit();
        const changed = switch (prepared.plan) {
            .changed => |value| value,
            .unchanged => return error.InvalidWorkspaceForgetIntent,
        };
        if (!equal(changed.operation.id, observed.after_head) or !equal(changed.view.id, operation.value.view_id))
            return error.InvalidWorkspaceForgetIntent;
        var view = try repo.readView(allocator, io, changed.view.id);
        defer view.deinit();
        const link = try self.engine.reader.readIndexLink(allocator, observed.after_head);
        defer allocator.free(link);
        const indexed = prepared.indexed orelse return error.InvalidWorkspaceForgetIntent;
        const expected_link = indexLink(indexed.segment.id);
        if (!std.mem.eql(u8, link, &expected_link)) return error.InvalidWorkspaceForgetIntent;
        try self.apply(allocator, observed, bytes, changed.registry_bytes);
        return observed.after_head;
    }

    fn apply(self: Session, allocator: Allocator, observed: journal.Intent, bytes: []const u8, after_registry: []const u8) Error!void {
        const io = self.engine.reader.io;
        const heads = self.readHeads(allocator) catch |err| switch (err) {
            error.NoOperationHeads => return error.WorkspaceForgetDiverged,
            else => |other| return other,
        };
        defer allocator.free(heads);
        const state = try headState(heads, observed);
        const before = object.hex(observed.before_head);
        const after = object.hex(observed.after_head);
        if (state != .after) try self.verifyHead(allocator, &before);
        if (state != .before) try self.verifyHead(allocator, &after);
        try self.syncPinned(self.repo);
        _ = self.workspace_registry.compareAndSwap(
            allocator,
            if (state == .before) observed.registry_before else after_registry,
            after_registry,
        ) catch |err| switch (err) {
            error.WorkspaceIndexDiverged => return error.WorkspaceForgetDiverged,
            else => |other| return other,
        };
        if (state == .before) try self.createChecked(self.heads, &after, "");
        try self.syncPinned(self.heads);
        if (state != .after) {
            try self.heads.deleteFile(io, &before);
            try self.syncPinned(self.heads);
        }
        const persisted = (try self.readIntent(allocator)) orelse return error.WorkspaceForgetDiverged;
        defer allocator.free(persisted);
        if (!std.mem.eql(u8, bytes, persisted)) return error.WorkspaceForgetDiverged;
        try self.repo.deleteFile(io, intent_name);
        try self.syncPinned(self.repo);
    }

    fn verifyHead(self: Session, allocator: Allocator, name: []const u8) Error!void {
        const reader = self.engine.reader;
        const bytes = try directory.readRegular(allocator, reader.io, reader.options.openers, self.heads, name, 0);
        allocator.free(bytes);
        return self.verifyLeafName(self.heads, name);
    }

    fn verifyLeafName(self: Session, folder: Dir, name: []const u8) Error!void {
        const reader = self.engine.reader;
        const openers = reader.options.openers;
        const file = try openers.leaf(openers.context, reader.io, folder, name);
        defer file.close(reader.io);
        var path: [Dir.max_path_bytes]u8 = undefined;
        const len = try file.realPath(reader.io, &path);
        if (!std.mem.eql(u8, std.fs.path.basename(path[0..len]), name)) return error.UnsafePath;
    }

    fn createChecked(self: Session, folder: Dir, name: []const u8, bytes: []const u8) Error!void {
        const io = self.engine.reader.io;
        var file = try folder.createFileAtomic(io, name, .{ .permissions = .fromMode(0o600) });
        defer file.deinit(io);
        try file.file.writePositionalAll(io, bytes, 0);
        try file.file.sync(io);
        file.link(io) catch |err| switch (err) {
            error.PathAlreadyExists => return error.WorkspaceForgetRecoveryRequired,
            else => |other| return other,
        };
        try self.syncPinned(folder);
    }

    fn syncPinned(self: Session, folder: Dir) Error!void {
        const sync = self.engine.options.sync;
        sync.directory(sync.context, self.engine.reader.io, folder) catch return error.WorkspaceForgetCommitUncertain;
    }
};

const HeadState = enum { before, both, after };

fn headState(heads: []const Id, intent: journal.Intent) Error!HeadState {
    if (heads.len == 1) {
        if (equal(heads[0], intent.before_head)) return .before;
        if (equal(heads[0], intent.after_head)) return .after;
    }
    if (heads.len == 2 and ((equal(heads[0], intent.before_head) and equal(heads[1], intent.after_head)) or
        (equal(heads[1], intent.before_head) and equal(heads[0], intent.after_head)))) return .both;
    return error.WorkspaceForgetDiverged;
}

fn refuseOtherIntent(io: Io, working_dir: Dir, name: []const u8) Error!void {
    if (working_dir.statFile(io, name, .{ .follow_symlinks = false })) |_| {
        return error.OtherWorkspaceRecoveryRequired;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => |other| return other,
    }
}

fn verifyDirectoryName(io: Io, folder: Dir, name: []const u8) Error!void {
    var path: [Dir.max_path_bytes]u8 = undefined;
    const len = try folder.realPath(io, &path);
    if (!std.mem.eql(u8, std.fs.path.basename(path[0..len]), name)) return error.UnsafePath;
}

fn indexLink(segment: Id) [2 + @sizeOf(Id)]u8 {
    return [2]u8{ 0x0a, @sizeOf(Id) } ++ segment;
}

fn syncDirectory(_: ?*anyopaque, io: Io, folder: Dir) File.SyncError!void {
    const directory_file: File = .{ .handle = folder.handle, .flags = .{ .nonblocking = false } };
    try directory_file.sync(io);
}

fn equal(left: Id, right: Id) bool {
    return std.mem.eql(u8, &left, &right);
}

test {
    _ = @import("workspace_forget_engine_conformance.zig");
}
