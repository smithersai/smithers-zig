// SPDX-License-Identifier: Apache-2.0
//! Bind the native snapshot and archive readers to the Jujutsu reactor wire.
const std = @import("std");
const wire = @import("../../jj_wasm.zig");
const engine = @import("snapshot_engine.zig");
const simple = @import("../simple.zig");
const render = @import("../render.zig");
const object = @import("object.zig");
const op = @import("snapshot_operation.zig");
const directory = @import("directory.zig");
const init_plan = @import("init_plan.zig");
const init_publish = @import("init_publish.zig");
const index_compact = @import("index_compact.zig");
const crypto = @import("../../crypto.zig");
const capture = @import("workspace_capture.zig");
const checkout_apply = @import("checkout_apply.zig");
const publication = @import("publication.zig");
const store = @import("store.zig");
const working = @import("working_write.zig");
const restore = @import("restore_engine.zig");
const forget = @import("workspace_forget_engine.zig");
const forget_plan = @import("workspace_forget_plan.zig");
const working_copy = @import("working_copy.zig");
const add = @import("workspace_add_engine.zig");
const add_intent = @import("workspace_add_intent.zig");
const add_plan = @import("workspace_add_plan.zig");
const workspace_index = @import("workspace_index_write.zig");
const workspace_open = @import("workspace_open.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Clock = struct {
    context: ?*anyopaque,
    metadata: *const fn (?*anyopaque, Allocator, Io) wire.HostError!op.Metadata,
};

pub const Binding = struct {
    root: []const u8,
    workspace: []const u8,
    snapshots: engine.Snapshotter,
    clock: Clock,
    checkout_rename: checkout_apply.Rename = .{},
    checkout_sync: checkout_apply.SyncDirectory = .{},
    repository: wire.Engine,

    pub fn service(binding: *Binding) wire.Engine {
        return .{ .context = binding, .apply = apply };
    }

    fn apply(context: ?*anyopaque, allocator: Allocator, io: Io, request: wire.Request) wire.HostError!wire.Result {
        const binding: *const Binding = @ptrCast(@alignCast(context orelse return .{ .err = unavailable }));
        if (!binding.permitted(io, request.root)) return .{ .err = unavailable };
        switch (request.operation) {
            .restore => |args| return binding.restoreRequest(allocator, io, .{ .change = args.changeId }),
            .opRestore => |args| return binding.restoreRequest(allocator, io, .{ .operation = args.operationId }),
            else => {},
        }
        const revision = switch (request.operation) {
            .snapshot, .status, .diff => switch (try binding.snapshot(allocator, io)) {
                .err => |err| return .{ .err = err },
                .ok => |value| value,
            },
            else => return binding.repository.apply(binding.repository.context, allocator, io, request),
        };
        return switch (request.operation) {
            .snapshot => .{ .ok = .{ .snapshot = .{
                .commitId = try allocator.dupe(u8, &object.hex(revision.commit_id)),
                .operationId = try allocator.dupe(u8, &object.hex(revision.operation_id)),
                .changeId = try allocator.dupe(u8, &revision.change_id),
            } } },
            .status => binding.status(allocator, revision.operation_id),
            .diff => |args| binding.diff(allocator, revision.operation_id, args.from, args.to),
            else => return .{ .err = unavailable },
        };
    }

    fn permitted(binding: Binding, io: Io, requested: []const u8) bool {
        const own = binding.snapshots.reader.io;
        return own.vtable == io.vtable and own.userdata == io.userdata and std.mem.eql(u8, binding.root, requested);
    }

    fn archive(binding: Binding) simple.Archive {
        return .{ .reader = binding.snapshots.reader, .limits = binding.snapshots.limits };
    }

    const SnapshotRead = union(enum) { ok: engine.Result, err: wire.OpError };

    fn snapshot(binding: Binding, allocator: Allocator, io: Io) wire.HostError!SnapshotRead {
        const selected = try binding.clock.metadata(binding.clock.context, allocator, io);
        var driver = binding.snapshots;
        driver.workspace_name = binding.workspace;
        var restorer: restore.Restorer = .{ .driver = driver, .workspace = binding.workspace, .rename = binding.checkout_rename, .sync = binding.checkout_sync };
        restorer.recover(allocator) catch |err| return .{ .err = try repoError(err) };
        const result = driver.snapshot(allocator, selected) catch |err|
            return .{ .err = try repoError(err) };
        return .{ .ok = result };
    }

    fn restoreRequest(binding: Binding, allocator: Allocator, io: Io, request: restore.Request) wire.HostError!wire.Result {
        var restorer: restore.Restorer = .{ .driver = binding.snapshots, .workspace = binding.workspace, .rename = binding.checkout_rename, .sync = binding.checkout_sync };
        const captured = try binding.clock.metadata(binding.clock.context, allocator, io);
        const timing = try binding.clock.metadata(binding.clock.context, allocator, io);
        const result = restorer.run(allocator, request, captured, timing) catch |err| return .{ .err = try repoError(err) };
        return switch (result) {
            .restored, .unchanged => .{ .ok = .unit },
            .invalid_ref => |fault| .{ .err = .{ .code = .invalid_ref, .message = switch (fault) {
                .revision => |issue| try revisionRefusal(allocator, request.change, issue),
                .invalid_operation_id => "not an operation id",
                .operation_not_found => "operation does not resolve",
                .ambiguous_operation => "operation id is ambiguous",
            } } },
        };
    }

    fn status(binding: Binding, allocator: Allocator, revision: object.Id) wire.HostError!wire.Result {
        var recorded = binding.archive().statusAt(allocator, revision, binding.workspace) catch |err|
            return .{ .err = try repoError(err) };
        defer recorded.deinit();
        const text = render.status(allocator, recorded.status.changes, &recorded.change_id) catch |err|
            return .{ .err = try repoError(err) };
        return .{ .ok = .{ .status = .{ .status = text } } };
    }

    fn diff(binding: Binding, allocator: Allocator, revision: object.Id, from: []const u8, to: []const u8) wire.HostError!wire.Result {
        var comparison = binding.archive().diffAt(allocator, revision, binding.workspace, from, to) catch |err|
            return .{ .err = try repoError(err) };
        switch (comparison) {
            .changes => |*entries| {
                defer entries.deinit();
                const text = render.gitDiff(allocator, entries.entries, wire.max_response_bytes) catch |err|
                    return .{ .err = try repoError(err) };
                return .{ .ok = .{ .diff = .{ .diff = text } } };
            },
            .invalid_ref => |refusal| {
                const symbol = if (refusal.side == .from) from else to;
                return .{ .err = .{ .code = .invalid_ref, .message = try revisionRefusal(allocator, symbol, refusal.issue) } };
            },
        }
    }
};

const unavailable: wire.OpError = .{ .code = .unknown, .message = "repository binding unavailable" };

fn repoError(err: anyerror) wire.HostError!wire.OpError {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.UnresolvedTree, error.RequiresParentTreeMerge => .{ .code = .conflict, .message = "repository has unresolved tree terms" },
        error.WorkspaceChangedAfterOperation => .{ .code = .conflict, .message = "workspace(s) changed after operation" },
        error.PreimageMismatch, error.ConcurrentCheckout, error.CheckoutDiverged => .{ .code = .conflict, .message = "working copy changed during restore" },
        else => .{ .code = .unknown, .message = @errorName(err) },
    };
}

fn revisionRefusal(allocator: Allocator, symbol: []const u8, issue: simple.Archive.RevisionIssue) Allocator.Error![]u8 {
    return switch (issue) {
        .no_match => std.fmt.allocPrint(allocator, "revision \"{s}\" doesn't exist", .{symbol}),
        .ambiguous_commit => std.fmt.allocPrint(allocator, "commit id prefix \"{s}\" is ambiguous", .{symbol}),
        .ambiguous_change => std.fmt.allocPrint(allocator, "change id prefix \"{s}\" is ambiguous", .{symbol}),
        .hidden => std.fmt.allocPrint(allocator, "revision \"{s}\" doesn't exist (the change is hidden)", .{symbol}),
        .divergent => std.fmt.allocPrint(allocator, "change id \"{s}\" is divergent", .{symbol}),
    };
}

pub const Init = struct {
    context: ?*anyopaque,
    input: *const fn (?*anyopaque, Allocator, Io) wire.HostError!init_plan.Input,
};

pub const WorkspaceAdd = struct {
    context: ?*anyopaque,
    /// Grant a fresh owned handle to a preopened directory at this physical
    /// path, with no filesystem mutations. Recovery also requires a grant.
    destination: *const fn (?*anyopaque, Allocator, Io, []const u8) wire.HostError!?Io.Dir,
    seeds: *const fn (?*anyopaque, Allocator, Io) wire.HostError!add.Seeds,
    options: add.Options = .{},
};

/// Mount a preopened workspace. Opening a linked repository requires a
/// directory capability from the caller's resolver.
pub const Root = struct {
    io: Io,
    path: []const u8,
    workspace: Io.Dir,
    workspace_name: []const u8 = "default",
    digest: crypto.Digest,
    clock: Clock,
    checkout_rename: checkout_apply.Rename = .{},
    checkout_sync: checkout_apply.SyncDirectory = .{},
    initialize: Init,
    readers: directory.Options = .{},
    linked: ?workspace_open.LinkedResolver = null,
    add_workspace: ?WorkspaceAdd = null,
    init_options: init_publish.Options = .{},
    capture_options: capture.Options = .{},
    publication_options: publication.Options = .{},
    forget_options: forget.Options = .{},
    snapshot_sync: working.Sync = .{},
    limits: store.Limits = .{},
    repository: wire.Engine,

    pub fn service(root: *Root) wire.Engine {
        return .{ .context = root, .apply = apply };
    }

    fn apply(context: ?*anyopaque, allocator: Allocator, io: Io, request: wire.Request) wire.HostError!wire.Result {
        const root: *const Root = @ptrCast(@alignCast(context orelse return .{ .err = unavailable }));
        if (root.io.vtable != io.vtable or root.io.userdata != io.userdata or
            !std.mem.eql(u8, root.path, request.root)) return .{ .err = unavailable };
        try io.checkCancel();
        switch (request.operation) {
            .init => return root.init(allocator, io),
            .snapshot, .status, .diff, .restore, .opRestore, .workspaceForget => {},
            .workspaceAdd => |args| {
                workspace_index.validateName(.{ .value = args.name }) catch
                    return .{ .err = .{ .code = .unknown, .message = "invalid workspace name" } };
                add_plan.validateDestination(args.path) catch
                    return .{ .err = .{ .code = .unknown, .message = "invalid workspace destination" } };
            },
        }
        var opened = workspace_open.open(allocator, io, root.workspace, .{ .openers = root.readers.openers, .linked = root.linked }) catch |err|
            return .{ .err = try repoError(err) };
        defer opened.deinit();
        const repo = opened.repo;
        const working_dir = opened.working_copy;
        var reader = directory.Reader.open(io, repo, root.readers) catch |err|
            return .{ .err = try repoError(err) };
        defer reader.deinit();
        var snapshots: Binding = .{
            .root = root.path,
            .workspace = root.workspace_name,
            .snapshots = .{
                .reader = &reader,
                .workspace = root.workspace,
                .working_copy = working_dir,
                .digest = root.digest,
                .capture_options = root.capture_options,
                .publication_options = root.publication_options,
                .sync = root.snapshot_sync,
                .limits = root.limits,
            },
            .clock = root.clock,
            .checkout_rename = root.checkout_rename,
            .checkout_sync = root.checkout_sync,
            .repository = root.repository,
        };
        var forget_options = root.forget_options;
        forget_options.digest = root.digest;
        forget_options.publication = root.publication_options;
        const registry: forget.Engine = .{ .reader = &reader, .working = working_dir, .options = forget_options };
        if (repo.statFile(io, forget.intent_name, .{ .follow_symlinks = false })) |_| {
            _ = registry.recover(allocator) catch |err| return .{ .err = try repoError(err) };
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => return .{ .err = try repoError(err) },
        }
        if (repo.statFile(io, add.intent_name, .{ .follow_symlinks = false })) |_| {
            const bytes = directory.readRegular(allocator, io, root.readers.openers, repo, add.intent_name, add_intent.max_bytes) catch |err|
                return .{ .err = try repoError(err) };
            defer allocator.free(bytes);
            const intent = add_intent.Intent.decode(bytes) catch |err| return .{ .err = try repoError(err) };
            workspace_index.validateName(.{ .value = intent.workspace }) catch
                return .{ .err = try repoError(error.InvalidWorkspaceAddIntent) };
            add_plan.validateDestination(intent.destination) catch
                return .{ .err = try repoError(error.InvalidWorkspaceAddIntent) };
            const access = root.add_workspace orelse return .{ .err = try repoError(error.WorkspaceAddRecoveryRequired) };
            const destination = try access.destination(access.context, allocator, io, intent.destination) orelse
                return .{ .err = try repoError(error.WorkspaceAddRecoveryRequired) };
            if (root.aliases(destination, repo, working_dir, &reader))
                return .{ .err = unavailable };
            defer destination.close(io);
            const recovered = root.runAdd(allocator, &reader, working_dir, access, .{ .dir = destination, .path = intent.destination }, null) catch |err|
                return .{ .err = try repoError(err) };
            if (recovered != null and request.operation == .workspaceAdd) {
                const args = request.operation.workspaceAdd;
                if (std.mem.eql(u8, args.name, intent.workspace) and std.mem.eql(u8, args.path, intent.destination))
                    return .{ .ok = .unit };
            }
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => return .{ .err = try repoError(err) },
        }
        if (request.operation == .workspaceAdd) {
            const args = request.operation.workspaceAdd;
            const access = root.add_workspace orelse return .{ .err = unavailable };
            const destination = try access.destination(access.context, allocator, io, args.path) orelse return .{ .err = unavailable };
            if (root.aliases(destination, repo, working_dir, &reader)) return .{ .err = unavailable };
            defer destination.close(io);
            var physical: [Io.Dir.max_path_bytes]u8 = undefined;
            const len = destination.realPath(io, &physical) catch |err| return .{ .err = try repoError(err) };
            if (!std.mem.eql(u8, physical[0..len], args.path)) return .{ .err = try repoError(error.UnsafePath) };
            switch (try snapshots.snapshot(allocator, io)) {
                .ok => {},
                .err => |err| return .{ .err = err },
            }
            _ = root.runAdd(allocator, &reader, working_dir, access, .{ .dir = destination, .path = args.path }, args.name) catch |err| switch (err) {
                error.WorkspaceAlreadyExists => return workspaceExists(allocator, args.name),
                error.DestinationNotEmpty => return .{ .err = .{ .code = .unknown, .message = try std.fmt.allocPrint(allocator, "destination path '{s}' exists and is not an empty directory", .{args.path}) } },
                else => return .{ .err = try repoError(err) },
            };
            return .{ .ok = .unit };
        }
        if (request.operation == .workspaceForget) {
            const args = request.operation.workspaceForget;
            var restorer: restore.Restorer = .{
                .driver = snapshots.snapshots,
                .workspace = root.workspace_name,
                .rename = root.checkout_rename,
                .sync = root.checkout_sync,
            };
            restorer.recover(allocator) catch |err| return .{ .err = try repoError(err) };
            const timing = try root.clock.metadata(root.clock.context, allocator, io);
            _ = registry.forget(allocator, .{ .value = args.name }, .{
                .start_time = timing.start_time,
                .end_time = timing.end_time,
                .hostname = timing.hostname,
                .username = timing.username,
            }) catch |err| switch (err) {
                error.CannotForgetCurrentWorkspace => return .{ .err = .{ .code = .unknown, .message = try forget_plan.selfRefusalMessage(allocator, .{ .value = args.name }) } },
                else => return .{ .err = try repoError(err) },
            };
            return .{ .ok = .unit };
        }
        const service_binding = snapshots.service();
        return service_binding.apply(service_binding.context, allocator, io, request);
    }

    fn aliases(root: *const Root, dest: Io.Dir, repo: Io.Dir, work: Io.Dir, reader: *const directory.Reader) bool {
        return dest.handle == root.workspace.handle or dest.handle == work.handle or dest.handle == repo.handle or
            dest.handle == reader.repo.handle or dest.handle == reader.store.handle or dest.handle == reader.op_store.handle;
    }

    fn runAdd(
        root: *const Root,
        allocator: Allocator,
        reader: *const directory.Reader,
        working_dir: Io.Dir,
        access: WorkspaceAdd,
        destination: add.Destination,
        name: ?[]const u8,
    ) add.Error!?add.Result {
        const io = reader.io;
        var physical: [Io.Dir.max_path_bytes]u8 = undefined;
        const len = try reader.repo.realPath(io, &physical);
        var options = access.options;
        options.digest = root.digest;
        options.publication = root.publication_options;
        options.linked.openers = root.readers.openers;
        options.limits = root.limits;
        options.rename = root.checkout_rename;
        options.checkout_sync = root.checkout_sync;
        const driver: add.Engine = .{
            .reader = reader,
            .working = working_dir,
            .destination = destination,
            .repo_path = physical[0..len],
            .options = options,
        };
        if (name) |value| {
            const seeds = try access.seeds(access.context, allocator, io);
            return try driver.add(allocator, .{ .value = value }, seeds);
        }
        return driver.recover(allocator);
    }

    fn init(root: *const Root, allocator: Allocator, io: Io) wire.HostError!wire.Result {
        if (root.linked != null) {
            if (root.linkedInitialized(allocator, io)) |exists| {
                if (exists) return .{ .ok = .unit };
            } else |err| return .{ .err = try repoError(err) };
        }
        var input = try root.initialize.input(root.initialize.context, allocator, io);
        input.workspace_name = .{ .value = root.workspace_name };
        var plan = init_plan.plan(allocator, input) catch |err| return .{ .err = try repoError(err) };
        defer plan.deinit();
        var index_root = index_compact.root(allocator) catch |err| return .{ .err = try repoError(err) };
        defer index_root.deinit();
        var initial = index_compact.initial(allocator, plan.commit.id, input.change_id) catch |err|
            return .{ .err = try repoError(err) };
        defer initial.deinit();
        const indexes: init_publish.PreparedIndex = .{
            .root = .{
                .segment_id = index_root.segment_id,
                .segment_bytes = index_root.segment_bytes orelse return .{ .err = unavailable },
                .association_bytes = &index_root.association_bytes,
            },
            .initial = .{
                .segment_id = initial.segment_id,
                .segment_bytes = initial.segment_bytes orelse return .{ .err = unavailable },
                .association_bytes = &initial.association_bytes,
            },
        };
        _ = init_publish.publish(allocator, io, root.workspace, &plan, indexes, root.init_options) catch |err|
            return .{ .err = try repoError(err) };
        return .{ .ok = .unit };
    }

    fn linkedInitialized(root: *const Root, allocator: Allocator, io: Io) !bool {
        var opened = workspace_open.open(allocator, io, root.workspace, .{
            .openers = root.readers.openers,
            .linked = root.linked,
        }) catch |err| switch (err) {
            error.NoWorkspaceHere, error.WorkingCopyDoesNotExist, error.RepoDoesNotExist => return false,
            else => |other| return other,
        };
        defer opened.deinit();
        if (opened.kind != .linked) return false;
        var reader = try directory.Reader.open(io, opened.repo, root.readers);
        defer reader.deinit();
        const bytes = try directory.readRegular(allocator, io, root.readers.openers, opened.working_copy, "checkout", root.readers.max_object_bytes);
        defer allocator.free(bytes);
        var checkout = try working_copy.decodeCheckout(allocator, bytes);
        defer checkout.deinit();
        if (!std.mem.eql(u8, checkout.value.workspace_name.value, root.workspace_name)) return error.MissingWorkingCopy;
        const archive: simple.Archive = .{ .reader = &reader, .limits = root.limits };
        const head = try archive.soleHead(allocator);
        var status = try archive.statusAt(allocator, head, root.workspace_name);
        defer status.deinit();
        return true;
    }
};

fn workspaceExists(allocator: Allocator, name: []const u8) wire.HostError!wire.Result {
    return .{ .err = .{ .code = .unknown, .message = try std.fmt.allocPrint(allocator, "workspace '{s}' already exists", .{name}) } };
}
