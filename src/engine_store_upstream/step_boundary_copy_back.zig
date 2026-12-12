//! Physically install a sealed sandbox's explicit regular-file postimages
//! under both the durable attempt fence and an exclusive workspace lock.
const std = @import("std");
const artifacts = @import("../artifacts.zig");
const db = @import("../database.zig");
const crypto = @import("../crypto.zig");
const object = @import("../jj_wasm/simple/object.zig");
const checkout = @import("../jj_wasm/simple/checkout_apply.zig");
const checkout_plan = @import("../jj_wasm/simple/checkout_plan.zig");
const directory = @import("../jj_wasm/simple/directory.zig");
const observed_path = @import("../plan/observed_path.zig");
const attempt = @import("action_attempt.zig");
const boundary = @import("action_boundary.zig");
const native = @import("step_boundary_native.zig");
const fs = @import("step_boundary_native_fs.zig");
const replay = @import("step_boundary_native_replay_fs.zig");
const snapshot = @import("step_boundary_tree_snapshot.zig");
const receipt = @import("step_boundary_tree_receipt.zig");
const tickets = @import("step_boundary_copy_back_ticket.zig");
const journal = @import("step_boundary_copy_back_journal.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const Journal = journal.Journal;
const wire = receipt.commitments;
const Stamp = wire.Stamp;
pub const Error = receipt.Error || journal.Error || artifacts.ArtifactStoreError || error{
    MaterializationConflict,
    MissingOutputParent,
    CopyBackNotAdmitted,
    CopyBackTicketUnknown,
};

pub const Ticket = struct {
    id: Stamp,

    /// Computes the stable reference before a process can be interrupted.
    /// A reference only authenticates by looking up a completed local ticket.
    pub fn fromClaims(allocator: Allocator, digest: crypto.Digest, claims: receipt.Claims) Error!Ticket {
        var temporary: std.heap.ArenaAllocator = .init(allocator);
        defer temporary.deinit();
        const mediation = try wire.mediation(temporary.allocator(), digest, claims.mediation);
        return .{ .id = try tickets.identify(digest, claims.mediation.dispatch, mediation, claims.manifest) };
    }
};
pub const Controller = struct {
    settlement: receipt.Store,
    /// A dedicated mode-0700 directory on the workspace mount, outside the
    /// guest and workspace namespace. Every cooperating writer must use this
    /// same directory, and the owner must withhold it from the guest.
    staging: Dir,
    /// The controller needs durable bytes with an independent private
    /// lifetime. This is a local pinned filesystem CAS, including after
    /// process restart and when the original output was inline.
    checkpoint: *artifacts.filesystem.FileStore,
    /// Workspace-relative operator state, including all descendants.
    reserved_paths: []const []const u8 = &.{},
    openers: directory.Openers = .{},
    rename: checkout.Rename = .{},
    sync: checkout.SyncDirectory = .{},
    escrow: ?attempt.boundary.CopyBackReference = null,

    /// First authenticates the sealed sandbox transcript/result. The
    /// attempt's work and coordinates must be frozen through this call.
    pub fn apply(controller: *const Controller, allocator: Allocator, input: receipt.Input, mediation_ref: []const u8) Error!Ticket {
        const io = controller.writer().io;
        if (mediation_ref.len == 0 or mediation_ref.len > 4096 or !std.unicode.utf8ValidateSlice(mediation_ref) or
            std.mem.indexOfScalar(u8, mediation_ref, 0) != null) return error.InvalidReceiptRequest;
        var storage: std.heap.ArenaAllocator = .init(allocator);
        defer storage.deinit();
        const arena = storage.allocator();
        const claims = try controller.settlement.describe(arena, io, input);
        try controller.confined(io, input.request);
        if (!std.meta.eql(input.destination, try controller.validateHost(io))) return error.CopyBackNotAdmitted;
        const authority = controller.settlement.verifiers;
        const authenticated = try authority.mediation(authority.context, arena, io, mediation_ref);
        if (!std.meta.eql(authenticated, claims.mediation)) return error.MediationReceiptMismatch;
        const mediation = try wire.mediation(arena, controller.digest(), authenticated);
        const plan: tickets.Plan = .{
            .dispatch = claims.mediation.dispatch,
            .mediation = mediation,
            .manifest = claims.manifest,
            .destination = input.destination,
            .records = &.{},
        };
        if (controller.escrow) |reference| {
            if (!same(&reference.ticket, &(try plan.id(controller.digest())))) return error.CopyBackNotAdmitted;
        }
        const initial = try controller.stageOutputs(arena, io, input);
        return controller.run(allocator, input.request, input.prepared, .{ .start = .{ .plan = plan, .outputs = initial } });
    }

    /// The journal supplies authenticated preflight on restart. This
    /// recovers only the original admitted attempt under its current
    /// owner/generation fence, and uses its durable local pre/postimages.
    pub fn recover(controller: *const Controller, allocator: Allocator, request: boundary.Request, prepared: boundary.Prepared, ticket: ?Ticket) Error!Ticket {
        if (ticket) |reference| _ = try journal.parsedId(&reference.id);
        return controller.run(allocator, request, prepared, .{ .resuming = if (ticket) |reference| reference.id else null });
    }

    /// Use on a separate copy of the settlement store. The controller keeps
    /// the original mediation verifier for authenticating its input and for
    /// forwarding settlement's mediation lookup.
    pub fn verifiers(controller: *const Controller) receipt.Verifiers {
        return .{ .context = @constCast(controller), .mediation = verifyMediation, .preflight = verifyPreflight, .copy_back = verifyCopyBack };
    }

    fn run(controller: *const Controller, allocator: Allocator, request: boundary.Request, prepared: boundary.Prepared, command: Command) Error!Ticket {
        var operation: Operation = .{ .controller = controller, .allocator = allocator, .request = request, .prepared = prepared, .command = command };
        controller.writer().write(.{ .context = &operation, .run = Operation.run }) catch |err| {
            if (err == error.InvalidStatement) if (operation.cause) |refusal| return refusal;
            return err;
        };
        return operation.result orelse error.InvalidTransaction;
    }

    fn authorize(controller: *const Controller, tx: *db.Transaction, arena: Allocator, request: boundary.Request, prepared: boundary.Prepared, destination: fs.Identity) Error!Stamp {
        const store = controller.settlement.boundary_store;
        const scope = request.fence.scope;
        if (request.invocation.tier != .sealed or request.descriptor.mode != .hard or request.invocation.number == 0 or
            !same(scope.execution, request.invocation.run) or !same(scope.flow, request.invocation.flow) or
            !prepared.read_set_verified or prepared.mode != .hard or !prepared.valid() or prepared.generation != request.fence.generation or
            !boundary.validDescriptor(request.descriptor, store.canonical_path)) return error.CopyBackNotAdmitted;
        const expected = try store.descriptorDigest(arena, request.descriptor);
        if (!same(&expected, &prepared.descriptor_digest)) return error.CopyBackNotAdmitted;
        var observed = try store.attempts.applyInTransaction(tx, arena, request.invocation, .{
            .boundary_check = .{ .prepared = prepared, .authority = .{ .owner = scope.owner, .generation = request.fence.generation } },
        });
        defer observed.deinit();
        if (observed.value != .observed or observed.value.observed.state != .running)
            return error.CopyBackNotAdmitted;
        if (!attempt.boundary.CopyBackReference.sameOptional(observed.value.observed.copy_back, controller.escrow)) return error.CopyBackNotAdmitted;
        return wire.dispatch(arena, controller.digest(), request, prepared, store.attempts.history.source, observed.value.observed.step_key_digest, destination);
    }

    fn stageOutputs(controller: *const Controller, arena: Allocator, io: Io, input: receipt.Input) Error![]const Candidate {
        const capture = controller.settlement.capture;
        const outputs = try capture.decodeManifest(arena, input.captured.declared_outputs);
        const staged = try arena.alloc(Candidate, outputs.len);
        var remaining = capture.limits.scan_bytes;
        for (staged, outputs) |*entry, output| {
            try controller.admitPath(arena, output.path);
            const wanted = if (output.digest) |address| address.bytes else null;
            if (wanted) |address| {
                const size = output.size_bytes orelse return error.PostimageMismatch;
                if (size > remaining or size > object.max_object_bytes) return error.CopyBackLimit;
                const bytes = (try capture.loadPostimage(arena, io, output)) orelse return error.UnverifiedArtifact;
                defer arena.free(bytes);
                if (bytes.len != size) return error.UnverifiedArtifact;
                try controller.archive(arena, io, bytes, address);
                remaining -= bytes.len;
            }
            entry.* = .{
                .path = try arena.dupe(u8, output.path),
                .after = wanted,
                .precondition = try expectedPreimage(input, output.path),
            };
        }
        return staged;
    }

    fn measureBatch(controller: *const Controller, arena: Allocator, log: Journal, candidate: []const Candidate) Error![]const tickets.Record {
        const result = try arena.alloc(tickets.Record, candidate.len);
        var remaining = controller.settlement.capture.limits.scan_bytes;
        for (result, candidate) |*entry, target| {
            try controller.requireParent(log, target.path);
            const live = try controller.measure(arena, log, target.path, &remaining);
            defer if (live) |value| arena.free(value.bytes);
            const before: ?[32]u8 = if (live) |value| value.digest else null;
            if (target.precondition == .exact and !std.meta.eql(target.precondition.exact, before))
                return error.MaterializationConflict;
            if (live) |value| try controller.archive(arena, log.io, value.bytes, value.digest);
            entry.* = .{
                .path = target.path,
                .before = before,
                .after = target.after,
                .executable = if (live) |value| value.executable else false,
            };
        }
        return result;
    }

    fn admitPath(controller: *const Controller, arena: Allocator, path: []const u8) Error!void {
        if (!tickets.validPath(path)) return error.UnsafePath;
        for (controller.reserved_paths) |name| {
            if (observed_path.overlapsPath(arena, .{ .tree_artifact = name }, path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.UnsafePath,
            }) return error.UnsafePath;
        }
    }

    fn requireParent(controller: *const Controller, log: Journal, path: []const u8) Error!void {
        const parent = std.fs.path.dirnamePosix(path) orelse return;
        const ws = log.files.workspace;
        var dir = ws.root;
        var owned = false;
        defer if (owned) dir.close(log.io);
        var parts = std.mem.splitScalar(u8, parent, '/');
        var depth: usize = 0;
        while (parts.next()) |name| {
            try log.io.checkCancel();
            depth += 1;
            if (depth > 96) return error.CopyBackLimit;
            const probe = ws.probe;
            const info = probe.stat(probe.context, log.io, dir.handle, null) catch |err| return replay.nativeError(err);
            const named = probe.stat(probe.context, log.io, dir.handle, name) catch |err| switch (err) {
                error.Missing => return error.MissingOutputParent,
                else => return replay.nativeError(err),
            };
            if (named.kind != .directory or named.mount != log.root.mount or named.device != log.root.device) return error.UnsafePath;
            const basename = std.posix.toPosixPath(name) catch return error.UnsafePath;
            var buffer: [255]u8 = undefined;
            const exact = ws.spelling.spelling(ws.spelling.context, log.io, dir, basename[0..name.len :0], .{
                .device = info.device,
                .inode = info.inode,
            }, .{ .device = named.device, .inode = named.inode }, &buffer) catch |err| return replay.nativeError(err);
            if (!same(exact, name)) return error.UnsafePath;
            const child = controller.openers.directory(controller.openers.context, log.io, dir, name) catch |err| return replay.nativeError(err);
            errdefer child.close(log.io);
            const opened = probe.stat(probe.context, log.io, child.handle, null) catch |err| return replay.nativeError(err);
            if (opened.kind != .directory or opened.mount != named.mount or opened.device != named.device or opened.inode != named.inode)
                return error.MaterializationConflict;
            for ([_][]const u8{ ".git", ".jj" }) |reserved| {
                if (probe.stat(probe.context, log.io, child.handle, reserved)) |_| return error.UnsafePath else |err| if (err != error.Missing) return replay.nativeError(err);
            }
            if (owned) dir.close(log.io);
            dir = child;
            owned = true;
        }
    }

    fn measure(controller: *const Controller, arena: Allocator, log: Journal, path: []const u8, remaining: *usize) Error!?Observed {
        const file = (try log.files.inspect(arena, log.io, log.root, path, @min(remaining.*, controller.fileLimit()))) orelse return null;
        errdefer arena.free(file.bytes);
        const mode: u32 = if (file.executable) 0o755 else 0o644;
        if (file.mode != mode) return error.UnsafePath;
        remaining.* -= file.bytes.len;
        return .{ .bytes = file.bytes, .executable = file.executable, .digest = try controller.digest().hash(file.bytes) };
    }

    fn checkWorkspace(controller: *const Controller, arena: Allocator, log: Journal, plan: tickets.Plan, phase: enum { preflight, recovering, installed }) Error!void {
        var remaining = controller.settlement.capture.limits.scan_bytes;
        for (plan.records) |record| {
            try controller.admitPath(arena, record.path);
            try controller.requireParent(log, record.path);
            const live = try controller.measure(arena, log, record.path, &remaining);
            defer if (live) |file| arena.free(file.bytes);
            if (live) |file| if (file.executable != record.executable) return error.MaterializationConflict;
            const found: ?[32]u8 = if (live) |file| file.digest else null;
            if (phase != .installed and std.meta.eql(found, record.before)) continue;
            if (phase != .preflight and std.meta.eql(found, record.after)) continue;
            return error.MaterializationConflict;
        }
    }

    fn loadActions(controller: *const Controller, arena: Allocator, io: Io, plan: tickets.Plan) Error![]const checkout_plan.Action {
        // Every artifact is verified before touching the first output, on
        // both a fresh commit and a recovery turn.
        const actions = try arena.alloc(checkout_plan.Action, plan.records.len);
        var count: usize = 0;
        var remaining = controller.settlement.capture.limits.scan_bytes;
        for (plan.records) |record| {
            if (std.meta.eql(record.before, record.after)) continue;
            const before = try controller.load(arena, io, record.before, record.executable, &remaining);
            const after = try controller.load(arena, io, record.after, record.executable, &remaining);
            const operation: checkout_plan.Operation = if (after) |next|
                if (before) |old| .{ .replace = .{ .before = old, .after = next } } else .{ .create = next }
            else
                .{ .delete = before orelse return error.InvalidCopyBackTicket };
            actions[count] = .{ .path = record.path, .posix_path = record.path, .operation = operation };
            count += 1;
        }
        return actions[0..count];
    }

    fn install(controller: *const Controller, allocator: Allocator, log: Journal, actions: []const checkout_plan.Action, id: Stamp, request: boundary.Request) Error!void {
        for (actions) |action| {
            try controller.confined(log.io, request);
            const stage = try log.leaf(id, action.path);
            defer stage.close(log.io);
            _ = checkout.apply(allocator, log.io, log.files.workspace.root, action, .{
                .staging = stage,
                .metadata = log.files.workspace.probe,
                .openers = controller.openers,
                .rename = controller.rename,
                .directory_sync = controller.sync,
            }) catch |err| return replay.nativeError(err);
        }
        try controller.confined(log.io, request);
    }

    fn archive(controller: *const Controller, arena: Allocator, io: Io, bytes: []const u8, expected: [32]u8) Error!void {
        const address = try controller.checkpoint.store().put(artifacts.runtime(io, controller.digest()), arena, bytes);
        if (!same(&address.bytes, &expected)) return error.UnverifiedArtifact;
    }

    fn load(controller: *const Controller, arena: Allocator, io: Io, digest_bytes: ?[32]u8, executable: bool, remaining: *usize) Error!?checkout_plan.Leaf {
        const expected = digest_bytes orelse return null;
        const artifact = try controller.checkpoint.store().getAddress(artifacts.runtime(io, controller.digest()), arena, tickets.address(expected));
        if (artifact != .found) return error.UnverifiedArtifact;
        const bytes = artifact.found;
        if (bytes.len > remaining.* or bytes.len > controller.fileLimit()) return error.CopyBackLimit;
        if (!same(&(try controller.digest().hash(bytes)), &expected)) return error.UnverifiedArtifact;
        remaining.* -= bytes.len;
        return .{ .id = object.blobId(bytes), .value = .{ .file = .{ .bytes = bytes, .executable = executable, .copy_id = "" } } };
    }

    fn confined(controller: *const Controller, io: Io, request: boundary.Request) Error!void {
        const host = controller.settlement.capture;
        try host.confinement.check(host.confinement.context, io, host.workspace.root, .{ .settle = request });
    }

    fn validateHost(controller: *const Controller, io: Io) Error!fs.Identity {
        if (controller.reserved_paths.len > 64) return error.CopyBackLimit;
        for (controller.reserved_paths) |name| if (!tickets.validPath(name)) return error.UnsafePath;
        const root = try controller.files().validate(io);
        const options = controller.checkpoint.options;
        const bound = options.max_blob_bytes.toInt() orelse return error.CopyBackNotAdmitted;
        if (options.durability != .required or bound > controller.fileLimit()) return error.CopyBackNotAdmitted;
        const probe = controller.settlement.capture.workspace.probe;
        const dir = probe.stat(probe.context, io, controller.checkpoint.root.handle, null) catch |err| return replay.nativeError(err);
        if (dir.kind != .directory or dir.mode & 0o077 != 0 or (dir.device == root.device and dir.inode == root.inode))
            return error.CopyBackNotAdmitted;
        return root;
    }

    fn fileLimit(controller: *const Controller) usize {
        return @min(controller.settlement.capture.limits.file_bytes, object.max_object_bytes);
    }

    fn digest(controller: *const Controller) crypto.Digest {
        return controller.settlement.boundary_store.attempts.history.services.digest;
    }

    fn writer(controller: *const Controller) *db.DurableWriter {
        return controller.settlement.boundary_store.attempts.history.store.writer;
    }

    fn files(controller: *const Controller) replay.Files {
        return .{ .workspace = controller.settlement.capture.workspace, .stage_root = controller.staging, .rename = controller.rename, .sync = controller.sync };
    }
};

const Observed = struct { bytes: []u8, digest: [32]u8, executable: bool };
const Precondition = union(enum) { exact: ?[32]u8, blind };
const Candidate = struct { path: []const u8, after: ?[32]u8, precondition: Precondition };
const Initial = struct { plan: tickets.Plan, outputs: []const Candidate };
const Command = union(enum) { start: Initial, resuming: ?Stamp };

const Operation = struct {
    controller: *const Controller,
    allocator: Allocator,
    request: boundary.Request,
    prepared: boundary.Prepared,
    command: Command,
    cause: ?Error = null,
    result: ?Ticket = null,

    fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        op.result = null;
        op.cause = null;
        var temporary: std.heap.ArenaAllocator = .init(op.allocator);
        defer temporary.deinit();
        op.result = op.apply(tx, temporary.allocator()) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled, error.Busy, error.Constraint, error.DatabaseIo, error.Schema, error.UnsupportedBackend, error.UnknownDatabaseFailure, error.RollbackFailed, error.PublicationFailed, error.InvalidStatement, error.InvalidTransaction => |problem| return problem,
            else => |problem| {
                op.cause = problem;
                return error.InvalidStatement;
            },
        };
    }

    fn apply(op: *Operation, tx: *db.Transaction, arena: Allocator) Error!Ticket {
        const controller = op.controller;
        const io = tx.writer.io;
        try controller.confined(io, op.request);
        const root = try controller.validateHost(io);
        const dispatch = try controller.authorize(tx, arena, op.request, op.prepared, root);
        const log = try Journal.acquire(io, controller.files(), controller.digest());
        defer log.release();
        if (!std.meta.eql(root, log.root)) return error.CopyBackNotAdmitted;
        var active = try log.active(arena);
        const id = switch (op.command) {
            .resuming => |id| id orelse active orelse return error.CopyBackTicketUnknown,
            .start => |first| ticket: {
                if (!std.meta.eql(first.plan.destination, root) or !same(&first.plan.dispatch, &dispatch)) return error.CopyBackNotAdmitted;
                break :ticket try first.plan.id(controller.digest());
            },
        };
        if (controller.escrow) |reference| if (!same(&reference.ticket, &id)) return error.CopyBackNotAdmitted;
        const existing = try log.plan(arena, id);
        if (existing) |plan| if (!same(&plan.dispatch, &dispatch)) return error.CopyBackNotAdmitted;
        if (existing == null and op.command == .resuming) return error.CopyBackTicketUnknown;
        if (try log.completed(arena, id)) {
            if (existing == null) return error.RecoveryRequired;
            if (active) |held| if (same(&held, &id)) try log.clear(arena, id);
            return .{ .id = id };
        }
        if (active) |held| if (!same(&held, &id)) {
            if (!try log.completed(arena, held) or try log.plan(arena, held) == null) return error.RecoveryRequired;
            log.clear(arena, held) catch return error.RecoveryRequired;
            active = null;
        };
        const plan = existing orelse plan: {
            if (active != null or op.command != .start) return error.RecoveryRequired;
            const first = op.command.start;
            var measured = first.plan;
            measured.records = try controller.measureBatch(arena, log, first.outputs);
            break :plan measured;
        };
        controller.checkWorkspace(arena, log, plan, if (active == null) .preflight else .recovering) catch |err|
            return if (active != null) interrupted(err) else err;
        const actions = controller.loadActions(arena, io, plan) catch |err| return if (active != null) interrupted(err) else err;
        if (existing == null) try log.save(arena, plan);
        if (active == null) log.reserve(id) catch |err| return interrupted(err);
        // Once reserved, a process interruption leaves a durable ticket and
        // per-leaf stage. No competing ticket may proceed until it settles.
        controller.install(op.allocator, log, actions, id, op.request) catch |err| return interrupted(err);
        controller.checkWorkspace(arena, log, plan, .installed) catch |err| return interrupted(err);
        // Confirm the DB transaction (including its owner/generation locks)
        // remains live before issuing a durable filesystem receipt.
        _ = controller.authorize(tx, arena, op.request, op.prepared, root) catch |err| return interrupted(err);
        log.complete(id) catch |err| return interrupted(err);
        log.clear(arena, id) catch |err| return interrupted(err);
        return .{ .id = id };
    }
};

fn expectedPreimage(input: receipt.Input, path: []const u8) Error!Precondition {
    // Whole-tree assessment has already matched the sorted snapshots, which
    // lets copy-back lookup the seed's original byte digest directly.
    var lower: usize = 0;
    var upper = input.before.entries.len;
    while (lower < upper) {
        const index = lower + (upper - lower) / 2;
        const entry: snapshot.Entry = input.before.entries[index];
        switch (std.mem.order(u8, entry.path, path)) {
            .lt => lower = index + 1,
            .gt => upper = index,
            .eq => return if (entry.node == .file) .{ .exact = entry.node.file.digest } else error.UnsafePath,
        }
    }
    for (input.request.descriptor.reads) |read| if (same(read.path, path)) return .{ .exact = null };
    for (input.request.descriptor.removes) |removal| if (same(removal, path)) return .{ .exact = null };
    return .blind;
}

fn getController(context: ?*anyopaque) receipt.VerifyError!*const Controller {
    return @ptrCast(@alignCast(context orelse return error.ReceiptUnavailable));
}

fn verifyMediation(context: ?*anyopaque, arena: Allocator, io: Io, reference: []const u8) receipt.VerifyError!wire.Mediation {
    const controller = try getController(context);
    const authority = controller.settlement.verifiers;
    return authority.mediation(authority.context, arena, io, reference);
}

fn verifyPreflight(context: ?*anyopaque, arena: Allocator, io: Io, reference: []const u8) receipt.VerifyError!wire.Preflight {
    const plan = try verifiedPlan(try getController(context), arena, io, reference);
    return .{ .dispatch = plan.dispatch, .mediation = plan.mediation, .destination = plan.destination, .installations = try plan.installations(arena) };
}

fn verifyCopyBack(context: ?*anyopaque, arena: Allocator, io: Io, reference: []const u8) receipt.VerifyError!wire.CopyBack {
    const controller = try getController(context);
    const plan = try verifiedPlan(controller, arena, io, reference);
    const preflight: wire.Preflight = .{
        .dispatch = plan.dispatch,
        .mediation = plan.mediation,
        .destination = plan.destination,
        .installations = try plan.installations(arena),
    };
    return .{
        .dispatch = plan.dispatch,
        .preflight = wire.preflight(arena, controller.digest(), preflight) catch |err| return verifyError(err),
        .destination = plan.destination,
        .manifest = plan.manifest,
        .bundle = wire.bundle(arena, controller.digest(), preflight.installations) catch |err| return verifyError(err),
        .rebases = 0,
    };
}

fn verifiedPlan(controller: *const Controller, arena: Allocator, io: Io, reference: []const u8) receipt.VerifyError!tickets.Plan {
    const id = journal.parsedId(reference) catch return error.UnauthenticatedReceipt;
    const log = Journal.acquire(io, controller.files(), controller.digest()) catch |err| return verifyError(err);
    defer log.release();
    if (!(log.completed(arena, id) catch |err| return verifyError(err))) return error.ReceiptUnavailable;
    return (log.plan(arena, id) catch |err| return verifyError(err)) orelse error.UnauthenticatedReceipt;
}

fn verifyError(err: Error) receipt.VerifyError {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |problem| problem,
        error.InvalidCopyBackTicket, error.UnsafePath => error.UnauthenticatedReceipt,
        else => error.ReceiptUnavailable,
    };
}

fn interrupted(err: Error) Error {
    return switch (err) {
        error.Canceled, error.OutOfMemory => |problem| problem,
        else => error.RecoveryRequired,
    };
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
