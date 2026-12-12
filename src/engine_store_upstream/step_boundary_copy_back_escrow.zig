//! Authenticated private escrow for a displaced sandbox's original result and
//! whole-tree evidence. Recovery still requires a separate operator permit.
const std = @import("std");
const crypto = @import("../crypto.zig");
const canonical = @import("../canonical.zig");
const checkout = @import("../jj_wasm/simple/checkout_apply.zig");
const attempt = @import("action_attempt.zig");
const mediation = @import("step_boundary_mediation.zig");
const receipt = @import("step_boundary_tree_receipt.zig");
const snapshot = @import("step_boundary_tree_snapshot.zig");
const replay = @import("step_boundary_native_replay_fs.zig");
const copy_back = @import("step_boundary_copy_back.zig");
const journal = @import("step_boundary_copy_back_journal.zig");
const envelope = @import("step_boundary_copy_back_escrow_wire.zig");
const boundary = @import("action_boundary.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const Stamp = receipt.commitments.Stamp;
pub const Placement = envelope.Placement;
pub const OwnedCapsule = envelope.Owned;
pub const Error = copy_back.Error || envelope.Error || journal.Error || error{ RecoveryCapsuleUnavailable, RecoveryCapsuleMismatch };

pub const Reference = struct {
    ticket: copy_back.Ticket,
    capsule_digest: Stamp,

    pub fn binding(reference: Reference) attempt.boundary.CopyBackReference {
        return .{ .ticket = reference.ticket.id, .capsule_digest = reference.capsule_digest };
    }
};

/// Dedicated, mode-private preopened escrow on the workspace mount. It is
/// outside the sandbox and general artifact stores. Entries have a stable
/// ticket address and this service exposes no expiry or removal path. The
/// host retains the escrow, the mediation ledger and the private copy-back
/// checkpoint for any outstanding ticket.
pub const Store = struct {
    root: Dir,
    ledger: *const mediation.Ledger,
    rename: checkout.Rename = .{},
    sync: checkout.SyncDirectory = .{},

    /// Record the exact admitted input and reopen it before reporting a
    /// durable reference. No destination file is opened or changed here.
    /// The caller must retain the workspace and attempt admission leases and
    /// later supply the reference before starting physical copy-back.
    pub fn retain(escrow: Store, allocator: Allocator, settlement: receipt.Store, original: receipt.Input, mediation_ref: []const u8, placement: Placement) Error!Reference {
        const writer = settlement.boundary_store.attempts.history.store.writer;
        const io = writer.io;
        const hash = digest(settlement);
        try verifyPlacement(placement);
        const claims = try escrow.authenticate(allocator, io, settlement, original, mediation_ref);
        try assertAdmission(allocator, settlement, original);
        if (std.meta.eql(original.before.root, try escrow.identity(settlement, io))) return error.RecoveryCapsuleMismatch;
        const ticket = try copy_back.Ticket.fromClaims(allocator, hash, claims);
        var temporary: std.heap.ArenaAllocator = .init(allocator);
        defer temporary.deinit();
        const arena = temporary.allocator();
        const evidence = try canonicalManifest(arena, original.captured);
        const data: envelope.Metadata = .{
            .ticket = ticket.id,
            .source = settlement.boundary_store.attempts.history.source,
            .placement = placement,
            .mediation_ref = mediation_ref,
            .request = original.request,
            .prepared = original.prepared,
            .destination = original.destination,
            .before = .from(original.before.*),
            .after = .from(original.after.*),
            .trace = original.trace,
            .captured = evidence,
        };
        const bytes = try envelope.encode(allocator, data, original.result_json);
        defer allocator.free(bytes);
        const reference: Reference = .{ .ticket = ticket, .capsule_digest = try hash.digest(bytes) };

        {
            const scoped = escrow.files(settlement);
            const log = try journal.Journal.acquire(io, scoped, hash);
            defer log.release();
            if (!std.meta.eql(log.root, original.destination)) return error.RecoveryCapsuleMismatch;
            const stage = try open(log, ticket, true);
            defer stage.close(io);
            if (try read(allocator, log, stage)) |existing| {
                defer allocator.free(existing);
                if (!same(existing, bytes)) return error.RecoveryCapsuleMismatch;
            } else try scoped.publishIntent(io, stage, bytes);
        }

        var reopened = try escrow.loadVerified(allocator, settlement, reference);
        defer reopened.deinit();
        try assertAdmission(allocator, settlement, reopened.input());
        return reference;
    }

    /// Historical proof only. This deliberately does not confer current
    /// owner authority or issue a recovery permit. A process can reopen it
    /// after an owner change without changing the original binding.
    pub fn loadVerified(escrow: Store, allocator: Allocator, settlement: receipt.Store, reference: Reference) Error!OwnedCapsule {
        _ = crypto.parseDigest(&reference.ticket.id) catch return error.InvalidRecoveryCapsule;
        _ = crypto.parseDigest(&reference.capsule_digest) catch return error.InvalidRecoveryCapsule;
        const io = settlement.boundary_store.attempts.history.store.writer.io;
        const hash = digest(settlement);
        const log = try journal.Journal.acquire(io, escrow.files(settlement), hash);
        defer log.release();
        const stage = try open(log, reference.ticket, false);
        defer stage.close(io);
        const encoded = (try read(allocator, log, stage)) orelse return error.RecoveryCapsuleUnavailable;
        defer allocator.free(encoded);
        if (!same(&(try hash.digest(encoded)), &reference.capsule_digest)) return error.RecoveryCapsuleMismatch;
        var decoded = try envelope.decode(allocator, encoded);
        errdefer decoded.deinit();
        const metadata = decoded.metadata();
        const original = decoded.input();
        if (!same(&metadata.ticket, &reference.ticket.id) or !std.meta.eql(metadata.destination, log.root) or
            !same(metadata.source, settlement.boundary_store.attempts.history.source) or
            std.meta.eql(original.before.root, try escrow.identity(settlement, io))) return error.RecoveryCapsuleMismatch;
        try verifyPlacement(metadata.placement);
        const claims = try escrow.authenticate(allocator, io, settlement, original, metadata.mediation_ref);
        const ticket = try copy_back.Ticket.fromClaims(allocator, hash, claims);
        if (!same(&ticket.id, &reference.ticket.id)) return error.RecoveryCapsuleMismatch;
        // An earlier rename can be visible after an interrupted directory
        // sync. A verified read only succeeds once it has been synced again.
        escrow.sync.sync(escrow.sync.context, io, stage) catch |err| return replay.nativeError(err);
        return decoded;
    }

    /// First physical application through the escrow. The controller still
    /// requires the original live owner and preparation.
    pub fn beginCopyBack(escrow: Store, allocator: Allocator, controller: copy_back.Controller, reference: Reference) Error!copy_back.Ticket {
        var recovered = try escrow.loadVerified(allocator, controller.settlement, reference);
        defer recovered.deinit();
        var bound = controller;
        bound.escrow = reference.binding();
        const ticket = try bound.apply(allocator, recovered.input(), recovered.metadata().mediation_ref);
        if (!same(&ticket.id, &reference.ticket.id)) return error.RecoveryCapsuleMismatch;
        return ticket;
    }

    /// Confirm the capsule before registering its reference on the original
    /// running row. An uncertain acknowledgement leaves the capsule and any
    /// binding intact. Retrying the same reference reads the first binding.
    pub fn bind(escrow: Store, allocator: Allocator, settlement: receipt.Store, reference: Reference) Error!void {
        var recovered = try escrow.loadVerified(allocator, settlement, reference);
        defer recovered.deinit();
        const original = recovered.input();
        const request = original.request;
        var bound = try settlement.boundary_store.attempts.apply(allocator, request.invocation, .{
            .boundary_bind_escrow = .{
                .authority = .{ .owner = request.fence.scope.owner, .generation = request.fence.generation },
                .prepared = original.prepared,
                .reference = reference.binding(),
            },
        });
        defer bound.deinit();
        if (bound.value != .observed) return error.PreparationNotAdmitted;
    }

    fn authenticate(escrow: Store, allocator: Allocator, io: Io, settlement: receipt.Store, input: receipt.Input, mediation_ref: []const u8) Error!receipt.Claims {
        if (mediation_ref.len != 69) return error.InvalidRecoveryCapsule;
        const claims = try settlement.describe(allocator, io, input);
        const authenticated = try mediation.Ledger.verify(@constCast(escrow.ledger), allocator, io, mediation_ref);
        if (!std.meta.eql(claims.mediation, authenticated)) return error.MediationReceiptMismatch;
        return claims;
    }

    fn files(escrow: Store, settlement: receipt.Store) replay.Files {
        return .{
            .workspace = settlement.capture.workspace,
            .stage_root = escrow.root,
            .rename = escrow.rename,
            .sync = escrow.sync,
        };
    }

    fn identity(escrow: Store, settlement: receipt.Store, io: Io) Error!snapshot.Identity {
        var workspace = settlement.capture.workspace;
        workspace.root = escrow.root;
        return workspace.identity(io);
    }
};

pub fn verify(writer: *@import("../database.zig").DurableWriter, private: Dir) !void {
    try @import("step_boundary_copy_back_escrow_conformance.zig").verify(writer, private);
}

fn assertAdmission(allocator: Allocator, settlement: receipt.Store, original: receipt.Input) Error!void {
    const invocation = original.request.invocation;
    const fence = original.request.fence;
    var current = try settlement.boundary_store.attempts.apply(allocator, invocation, .{
        .boundary_check = .{ .authority = .{ .owner = fence.scope.owner, .generation = fence.generation }, .prepared = original.prepared },
    });
    defer current.deinit();
    if (current.value != .observed or current.value.observed.state != .running or
        current.value.observed.number != invocation.number) return error.PreparationNotAdmitted;
}

fn canonicalManifest(arena: Allocator, evidence: boundary.Evidence) Error!boundary.Evidence {
    var normalized = evidence;
    const encoded = canonical.serialize(arena, evidence.declared_outputs) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRecoveryCapsule,
    };
    normalized.declared_outputs = std.json.parseFromSliceLeaky(std.json.Value, arena, encoded, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRecoveryCapsule,
    };
    return normalized;
}

fn verifyPlacement(placement: Placement) Error!void {
    if (placement.profile.len == 0 or placement.profile.len > 128) return error.InvalidRecoveryCapsule;
    for (placement.profile) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '_' and byte != '-' and byte != '.' and byte != '/')
            return error.InvalidRecoveryCapsule;
    }
    _ = crypto.parseDigest(&placement.script_digest) catch return error.InvalidRecoveryCapsule;
    _ = placement.environment.encode() catch return error.InvalidRecoveryCapsule;
}

fn open(log: journal.Journal, ticket: copy_back.Ticket, create: bool) Error!Dir {
    const name = try log.digest.digest("native-copy-back-escrow-stage/v1:" ++ ticket.id);
    return (try log.files.openStage(log.io, log.root, &name, create)) orelse error.RecoveryCapsuleUnavailable;
}

fn read(allocator: Allocator, log: journal.Journal, stage: Dir) Error!?[]u8 {
    var files = log.files;
    files.workspace.root = stage;
    const entry = (try files.inspect(allocator, log.io, try files.workspace.identity(log.io), "intent", envelope.max_bytes)) orelse return null;
    errdefer allocator.free(entry.bytes);
    if (entry.mode != 0o600) return error.UnsafePath;
    return entry.bytes;
}

fn digest(settlement: receipt.Store) crypto.Digest {
    return settlement.boundary_store.attempts.history.services.digest;
}

fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
