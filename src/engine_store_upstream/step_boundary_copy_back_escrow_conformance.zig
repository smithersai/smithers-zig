//! Private escrow and real fenced workspace settlement on isolated SQL.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const artifacts = @import("../artifacts.zig");
const hash = @import("../crypto.zig").Digest.standard;
const archive = @import("../time_travel/archive_migrations.zig");
const checkout = @import("../jj_wasm/simple/checkout_apply.zig");
const attempt = @import("action_attempt.zig");
const boundary = @import("action_boundary.zig");
const native = @import("step_boundary_native.zig");
const receipt = @import("step_boundary_tree_receipt.zig");
const copy_back = @import("step_boundary_copy_back.zig");
const mediation = @import("step_boundary_mediation.zig");
const escrow = @import("step_boundary_copy_back_escrow.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const testing = std.testing;
const origin: runs.OwnerId = .{ .host_id = "escrow-fixture", .pid = 13, .nonce = "first" };
const replacement: runs.OwnerId = .{ .host_id = "escrow-fixture", .pid = 14, .nonce = "second" };
const flow = "Private escrow fixture";
const time_ms = 18_012;
const raw = "{  \"test\" : \"retained casing\" , \"number\" : 17.0 }";
const old_bytes = "initial host output";
const desired = "sandbox output";
const restart_run = "escrow-restart";
const observer: db.WriteObserver = .{ .context = null, .event = observe };
const Mode = enum { same_owner, changed_owner, legacy, process_stage };
const profile: escrow.Placement = .{
    .profile = "synthetic-placed-linux",
    .script_digest = @splat('a'),
    .environment = .{ .hash = @splat('e') },
};

pub fn verify(writer: *db.DurableWriter, private: Dir) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    const io = writer.io;
    const label = if (writer.client.dialect == .sqlite) "copy-back-escrow-sqlite" else "copy-back-escrow-postgres";
    const dir = try fresh(io, private, label);
    defer private.deleteTree(io, label) catch |err| std.log.err("copy-back escrow fixture cleanup: {s}", .{@errorName(err)});
    defer dir.close(io);
    try scenario(writer, dir, "escrow-retained", .same_owner);
    try scenario(writer, dir, "escrow-new-owner", .changed_owner);
    try scenario(writer, dir, "escrow-legacy-only", .legacy);
}

/// Stages on one connection, closes it, then resumes from the on-disk state.
pub fn verifySqliteFile(allocator: Allocator, io: Io, library: *const sqlite.Library, path: [:0]const u8, private: Dir) !void {
    {
        var file = try sqlite.Connection.open(library, io, path, .{ .no_follow = true });
        defer file.close() catch |err| std.log.err("copy-back escrow SQLite close: {s}", .{@errorName(err)});
        var writer: db.DurableWriter = .{ .client = file.service(), .allocator = allocator, .io = io, .observer = observer };
        _ = try writer.client.execute(allocator, io, "PRAGMA foreign_keys=ON", &.{}, null);
        var migrated = try @import("migrations.zig").run(allocator, &writer, .{});
        defer migrated.deinit();
        try stageFreshProcess(&writer, private);
    }
    var restored = try sqlite.Connection.open(library, io, path, .{ .no_follow = true, .create = false });
    defer restored.close() catch |err| std.log.err("copy-back escrow SQLite reopen: {s}", .{@errorName(err)});
    var writer: db.DurableWriter = .{ .client = restored.service(), .allocator = allocator, .io = io, .observer = observer };
    _ = try writer.client.execute(allocator, io, "PRAGMA foreign_keys=ON", &.{}, null);
    try resumeFreshProcess(&writer, private);
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

/// These phases can run in separate executables against the same private
/// directory and database. The only value passed is the persisted reference.
pub fn stageFreshProcess(writer: *db.DurableWriter, private: Dir) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    try scenario(writer, private, restart_run, .process_stage);
}

pub fn resumeFreshProcess(writer: *db.DurableWriter, private: Dir) !void {
    const allocator = writer.allocator;
    const io = writer.io;
    const folder = try private.openDir(io, restart_run, .{ .follow_symlinks = false });
    defer folder.close(io);
    const dest = try folder.openDir(io, "destination", .{ .follow_symlinks = false });
    defer dest.close(io);
    const stage = try folder.openDir(io, "copy-back", .{ .follow_symlinks = false });
    defer stage.close(io);
    const escrow_root = try folder.openDir(io, "escrow", .{ .follow_symlinks = false });
    defer escrow_root.close(io);
    const encoded = try folder.readFileAlloc(io, "reference", allocator, .limited(129));
    defer allocator.free(encoded);
    if (encoded.len != 128) return error.FixtureFailed;
    const ref: escrow.Reference = .{ .ticket = .{ .id = encoded[0..64].* }, .capsule_digest = encoded[64..128].* };
    const rt = artifacts.runtime(io, hash);
    const config: artifacts.filesystem.Options = .{ .max_blob_bytes = .limited(1024 * 1024) };
    var outputs = try artifacts.filesystem.FileStore.open(rt, folder, "outputs", config);
    defer outputs.deinit(rt);
    var baselines = try artifacts.filesystem.FileStore.open(rt, folder, "baselines", config);
    defer baselines.deinit(rt);
    var checkpoints = try artifacts.filesystem.FileStore.open(rt, folder, "checkpoint", config);
    defer checkpoints.deinit(rt);
    var records = try artifacts.filesystem.FileStore.open(rt, folder, "mediation", mediation.Ledger.options());
    defer records.deinit(rt);
    var ledger: mediation.Ledger = .{ .store = &records, .digest = hash };
    var fixture: Fixture = .{ .writer = writer, .dest = dest, .interrupt_exchange = false, .interrupt_escrow_publish = false };
    const capture: native.Native = .{
        .workspace = .{ .root = dest },
        .confinement = .{ .context = &fixture, .check = Fixture.destinationAccess },
        .store = outputs.store(),
        .baselines = baselines.store(),
        .digest = hash,
    };
    const store = fixture.settlement(&capture, &ledger);
    const physical: copy_back.Controller = .{ .settlement = store, .staging = stage, .checkpoint = &checkpoints, .escrow = ref.binding() };
    const reopened: escrow.Store = .{ .root = escrow_root, .ledger = &ledger };
    try expectFile(allocator, io, dest, "out.txt", desired);
    var capsule = try reopened.loadVerified(allocator, store, ref);
    defer capsule.deinit();
    try checkCapsule(capsule, restart_run);
    const input = capsule.input();
    try finish(allocator, physical, capsule, try physical.recover(allocator, input.request, input.prepared, ref.ticket));
}

fn scenario(writer: *db.DurableWriter, private: Dir, run: []const u8, mode: Mode) !void {
    const io = writer.io;
    const allocator = writer.allocator;
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    const arena = temporary.allocator();
    const folder = try fresh(io, private, run);
    defer folder.close(io);
    const dest = try fresh(io, folder, "destination");
    defer dest.close(io);
    const sandbox = try fresh(io, folder, "sandbox");
    defer sandbox.close(io);
    const stage = try fresh(io, folder, "copy-back");
    defer stage.close(io);
    const escrow_root = try fresh(io, folder, "escrow");
    defer escrow_root.close(io);
    const rt = artifacts.runtime(io, hash);
    const config: artifacts.filesystem.Options = .{ .max_blob_bytes = .limited(1024 * 1024) };
    var outputs = try artifacts.filesystem.FileStore.open(rt, folder, "outputs", config);
    defer outputs.deinit(rt);
    var baselines = try artifacts.filesystem.FileStore.open(rt, folder, "baselines", config);
    defer baselines.deinit(rt);
    var checkpoints = try artifacts.filesystem.FileStore.open(rt, folder, "checkpoint", config);
    defer checkpoints.deinit(rt);
    var records = try artifacts.filesystem.FileStore.open(rt, folder, "mediation", mediation.Ledger.options());
    defer records.deinit(rt);
    var ledger: mediation.Ledger = .{ .store = &records, .digest = hash };
    var fixture: Fixture = .{
        .writer = writer,
        .sandbox = sandbox,
        .dest = dest,
        .interrupt_exchange = true,
        .interrupt_escrow_publish = mode == .same_owner,
        .staging = stage,
    };
    const native_capture: native.Native = .{
        .workspace = .{ .root = dest },
        .confinement = .{ .context = &fixture, .check = Fixture.destinationAccess },
        .store = outputs.store(),
        .baselines = baselines.store(),
        .digest = hash,
    };
    const store = fixture.settlement(&native_capture, &ledger);
    const request = try fixture.claim(run);
    try put(dest, io, "out.txt", old_bytes, 0o644);
    var opened = try store.boundary_store.prepare(allocator, request);
    defer opened.deinit();
    const prepared = (boundary.recordOf(opened.value) orelse return error.FixtureFailed).preparation orelse return error.FixtureFailed;
    var physical: copy_back.Controller = .{
        .settlement = store,
        .staging = stage,
        .checkpoint = &checkpoints,
        .rename = .{ .context = &fixture, .rename = Fixture.rename },
        .sync = .{ .context = &fixture, .sync = Fixture.sync },
    };
    const durable: escrow.Store = .{
        .root = escrow_root,
        .ledger = &ledger,
        .rename = .{ .context = &fixture, .rename = Fixture.escrowRename },
        .sync = .{ .context = &fixture, .sync = Fixture.escrowSync },
    };
    const reference: escrow.Reference = saved: {
        const broker = try mediation.Broker.open(allocator, io, .{
            .workspace = .{ .root = sandbox },
            .exclusivity = .{ .context = &fixture, .check = Fixture.workspaceAccess },
            .settlement = store,
            .ledger = &ledger,
        }, .{ .request = request, .prepared = prepared, .destination = try native_capture.workspace.identity(io) });
        defer broker.deinit();
        try testing.expectEqual(@as(?[]u8, null), try broker.read(allocator, "absent.txt"));
        try broker.write("out.txt", desired);
        const frozen = try broker.seal(raw);
        const claims = try store.describe(arena, io, frozen.input);
        const expected_ticket = try copy_back.Ticket.fromClaims(arena, hash, claims);
        if (mode == .legacy) {
            try testing.expectError(error.RecoveryRequired, physical.apply(allocator, frozen.input, &frozen.reference));
            try testing.expectError(error.RecoveryCapsuleUnavailable, durable.loadVerified(allocator, store, .{
                .ticket = expected_ticket,
                .capsule_digest = @splat('a'),
            }));
            return;
        }
        if (mode == .same_owner) {
            try testing.expectError(error.RecoveryRequired, durable.retain(allocator, store, frozen.input, &frozen.reference, profile));
            try expectFile(arena, io, dest, "out.txt", old_bytes);
        }
        const sealed = try durable.retain(allocator, store, frozen.input, &frozen.reference, profile);
        try testing.expectEqualStrings(&expected_ticket.id, &sealed.ticket.id);
        const again = try durable.retain(allocator, store, frozen.input, &frozen.reference, profile);
        try testing.expectEqual(sealed, again);
        var changed = frozen.input;
        changed.result_json = "{\"test\":\"retained casing\",\"number\":17}";
        try testing.expectError(error.MediationReceiptMismatch, durable.retain(allocator, store, changed, &frozen.reference, profile));
        var changed_profile = profile;
        changed_profile.profile = "other-deployment";
        try testing.expectError(error.RecoveryCapsuleMismatch, durable.retain(allocator, store, frozen.input, &frozen.reference, changed_profile));
        var incorrect = sealed;
        incorrect.capsule_digest = @splat('0');
        try testing.expectError(error.RecoveryCapsuleMismatch, durable.beginCopyBack(allocator, physical, incorrect));
        try testing.expectError(error.CopyBackNotAdmitted, durable.beginCopyBack(allocator, physical, sealed));
        if (mode == .same_owner) {
            var ack: LostAcknowledgement = .{ .attempts = store.boundary_store.attempts, .request = request, .prepared = prepared, .reference = sealed.binding() };
            try testing.expectError(error.PublicationFailed, writer.write(.{ .context = &ack, .run = LostAcknowledgement.bind }));
            try expectFile(arena, io, dest, "out.txt", old_bytes);
            var first = try store.boundary_store.attempts.apply(allocator, request.invocation, .observe);
            defer first.deinit();
            try testing.expectEqual(sealed.binding(), first.value.observed.copy_back.?);
        }
        try durable.bind(allocator, store, sealed);
        try durable.bind(allocator, store, sealed);
        try testing.expectError(error.AttemptAdmissionRejected, store.boundary_store.prepare(allocator, request));
        try testing.expectError(error.AttemptAdmissionRejected, store.boundary_store.attempts.apply(allocator, request.invocation, .{
            .recover = .{ .owner = origin, .permit = .{ .context = null, .verify = neverRecover } },
        }));
        try testing.expectError(error.CopyBackEscrowChanged, store.boundary_store.attempts.apply(allocator, request.invocation, .{
            .boundary_bind_escrow = .{
                .authority = .{ .owner = origin, .generation = 0 },
                .prepared = prepared,
                .reference = incorrect.binding(),
            },
        }));
        try testing.expectError(error.CopyBackNotAdmitted, physical.apply(allocator, frozen.input, &frozen.reference));
        try expectFile(arena, io, dest, "out.txt", old_bytes);
        break :saved sealed;
    };
    if (mode == .same_owner) {
        fixture.cancel_reservation = true;
        try testing.expectError(error.Canceled, durable.beginCopyBack(allocator, physical, reference));
        try expectFile(arena, io, dest, "out.txt", old_bytes);
    }
    try testing.expectError(error.RecoveryRequired, durable.beginCopyBack(allocator, physical, reference));
    try expectFile(arena, io, dest, "out.txt", desired);
    physical.escrow = reference.binding();
    if (mode == .process_stage) {
        const bytes = reference.ticket.id ++ reference.capsule_digest;
        try put(folder, io, "reference", &bytes, 0o600);
        return;
    }
    // Reopen with an independently pinned descriptor after releasing every
    // original in-memory transcript and snapshot via Broker.deinit.
    const reopened_root = try folder.openDir(io, "escrow", .{ .follow_symlinks = false });
    defer reopened_root.close(io);
    const reopened_store: escrow.Store = .{ .root = reopened_root, .ledger = &ledger };
    var incorrect = reference;
    incorrect.capsule_digest = @splat('0');
    try testing.expectError(error.RecoveryCapsuleMismatch, reopened_store.loadVerified(allocator, store, incorrect));
    if (mode == .changed_owner) {
        const active = fixture.runsStore();
        const released = try active.apply(run, .{ .release = .{ .to = .suspended, .owner = origin } });
        try testing.expectEqual(.transitioned, released.release);
        try fixture.activate(run, replacement);
    }

    var capsule = try reopened_store.loadVerified(allocator, store, reference);
    defer capsule.deinit();
    const restored = capsule.input();
    try checkCapsule(capsule, run);
    try testing.expectEqualStrings(prepared.handle, restored.prepared.handle);
    if (mode == .changed_owner) {
        try testing.expectError(error.FenceLost, reopened_store.retain(allocator, store, restored, capsule.metadata().mediation_ref, profile));
        try testing.expectError(error.FenceLost, physical.recover(allocator, restored.request, restored.prepared, reference.ticket));
        var swapped_request = restored.request;
        swapped_request.fence.scope.owner = replacement;
        try testing.expectError(error.FenceLost, physical.recover(allocator, swapped_request, restored.prepared, reference.ticket));
        return;
    }
    try finish(allocator, physical, capsule, try physical.recover(allocator, restored.request, restored.prepared, reference.ticket));
}

fn checkCapsule(capsule: escrow.OwnedCapsule, run: []const u8) !void {
    const input = capsule.input();
    try testing.expectEqualStrings(raw, input.result_json orelse return error.FixtureFailed);
    try testing.expectEqualStrings(profile.profile, capsule.metadata().placement.profile);
    try testing.expectEqual(profile.script_digest, capsule.metadata().placement.script_digest);
    try testing.expectEqual(profile.environment, capsule.metadata().placement.environment);
    try testing.expect(origin.eql(input.request.fence.scope.owner));
    try testing.expectEqual(@as(u53, 0), input.request.fence.generation);
    try testing.expectEqual(@as(u53, 1), input.request.invocation.number);
    try testing.expectEqualStrings(run, input.request.invocation.run);
    try testing.expectEqualStrings(flow, input.request.invocation.flow);
    try testing.expectEqual(@as(usize, 2), input.trace.events.len);
    try testing.expect(input.trace.events[0] == .read and input.trace.events[0].read.digest == null);
    try testing.expect(input.trace.events[1] == .write and input.trace.events[1].write.size == desired.len);
    try testing.expectEqual(@as(usize, 1), input.after.entries.len);
    try testing.expectEqualStrings("out.txt", input.after.entries[0].path);
    try testing.expectEqual(@as(usize, 0), input.before.entries.len);
}

fn finish(allocator: Allocator, controller: copy_back.Controller, capsule: escrow.OwnedCapsule, recovered: copy_back.Ticket) !void {
    var promote = controller.settlement;
    promote.verifiers = controller.verifiers();
    var request: receipt.Request = .{ .input = capsule.input(), .references = .{
        .mediation = capsule.metadata().mediation_ref,
        .preflight = &recovered.id,
        .copy_back = &recovered.id,
    } };
    try testing.expectError(error.CopyBackReceiptMismatch, promote.settle(allocator, request));
    request.escrow = controller.escrow;
    var closed = try promote.settle(allocator, request);
    defer closed.deinit();
    try testing.expectEqualStrings(raw, closed.value.finished.state.succeeded.?);
    try testing.expectEqual(null, closed.value.finished.copy_back);
}

const LostAcknowledgement = struct {
    attempts: attempt.Store,
    request: boundary.Request,
    prepared: boundary.Prepared,
    reference: attempt.boundary.CopyBackReference,

    fn bind(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const ack: *const LostAcknowledgement = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        var bound = ack.attempts.applyInTransaction(tx, tx.writer.allocator, ack.request.invocation, .{
            .boundary_bind_escrow = .{
                .authority = .{ .owner = origin, .generation = 0 },
                .prepared = ack.prepared,
                .reference = ack.reference,
            },
        }) catch |err| return switch (err) {
            error.OutOfMemory, error.Canceled, error.Busy, error.RollbackFailed => |failure| failure,
            else => error.InvalidStatement,
        };
        defer bound.deinit();
        if (bound.value != .observed) return error.InvalidStatement;
        try tx.afterCommit(.{ .context = null, .run = lose });
    }

    fn lose(_: ?*anyopaque, _: Io) db.DatabaseError!void {
        return error.DatabaseIo;
    }
};

fn neverRecover(_: ?*anyopaque, _: *db.Transaction, _: attempt.Invocation, _: runs.OwnerId, _: runs.OwnerId) attempt.Error!bool {
    return error.UnsupportedBoundary;
}

const Fixture = struct {
    writer: *db.DurableWriter,
    sandbox: ?Dir = null,
    dest: Dir,
    interrupt_exchange: bool,
    interrupt_sync: bool = false,
    interrupt_escrow_publish: bool,
    interrupt_escrow_sync: bool = false,
    staging: ?Dir = null,
    cancel_reservation: bool = false,

    fn settlement(fix: *Fixture, capture: *const native.Native, ledger: *mediation.Ledger) receipt.Store {
        const records: attempt.History = .{
            .source = "escrow/step/fixture",
            .store = .{ .writer = fix.writer, .consensus = .sql },
            .services = .{ .clock = .{ .context = null, .now = journalTime }, .redactor = .structural, .digest = hash },
        };
        const time = fix.runsStore().clock;
        return .{
            .boundary_store = .{
                .attempts = .{ .history = records, .clock = time, .consensus = .sql },
                .publisher = .{ .journal_store = records.store, .journal_services = records.services, .clock = time, .consensus = .sql },
                .host = capture.service(),
            },
            .capture = capture,
            .verifiers = .{ .context = ledger, .mediation = mediation.Ledger.verify, .preflight = nonePreflight, .copy_back = noneCopyBack },
        };
    }

    fn runsStore(fix: *const Fixture) runs.Store {
        return .{ .writer = fix.writer, .clock = .{ .context = null, .now_ms = runTime }, .consensus = .sql, .transitions = .none };
    }

    fn claim(fix: *const Fixture, run: []const u8) !boundary.Request {
        const active = fix.runsStore();
        try testing.expectEqual(.created, try active.apply(run, .{ .create = "{\"version\":1,\"flowName\":\"" ++ flow ++ "\",\"payload\":{}}" }));
        try fix.activate(run, origin);
        return .{
            .fence = .{ .scope = .{ .execution = run, .flow = flow, .owner = origin }, .generation = 0 },
            .invocation = .{ .flow = flow, .run = run, .key = .{ .hash = @splat('c') }, .number = 1, .tier = .sealed },
            .descriptor = .{ .mode = .hard, .reads = &.{.{ .path = "absent.txt", .digest = "absent" }}, .writes = &.{.{ .path = "out.txt" }} },
        };
    }

    fn activate(fix: *const Fixture, run: []const u8, owner: runs.OwnerId) !void {
        const active = fix.runsStore();
        var current = try active.get(fix.writer.allocator, run);
        defer current.deinit();
        const claimed = try active.apply(run, .{ .claim_and_own = .{ .claim = .{
            .expected = current.row.snapshot,
            .claimant = owner,
            .now_ms = time_ms,
        } } });
        try testing.expectEqual(.activated, claimed.claim_and_own);
    }

    fn destinationAccess(context: ?*anyopaque, io: Io, dir: Dir, _: native.Access) (Io.Cancelable || error{UnsupportedBoundary})!void {
        const fix = data(context) orelse return error.UnsupportedBoundary;
        try io.checkCancel();
        if (fix.dest.handle != dir.handle) return error.UnsupportedBoundary;
    }

    fn workspaceAccess(context: ?*anyopaque, io: Io, dir: Dir, _: [64]u8, _: mediation.Phase) (Io.Cancelable || error{MediationAuthorityLost})!void {
        const fix = data(context) orelse return error.MediationAuthorityLost;
        try io.checkCancel();
        const sandbox = fix.sandbox orelse return error.MediationAuthorityLost;
        if (sandbox.handle != dir.handle) return error.MediationAuthorityLost;
    }

    fn rename(context: ?*anyopaque, io: Io, from: Dir, source: []const u8, to: Dir, target: []const u8, kind: checkout.RenameKind) checkout.RenameError!void {
        const fix = data(context) orelse return error.RenameFailed;
        if (fix.cancel_reservation and kind == .no_replace and std.mem.eql(u8, target, "intent")) {
            if (fix.staging) |stage| if (stage.handle == to.handle) {
                fix.cancel_reservation = false;
                return error.Canceled;
            };
        }
        const port: checkout.Rename = .{};
        try port.rename(port.context, io, from, source, to, target, kind);
        if (fix.interrupt_exchange and kind == .exchange and std.mem.eql(u8, target, "out.txt")) {
            fix.interrupt_exchange = false;
            fix.interrupt_sync = true;
        }
    }

    fn sync(context: ?*anyopaque, io: Io, dir: Dir) checkout.Error!void {
        const fix = data(context) orelse return error.DirectorySyncUnsupported;
        if (fix.interrupt_sync) {
            fix.interrupt_sync = false;
            return error.DirectorySyncUnsupported;
        }
        const port: checkout.SyncDirectory = .{};
        return port.sync(port.context, io, dir);
    }

    fn escrowRename(context: ?*anyopaque, io: Io, from: Dir, source: []const u8, to: Dir, target: []const u8, kind: checkout.RenameKind) checkout.RenameError!void {
        const fix = data(context) orelse return error.RenameFailed;
        const port: checkout.Rename = .{};
        try port.rename(port.context, io, from, source, to, target, kind);
        if (fix.interrupt_escrow_publish and kind == .no_replace and std.mem.eql(u8, target, "intent")) {
            fix.interrupt_escrow_publish = false;
            fix.interrupt_escrow_sync = true;
        }
    }

    fn escrowSync(context: ?*anyopaque, io: Io, dir: Dir) checkout.Error!void {
        const fix = data(context) orelse return error.DirectorySyncUnsupported;
        if (fix.interrupt_escrow_sync) {
            fix.interrupt_escrow_sync = false;
            return error.RecoveryRequired;
        }
        const port: checkout.SyncDirectory = .{};
        return port.sync(port.context, io, dir);
    }

    fn data(context: ?*anyopaque) ?*Fixture {
        return @ptrCast(@alignCast(context orelse return null));
    }
};

fn nonePreflight(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) receipt.VerifyError!receipt.commitments.Preflight {
    return error.ReceiptUnavailable;
}

fn noneCopyBack(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) receipt.VerifyError!receipt.commitments.CopyBack {
    return error.ReceiptUnavailable;
}

fn runTime(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return time_ms;
}

fn journalTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return time_ms;
}

fn fresh(io: Io, parent: Dir, name: []const u8) !Dir {
    try parent.createDir(io, name, .fromMode(0o700));
    return parent.openDir(io, name, .{ .follow_symlinks = false });
}

fn put(dir: Dir, io: Io, name: []const u8, bytes: []const u8, mode: std.posix.mode_t) !void {
    const target = try dir.createFile(io, name, .{ .permissions = .fromMode(mode) });
    defer target.close(io);
    try target.setPermissions(io, .fromMode(mode));
    try target.writePositionalAll(io, bytes, 0);
}

fn expectFile(arena: Allocator, io: Io, dir: Dir, path: []const u8, expected: []const u8) !void {
    const content = try dir.readFileAlloc(io, path, arena, .limited(1024));
    defer arena.free(content);
    try testing.expectEqualStrings(expected, content);
}
