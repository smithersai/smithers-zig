//! Real SQL and private filesystem checks for bound receipt recovery.
const std = @import("std");
const artifacts = @import("../artifacts.zig");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const checkout = @import("../jj_wasm/simple/checkout_apply.zig");
const hash = @import("../crypto.zig").Digest.standard;
const action = @import("action_attempt.zig");
const admission = @import("attempt_admission.zig");
const boundary = @import("action_boundary.zig");
const copy_back = @import("step_boundary_copy_back.zig");
const escrow = @import("step_boundary_copy_back_escrow.zig");
const mediation = @import("step_boundary_mediation.zig");
const native = @import("step_boundary_native.zig");
const receipt = @import("step_boundary_tree_receipt.zig");
const recovery = @import("plan_codemode_recovery.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const testing = std.testing;
const owner: runs.OwnerId = .{ .host_id = "recovery-fixture", .pid = 11, .nonce = "original" };
const successor: runs.OwnerId = .{ .host_id = "recovery-fixture", .pid = 12, .nonce = "successor" };
const flow = "Placed recovery fixture";
const original_bytes = "declared preimage";
const intended_bytes = "sealed postimage";
const raw_result = "{ \"result\" : 17.0 }";
const placement: escrow.Placement = .{ .profile = "fixture/linux", .script_digest = @splat('a'), .environment = .{ .hash = @splat('e') } };
const cases = enum { bound_only, partial, legacy, changed_owner };

pub fn verify(writer: *db.DurableWriter, private: Dir) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    const label = if (writer.client.dialect == .sqlite) "code-recovery-sqlite" else "code-recovery-postgres";
    const root = try fresh(writer.io, private, label);
    defer private.deleteTree(writer.io, label) catch |err| std.log.err("placed recovery fixture cleanup: {t}", .{err});
    defer root.close(writer.io);
    for ([_]cases{ .bound_only, .partial, .legacy, .changed_owner }) |which| {
        scenario(writer, root, which) catch |err| {
            std.log.err("placed recovery fixture {t} failed with {t}", .{ which, err });
            return err;
        };
    }
}

fn scenario(writer: *db.DurableWriter, private: Dir, which: cases) !void {
    const allocator = writer.allocator;
    const io = writer.io;
    const run = try std.fmt.allocPrint(allocator, "placed-recover-{t}", .{which});
    defer allocator.free(run);
    const root = try fresh(io, private, run);
    defer root.close(io);
    const dest = try fresh(io, root, "destination");
    defer dest.close(io);
    const seed = try fresh(io, root, "seed");
    defer seed.close(io);
    const stage = try fresh(io, root, "physical");
    defer stage.close(io);
    const vault = try fresh(io, root, "capsules");
    defer vault.close(io);
    const empty = try fresh(io, root, "unavailable");
    defer empty.close(io);
    try write(io, dest, original_bytes);
    try write(io, seed, original_bytes);
    const rt = artifacts.runtime(io, hash);
    const limit: artifacts.filesystem.Options = .{ .max_blob_bytes = .limited(1024 * 1024) };
    var outputs = try artifacts.filesystem.FileStore.open(rt, root, "outputs", limit);
    defer outputs.deinit(rt);
    var baselines = try artifacts.filesystem.FileStore.open(rt, root, "baselines", limit);
    defer baselines.deinit(rt);
    var checkpoint = try artifacts.filesystem.FileStore.open(rt, root, "checkpoint", limit);
    defer checkpoint.deinit(rt);
    var records = try artifacts.filesystem.FileStore.open(rt, root, "mediation", mediation.Ledger.options());
    defer records.deinit(rt);
    var ledger: mediation.Ledger = .{ .store = &records, .digest = hash };
    var host: Fixture = .{ .dest = dest, .seed = seed, .interrupt = which == .partial or which == .legacy };
    const capture: native.Native = .{
        .workspace = .{ .root = dest },
        .confinement = .{ .context = &host, .check = Fixture.confine },
        .store = outputs.store(),
        .baselines = baselines.store(),
        .digest = hash,
    };
    const run_store: runs.Store = .{ .writer = writer, .clock = .{ .context = null, .now_ms = runTime }, .consensus = .sql, .transitions = .none };
    try testing.expectEqual(.created, try run_store.apply(run, .{ .create = "{\"version\":1,\"flowName\":\"" ++ flow ++ "\",\"payload\":null}" }));
    try claim(allocator, run_store, run, owner);
    const history: action.History = .{
        .source = "placed-recovery/step",
        .store = .{ .writer = writer, .consensus = .sql },
        .services = .{ .clock = .{ .context = null, .now = journalTime }, .redactor = .structural, .digest = hash },
    };
    const settlement: receipt.Store = .{
        .capture = &capture,
        .boundary_store = .{
            .attempts = .{ .history = history, .clock = run_store.clock, .consensus = .sql },
            .publisher = .{ .journal_store = history.store, .journal_services = history.services, .clock = run_store.clock, .consensus = .sql },
            .host = capture.service(),
        },
        .verifiers = .{ .context = &ledger, .mediation = mediation.Ledger.verify, .preflight = noPreflight, .copy_back = noCopyBack },
    };
    const physical: copy_back.Controller = .{
        .settlement = settlement,
        .staging = stage,
        .checkpoint = &checkpoint,
        .rename = .{ .context = &host, .rename = Fixture.rename },
        .sync = .{ .context = &host, .sync = Fixture.sync },
    };
    const capsules: escrow.Store = .{ .root = vault, .ledger = &ledger };
    var gate: admission.Gate = .init(allocator, io);
    defer gate.deinit() catch |err| std.log.err("placed recovery gate cleanup: {t}", .{err});
    const service: recovery.Store = .{ .gate = &gate, .owner = owner, .placement = placement, .escrow_store = capsules, .controller = physical };
    const pin = try hash.digest(original_bytes);
    const request: boundary.Request = .{
        .fence = .{ .scope = .{ .execution = run, .flow = flow, .owner = owner }, .generation = 0 },
        .invocation = .{ .flow = flow, .run = run, .key = .{ .hash = @splat('c') }, .number = 1, .tier = .sealed },
        .descriptor = .{ .mode = .hard, .reads = &.{.{ .path = "out.txt", .digest = &pin }}, .writes = &.{.{ .path = "out.txt" }} },
    };
    var opened = try settlement.boundary_store.prepare(allocator, request);
    defer opened.deinit();
    const prepared = (boundary.recordOf(opened.value) orelse return error.FixtureFailed).preparation orelse return error.FixtureFailed;
    const reference: escrow.Reference = saved: {
        const broker = try mediation.Broker.open(allocator, io, .{
            .workspace = .{ .root = seed },
            .exclusivity = .{ .context = &host, .check = Fixture.exclusive },
            .settlement = settlement,
            .ledger = &ledger,
        }, .{ .request = request, .prepared = prepared, .destination = try capture.workspace.identity(io) });
        defer broker.deinit();
        const read = (try broker.read(allocator, "out.txt")) orelse return error.FixtureFailed;
        defer allocator.free(read);
        try testing.expectEqualStrings(original_bytes, read);
        try broker.write("out.txt", intended_bytes);
        const finished = try broker.seal(raw_result);
        if (which == .legacy) {
            try testing.expectError(error.RecoveryRequired, physical.apply(allocator, finished.input, &finished.reference));
            const outcome = try service.drive(allocator, .{ .boundary_request = request });
            try testing.expectEqualDeep(recovery.Decision{ .held = .legacy_unbound }, outcome);
            try expectBytes(allocator, io, dest, intended_bytes);
            try checkAudit(allocator, history, run, false);
            return;
        }
        const locator = try capsules.retain(allocator, settlement, finished.input, &finished.reference, placement);
        if (which == .bound_only) {
            var failure: CommitFault = .{ .base = writer.client, .when = .after, .target = "UPDATE flows_attempts SET meta_json=" };
            writer.client = failure.client();
            defer writer.client = failure.base;
            try testing.expectError(error.DatabaseIo, capsules.bind(allocator, settlement, locator));
            try testing.expect(failure.triggered);
        } else try capsules.bind(allocator, settlement, locator);
        if (which == .partial) try testing.expectError(error.RecoveryRequired, capsules.beginCopyBack(allocator, physical, locator));
        break :saved locator;
    };
    const command: recovery.Request = .{ .boundary_request = request, .reference = reference };
    if (which == .changed_owner) {
        const released = try run_store.apply(run, .{ .release = .{ .to = .suspended, .owner = owner } });
        try testing.expectEqual(.transitioned, released.release);
        try claim(allocator, run_store, run, successor);
        try testing.expectEqualDeep(recovery.Decision{ .held = .fence_changed }, try service.drive(allocator, command));
        var updated = command;
        updated.boundary_request.fence.scope.owner = successor;
        var replacement = service;
        replacement.owner = successor;
        try testing.expectEqualDeep(recovery.Decision{ .held = .fence_changed }, try replacement.drive(allocator, updated));
        try expectBytes(allocator, io, dest, original_bytes);
        try checkAudit(allocator, history, run, false);
        return;
    }
    if (which == .bound_only) {
        try expectBytes(allocator, io, dest, original_bytes);
        try testing.expectError(error.FileNotFound, stage.statFile(io, "intent", .{}));
        {
            var other = try gate.acquire(allocator, run, .{ .hash = @splat('b') });
            defer other.release();
            try testing.expectEqualDeep(recovery.Decision{ .held = .admission_unavailable }, try service.driveAdmitted(allocator, command, &other));
            other.release();
            try testing.expectEqualDeep(recovery.Decision{ .held = .admission_unavailable }, try service.driveAdmitted(allocator, command, &other));
            var exact = try gate.acquire(allocator, run, request.invocation.key);
            defer exact.release();
            const separate_address = try allocator.dupe(u8, exact.address);
            defer allocator.free(separate_address);
            var unrelated = exact;
            unrelated.address = separate_address;
            try testing.expectEqualDeep(recovery.Decision{ .held = .admission_unavailable }, try service.driveAdmitted(allocator, command, &unrelated));
        }
        var unavailable = service;
        unavailable.escrow_store.root = empty;
        try testing.expectEqualDeep(recovery.Decision{ .held = .evidence_unavailable }, try unavailable.drive(allocator, command));
        var wrong_profile = service;
        wrong_profile.placement.profile = "fixture/other";
        try testing.expectEqualDeep(recovery.Decision{ .held = .evidence_mismatch }, try wrong_profile.drive(allocator, command));
        var wrong_script = service;
        wrong_script.placement.script_digest = @splat('0');
        try testing.expectEqualDeep(recovery.Decision{ .held = .evidence_mismatch }, try wrong_script.drive(allocator, command));
        var wrong_environment = service;
        wrong_environment.placement.environment.hash = @splat('0');
        try testing.expectEqualDeep(recovery.Decision{ .held = .evidence_mismatch }, try wrong_environment.drive(allocator, command));
        var mismatched = command;
        mismatched.reference.?.capsule_digest = @splat('0');
        try testing.expectEqualDeep(recovery.Decision{ .held = .evidence_mismatch }, try service.drive(allocator, mismatched));
        var wrong_controller = service;
        wrong_controller.controller.escrow = mismatched.reference.?.binding();
        try testing.expectEqualDeep(recovery.Decision{ .held = .evidence_mismatch }, try wrong_controller.drive(allocator, command));
        var wrong_capture = capture;
        wrong_capture.workspace.root = empty;
        var wrong_destination = service;
        wrong_destination.controller.settlement.capture = &wrong_capture;
        try testing.expectEqualDeep(recovery.Decision{ .held = .evidence_mismatch }, try wrong_destination.drive(allocator, command));
        var stale = command;
        stale.boundary_request.fence.generation += 1;
        try testing.expectEqualDeep(recovery.Decision{ .held = .fence_changed }, try service.drive(allocator, stale));
        try write(io, dest, "unrelated user edit");
        try testing.expectEqualDeep(recovery.Decision{ .held = .workspace_conflict }, try service.drive(allocator, command));
        try expectBytes(allocator, io, dest, "unrelated user edit");
        try write(io, dest, original_bytes);
        try checkAudit(allocator, history, run, false);
        var failure: CommitFault = .{ .base = writer.client, .when = .before, .target = "UPDATE flows_attempts SET state=" };
        writer.client = failure.client();
        defer writer.client = failure.base;
        try testing.expectEqualDeep(recovery.Decision{ .held = .settlement_unconfirmed }, try service.drive(allocator, command));
        try testing.expect(failure.triggered);
        try checkAudit(allocator, history, run, false);
        try expectBytes(allocator, io, dest, intended_bytes);
    }

    var failure: CommitFault = .{ .base = writer.client, .when = .after, .target = "UPDATE flows_attempts SET state=" };
    const recovered = turned: {
        writer.client = failure.client();
        defer writer.client = failure.base;
        var locate = command;
        if (which == .partial) {
            locate.reference = null;
            var lease = try gate.acquire(allocator, run, request.invocation.key);
            defer lease.release();
            break :turned try service.driveAdmitted(allocator, locate, &lease);
        }
        break :turned try service.drive(allocator, locate);
    };
    try testing.expect(failure.triggered);
    try testing.expect(recovered == .completed);
    try testing.expectEqual(reference.ticket.id, recovered.completed.ticket.id);
    try testing.expectEqual(try hash.digest(raw_result), recovered.completed.result.?);
    try expectBytes(allocator, io, dest, intended_bytes);
    try checkAudit(allocator, history, run, true);
    const repeated = try service.drive(allocator, command);
    try testing.expectEqualDeep(recovered, repeated);
    try testing.expectEqualDeep(recovery.Decision{ .held = .terminal_without_reference }, try service.drive(allocator, .{ .boundary_request = request }));
    var terminal = try settlement.boundary_store.attempts.apply(allocator, request.invocation, .observe);
    defer terminal.deinit();
    try testing.expect(terminal.value == .observed and terminal.value.observed.state == .succeeded);
    try testing.expectEqualStrings(raw_result, terminal.value.observed.state.succeeded.?);
    try testing.expectEqual(null, terminal.value.observed.copy_back);
    try checkAudit(allocator, history, run, true);
    try testing.expectEqual(@as(usize, 1), host.exchanges);
    if (which == .bound_only) {
        var edited: EditedResult = .{ .run = run };
        try writer.write(.{ .context = &edited, .run = EditedResult.replace });
        try testing.expectEqualDeep(recovery.Decision{ .held = .evidence_mismatch }, try service.drive(allocator, command));
        try testing.expectEqual(@as(usize, 1), host.exchanges);
        try checkAudit(allocator, history, run, true);
    }
}

const EditedResult = struct {
    run: []const u8,

    fn replace(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const edit: *const EditedResult = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const query = db.bindSql("UPDATE flows_attempts SET outcome_json=?2 WHERE run_id=?1 AND state='succeeded'", tx.writer.client.dialect);
        const updated = try tx.execute(query, &.{ .{ .text = edit.run }, .{ .text = "{\"result\":17}" } }, null);
        if (updated != 1) return error.InvalidStatement;
    }
};

fn checkAudit(allocator: Allocator, history: action.History, run: []const u8, committed: bool) !void {
    var page = try history.store.entries(allocator, .{
        .run_id = run,
        .limit = 3,
        .event_types = &.{ "flows.engine.diff-bundle-captured", "flows.engine.copy-back-settled" },
    }, null);
    defer page.deinit();
    try testing.expect(!page.has_more);
    try testing.expectEqual(@as(usize, if (committed) 2 else 0), page.entries.len);
    if (committed) {
        try testing.expectEqualStrings("flows.engine.diff-bundle-captured", page.entries[0].event_type);
        try testing.expectEqualStrings("flows.engine.copy-back-settled", page.entries[1].event_type);
        try testing.expect(page.entries[0].seq < page.entries[1].seq);
    }
}

const Fixture = struct {
    dest: Dir,
    seed: Dir,
    interrupt: bool,
    lose_sync: bool = false,
    exchanges: usize = 0,

    fn confine(context: ?*anyopaque, io: Io, dir: Dir, _: native.Access) (Io.Cancelable || error{UnsupportedBoundary})!void {
        try io.checkCancel();
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.UnsupportedBoundary));
        if (dir.handle != fixture.dest.handle) return error.UnsupportedBoundary;
    }

    fn exclusive(context: ?*anyopaque, io: Io, dir: Dir, _: [64]u8, _: mediation.Phase) (Io.Cancelable || error{MediationAuthorityLost})!void {
        try io.checkCancel();
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.MediationAuthorityLost));
        if (dir.handle != fixture.seed.handle) return error.MediationAuthorityLost;
    }

    fn rename(context: ?*anyopaque, io: Io, from: Dir, source: []const u8, to: Dir, target: []const u8, kind: checkout.RenameKind) checkout.RenameError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.RenameFailed));
        const port: checkout.Rename = .{};
        try port.rename(port.context, io, from, source, to, target, kind);
        if (kind == .exchange and std.mem.eql(u8, target, "out.txt")) {
            fixture.exchanges += 1;
            if (fixture.interrupt) {
                fixture.interrupt = false;
                fixture.lose_sync = true;
            }
        }
    }

    fn sync(context: ?*anyopaque, io: Io, dir: Dir) checkout.Error!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.DirectorySyncUnsupported));
        if (fixture.lose_sync) {
            fixture.lose_sync = false;
            return error.RecoveryRequired;
        }
        const port: checkout.SyncDirectory = .{};
        return port.sync(port.context, io, dir);
    }
};

const CommitFault = struct {
    base: db.SqlClient,
    when: enum { before, after },
    target: []const u8,
    armed: bool = false,
    triggered: bool = false,
    closed: bool = false,

    fn client(fault: *CommitFault) db.SqlClient {
        return .{ .context = fault, .dialect = fault.base.dialect, .vtable = &.{ .execute = execute, .control = control } };
    }

    fn execute(context: *anyopaque, allocator: Allocator, io: Io, sql: []const u8, params: []const db.Value, sink: ?db.RowSink) db.DatabaseError!u64 {
        const fault: *CommitFault = @ptrCast(@alignCast(context));
        const count = try fault.base.execute(allocator, io, sql, params, sink);
        if (count == 1 and std.mem.startsWith(u8, sql, fault.target)) fault.armed = true;
        return count;
    }

    fn control(context: *anyopaque, io: Io, command: db.Command) db.DatabaseError!void {
        const fault: *CommitFault = @ptrCast(@alignCast(context));
        if (command == .rollback and fault.closed) {
            fault.closed = false;
            return;
        }
        if (command != .commit or !fault.armed or fault.triggered) return fault.base.control(io, command);
        fault.triggered = true;
        if (fault.when == .after) {
            try fault.base.control(io, command);
            fault.closed = true;
        }
        return error.DatabaseIo;
    }
};

fn claim(allocator: Allocator, store: runs.Store, run: []const u8, actor: runs.OwnerId) !void {
    var state = try store.get(allocator, run);
    defer state.deinit();
    const result = try store.apply(run, .{ .claim_and_own = .{ .claim = .{ .expected = state.row.snapshot, .claimant = actor, .now_ms = 1700 } } });
    try testing.expectEqual(.activated, result.claim_and_own);
}

fn noPreflight(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) receipt.VerifyError!receipt.commitments.Preflight {
    return error.ReceiptUnavailable;
}

fn noCopyBack(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) receipt.VerifyError!receipt.commitments.CopyBack {
    return error.ReceiptUnavailable;
}

fn runTime(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return 1700;
}

fn journalTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return 1700;
}

fn fresh(io: Io, parent: Dir, path: []const u8) !Dir {
    try parent.createDir(io, path, .fromMode(0o700));
    return parent.openDir(io, path, .{ .follow_symlinks = false });
}

fn write(io: Io, dir: Dir, bytes: []const u8) !void {
    const file = try dir.createFile(io, "out.txt", .{ .permissions = .fromMode(0o644) });
    defer file.close(io);
    try file.setPermissions(io, .fromMode(0o644));
    try file.writePositionalAll(io, bytes, 0);
}

fn expectBytes(allocator: Allocator, io: Io, dir: Dir, bytes: []const u8) !void {
    const found = try dir.readFileAlloc(io, "out.txt", allocator, .limited(1024));
    defer allocator.free(found);
    try testing.expectEqualStrings(bytes, found);
}
