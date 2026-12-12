//! Real private-filesystem mediation, durable receipts and native settlement.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const artifacts = @import("../artifacts.zig");
const hash = @import("../crypto.zig").Digest.standard;
const archive = @import("../time_travel/archive_migrations.zig");
const attempt = @import("action_attempt.zig");
const boundary = @import("action_boundary.zig");
const native = @import("step_boundary_native.zig");
const receipt = @import("step_boundary_tree_receipt.zig");
const copy_back = @import("step_boundary_copy_back.zig");
const mediation = @import("step_boundary_mediation.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const testing = std.testing;
const actor: runs.OwnerId = .{ .host_id = "mediation-fixture", .pid = 11, .nonce = "owner" };
const flow = "Private mediator fixture";
const clock = 31_650;
const seeded = "official synthetic source";
const old = "old synthetic removal";
const blind = "old host output";
const written = "tiny";
const oracle_bundle = "key1_2d473fc9ded40fdba53a92a4c3ca5d274d2626787dfa865ede0f4cef87dcc94c";

pub fn verify(writer: *db.DurableWriter, private: Dir) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    const io = writer.io;
    const name = if (writer.client.dialect == .sqlite) "step-mediated-sqlite" else "step-mediated-postgres";
    const root = try fresh(io, private, name);
    defer private.deleteTree(io, name) catch |err| std.log.err("mediator fixture cleanup: {s}", .{@errorName(err)});
    defer root.close(io);
    try scenario(writer, root, "mediated-run", .complete);
    try scenario(writer, root, "mediated-frozen-refused", .without_freeze);
    try scenario(writer, root, "mediated-cancelled", .cancelled);
    try scenario(writer, root, "mediated-interference", .outside_mutation);
    try scenario(writer, root, "mediated-wider-read", .listed_wider_seed);
    try scenario(writer, root, "mediated-missing-read", .undeclared_missing);
    try scenario(writer, root, "mediated-budget", .transfer_refused);
    try scenario(writer, root, "mediated-stale", .stale_owner);
}

const Use = enum { complete, without_freeze, cancelled, outside_mutation, listed_wider_seed, undeclared_missing, transfer_refused, stale_owner };

fn scenario(writer: *db.DurableWriter, private: Dir, run: []const u8, mode: Use) !void {
    const io = writer.io;
    const allocator = writer.allocator;
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    const arena = temporary.allocator();
    const folder = try fresh(io, private, run);
    defer folder.close(io);
    const destination = try fresh(io, folder, "destination");
    defer destination.close(io);
    const sandbox = try fresh(io, folder, "sandbox");
    defer sandbox.close(io);
    const staging = try fresh(io, folder, "stage");
    defer staging.close(io);
    try destination.createDir(io, "sub", .fromMode(0o700));
    try sandbox.createDir(io, "sub", .fromMode(0o700));
    try put(destination, io, "source.txt", seeded, 0o644);
    try put(destination, io, "zz-remove.txt", old, 0o644);
    try put(destination, io, "sub/out.txt", blind, 0o644);
    try put(sandbox, io, "source.txt", seeded, 0o600);
    try put(sandbox, io, "zz-remove.txt", old, 0o600);
    if (mode == .listed_wider_seed) try put(sandbox, io, "outside.txt", "unrelated synthetic sample", 0o600);
    const rt = artifacts.runtime(io, hash);
    const options: artifacts.filesystem.Options = .{ .max_blob_bytes = .limited(1024 * 1024) };
    var blobs = try artifacts.filesystem.FileStore.open(rt, folder, "blobs", options);
    defer blobs.deinit(rt);
    var baselines = try artifacts.filesystem.FileStore.open(rt, folder, "baselines", options);
    defer baselines.deinit(rt);
    var private_copy = try artifacts.filesystem.FileStore.open(rt, folder, "checkpoint", options);
    defer private_copy.deinit(rt);
    var receipts = try artifacts.filesystem.FileStore.open(rt, folder, "receipts", mediation.Ledger.options());
    defer receipts.deinit(rt);
    var ledger: mediation.Ledger = .{ .store = &receipts, .digest = hash };
    var fixture: Fixture = .{
        .destination = destination,
        .sandbox = sandbox,
        .writer = writer,
        .freeze = mode != .without_freeze,
        .cancel_on = if (mode == .cancelled) 2 else null,
    };
    const capture: native.Native = .{
        .workspace = .{ .root = destination },
        .confinement = .{ .context = &fixture, .check = Fixture.destinationAccess },
        .store = blobs.store(),
        .baselines = baselines.store(),
        .digest = hash,
    };
    const service = fixture.store(&capture, &ledger);
    const source_digest = try hash.digest(seeded);
    const reads: []const boundary.Read = if (mode == .undeclared_missing)
        &.{.{ .path = "source.txt", .digest = &source_digest }}
    else
        &.{ .{ .path = "source.txt", .digest = &source_digest }, .{ .path = "synthetic-missing.txt", .digest = "absent" } };
    const request = try fixture.request(run, .{
        .mode = .hard,
        .reads = reads,
        .writes = &.{.{ .path = "sub/out.txt" }},
        .removes = &.{"zz-remove.txt"},
    });
    var started = try service.boundary_store.prepare(allocator, request);
    defer started.deinit();
    const prepared = (boundary.recordOf(started.value) orelse return error.FixtureFailed).preparation orelse return error.FixtureFailed;
    const broker = try mediation.Broker.open(allocator, io, .{
        .workspace = .{ .root = sandbox },
        .exclusivity = .{ .context = &fixture, .check = Fixture.workspaceAccess },
        .settlement = service,
        .ledger = &ledger,
        .transfer_bytes = if (mode == .transfer_refused) 1 else 64 * 1024 * 1024,
    }, .{ .request = request, .prepared = prepared, .destination = try capture.workspace.identity(io) });
    defer broker.deinit();

    if (mode == .cancelled) {
        // Cancellation reaches the broker after the actual write/size
        // check. An unreconciled speculative prefix cannot yield a receipt.
        try testing.expectError(error.Canceled, broker.write("sub/out.txt", written));
        try expectFile(arena, io, sandbox, "sub/out.txt", written);
        try testing.expectError(error.MediationClosed, broker.seal(null));
        try testing.expectError(error.MediationClosed, broker.probe(""));
        try assertEmpty(io, receipts.root);
        return;
    }
    if (mode == .without_freeze) {
        try testing.expectError(error.MediationAuthorityLost, broker.seal("null"));
        try testing.expectError(error.MediationClosed, broker.probe(""));
        try assertEmpty(io, receipts.root);
        return;
    }
    if (mode == .transfer_refused) {
        try testing.expectError(error.MediationLimit, broker.write("sub/out.txt", written));
        try testing.expectError(error.FileNotFound, sandbox.statFile(io, "sub/out.txt", .{ .follow_symlinks = false }));
        try testing.expectError(error.MediationClosed, broker.seal("null"));
        try assertEmpty(io, receipts.root);
        return;
    }
    if (mode == .stale_owner) {
        try broker.write("sub/out.txt", written);
        try broker.remove("zz-remove.txt");
        const released = try fixture.runsStore().apply(run, .{ .release = .{ .to = .suspended, .owner = actor } });
        try testing.expectEqual(.transitioned, released.release);
        try testing.expectError(error.FenceLost, broker.seal("null"));
        try assertEmpty(io, receipts.root);
        return;
    }
    if (mode == .outside_mutation) {
        try broker.write("sub/out.txt", written);
        try broker.remove("zz-remove.txt");
        // A fictional bad runtime mutated its private seed outside the
        // mediation protocol. The independent full snapshot catches it.
        try put(sandbox, io, "source.txt", "side channel fixture", 0o600);
        try testing.expectError(error.IncompleteTranscript, broker.seal("null"));
        try assertEmpty(io, receipts.root);
        return;
    }
    if (mode == .listed_wider_seed) {
        const names = try broker.list(arena, "");
        try testing.expectEqualStrings("outside.txt", names[0]);
        try broker.write("sub/out.txt", written);
        try broker.remove("zz-remove.txt");
        try testing.expectError(error.IneligibleAssessment, broker.seal("null"));
        try assertEmpty(io, receipts.root);
        return;
    }
    if (mode == .undeclared_missing) {
        try testing.expectEqual(@as(?[]u8, null), try broker.read(arena, "synthetic-missing.txt"));
        try broker.write("sub/out.txt", written);
        try broker.remove("zz-remove.txt");
        try testing.expectError(error.IneligibleAssessment, broker.seal("null"));
        try assertEmpty(io, receipts.root);
        return;
    }

    try testing.expectError(error.InvalidWorkspacePath, broker.probe("../refused"));
    try testing.expect(try broker.probe("source.txt"));
    const original = (try broker.read(arena, "source.txt")) orelse return error.FixtureFailed;
    try testing.expectEqualStrings(seeded, original);
    original[0] = 'X';
    try expectFile(arena, io, sandbox, "source.txt", seeded);
    try testing.expectEqual(@as(?[]u8, null), try broker.read(arena, "synthetic-missing.txt"));
    try testing.expect(!(try broker.probe("synthetic-missing.txt")));
    try testing.expectEqual(@as(usize, 0), (try broker.list(arena, "no-directory")).len);
    try broker.write("sub/out.txt", "some deliberately longer test bytes");
    try broker.write("sub/out.txt", written);
    const listed = try broker.list(arena, "sub");
    try testing.expectEqual(@as(usize, 1), listed.len);
    try testing.expectEqualStrings("out.txt", listed[0]);
    listed[0][0] = 'Z';
    const produced = (try broker.read(arena, "sub/out.txt")) orelse return error.FixtureFailed;
    try testing.expectEqualStrings(written, produced);
    try broker.remove("zz-remove.txt");
    try testing.expect(!(try broker.probe("zz-remove.txt")));
    const value = "{ \"kind\": \"fixture\" }";
    const sealed = try broker.seal(value);
    try testing.expectError(error.MediationClosed, broker.write("sub/out.txt", "late bytes"));
    try testing.expectEqual(@as(usize, 11), sealed.input.trace.events.len);
    try testing.expect(sealed.input.trace.events[2] == .read and sealed.input.trace.events[2].read.digest == null);
    try testing.expectEqualStrings("out.txt", sealed.input.trace.events[7].list.entries[0]);
    try expectFile(arena, io, destination, "sub/out.txt", blind);

    var reopened = try artifacts.filesystem.FileStore.open(rt, folder, "receipts", mediation.Ledger.options());
    defer reopened.deinit(rt);
    var reader: mediation.Ledger = .{ .store = &reopened, .digest = hash };
    const credential = try mediation.Ledger.verify(&reader, arena, io, &sealed.reference);
    try testing.expectEqual(try hash.digest(value), credential.result.?);
    try testing.expectError(error.UnauthenticatedReceipt, mediation.Ledger.verify(&reader, arena, io, "invalid-receipt"));

    const installer: copy_back.Controller = .{
        .settlement = fixture.store(&capture, &reader),
        .staging = staging,
        .checkpoint = &private_copy,
    };
    const copy = try installer.apply(allocator, sealed.input, &sealed.reference);
    var settlement = installer.settlement;
    settlement.verifiers = installer.verifiers();
    const installed = try settlement.verifiers.copy_back(settlement.verifiers.context, arena, io, &copy.id);
    try testing.expectEqualStrings(oracle_bundle, &installed.bundle.text());
    var saved = try settlement.settle(allocator, .{ .input = sealed.input, .references = .{
        .mediation = &sealed.reference,
        .preflight = &copy.id,
        .copy_back = &copy.id,
    } });
    defer saved.deinit();
    try testing.expectEqualStrings(value, saved.value.finished.state.succeeded.?);
    try testing.expect(std.mem.indexOf(u8, saved.value.finished.metadata_json, "\"hermeticReadsVerified\":true") != null);
    try expectFile(arena, io, destination, "sub/out.txt", written);
    try testing.expectError(error.FileNotFound, destination.statFile(io, "zz-remove.txt", .{ .follow_symlinks = false }));

    const address = sealed.reference[5..];
    const corrupted = try std.fmt.allocPrint(arena, "receipts/{s}/{s}", .{ address[0..2], address });
    try put(folder, io, corrupted, "changed synthetic receipt", 0o600);
    try testing.expectError(error.UnauthenticatedReceipt, mediation.Ledger.verify(&reader, arena, io, &sealed.reference));
}

const Fixture = struct {
    destination: Dir,
    sandbox: Dir,
    writer: *db.DurableWriter,
    freeze: bool,
    cancel_on: ?usize,
    operations: usize = 0,
    dispatch: ?[64]u8 = null,

    fn runsStore(fix: *Fixture) runs.Store {
        return .{ .writer = fix.writer, .clock = .{ .context = null, .now_ms = runTime }, .consensus = .sql, .transitions = .none };
    }

    fn store(fix: *Fixture, capture: *const native.Native, ledger: *mediation.Ledger) receipt.Store {
        const history: attempt.History = .{
            .source = "private-broker/fixture",
            .store = .{ .writer = fix.writer, .consensus = .sql },
            .services = .{ .clock = .{ .context = null, .now = eventTime }, .digest = hash, .redactor = .structural },
        };
        const time = fix.runsStore().clock;
        return .{
            .boundary_store = .{
                .attempts = .{ .history = history, .clock = time, .consensus = .sql },
                .publisher = .{ .journal_store = history.store, .journal_services = history.services, .clock = time, .consensus = .sql },
                .host = capture.service(),
            },
            .capture = capture,
            .verifiers = .{ .context = ledger, .mediation = mediation.Ledger.verify, .preflight = unavailable, .copy_back = absent },
        };
    }

    fn request(fix: *Fixture, run: []const u8, descriptor: boundary.Descriptor) !boundary.Request {
        const store_runs = fix.runsStore();
        try testing.expectEqual(.created, try store_runs.apply(run, .{ .create = "{\"version\":1,\"flowName\":\"" ++ flow ++ "\",\"payload\":{}}" }));
        var snapshot = try store_runs.get(fix.writer.allocator, run);
        defer snapshot.deinit();
        const held = try store_runs.apply(run, .{ .claim_and_own = .{ .claim = .{ .expected = snapshot.row.snapshot, .claimant = actor, .now_ms = clock } } });
        try testing.expectEqual(.activated, held.claim_and_own);
        return .{
            .fence = .{ .scope = .{ .execution = run, .flow = flow, .owner = actor }, .generation = 0 },
            .invocation = .{ .run = run, .flow = flow, .tier = .sealed, .number = 1, .key = .{ .hash = @splat('a') } },
            .descriptor = descriptor,
        };
    }

    fn workspaceAccess(context: ?*anyopaque, io: Io, dir: Dir, dispatch: [64]u8, phase: mediation.Phase) (Io.Cancelable || error{MediationAuthorityLost})!void {
        const fix = data(context) orelse return error.MediationAuthorityLost;
        try io.checkCancel();
        if (dir.handle != fix.sandbox.handle) return error.MediationAuthorityLost;
        if (fix.dispatch) |expected| {
            if (!std.mem.eql(u8, &expected, &dispatch)) return error.MediationAuthorityLost;
        } else {
            if (phase != .opening) return error.MediationAuthorityLost;
            fix.dispatch = dispatch;
        }
        if (phase == .frozen and !fix.freeze) return error.MediationAuthorityLost;
        if (phase == .operation) {
            fix.operations += 1;
            if (fix.cancel_on == fix.operations) return error.Canceled;
        }
    }

    fn destinationAccess(context: ?*anyopaque, io: Io, dir: Dir, _: native.Access) (Io.Cancelable || error{UnsupportedBoundary})!void {
        const fix = data(context) orelse return error.UnsupportedBoundary;
        try io.checkCancel();
        if (fix.destination.handle != dir.handle) return error.UnsupportedBoundary;
    }

    fn data(context: ?*anyopaque) ?*Fixture {
        return @ptrCast(@alignCast(context orelse return null));
    }
};

fn unavailable(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) receipt.VerifyError!receipt.commitments.Preflight {
    return error.ReceiptUnavailable;
}

fn absent(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) receipt.VerifyError!receipt.commitments.CopyBack {
    return error.ReceiptUnavailable;
}

fn runTime(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return clock;
}

fn eventTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return clock;
}

fn fresh(io: Io, parent: Dir, name: []const u8) !Dir {
    try parent.createDir(io, name, .fromMode(0o700));
    return parent.openDir(io, name, .{ .follow_symlinks = false });
}

fn put(dir: Dir, io: Io, path: []const u8, bytes: []const u8, mode: std.posix.mode_t) !void {
    const handle = try dir.createFile(io, path, .{ .permissions = .fromMode(mode) });
    defer handle.close(io);
    try handle.setPermissions(io, .fromMode(mode));
    try handle.writePositionalAll(io, bytes, 0);
}

fn expectFile(arena: Allocator, io: Io, dir: Dir, path: []const u8, expected: []const u8) !void {
    const bytes = try dir.readFileAlloc(io, path, arena, .limited(1024));
    defer arena.free(bytes);
    try testing.expectEqualStrings(expected, bytes);
}

fn assertEmpty(io: Io, dir: Dir) !void {
    const listing = try dir.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false });
    defer listing.close(io);
    var iter = listing.iterate();
    try testing.expect((try iter.next(io)) == null);
}
