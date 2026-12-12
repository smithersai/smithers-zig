//! Private filesystem, sandbox evidence and isolated SQLite/PostgreSQL tests.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const artifacts = @import("../artifacts.zig");
const hash = @import("../crypto.zig").Digest.standard;
const archive = @import("../time_travel/archive_migrations.zig");
const checkout = @import("../jj_wasm/simple/checkout_apply.zig");
const attempt = @import("action_attempt.zig");
const boundary = @import("action_boundary.zig");
const native = @import("step_boundary_native.zig");
const manifest = @import("step_boundary_native_wire.zig");
const snapshot = @import("step_boundary_tree_snapshot.zig");
const tree = @import("step_boundary_tree.zig");
const receipt = @import("step_boundary_tree_receipt.zig");
const copy_back = @import("step_boundary_copy_back.zig");
const copy_journal = @import("step_boundary_copy_back_journal.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const testing = std.testing;
const actor: runs.OwnerId = .{ .host_id = "copy-back-fixture", .pid = 42, .nonce = "owner" };
const flow = "Copy-back fixture";
const source = "copy-back/fixture";
const time = 65_100;
const reference = "sealed-mediation";
const input_bytes = "seeded input fixture";
const removed = "old removal";
const host_old = "unobserved existing output";
const first = "new first file";
const installed = "new nested output";
const oracle_bundle = "key1_31a783a7c0dac2eb7a93f0541d1e3b2050e570ebfb8ba93f3910b3bd6788da42";

pub fn verify(writer: *db.DurableWriter, private: Dir) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    const io = writer.io;
    const name = if (writer.client.dialect == .sqlite) "step-copy-back-sqlite" else "step-copy-back-postgres";
    const dir = try fresh(io, private, name);
    defer private.deleteTree(io, name) catch |err| std.log.err("copy-back fixture cleanup: {s}", .{@errorName(err)});
    defer dir.close(io);
    try scenario(writer, dir, "copy-backed", .interrupt_and_resume);
    try scenario(writer, dir, "copy-back-owner", .stale_owner);
    try scenario(writer, dir, "copy-back-generation", .stale_generation);
}

fn scenario(writer: *db.DurableWriter, private: Dir, run: []const u8, race: enum { interrupt_and_resume, stale_owner, stale_generation }) !void {
    const io = writer.io;
    const allocator = writer.allocator;
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    const arena = temporary.allocator();
    const folder = try fresh(io, private, run);
    defer folder.close(io);
    const dest = try fresh(io, folder, "dest");
    defer dest.close(io);
    const sandbox = try fresh(io, folder, "sandbox");
    defer sandbox.close(io);
    const staging = try fresh(io, folder, "staging");
    defer staging.close(io);
    try dest.createDir(io, "sub", .fromMode(0o755));
    try sandbox.createDir(io, "sub", .fromMode(0o755));
    const rt = artifacts.runtime(io, hash);
    const options: artifacts.filesystem.Options = .{ .max_blob_bytes = .limited(1024 * 1024) };
    var outputs = try artifacts.filesystem.FileStore.open(rt, folder, "outputs", options);
    defer outputs.deinit(rt);
    var baselines = try artifacts.filesystem.FileStore.open(rt, folder, "baselines", options);
    defer baselines.deinit(rt);
    var checkpoint = try artifacts.filesystem.FileStore.open(rt, folder, "checkpoint", options);
    defer checkpoint.deinit(rt);
    const digested = try hash.digest(input_bytes);
    const descriptor: boundary.Descriptor = .{
        .mode = .hard,
        .reads = &.{.{ .path = "source.txt", .digest = &digested }},
        .writes = &.{ .{ .path = "first.txt" }, .{ .path = "sub/out.txt" } },
        .removes = &.{"zz-remove.txt"},
    };
    var fix: Fixture = .{ .writer = writer, .destination = dest, .sandbox = sandbox };
    const capture: native.Native = .{
        .workspace = .{ .root = dest },
        .confinement = .{ .context = &fix, .check = Fixture.checkDest },
        .store = outputs.store(),
        .baselines = baselines.store(),
        .digest = hash,
    };
    var service: copy_back.Controller = .{
        .settlement = fix.store(&capture),
        .staging = staging,
        .checkpoint = &checkpoint,
        .rename = .{ .context = &fix, .rename = Fixture.rename },
        .sync = .{ .context = &fix, .sync = Fixture.sync },
    };
    const request = try fix.request(descriptor, run);
    try put(dest, io, "source.txt", input_bytes, 0o644);
    try put(dest, io, "sub/out.txt", host_old, 0o755);
    try put(dest, io, "zz-remove.txt", removed, 0o644);
    try put(sandbox, io, "source.txt", input_bytes, 0o600);
    try put(sandbox, io, "zz-remove.txt", removed, 0o600);
    var opened = try service.settlement.boundary_store.prepare(allocator, request);
    defer opened.deinit();
    const prepared = (boundary.recordOf(opened.value) orelse return error.FixtureFailed).preparation orelse return error.FixtureFailed;

    const scope: tree.Scope = .{
        .dispatch_digest = try hash.digest(&(try request.invocation.key.encode())),
        .generation = request.fence.generation,
        .attempt = request.invocation.number,
    };
    const view: tree.View = .{
        .workspace = .{ .root = sandbox },
        .lease = .{ .context = &fix, .check = Fixture.checkSandbox },
        .digest = hash,
    };
    var before = try view.capture(allocator, io, scope, .before);
    defer before.deinit();
    try put(sandbox, io, "first.txt", first, 0o600);
    try put(sandbox, io, "sub/out.txt", installed, 0o600);
    try sandbox.deleteFile(io, "zz-remove.txt");
    var after = try view.capture(allocator, io, scope, .after);
    defer after.deinit();

    const events: []const tree.Event = &.{
        .{ .read = .{ .path = "source.txt", .digest = try hash.hash(input_bytes) } },
        .{ .write = .{ .path = "first.txt", .digest = try hash.hash(first), .size = first.len } },
        .{ .write = .{ .path = "sub/out.txt", .digest = try hash.hash(installed), .size = installed.len } },
        .{ .remove = "zz-remove.txt" },
    };
    const files: []const manifest.Output = &.{
        .{ .path = "first.txt", .digest = .{ .bytes = try hash.hash(first) }, .size_bytes = first.len, .content_base64 = try manifest.encodeBase64(arena, first) },
        .{ .path = "sub/out.txt", .digest = try capture.store.put(rt, arena, installed), .size_bytes = installed.len },
        .{ .path = "zz-remove.txt" },
    };
    const input: receipt.Input = .{
        .request = request,
        .prepared = prepared,
        .before = &before,
        .after = &after,
        .trace = .{ .scope = scope, .events = events },
        .destination = try capture.workspace.identity(io),
        .captured = .{
            .proof = .partial,
            .declared_outputs = try manifest.materialized(arena, files),
            .diff_identity = try manifest.diffIdentity(arena, hash, files),
        },
        .result_json = "{ \"ordinary\": 42 }",
    };
    const claims = try service.settlement.describe(arena, io, input);
    const ticket = try copy_back.Ticket.fromClaims(arena, hash, claims);
    const id = ticket.id;
    fix.mediation = claims.mediation;
    const verifier = service.verifiers();
    try testing.expectError(error.UnauthenticatedReceipt, verifier.copy_back(verifier.context, arena, io, "fake"));
    try testing.expectError(error.ReceiptUnavailable, verifier.preflight(verifier.context, arena, io, &id));
    try testing.expectError(error.UnauthenticatedReceipt, service.apply(allocator, input, "fake"));
    fix.mediation.?.effect_count = 1;
    try testing.expectError(error.MediationReceiptMismatch, service.apply(allocator, input, reference));
    fix.mediation = claims.mediation;
    try testing.expectError(error.FileNotFound, dest.statFile(io, "first.txt", .{ .follow_symlinks = false }));
    service.reserved_paths = &.{"SUB"};
    try testing.expectError(error.UnsafePath, service.apply(allocator, input, reference));
    service.reserved_paths = &.{};
    // A foreign alias cannot be followed even if the requested digest is
    // already present at the alias's target.
    try dest.deleteFile(io, "sub/out.txt");
    try dest.symLink(io, "../source.txt", "sub/out.txt", .{});
    try testing.expectError(error.UnsafePath, service.apply(allocator, input, reference));
    try expectFile(arena, io, dest, "source.txt", input_bytes);
    try dest.deleteFile(io, "sub/out.txt");
    try put(dest, io, "sub/out.txt", host_old, 0o755);
    {
        const lease = try copy_journal.Journal.acquire(io, .{
            .workspace = capture.workspace,
            .stage_root = staging,
            .rename = .{},
            .sync = .{},
        }, hash);
        defer lease.release();
        try testing.expectError(error.WorkspaceCommitBusy, service.apply(allocator, input, reference));
    }

    // A late preimage conflict prevents even the first sorted file write.
    try put(dest, io, "zz-remove.txt", "foreign content", 0o644);
    try testing.expectError(error.MaterializationConflict, service.apply(allocator, input, reference));
    try testing.expectError(error.FileNotFound, dest.statFile(io, "first.txt", .{ .follow_symlinks = false }));
    try expectFile(arena, io, dest, "sub/out.txt", host_old);
    try expectFile(arena, io, dest, "zz-remove.txt", "foreign content");
    try put(dest, io, "zz-remove.txt", removed, 0o644);

    // The second exchange physically reaches the workspace, then a failed
    // directory sync leaves its displaced preimage private for recovery.
    fix.interrupt_after_exchange = true;
    try testing.expectError(error.RecoveryRequired, service.apply(allocator, input, reference));
    try expectFile(arena, io, dest, "first.txt", first);
    try expectFile(arena, io, dest, "sub/out.txt", installed);
    try expectFile(arena, io, dest, "zz-remove.txt", removed);
    try testing.expectError(error.ReceiptUnavailable, verifier.copy_back(verifier.context, arena, io, &id));

    if (race != .interrupt_and_resume) {
        const expected: copy_back.Error = switch (race) {
            .interrupt_and_resume => return error.FixtureFailed,
            .stale_owner => failure: {
                const released = try fix.runsStore().apply(run, .{ .release = .{ .to = .suspended, .owner = actor } });
                try testing.expectEqual(.transitioned, released.release);
                break :failure error.FenceLost;
            },
            .stale_generation => failure: {
                var key: Rewind = .{ .run = run };
                try writer.write(.{ .context = &key, .run = rewind });
                break :failure error.GenerationChanged;
            },
        };
        try testing.expectError(expected, service.recover(allocator, request, prepared, null));
        try expectFile(arena, io, dest, "zz-remove.txt", removed);
        try testing.expectError(error.ReceiptUnavailable, verifier.copy_back(verifier.context, arena, io, &id));
        return;
    }

    // A noncooperating change is preserved on interrupted recovery. A
    // different attempt cannot acquire the incomplete ticket's workspace.
    try put(dest, io, "zz-remove.txt", "independent value", 0o644);
    try testing.expectError(error.RecoveryRequired, service.recover(allocator, request, prepared, null));
    try expectFile(arena, io, dest, "zz-remove.txt", "independent value");
    try put(dest, io, "zz-remove.txt", removed, 0o644);
    const stranger = try fix.request(descriptor, "foreign-copy-back");
    // A boundary preparation is required before the ticket is inspected.
    var foreign = try service.settlement.boundary_store.prepare(allocator, stranger);
    defer foreign.deinit();
    const other = (boundary.recordOf(foreign.value) orelse return error.FixtureFailed).preparation orelse return error.FixtureFailed;
    try testing.expectError(error.CopyBackNotAdmitted, service.recover(allocator, stranger, other, .{ .id = id }));

    const artifact = try hash.digest(installed);
    const original_blob = try std.fmt.allocPrint(arena, "outputs/{s}/{s}", .{ artifact[0..2], &artifact });
    try folder.deleteFile(io, original_blob);
    const recovered = try service.recover(allocator, request, prepared, null);
    _ = try capture.store.put(rt, arena, installed);
    try testing.expectEqualStrings(&id, &recovered.id);
    try testing.expectError(error.FileNotFound, dest.statFile(io, "zz-remove.txt", .{ .follow_symlinks = false }));
    const info = try capture.workspace.probe.stat(capture.workspace.probe.context, io, dest.handle, null);
    try testing.expectEqual(.directory, info.kind);
    try testing.expectEqual(@as(std.posix.mode_t, 0o755), (try dest.statFile(io, "sub/out.txt", .{})).permissions.toMode() & 0o777);
    const preflight = try verifier.preflight(verifier.context, arena, io, &id);
    try testing.expectEqual(@as(usize, 3), preflight.installations.len);
    try testing.expectEqual(try hash.hash(host_old), preflight.installations[1].before.?);
    try testing.expectEqual(try hash.hash(installed), preflight.installations[1].after.?);
    const completed = try verifier.copy_back(verifier.context, arena, io, &id);
    try testing.expectEqual(@as(u32, 0), completed.rebases);
    try testing.expectEqualStrings(&claims.manifest, &completed.manifest);
    try testing.expectEqualStrings(oracle_bundle, &completed.bundle.text());
    const retried = try service.recover(allocator, request, prepared, recovered);
    try testing.expectEqualStrings(&recovered.id, &retried.id);
    // Integrate the authenticated physical ticket with the live receipt
    // adapter and replayable terminal AttemptStore result.
    var promotion = service.settlement;
    promotion.verifiers = verifier;
    var done = try promotion.settle(allocator, .{ .input = input, .references = .{
        .mediation = reference,
        .preflight = &id,
        .copy_back = &id,
    } });
    defer done.deinit();
    try testing.expectEqualStrings(input.result_json.?, done.value.finished.state.succeeded.?);
    try testing.expect(std.mem.indexOf(u8, done.value.finished.metadata_json, "\"wholeTreeWritesVerified\":true") != null);
}

const Fixture = struct {
    writer: *db.DurableWriter,
    destination: Dir,
    sandbox: Dir,
    mediation: ?receipt.commitments.Mediation = null,
    interrupt_after_exchange: bool = false,
    interrupt_sync: bool = false,

    fn store(fix: *Fixture, capture: *const native.Native) receipt.Store {
        const history: attempt.History = .{
            .source = source,
            .store = .{ .writer = fix.writer, .consensus = .sql },
            .services = .{ .clock = .{ .context = null, .now = eventTime }, .digest = hash, .redactor = .structural },
        };
        const clock = fix.runsStore().clock;
        return .{
            .boundary_store = .{
                .attempts = .{ .history = history, .clock = clock, .consensus = .sql },
                .publisher = .{ .journal_store = history.store, .journal_services = history.services, .clock = clock, .consensus = .sql },
                .host = capture.service(),
            },
            .capture = capture,
            .verifiers = .{ .context = fix, .mediation = mediate, .preflight = noPreflight, .copy_back = noCopyBack },
        };
    }

    fn runsStore(fix: *Fixture) runs.Store {
        return .{ .writer = fix.writer, .clock = .{ .context = null, .now_ms = runTime }, .consensus = .sql, .transitions = .none };
    }

    fn request(fix: *Fixture, descriptor: boundary.Descriptor, run: []const u8) !boundary.Request {
        const store_runs = fix.runsStore();
        try testing.expectEqual(.created, try store_runs.apply(run, .{ .create = "{\"version\":1,\"flowName\":\"" ++ flow ++ "\",\"payload\":{}}" }));
        var before = try store_runs.get(fix.writer.allocator, run);
        defer before.deinit();
        const claimed = try store_runs.apply(run, .{ .claim_and_own = .{ .claim = .{ .expected = before.row.snapshot, .claimant = actor, .now_ms = time } } });
        try testing.expectEqual(.activated, claimed.claim_and_own);
        return .{
            .fence = .{ .scope = .{ .execution = run, .flow = flow, .owner = actor }, .generation = 0 },
            .invocation = .{ .run = run, .flow = flow, .tier = .sealed, .number = 1, .key = .{ .hash = @splat('d') } },
            .descriptor = descriptor,
        };
    }

    fn rename(context: ?*anyopaque, io: Io, from: Dir, name: []const u8, to: Dir, target: []const u8, kind: checkout.RenameKind) checkout.RenameError!void {
        const fix = data(context) orelse return error.RenameFailed;
        const real: checkout.Rename = .{};
        try real.rename(real.context, io, from, name, to, target, kind);
        if (fix.interrupt_after_exchange and kind == .exchange and std.mem.eql(u8, target, "out.txt")) {
            fix.interrupt_after_exchange = false;
            fix.interrupt_sync = true;
        }
    }

    fn sync(context: ?*anyopaque, io: Io, dir: Dir) checkout.Error!void {
        const fix = data(context) orelse return error.DirectorySyncUnsupported;
        if (fix.interrupt_sync) {
            fix.interrupt_sync = false;
            return error.DirectorySyncUnsupported;
        }
        const real: checkout.SyncDirectory = .{};
        return real.sync(real.context, io, dir);
    }

    fn mediate(context: ?*anyopaque, _: Allocator, _: Io, name: []const u8) receipt.VerifyError!receipt.commitments.Mediation {
        const fix = data(context) orelse return error.ReceiptUnavailable;
        if (!std.mem.eql(u8, name, reference)) return error.UnauthenticatedReceipt;
        return fix.mediation orelse error.ReceiptUnavailable;
    }

    fn noPreflight(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) receipt.VerifyError!receipt.commitments.Preflight {
        return error.ReceiptUnavailable;
    }

    fn noCopyBack(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) receipt.VerifyError!receipt.commitments.CopyBack {
        return error.ReceiptUnavailable;
    }

    fn checkDest(context: ?*anyopaque, io: Io, dir: Dir, _: native.Access) (Io.Cancelable || error{UnsupportedBoundary})!void {
        const fix = data(context) orelse return error.UnsupportedBoundary;
        try io.checkCancel();
        if (fix.destination.handle != dir.handle) return error.UnsupportedBoundary;
    }

    fn checkSandbox(context: ?*anyopaque, io: Io, dir: Dir, _: tree.Scope, _: snapshot.Phase) (Io.Cancelable || error{UnsupportedBoundary})!void {
        const fix = data(context) orelse return error.UnsupportedBoundary;
        try io.checkCancel();
        if (fix.sandbox.handle != dir.handle) return error.UnsupportedBoundary;
    }

    fn data(context: ?*anyopaque) ?*Fixture {
        return @ptrCast(@alignCast(context orelse return null));
    }
};

fn runTime(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return time;
}

fn eventTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return time;
}

const Rewind = struct { run: []const u8 };

fn rewind(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    const active: *const Rewind = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => "INSERT INTO flows_journal_generations(run_id,generation,after_seq) VALUES(?1,1,-1)",
        .postgres => "INSERT INTO flows_journal_generations(run_id,generation,after_seq) VALUES($1,1,-1)",
    };
    _ = try tx.execute(sql, &.{.{ .text = active.run }}, null);
}

fn fresh(io: Io, parent: Dir, name: []const u8) !Dir {
    try parent.createDir(io, name, .fromMode(0o700));
    return parent.openDir(io, name, .{ .follow_symlinks = false });
}

fn put(dir: Dir, io: Io, name: []const u8, bytes: []const u8, mode: std.posix.mode_t) !void {
    const file = try dir.createFile(io, name, .{ .permissions = .fromMode(mode) });
    defer file.close(io);
    try file.setPermissions(io, .fromMode(mode));
    if (try file.writePositional(io, &.{bytes}, 0) != bytes.len) return error.FixtureFailed;
}

fn expectFile(arena: Allocator, io: Io, dir: Dir, name: []const u8, expected: []const u8) !void {
    const value = try dir.readFileAlloc(io, name, arena, .limited(1024));
    defer arena.free(value);
    try testing.expectEqualStrings(expected, value);
}
