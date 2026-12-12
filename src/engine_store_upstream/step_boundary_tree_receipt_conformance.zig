//! Synthetic mediation/preflight/copy-back authorities over isolated SQL and
//! real read-only tree snapshots, manifest bytes, and an on-disk CAS.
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
const snapshot = @import("step_boundary_tree_snapshot.zig");
const tree = @import("step_boundary_tree.zig");
const receipt = @import("step_boundary_tree_receipt.zig");
const wire = receipt.commitments;

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const testing = std.testing;
const actor: runs.OwnerId = .{ .host_id = "receipt-fixture", .pid = 91, .nonce = "first" };
const flow = "Whole tree receipt fixture";
const source = "tree-receipt/node/example";
const timestamp = 31_650;
const current_result = "{ \"fixture\": 17 }";
const read_bytes = "declared input";
const stale_bytes = "old removal";
const old_output = "previous unseeded output";
const written = "recovered postimage";
const references: receipt.References = .{ .mediation = "mediated", .preflight = "prepared", .copy_back = "copied" };
// Pinned WorkspaceSandbox.bundleIdentity and ActionPersistence.attemptSource.
const oracle_bundle = "key1_6ac5d7ebbde89f0e808c3a9ed15c15e2c1e42bae41e418d2f325a855d84fc4e4";
const oracle_step = "485e40f9012e9211a563371aa464871c48a9062b9949dd643a44f79f15dd4c94";

pub fn verify(writer: *db.DurableWriter, private: Dir) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    const io = writer.io;
    const name = if (writer.client.dialect == .sqlite) "tree-receipt-sqlite" else "tree-receipt-postgres";
    try private.createDir(io, name, .fromMode(0o700));
    defer private.deleteTree(io, name) catch |err| std.log.err("receipt fixture cleanup: {s}", .{@errorName(err)});
    const folder = try private.openDir(io, name, .{ .follow_symlinks = false });
    defer folder.close(io);
    try scenario(writer, folder, "tree-valid", .success);
    try scenario(writer, folder, "tree-stale", .generation);
    try scenario(writer, folder, "tree-fence", .owner);
}

fn scenario(writer: *db.DurableWriter, parent: Dir, run: []const u8, effect: Fixture.Drift) !void {
    const allocator = writer.allocator;
    const io = writer.io;
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    const scratch = temporary.allocator();
    const folder = try fresh(io, parent, run);
    defer folder.close(io);
    const destination = try fresh(io, folder, "destination");
    defer destination.close(io);
    const sandbox = try fresh(io, folder, "sandbox");
    defer sandbox.close(io);
    const rt = artifacts.runtime(io, hash);
    var objects = try artifacts.filesystem.FileStore.open(rt, folder, "outputs", .{ .max_blob_bytes = .limited(1024 * 1024) });
    defer objects.deinit(rt);
    var baseline_store = try artifacts.filesystem.FileStore.open(rt, folder, "baselines", .{ .max_blob_bytes = .limited(1024 * 1024) });
    defer baseline_store.deinit(rt);

    const read = try hash.digest(read_bytes);
    const descriptor: boundary.Descriptor = .{
        .mode = .hard,
        .reads = &.{.{ .path = "source.txt", .digest = &read }},
        .writes = &.{.{ .path = "result.txt" }},
        .removes = &.{"stale.txt"},
    };
    var fixture: Fixture = .{ .writer = writer, .run = run, .dest = destination, .sandbox = sandbox };
    const capture: native.Native = .{
        .workspace = .{ .root = destination },
        .confinement = .{ .context = &fixture, .check = Fixture.confined },
        .store = objects.store(),
        .baselines = baseline_store.store(),
        .digest = hash,
        .limits = .{ .inline_bytes = 0, .total_inline_bytes = 0 },
    };
    const service = fixture.store(&capture);
    const request = try fixture.request(descriptor);
    try put(destination, io, "source.txt", read_bytes);
    try put(destination, io, "result.txt", old_output);
    try put(destination, io, "stale.txt", stale_bytes);
    var ready = try service.boundary_store.prepare(allocator, request);
    defer ready.deinit();
    const prepared = (boundary.recordOf(ready.value) orelse return error.FixtureFailed).preparation orelse return error.FixtureFailed;

    const scope: tree.Scope = .{
        .dispatch_digest = try hash.digest(&(try request.invocation.key.encode())),
        .generation = request.fence.generation,
        .attempt = request.invocation.number,
    };
    const view: tree.View = .{ .workspace = .{ .root = sandbox }, .lease = .{ .context = &fixture, .check = Fixture.snapshotLease }, .digest = hash };
    try put(sandbox, io, "source.txt", read_bytes);
    try put(sandbox, io, "stale.txt", stale_bytes);
    var before = try view.capture(allocator, io, scope, .before);
    defer before.deinit();
    try put(sandbox, io, "result.txt", written);
    try sandbox.deleteFile(io, "stale.txt");
    var after = try view.capture(allocator, io, scope, .after);
    defer after.deinit();
    // The fixture's explicit mutations play the role of the separately
    // trusted copy-back controller. No sandbox or action code is executed.
    try put(destination, io, "result.txt", written);
    try destination.deleteFile(io, "stale.txt");
    const service_host = capture.service();
    const evidence = try service_host.settle(service_host.context, scratch, io, request, prepared);
    if (evidence != .settled) return error.FixtureFailed;

    const events: []const tree.Event = &.{
        .{ .read = .{ .path = "source.txt", .digest = try hash.hash(read_bytes) } },
        .{ .write = .{ .path = "result.txt", .digest = try hash.hash(written), .size = written.len } },
        .{ .remove = "stale.txt" },
    };
    const input: receipt.Input = .{
        .request = request,
        .prepared = prepared,
        .before = &before,
        .after = &after,
        .trace = .{ .scope = scope, .events = events },
        .destination = try capture.workspace.identity(io),
        .captured = evidence.settled,
        .result_json = current_result,
    };
    const described = try service.describe(allocator, io, input);
    var targets = [_]wire.Installation{
        .{ .path = "result.txt", .before = try hash.hash(old_output), .after = try hash.hash(written) },
        .{ .path = "stale.txt", .before = try hash.hash(stale_bytes), .after = null },
    };
    fixture.mediation = described.mediation;
    fixture.preflight = .{
        .dispatch = described.mediation.dispatch,
        .mediation = try wire.mediation(scratch, hash, described.mediation),
        .destination = input.destination,
        .installations = &targets,
    };
    fixture.copy_back = .{
        .dispatch = described.mediation.dispatch,
        .preflight = try wire.preflight(scratch, hash, fixture.preflight.?),
        .destination = input.destination,
        .bundle = try wire.bundle(scratch, hash, &targets),
        .manifest = described.manifest,
        .rebases = 1,
    };
    const command: receipt.Request = .{ .input = input, .references = references };
    if (effect != .success) {
        fixture.drift = effect;
        const expected: receipt.Error = if (effect == .generation) error.GenerationChanged else error.FenceLost;
        try testing.expectError(expected, service.settle(allocator, command));
        try fixture.expectUnfinished(request);
        try testing.expectEqual(@as(usize, 3), fixture.receipts_read);
        return;
    }

    const true_mediation = fixture.mediation.?;
    fixture.mediation.?.transcript = @splat('a');
    try testing.expectError(error.MediationReceiptMismatch, service.settle(allocator, command));
    try testing.expectEqual(@as(usize, 1), fixture.receipts_read);
    fixture.mediation = true_mediation;
    var substituted = command;
    substituted.input.result_json = "null";
    try testing.expectError(error.MediationReceiptMismatch, service.settle(allocator, substituted));
    var stale_prepared = command;
    stale_prepared.input.prepared.handle = "other-preparation";
    try testing.expectError(error.PreparationNotAdmitted, service.settle(allocator, stale_prepared));

    const correct = targets[1].before;
    targets[1].before = null;
    try testing.expectError(error.PreflightReceiptMismatch, service.settle(allocator, command));
    targets[1].before = correct;
    const installed = fixture.copy_back.?;
    fixture.copy_back.?.manifest = @splat('b');
    try testing.expectError(error.CopyBackReceiptMismatch, service.settle(allocator, command));
    fixture.copy_back = installed;

    const artifact_digest = try hash.digest(written);
    const relative_blob = try std.fmt.allocPrint(scratch, "outputs/{s}/{s}", .{ artifact_digest[0..2], &artifact_digest });
    try folder.deleteFile(io, relative_blob);
    try testing.expectError(error.UnverifiedArtifact, service.settle(allocator, command));
    _ = try capture.store.put(rt, scratch, written);
    try fixture.expectUnfinished(request);

    fixture.refuse_copy_back_event = true;
    try testing.expectError(error.InvalidEvent, service.settle(allocator, command));
    try fixture.expectUnfinished(request);
    fixture.refuse_copy_back_event = false;

    fixture.installations_to_reuse = &targets;
    var done = try service.settle(allocator, command);
    defer done.deinit();
    try testing.expect(done.value == .finished);
    try testing.expectEqualStrings(current_result, done.value.finished.state.succeeded.?);
    try testing.expect(std.mem.indexOf(u8, done.value.finished.metadata_json, "\"wholeTreeWritesVerified\":true") != null);
    try testing.expect(std.mem.indexOf(u8, done.value.finished.metadata_json, "\"hermeticReadsVerified\":true") != null);
    try fixture.expectEvents("flows.engine.diff-bundle-captured", 1);
    try fixture.expectEvents("flows.engine.copy-back-settled", 1);
    try fixture.expectEvents("flows.engine.attempt-finished", 1);
    try fixture.expectOracleAudit();
    const cached = try service.boundary_store.publishCompletion(allocator, request, capture.artifactEvidence());
    try testing.expect(cached != null and cached.?.outcome == .inserted);
    try testing.expectError(error.SettlementAlreadyRecorded, service.settle(allocator, command));
}

const Fixture = struct {
    writer: *db.DurableWriter,
    run: []const u8,
    dest: Dir,
    sandbox: Dir,
    mediation: ?wire.Mediation = null,
    preflight: ?wire.Preflight = null,
    copy_back: ?wire.CopyBack = null,
    installations_to_reuse: ?[]wire.Installation = null,
    refuse_copy_back_event: bool = false,
    drift: Drift = .success,
    receipts_read: usize = 0,

    const Drift = enum { success, owner, generation };

    fn store(self: *Fixture, capture: *const native.Native) receipt.Store {
        const history: attempt.History = .{
            .source = source,
            .store = .{ .writer = self.writer, .consensus = .sql },
            .services = .{
                .clock = .{ .context = null, .now = eventTime },
                .digest = hash,
                .redactor = .{ .context = self, .apply_fn = redact },
            },
        };
        const clock = self.runStore().clock;
        return .{
            .boundary_store = .{
                .attempts = .{ .history = history, .clock = clock, .consensus = .sql },
                .publisher = .{ .journal_store = history.store, .journal_services = history.services, .clock = clock, .consensus = .sql },
                .host = capture.service(),
            },
            .capture = capture,
            .verifiers = .{ .context = self, .mediation = readMediation, .preflight = readPreflight, .copy_back = readInstalled },
        };
    }

    fn runStore(self: *Fixture) runs.Store {
        return .{
            .writer = self.writer,
            .clock = .{ .context = null, .now_ms = runTime },
            .consensus = .sql,
            .transitions = .none,
        };
    }

    fn request(self: *Fixture, descriptor: boundary.Descriptor) !boundary.Request {
        const store_runs = self.runStore();
        try testing.expectEqual(.created, try store_runs.apply(self.run, .{ .create = "{\"version\":1,\"flowName\":\"" ++ flow ++ "\",\"payload\":{}}" }));
        var before = try store_runs.get(self.writer.allocator, self.run);
        defer before.deinit();
        const claimed = try store_runs.apply(self.run, .{ .claim_and_own = .{ .claim = .{ .expected = before.row.snapshot, .claimant = actor, .now_ms = timestamp } } });
        try testing.expectEqual(.activated, claimed.claim_and_own);
        return .{
            .fence = .{ .scope = .{ .execution = self.run, .flow = flow, .owner = actor }, .generation = 0 },
            .invocation = .{ .run = self.run, .flow = flow, .tier = .sealed, .number = 1, .key = .{ .hash = @splat('d') } },
            .descriptor = descriptor,
        };
    }

    fn readMediation(context: ?*anyopaque, _: Allocator, _: Io, reference: []const u8) receipt.VerifyError!wire.Mediation {
        const self = data(context) orelse return error.ReceiptUnavailable;
        if (!std.mem.eql(u8, reference, references.mediation)) return error.UnauthenticatedReceipt;
        self.receipts_read += 1;
        return self.mediation orelse error.ReceiptUnavailable;
    }

    fn readPreflight(context: ?*anyopaque, _: Allocator, _: Io, reference: []const u8) receipt.VerifyError!wire.Preflight {
        const self = data(context) orelse return error.ReceiptUnavailable;
        if (!std.mem.eql(u8, reference, references.preflight)) return error.UnauthenticatedReceipt;
        self.receipts_read += 1;
        return self.preflight orelse error.ReceiptUnavailable;
    }

    fn readInstalled(context: ?*anyopaque, _: Allocator, _: Io, reference: []const u8) receipt.VerifyError!wire.CopyBack {
        const self = data(context) orelse return error.ReceiptUnavailable;
        if (!std.mem.eql(u8, reference, references.copy_back)) return error.UnauthenticatedReceipt;
        self.receipts_read += 1;
        switch (self.drift) {
            .success => {},
            .owner => {
                const released = self.runStore().apply(self.run, .{ .release = .{ .to = .suspended, .owner = actor } }) catch return error.ReceiptUnavailable;
                if (released.release != .transitioned) return error.ReceiptUnavailable;
            },
            .generation => self.writer.write(.{ .context = self, .run = rewind }) catch return error.ReceiptUnavailable,
        }
        if (self.installations_to_reuse) |entries| entries[0].before = entries[0].after;
        return self.copy_back orelse error.ReceiptUnavailable;
    }

    fn rewind(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const self = data(context) orelse return error.InvalidStatement;
        const sql = switch (tx.writer.client.dialect) {
            .sqlite => "INSERT INTO flows_journal_generations(run_id,generation,after_seq) VALUES(?1,1,-1)",
            .postgres => "INSERT INTO flows_journal_generations(run_id,generation,after_seq) VALUES($1,1,-1)",
        };
        _ = try tx.execute(sql, &.{.{ .text = self.run }}, null);
    }

    fn expectUnfinished(self: *Fixture, request_value: boundary.Request) !void {
        try self.expectEvents("flows.engine.diff-bundle-captured", 0);
        try self.expectEvents("flows.engine.copy-back-settled", 0);
        try self.expectEvents("flows.engine.attempt-finished", 0);
        const store_attempts: attempt.Store = .{ .history = .{
            .source = source,
            .store = .{ .writer = self.writer, .consensus = .sql },
            .services = .{ .clock = .{ .context = null, .now = eventTime }, .redactor = .structural, .digest = hash },
        }, .clock = self.runStore().clock, .consensus = .sql };
        var observed = try store_attempts.apply(self.writer.allocator, request_value.invocation, .observe);
        defer observed.deinit();
        try testing.expect(observed.value.observed.state == .running and observed.value.observed.preparation != null);
    }

    fn expectEvents(self: *Fixture, event_type: []const u8, expected: i64) !void {
        const sql = switch (self.writer.client.dialect) {
            .sqlite => "SELECT count(*) FROM flows_journal_events WHERE run_id=?1 AND event_type=?2",
            .postgres => "SELECT count(*) FROM flows_journal_events WHERE run_id=$1 AND event_type=$2",
        };
        var count: ?i64 = null;
        try self.writer.query(sql, &.{ .{ .text = self.run }, .{ .text = event_type } }, .{ .context = &count, .row = countRow });
        try testing.expectEqual(@as(?i64, expected), count);
    }

    fn expectOracleAudit(self: *Fixture) !void {
        const select = "SELECT event_type,source_id,source_seq,payload_json,meta_json FROM flows_journal_events";
        const sql = switch (self.writer.client.dialect) {
            .sqlite => select ++ " WHERE run_id=?1",
            .postgres => select ++ " WHERE run_id=$1",
        };
        var read: usize = 0;
        try self.writer.query(sql ++ " AND event_type IN ('flows.engine.diff-bundle-captured','flows.engine.copy-back-settled') ORDER BY seq", &.{.{ .text = self.run }}, .{ .context = &read, .row = checkAuditRow });
        try testing.expectEqual(@as(usize, 2), read);
    }

    fn confined(context: ?*anyopaque, io: Io, dir: Dir, _: native.Access) (Io.Cancelable || error{UnsupportedBoundary})!void {
        const self = data(context) orelse return error.UnsupportedBoundary;
        try io.checkCancel();
        if (self.dest.handle != dir.handle) return error.UnsupportedBoundary;
    }

    fn snapshotLease(context: ?*anyopaque, io: Io, dir: Dir, _: tree.Scope, _: snapshot.Phase) (Io.Cancelable || error{UnsupportedBoundary})!void {
        const self = data(context) orelse return error.UnsupportedBoundary;
        try io.checkCancel();
        if (self.sandbox.handle != dir.handle) return error.UnsupportedBoundary;
    }

    fn redact(context: ?*anyopaque, allocator: Allocator, value: std.json.Value, budget: usize) journal.JournalError!std.json.Value {
        const self = data(context) orelse return error.InvalidEvent;
        if (self.refuse_copy_back_event and value == .object and value.object.contains("rebases")) return error.InvalidEvent;
        return journal.Redactor.structural.apply(allocator, value, budget);
    }

    fn data(context: ?*anyopaque) ?*Fixture {
        return @ptrCast(@alignCast(context orelse return null));
    }
};

fn runTime(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return timestamp;
}

fn eventTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return timestamp;
}

fn fresh(io: Io, parent: Dir, name: []const u8) !Dir {
    try parent.createDir(io, name, .fromMode(0o700));
    return parent.openDir(io, name, .{ .follow_symlinks = false });
}

fn put(dir: Dir, io: Io, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{ .permissions = .fromMode(0o600) });
    defer file.close(io);
    try file.setPermissions(io, .fromMode(0o600));
    if (try file.writePositional(io, &.{bytes}, 0) != bytes.len) return error.FixtureFailed;
}

fn countRow(context: ?*anyopaque, columns: []const db.Field) db.DatabaseError!void {
    const count: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (count.* != null or columns.len != 1 or columns[0].value != .integer) return error.Schema;
    count.* = columns[0].value.integer;
}

fn checkAuditRow(context: ?*anyopaque, columns: []const db.Field) db.DatabaseError!void {
    const read: *usize = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (read.* > 1 or columns.len != 5 or columns[0].value != .text or columns[1].value != .text or
        columns[2].value != .integer or columns[3].value != .text or columns[4].value != .text) return error.Schema;
    const types = [_][]const u8{ "flows.engine.diff-bundle-captured", "flows.engine.copy-back-settled" };
    const prefix = source ++ ":attempt:" ++ oracle_step ++ ":1:";
    const ids = [_][]const u8{ prefix ++ "diff-bundle:" ++ oracle_bundle, prefix ++ "copy-back:" ++ oracle_bundle };
    const payloads = [_][]const u8{
        "{\"attempt\":1,\"bundleIdentity\":\"" ++ oracle_bundle ++ "\",\"changedPaths\":[\"result.txt\",\"stale.txt\"],\"deviations\":[],\"runId\":\"tree-valid\",\"stepKeyDigest\":\"" ++ oracle_step ++ "\"}",
        "{\"attempt\":1,\"bundleIdentity\":\"" ++ oracle_bundle ++ "\",\"dispatched\":[],\"queued\":[],\"rebases\":1,\"runId\":\"tree-valid\",\"stepKeyDigest\":\"" ++ oracle_step ++ "\"}",
    };
    const meta = "{\"cacheKey\":\"" ++ oracle_step ++ "\",\"lineageId\":\"smithers-journal-lineage/v1:[\\\"tree-valid\\\"]\"}";
    testing.expectEqualStrings(types[read.*], columns[0].value.text) catch return error.InvalidStatement;
    testing.expectEqualStrings(ids[read.*], columns[1].value.text) catch return error.InvalidStatement;
    testing.expectEqual(@as(i64, 0), columns[2].value.integer) catch return error.InvalidStatement;
    testing.expectEqualStrings(payloads[read.*], columns[3].value.text) catch return error.InvalidStatement;
    testing.expectEqualStrings(meta, columns[4].value.text) catch return error.InvalidStatement;
    read.* += 1;
}
