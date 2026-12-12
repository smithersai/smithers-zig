//! Real regular-file replay, CAS and SQL cache receipts in a private fixture.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const artifacts = @import("../artifacts.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const checkout = @import("../jj_wasm/simple/checkout_apply.zig");
const native = @import("step_boundary_native.zig");
const replay = @import("step_boundary_native_replay.zig");
const wire = @import("step_boundary_native_wire.zig");
const boundary = @import("action_boundary.zig");
const policy = @import("step_cache_replay_evidence.zig");
const cache = @import("step_cache_replay.zig");
const publisher = @import("step_cache_publish.zig");
const provenance = @import("provenance.zig");
const plan = @import("../plan.zig");

const Io = std.Io;
const Dir = Io.Dir;
const Allocator = std.mem.Allocator;
const testing = std.testing;
const owner: runs.OwnerId = .{ .host_id = "native-replay-fixture", .pid = 87, .nonce = "owner" };
const flow = "Native postimage replay fixture";
const stamp = 19_177;
const source = "native-postimage-scheduler";

pub fn verify(writer: *db.DurableWriter, private: Dir) !void {
    const io = writer.io;
    try writer.write(.{ .context = null, .run = archive.initialize });
    const name = if (writer.client.dialect == .sqlite) "postimage-sqlite" else "postimage-postgres";
    try private.createDir(io, name, .fromMode(0o700));
    defer private.deleteTree(io, name) catch |err| std.log.err("postimage fixture cleanup: {s}", .{@errorName(err)});
    const root = try private.openDir(io, name, .{ .follow_symlinks = false });
    defer root.close(io);
    try root.createDir(io, "workspace", .fromMode(0o700));
    const workspace = try root.openDir(io, "workspace", .{ .follow_symlinks = false });
    defer workspace.close(io);
    try root.createDir(io, "stage", .fromMode(0o700));
    const stage = try root.openDir(io, "stage", .{ .follow_symlinks = false });
    defer stage.close(io);

    const rt = artifacts.runtime(io, .standard);
    var objects = try artifacts.filesystem.FileStore.open(rt, root, "objects", .{ .max_blob_bytes = .limited(1024 * 1024) });
    defer objects.deinit(rt);
    var baselines = try artifacts.filesystem.FileStore.open(rt, root, "baselines", .{ .max_blob_bytes = .limited(1024 * 1024) });
    defer baselines.deinit(rt);
    var guard: Guard = .{ .workspace = workspace, .stage = stage };
    const capture: native.Native = .{
        .workspace = .{ .root = workspace },
        .confinement = .{ .context = &guard, .check = Guard.measure },
        .store = objects.store(),
        .baselines = baselines.store(),
        .digest = .standard,
    };
    var harness: Harness = .{
        .writer = writer,
        .replay_host = .{
            .capture = &capture,
            .staging = stage,
            .authority = .{ .context = &guard, .check = Guard.check },
            .cache_ticket = "fixture-cache-dispatch",
        },
    };
    try bothPolicies(&harness);
    try resumeCheckedExchange(&harness);
    try resumeCheckedCreation(&harness);
    try unavailableAndConfined(&harness, root);
    try cachedPostimage(&harness);
}

fn bothPolicies(harness: *Harness) !void {
    var scratch = std.heap.ArenaAllocator.init(harness.writer.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const descriptor: boundary.Descriptor = .{
        .mode = .hard,
        .writes = &.{ .{ .path = "existing.txt" }, .{ .path = "nested/missing.txt" } },
        .removes = &.{"obsolete.txt"},
    };
    const rows: []const wire.Output = &.{
        try harness.inlineOutput(arena, "existing.txt", "published"),
        try harness.inlineOutput(arena, "nested/missing.txt", "fresh"),
        .{ .path = "obsolete.txt" },
    };
    const material = try harness.manifest(arena, descriptor, rows);
    try harness.write("existing.txt", "later contents");
    try harness.write("obsolete.txt", "later obsolete");
    var input: replay.Request = .{ .ticket = "same-run-attempt", .declaration = descriptor, .approved = material.approved, .policy = .missing_only };
    const restored = try harness.replay_host.apply(harness.writer.allocator, harness.writer.io, input);
    try testing.expect(restored.verdict == .restored);
    try testing.expectEqual(replay.Receipt{ .applied = 1, .preserved = 2 }, restored.checked);
    try harness.expectFile("existing.txt", "later contents");
    try harness.expectFile("obsolete.txt", "later obsolete");
    try harness.expectFile("nested/missing.txt", "fresh");

    const warmed = try harness.replay_host.apply(harness.writer.allocator, harness.writer.io, input);
    try testing.expectEqual(replay.Receipt{ .preserved = 3 }, warmed.checked);
    // Strict cache replay reproduces the declared postimage, including removal.
    input.ticket = "different-consumer";
    input.policy = .strict;
    const strict = try harness.replay_host.apply(harness.writer.allocator, harness.writer.io, input);
    try testing.expect(strict.verdict == .restored);
    try testing.expectEqual(replay.Receipt{ .applied = 2, .already_applied = 1 }, strict.checked);
    try harness.expectFile("existing.txt", "published");
    try harness.expectAbsent("obsolete.txt");

    const replayed = try harness.replay_host.apply(harness.writer.allocator, harness.writer.io, input);
    try testing.expectEqual(replay.Receipt{ .already_applied = 3 }, replayed.checked);
    try harness.write("existing.txt", "intervening edit");
    const blocked = try harness.replay_host.apply(harness.writer.allocator, harness.writer.io, input);
    try testing.expect(blocked.verdict == .conflict);
    try testing.expectEqual(.preimage_changed, blocked.verdict.conflict.reason);
    try harness.expectFile("existing.txt", "intervening edit");

    var compiled = try plan.compile(arena, .standard, .{
        .plan_id = "missing-only-restore-fixture",
        .flow = flow,
        .nodes = &.{.{ .id = "write", .material = .{ .body = .{ .bool = true } } }},
    });
    defer compiled.deinit();
    const key = compiled.nodes[0].key;
    const missing_again = replay.Replay.restoreMissing(&harness.replay_host, arena, harness.writer.io, .{
        .scheduled = .{
            .run = .{ .owner = owner, .run_id = "postimage-re-drive", .flow = flow, .source_id = source, .plan_id = compiled.plan_id, .plan_key = compiled.digest, .environment = compiled.digest },
            .node = &compiled.nodes[0],
            .attempt = 1,
            .dispatch = .{ .key = key, .environment_digest = compiled.digest, .boundary = .{ .read_set = &.{}, .write_set = descriptor.writes, .boundary_mode = .hard } },
            .inputs = &.{},
            .authority = null,
        },
        .boundary_request = .{
            .fence = .{ .scope = .{ .owner = owner, .execution = "postimage-re-drive", .flow = flow }, .generation = 0 },
            .invocation = .{ .run = "postimage-re-drive", .flow = flow, .key = key, .number = 1, .tier = .sealed },
            .descriptor = descriptor,
        },
    }, material.approved);
    try testing.expect(try missing_again == .restored);
    try harness.expectFile("existing.txt", "intervening edit");
}

fn resumeCheckedExchange(harness: *Harness) !void {
    var scratch = std.heap.ArenaAllocator.init(harness.writer.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const descriptor: boundary.Descriptor = .{ .mode = .hard, .writes = &.{.{ .path = "checkpoint.txt" }} };
    const rows: []const wire.Output = &.{try harness.inlineOutput(arena, "checkpoint.txt", "new bytes")};
    const material = try harness.manifest(arena, descriptor, rows);
    try harness.write("checkpoint.txt", "original bytes");
    const input: replay.Request = .{ .ticket = "persistent-stage-ticket", .declaration = descriptor, .approved = material.approved, .policy = .strict };
    var fault: CrashPoint = .{};
    var host = harness.replay_host;
    host.atomic_rename = .{ .context = &fault, .rename = CrashPoint.rename };
    host.directory_sync = .{ .context = &fault, .sync = CrashPoint.sync };
    const interrupted = try host.apply(harness.writer.allocator, harness.writer.io, input);
    try testing.expect(interrupted.verdict == .conflict);
    try testing.expectEqual(.recovery_required, interrupted.verdict.conflict.reason);
    try harness.expectFile("checkpoint.txt", "new bytes");

    var missing = artifacts.memory.MemoryStore.init(harness.writer.allocator);
    defer missing.deinit();
    var capture = harness.replay_host.capture.*;
    capture.baselines = missing.store();
    var stranded = harness.replay_host;
    stranded.capture = &capture;
    const held = try stranded.apply(harness.writer.allocator, harness.writer.io, input);
    try testing.expect(held.verdict == .conflict and held.verdict.conflict.reason == .recovery_required);
    try harness.expectFile("checkpoint.txt", "new bytes");

    // Rebinding with a fresh host recovers the displaced original, then
    // confirms the existing new file without executing another exchange.
    const resumed = try harness.replay_host.apply(harness.writer.allocator, harness.writer.io, input);
    try testing.expect(resumed.verdict == .restored);
    try testing.expectEqual(replay.Receipt{ .already_applied = 1 }, resumed.checked);
    try testing.expectEqual(@as(usize, 1), fault.exchanges);
    try harness.expectFile("checkpoint.txt", "new bytes");
}

fn resumeCheckedCreation(harness: *Harness) !void {
    var scratch = std.heap.ArenaAllocator.init(harness.writer.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const descriptor: boundary.Descriptor = .{ .mode = .hard, .writes = &.{.{ .path = "create-checkpoint.txt" }} };
    const material = try harness.manifest(arena, descriptor, &.{try harness.inlineOutput(arena, "create-checkpoint.txt", "created")});
    const input: replay.Request = .{
        .ticket = "persistent-create-ticket",
        .declaration = descriptor,
        .approved = material.approved,
        .policy = .strict,
    };
    var fault: CrashPoint = .{ .site = .create };
    var host = harness.replay_host;
    host.atomic_rename = .{ .context = &fault, .rename = CrashPoint.rename };
    host.directory_sync = .{ .context = &fault, .sync = CrashPoint.sync };
    const interrupted = try host.apply(harness.writer.allocator, harness.writer.io, input);
    try testing.expect(interrupted.verdict == .conflict);
    try testing.expectEqual(.recovery_required, interrupted.verdict.conflict.reason);
    try harness.expectFile("create-checkpoint.txt", "created");
    const before = fault.flushes;
    const recovered = try host.apply(harness.writer.allocator, harness.writer.io, input);
    try testing.expect(recovered.verdict == .restored);
    try testing.expectEqual(replay.Receipt{ .already_applied = 1 }, recovered.checked);
    try testing.expectEqual(@as(usize, 1), fault.exchanges);
    try testing.expectEqual(@as(usize, 3), fault.flushes - before);
}

fn unavailableAndConfined(harness: *Harness, root: Dir) !void {
    var scratch = std.heap.ArenaAllocator.init(harness.writer.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const io = harness.writer.io;
    const descriptor: boundary.Descriptor = .{ .mode = .hard, .writes = &.{.{ .path = "warm.txt" }} };
    const absent = try artifacts.runtime(io, .standard).hash.hash("recorded");
    const rows: []const wire.Output = &.{.{ .path = "warm.txt", .digest = absent, .size_bytes = 8 }};
    const material = try harness.manifest(arena, descriptor, rows);
    const input: replay.Request = .{ .ticket = "missing-blob-fixture", .declaration = descriptor, .approved = material.approved, .policy = .strict };
    const missing = try harness.replay_host.apply(arena, io, input);
    try testing.expect(missing.verdict == .missing_artifact);
    try testing.expectEqualStrings("warm.txt", missing.verdict.missing_artifact.path);
    try harness.expectAbsent("warm.txt");
    try harness.write("warm.txt", "recorded");
    const warm = try harness.replay_host.apply(arena, io, input);
    try testing.expect(warm.verdict == .restored);
    try testing.expectEqual(replay.Receipt{ .already_applied = 1 }, warm.checked);

    var invalid = try harness.inlineOutput(arena, "poison.txt", "expected");
    invalid.content_base64 = "@@@!";
    const bad_descriptor: boundary.Descriptor = .{ .mode = .hard, .writes = &.{.{ .path = "poison.txt" }} };
    const bad = try harness.manifest(arena, bad_descriptor, &.{invalid});
    const corrupt = try harness.replay_host.apply(arena, io, .{ .ticket = "bad-inline-fixture", .declaration = bad_descriptor, .approved = bad.approved, .policy = .strict });
    try testing.expect(corrupt.verdict == .corrupt and corrupt.verdict.corrupt.measured_digest == .invalid_base64);
    try harness.expectAbsent("poison.txt");

    try root.writeFile(io, .{ .sub_path = "external.txt", .data = "outside fixture" });
    const workspace = harness.replay_host.capture.workspace.root;
    try workspace.symLink(io, "../external.txt", "symlink.txt", .{});
    try root.hardLink("external.txt", workspace, "linked.txt", io, .{});
    for ([_][]const u8{ "symlink.txt", "linked.txt" }) |alias| {
        const blocked_descriptor: boundary.Descriptor = .{ .mode = .hard, .removes = &.{alias} };
        const blocked_manifest = try harness.manifest(arena, blocked_descriptor, &.{.{ .path = alias }});
        const blocked = try harness.replay_host.apply(arena, io, .{ .ticket = "unsafe-target", .declaration = blocked_descriptor, .approved = blocked_manifest.approved, .policy = .strict });
        try testing.expect(blocked.verdict == .unavailable);
    }
    const outside = try root.readFileAlloc(io, "external.txt", arena, .limited(1024));
    try testing.expectEqualStrings("outside fixture", outside);
}

fn cachedPostimage(harness: *Harness) !void {
    var scratch = std.heap.ArenaAllocator.init(harness.writer.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const writer = harness.writer;
    const rt = artifacts.runtime(writer.io, .standard);
    const read = try rt.hash.hash("snapshot input");
    const save = try harness.replay_host.capture.store.put(rt, arena, "spilled cached bytes");
    const descriptor: boundary.Descriptor = .{
        .mode = .hard,
        .reads = &.{.{ .path = "cache-input.txt", .digest = &read.text() }},
        .writes = &.{.{ .path = "cache-dir/result.txt" }},
        .removes = &.{"cache-obsolete.txt"},
    };
    const rows: []const wire.Output = &.{
        .{ .path = "cache-dir/result.txt", .digest = save, .size_bytes = "spilled cached bytes".len },
        .{ .path = "cache-obsolete.txt" },
    };
    const manifest = try harness.manifest(arena, descriptor, rows);
    try harness.write("cache-input.txt", "snapshot input");
    try harness.write("cache-obsolete.txt", "discard explicitly");
    const key: [64]u8 = @splat('7');
    const origin = try harness.request("native-replay-origin", descriptor, key);
    const output = "{\"source\":\"verified cache\"}";
    try harness.seed(arena, origin, manifest.meta, output);
    const consumer = try harness.request("native-replay-consumer", descriptor, key);
    const store: cache.Store = .{ .publisher = harness.cachePublisher(), .host = harness.replay_host.cacheHost() };
    const readback = try store.lookup(writer.allocator, consumer);
    try testing.expect(readback == .hit);
    var hit = readback.hit;
    defer hit.deinit();
    try testing.expectEqualStrings(origin.invocation.run, hit.recorded_by.run_id);
    try testing.expectEqualStrings(output, hit.result_json);
    try harness.expectFile("cache-dir/result.txt", "spilled cached bytes");
    try harness.expectAbsent("cache-obsolete.txt");

    var count: ?i64 = null;
    try writer.query("SELECT count(*) FROM flows_journal_events WHERE run_id='native-replay-consumer' AND source_id LIKE '%:hit:%'", &.{}, .{ .context = &count, .row = countRow });
    try testing.expectEqual(@as(?i64, 1), count);
}

const CrashPoint = struct {
    exchanges: usize = 0,
    flushes: usize = 0,
    fail: bool = false,
    site: enum { replace, create } = .replace,

    fn rename(context: ?*anyopaque, io: Io, from: Dir, source_name: []const u8, to: Dir, dest: []const u8, kind: checkout.RenameKind) checkout.RenameError!void {
        const self: *CrashPoint = @ptrCast(@alignCast(context.?));
        const port: checkout.Rename = .{};
        try port.rename(port.context, io, from, source_name, to, dest, kind);
        if ((self.site == .replace and kind == .exchange) or
            (self.site == .create and kind == .no_replace and std.mem.eql(u8, source_name, "material")))
        {
            self.exchanges += 1;
            self.fail = true;
        }
    }

    fn sync(context: ?*anyopaque, io: Io, dir: Dir) checkout.Error!void {
        const self: *CrashPoint = @ptrCast(@alignCast(context.?));
        self.flushes += 1;
        if (self.fail) {
            self.fail = false;
            return error.DirectorySyncUnsupported;
        }
        const port: checkout.SyncDirectory = .{};
        try port.sync(port.context, io, dir);
    }
};

const Harness = struct {
    writer: *db.DurableWriter,
    replay_host: replay.Replay,

    const Manifest = struct { approved: policy.Approved, meta: std.json.Value };

    fn inlineOutput(self: *Harness, arena: Allocator, path: []const u8, bytes: []const u8) !wire.Output {
        return .{
            .path = path,
            .digest = try artifacts.runtime(self.writer.io, .standard).hash.hash(bytes),
            .content_base64 = try wire.encodeBase64(arena, bytes),
            .size_bytes = bytes.len,
        };
    }

    /// This fixture models a trusted confined producer: only the explicit
    /// result rows below exist as output, with the given read declaration.
    fn manifest(_: *Harness, arena: Allocator, descriptor: boundary.Descriptor, rows: []const wire.Output) !Manifest {
        const proof: boundary.Evidence = .{
            .declared_outputs = try wire.materialized(arena, rows),
            .diff_identity = try wire.diffIdentity(arena, .standard, rows),
            .proof = .complete,
        };
        const meta = try provenance.object(arena, &.{
            .{ "tier", .{ .string = "sealed" } },
            .{ "keyed", .{ .bool = true } },
            .{ "readSetVerified", .{ .bool = true } },
            .{ "boundary", try proof.encode(arena) },
        });
        const admitted = try policy.admit(arena, descriptor, .ascii, meta);
        if (admitted != .approved) return error.InvalidFixture;
        return .{ .approved = admitted.approved, .meta = meta };
    }

    fn cachePublisher(self: *Harness) publisher.Publisher {
        return .{
            .journal_store = .{ .writer = self.writer, .consensus = .sql },
            .journal_services = .{ .clock = .{ .context = null, .now = eventTime }, .digest = .standard, .redactor = .structural },
            .clock = .{ .context = null, .now_ms = runTime },
            .consensus = .sql,
        };
    }

    fn request(self: *Harness, run: []const u8, declaration: boundary.Descriptor, key: [64]u8) !cache.Request {
        const pub_store = self.cachePublisher();
        const store: runs.Store = .{ .writer = self.writer, .clock = pub_store.clock, .consensus = .sql, .transitions = .none };
        try testing.expectEqual(.created, try store.apply(run, .{ .create = "{\"version\":1,\"flowName\":\"" ++ flow ++ "\",\"payload\":{}}" }));
        var before = try store.get(self.writer.allocator, run);
        defer before.deinit();
        const claimed = try store.apply(run, .{ .claim_and_own = .{ .claim = .{ .expected = before.row.snapshot, .claimant = owner, .now_ms = stamp } } });
        try testing.expectEqual(.activated, claimed.claim_and_own);
        return .{
            .fence = try pub_store.capture(.{ .execution = run, .flow = flow, .owner = owner }),
            .invocation = .{ .run = run, .flow = flow, .key = .{ .hash = @splat('6') }, .tier = .sealed, .number = 1, .cache_key = key },
            .source_id = source,
            .declaration = declaration,
        };
    }

    fn seed(self: *Harness, arena: Allocator, producer: cache.Request, meta: std.json.Value, outcome: []const u8) !void {
        const writer = self.writer;
        const address = try @import("../crypto.zig").Digest.standard.digest(&(try producer.invocation.key.encode()));
        const data = try std.json.Stringify.valueAlloc(arena, meta, .{});
        const sql = switch (writer.client.dialect) {
            .sqlite => "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,finished_at_ms,outcome_json,meta_json) VALUES(?1,?2,1,'succeeded',1000,19177,?3,?4)",
            .postgres => "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,finished_at_ms,outcome_json,meta_json) VALUES($1,$2,1,'succeeded',1000,19177,$3,$4)",
        };
        _ = try writer.client.execute(writer.allocator, writer.io, sql, &.{
            .{ .text = producer.invocation.run }, .{ .text = &address }, .{ .text = outcome }, .{ .text = data },
        }, null);
        const published = try self.cachePublisher().publish(writer.allocator, .{
            .fence = producer.fence,
            .invocation = producer.invocation,
            .key_digest = &producer.invocation.cache_key.?,
            .source_id = producer.source_id,
            .artifacts = self.replay_host.capture.artifactEvidence(),
        });
        try testing.expectEqual(.inserted, published.outcome);
    }

    fn write(self: *Harness, path: []const u8, content: []const u8) !void {
        const io = self.writer.io;
        const file = try self.replay_host.capture.workspace.root.createFile(io, path, .{ .permissions = .fromMode(0o644) });
        defer file.close(io);
        try file.setPermissions(io, .fromMode(0o644));
        const n = try file.writePositional(io, &.{content}, 0);
        if (n != content.len) return error.FixtureWriteFailed;
    }

    fn expectFile(self: *Harness, path: []const u8, content: []const u8) !void {
        const allocator = self.writer.allocator;
        const current = try self.replay_host.capture.workspace.root.readFileAlloc(self.writer.io, path, allocator, .limited(4096));
        defer allocator.free(current);
        try testing.expectEqualStrings(content, current);
    }

    fn expectAbsent(self: *Harness, path: []const u8) !void {
        try testing.expectError(error.FileNotFound, self.replay_host.capture.workspace.root.statFile(self.writer.io, path, .{ .follow_symlinks = false }));
    }
};

const Guard = struct {
    workspace: Dir,
    stage: Dir,

    fn check(context: ?*anyopaque, io: Io, workspace: Dir, stage: Dir, _: replay.Request) (Io.Cancelable || error{UnsupportedBoundary})!void {
        const self: *const Guard = @ptrCast(@alignCast(context orelse return error.UnsupportedBoundary));
        try io.checkCancel();
        if (workspace.handle != self.workspace.handle or stage.handle != self.stage.handle) return error.UnsupportedBoundary;
    }

    fn measure(context: ?*anyopaque, io: Io, workspace: Dir, _: native.Access) (Io.Cancelable || error{UnsupportedBoundary})!void {
        const self: *const Guard = @ptrCast(@alignCast(context orelse return error.UnsupportedBoundary));
        try io.checkCancel();
        if (workspace.handle != self.workspace.handle) return error.UnsupportedBoundary;
    }
};

fn runTime(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return stamp;
}

fn eventTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return stamp;
}

fn countRow(context: ?*anyopaque, columns: []const db.Field) db.DatabaseError!void {
    const count: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (count.* != null or columns.len != 1 or columns[0].value != .integer) return error.Schema;
    count.* = columns[0].value.integer;
}
