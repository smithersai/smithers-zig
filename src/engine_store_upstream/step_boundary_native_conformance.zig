//! Real preopened workspace, filesystem CAS, and pinned attempt/cache ports.
const std = @import("std");
const db = @import("../database.zig");
const artifacts = @import("../artifacts.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const plan = @import("../plan.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const attempt = @import("action_attempt.zig");
const boundary = @import("action_boundary.zig");
const publisher = @import("step_cache_publish.zig");
const native = @import("step_boundary_native.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const testing = std.testing;
const actor: runs.OwnerId = .{ .host_id = "boundary-fixture", .pid = 88, .nonce = "fixture-owner" };
const flow = "Native filesystem boundary fixture";
const origin = "181fdd46fc4a7246b9f4f1eba3129ba5d724011af5f10223b3589955d1df108a";
const diff = "key1_ded9147eeaa91c88b52df25591df3a7c3e74e0fd5e9fc342a78414a0f39596a6";
const spill = "de182c124176a319c4026c8b97369f3fb19e75c849ee394c1b5f50f3bf6e205e";
const stamp = 18_001;

const descriptor: boundary.Descriptor = .{
    .mode = .hard,
    .reads = &.{ .{ .path = "in.txt", .digest = origin }, .{ .path = "absent.txt", .digest = "absent" } },
    .writes = &.{ .{ .path = "c.txt" }, .{ .path = "bb.txt" }, .{ .path = "a.txt" } },
    .removes = &.{"gone.txt"},
};

/// The caller supplies a private scratch root. Each SQL backend gets its own
/// workspace, the descriptors stay pinned, and all paths are synthetic.
pub fn verify(writer: *db.DurableWriter, scratch: Dir) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    const io = writer.io;
    const dirname = if (writer.client.dialect == .sqlite) "step-boundary-sqlite" else "step-boundary-postgres";
    try scratch.createDir(io, dirname, .default_dir);
    defer scratch.deleteTree(io, dirname) catch |err| std.log.err("step boundary fixture cleanup: {s}", .{@errorName(err)});
    const fixture = try scratch.openDir(io, dirname, .{ .follow_symlinks = false });
    defer fixture.close(io);
    try fixture.createDir(io, "workspace", .default_dir);
    const workspace = try fixture.openDir(io, "workspace", .{ .follow_symlinks = false });
    defer workspace.close(io);
    const rt = artifacts.runtime(io, .standard);
    var store = try artifacts.filesystem.FileStore.open(rt, fixture, "objects", .{ .max_blob_bytes = .limited(1024 * 1024) });
    defer store.deinit(rt);
    var baseline_store = try artifacts.filesystem.FileStore.open(rt, fixture, "baselines", .{ .max_blob_bytes = .limited(256 * 1024) });
    defer baseline_store.deinit(rt);
    var guard: Guard = .{ .root = workspace };
    var harness: Harness = .{
        .writer = writer,
        .workspace = workspace,
        .boundary_host = .{
            .workspace = .{ .root = workspace },
            .confinement = .{ .context = &guard, .check = Guard.check },
            .store = store.store(),
            .baselines = baseline_store.store(),
            .digest = .standard,
            .limits = .{ .inline_bytes = 3, .total_inline_bytes = 3, .file_bytes = 4096, .scan_bytes = 8192 },
        },
    };

    try harness.write("in.txt", "origin");
    try verifiedPostimage(&harness, fixture);
    try expectedAndHard(&harness);
    try confinedReads(&harness, fixture);
    try schedulingAndCacheMeasurement(&harness, &guard);
}

fn verifiedPostimage(harness: *Harness, fixture: Dir) !void {
    const allocator = harness.writer.allocator;
    const io = harness.writer.io;
    const request = try harness.request("native-boundary-settled", descriptor);
    const store = harness.store();
    var ready = try store.prepare(allocator, request);
    defer ready.deinit();
    const started = boundary.recordOf(ready.value) orelse return error.InvalidFixture;
    const before = started.preparation orelse {
        if (started.state == .failed) std.log.err("fixture preparation refused: {s}", .{started.state.failed});
        return error.FixturePreparationRefused;
    };
    try testing.expect(before.read_set_verified);
    try testing.expect(std.mem.startsWith(u8, before.handle, "native-step-boundary/v1:"));

    try harness.write("a.txt", "hi");
    try harness.write("bb.txt", "spill-data");
    try harness.write("c.txt", "yy");

    // New binding object, unchanged root identity and storage. The baseline
    // was stored before execution and needs no in-memory preparation map.
    const rebound = harness.boundary_host;
    var resumed = store;
    resumed.host = rebound.service();
    var settled = try resumed.settle(allocator, request, before, .{ .succeeded = "42" });
    defer settled.deinit();
    const record = boundary.recordOf(settled.value).?;
    try testing.expectEqualStrings("42", record.state.succeeded.?);
    var meta = try attempt.cause.parseJson(allocator, record.metadata_json, true);
    defer meta.deinit();
    const proof = meta.value.object.get("boundary").?;
    try testing.expectEqualStrings(diff, proof.object.get("diffIdentity").?.string);
    try testing.expect(!proof.object.contains("wholeTreeWritesVerified"));
    try testing.expect(!proof.object.contains("hermeticReadsVerified"));
    const rows = try rebound.decodeManifest(allocator, proof.object.get("declaredOutputs").?);
    defer allocator.free(rows);
    try testing.expectEqual(@as(usize, 4), rows.len);
    try testing.expectEqualStrings("a.txt", rows[0].path);
    try testing.expectEqualStrings("aGk=", rows[0].content_base64.?);
    try testing.expectEqual(@as(?usize, 2), rows[0].size_bytes);
    try testing.expectEqualStrings("bb.txt", rows[1].path);
    try testing.expectEqualStrings(spill, &rows[1].digest.?.text());
    try testing.expect(rows[1].content_base64 == null);
    try testing.expectEqualStrings("c.txt", rows[2].path);
    try testing.expect(rows[2].content_base64 == null);
    try testing.expectEqualStrings("gone.txt", rows[3].path);
    try testing.expect(rows[3].digest == null and rows[3].size_bytes == null);
    for (rows[0..3], &[_][]const u8{ "hi", "spill-data", "yy" }) |row, wanted| {
        const bytes = (try rebound.loadPostimage(allocator, io, row)).?;
        defer allocator.free(bytes);
        try testing.expectEqualStrings(wanted, bytes);
    }
    try testing.expect(try rebound.loadPostimage(allocator, io, rows[3]) == null);
    const candidate: publisher.Candidate = .{
        .invocation = request.invocation,
        .key_digest = &@as([64]u8, @splat('e')),
        .generation = request.fence.generation,
        .raw_result_json = "42",
        .raw_meta_json = record.metadata_json,
        .finished_at_ms = stamp,
    };
    const evidence = rebound.artifactEvidence();
    try testing.expect(try evidence.verify(evidence.context, allocator, io, candidate));
    try testing.expect(try resumed.publishCompletion(allocator, request, evidence) == null);

    var invalid_inline = rows[0];
    invalid_inline.content_base64 = "AAAA";
    try testing.expectError(error.BoundaryCorruption, rebound.loadPostimage(allocator, io, invalid_inline));

    // Replace the fixture's own CAS bytes without changing the digest name.
    try fixture.writeFile(io, .{ .sub_path = "objects/de/" ++ spill, .data = "malformed local fixture" });
    try testing.expectError(error.BoundaryCorruption, rebound.loadPostimage(allocator, io, rows[1]));
    try testing.expect(!try evidence.verify(evidence.context, allocator, io, candidate));
}

fn expectedAndHard(harness: *Harness) !void {
    const allocator = harness.writer.allocator;
    const store = harness.store();
    const unfinished: boundary.Descriptor = .{
        .mode = .hard,
        .reads = &.{.{ .path = "in.txt", .digest = origin }},
        .writes = &.{.{ .path = "missing.txt" }},
        .removes = &.{"survivor.txt"},
    };
    try harness.write("survivor.txt", "kept");
    const hard = try harness.request("native-boundary-hard-deviation", unfinished);
    var first = try store.prepare(allocator, hard);
    defer first.deinit();
    try harness.write("in.txt", "change");
    var refused = try store.settle(allocator, hard, boundary.recordOf(first.value).?.preparation.?, .{ .succeeded = "{}" });
    defer refused.deinit();
    const cause = boundary.recordOf(refused.value).?.state.failed;
    var decoded = try attempt.cause.Owned.parse(allocator, cause, .recorded);
    defer decoded.deinit();
    try testing.expectEqual(.undeclared_write, attempt.boundary.fault(decoded.reasons[0]).?);
    try testing.expectEqualStrings("in.txt", decoded.reasons[0].cause.fail.object.get("paths").?.array.items[0].string);

    try harness.write("in.txt", "origin");
    var expected = unfinished;
    expected.mode = .expected;
    const soft = try harness.request("native-boundary-soft-deviation", expected);
    var prepared = try store.prepare(allocator, soft);
    defer prepared.deinit();
    var settled = try store.settle(allocator, soft, boundary.recordOf(prepared.value).?.preparation.?, .{ .succeeded = "true" });
    defer settled.deinit();
    const record = boundary.recordOf(settled.value).?;
    try testing.expectEqualStrings("true", record.state.succeeded.?);
    var meta = try attempt.cause.parseJson(allocator, record.metadata_json, true);
    defer meta.deinit();
    const evidence = meta.value.object.get("boundary").?;
    const deviation = try boundary.Deviation.decode(evidence.object.get("deviation").?, allocator);
    defer allocator.free(deviation.paths);
    try testing.expectEqual(.missing_declared_output, deviation.kind);
    try testing.expectEqualStrings("missing.txt", deviation.paths[0]);
    try testing.expectEqualStrings(evidence.object.get("diffIdentity").?.string, deviation.diff_identity);

    const removal: boundary.Descriptor = .{ .mode = .expected, .removes = &.{"survivor.txt"} };
    const last = try harness.request("native-boundary-surviving-removal", removal);
    var waiting = try store.prepare(allocator, last);
    defer waiting.deinit();
    var kept = try store.settle(allocator, last, boundary.recordOf(waiting.value).?.preparation.?, .{ .succeeded = "false" });
    defer kept.deinit();
    try testing.expect(std.mem.indexOf(u8, boundary.recordOf(kept.value).?.metadata_json, "SurvivingDeclaredRemoval") != null);
}

fn confinedReads(harness: *Harness, fixture: Dir) !void {
    const allocator = harness.writer.allocator;
    const io = harness.writer.io;
    const workspace = harness.workspace;
    try fixture.writeFile(io, .{ .sub_path = "fixture-private", .data = "ordinary non-workspace fixture bytes" });
    try fixture.createDir(io, "peer", .default_dir);
    try fixture.writeFile(io, .{ .sub_path = "peer/secret.txt", .data = "synthetic" });
    try workspace.symLink(io, "../fixture-private", "escape-leaf", .{});
    try workspace.symLink(io, "../peer", "escape-parent", .{ .is_directory = true });
    try fixture.hardLink("fixture-private", workspace, "hardlink", io, .{});
    try workspace.createDir(io, "sub", .default_dir);
    try harness.write("sub/legitimate.txt", "origin");
    const nested: boundary.Descriptor = .{ .mode = .hard, .reads = &.{.{ .path = "sub/legitimate.txt", .digest = origin }} };
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const normal = (try native.Native.cacheMeasure(&harness.boundary_host, scratch.allocator(), io, nested)) orelse return error.InvalidFixture;
    try testing.expectEqualStrings(origin, normal[0].digest);
    for ([_][]const u8{ "escape-leaf", "escape-parent/secret.txt", "hardlink", ".jj/repo", "relative/../fixture-private" }) |path| {
        const read: boundary.Descriptor = .{ .mode = .hard, .reads = &.{.{ .path = path, .digest = origin }} };
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const result = try native.Native.cacheMeasure(@ptrCast(&harness.boundary_host), arena.allocator(), io, read);
        try testing.expect(result == null);
    }
    try harness.write("bounded.txt", "12345");
    var bounded = harness.boundary_host;
    bounded.limits.file_bytes = 4;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const bounded_read: boundary.Descriptor = .{ .mode = .hard, .reads = &.{.{ .path = "bounded.txt", .digest = "absent" }} };
    try testing.expect(try native.Native.cacheMeasure(&bounded, arena.allocator(), io, bounded_read) == null);
}

fn schedulingAndCacheMeasurement(harness: *Harness, guard: *Guard) !void {
    const allocator = harness.writer.allocator;
    const io = harness.writer.io;
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "native-step-filesystem",
        .flow = flow,
        .nodes = &.{.{
            .id = "read-file",
            .effects = .{ .reads = &.{ .{ .path = "never.txt" }, .{ .path = "in.txt" } } },
            .material = .{ .body = .null },
        }},
    });
    defer compiled.deinit();
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const service = harness.boundary_host.scheduledReads();
    const request: @import("../engine_plan_dispatch.zig").BoundaryRequest = .{
        .execution_id = "measure-step",
        .compiled = &compiled,
        .step = &compiled.nodes[0],
        .authority = null,
        .environment_digest = compiled.digest,
    };
    const measured = try service.measure(service.context, arena.allocator(), io, request);
    try testing.expectEqualStrings("in.txt", measured[0].path);
    try testing.expectEqualStrings(origin, measured[0].digest);
    try testing.expectEqualStrings("absent", measured[1].digest);
    const cached = (try native.Native.cacheMeasure(&harness.boundary_host, arena.allocator(), io, descriptor)).?;
    try testing.expectEqualStrings("absent.txt", cached[0].path);
    try testing.expectEqualStrings("absent", cached[0].digest);
    try testing.expectEqualStrings(origin, cached[1].digest);
    guard.refuse = true;
    try testing.expectError(error.BoundaryUnavailable, service.measure(service.context, arena.allocator(), io, request));
}

const Harness = struct {
    writer: *db.DurableWriter,
    workspace: Dir,
    boundary_host: native.Native,

    fn request(harness: *Harness, run: []const u8, boundary_descriptor: boundary.Descriptor) !boundary.Request {
        const stores = harness.store();
        const runs_store: runs.Store = .{
            .writer = harness.writer,
            .clock = stores.attempts.clock,
            .consensus = .sql,
            .transitions = .none,
        };
        try testing.expectEqual(.created, try runs_store.apply(run, .{ .create = "{\"version\":1,\"flowName\":\"" ++ flow ++ "\",\"payload\":{}}" }));
        var saved = try runs_store.get(harness.writer.allocator, run);
        defer saved.deinit();
        const claimed = try runs_store.apply(run, .{ .claim_and_own = .{ .claim = .{ .expected = saved.row.snapshot, .claimant = actor, .now_ms = stamp } } });
        try testing.expectEqual(.activated, claimed.claim_and_own);
        return .{
            .fence = try stores.publisher.capture(.{ .execution = run, .flow = flow, .owner = actor }),
            .invocation = .{ .run = run, .flow = flow, .tier = .sealed, .number = 1, .key = .{ .hash = @splat('b') } },
            .descriptor = boundary_descriptor,
        };
    }

    fn store(harness: *Harness) boundary.Store {
        const history: attempt.History = .{
            .source = "native-step-boundary-fixture",
            .services = .{ .clock = .{ .context = null, .now = eventTime }, .digest = .standard, .redactor = .structural },
            .store = .{ .writer = harness.writer, .consensus = .sql },
        };
        const clock: runs.Clock = .{ .context = null, .now_ms = runTime };
        return .{
            .attempts = .{ .history = history, .clock = clock, .consensus = .sql },
            .publisher = .{ .journal_store = history.store, .journal_services = history.services, .clock = clock, .consensus = .sql },
            .host = harness.boundary_host.service(),
            .allow_expected = true,
        };
    }

    fn write(harness: *Harness, path: []const u8, bytes: []const u8) !void {
        try harness.workspace.writeFile(harness.writer.io, .{ .sub_path = path, .data = bytes });
    }
};

const Guard = struct {
    root: Dir,
    refuse: bool = false,

    fn check(context: ?*anyopaque, io: Io, root: Dir, _: native.Access) (Io.Cancelable || error{UnsupportedBoundary})!void {
        const guard: *const Guard = @ptrCast(@alignCast(context orelse return error.UnsupportedBoundary));
        try io.checkCancel();
        if (guard.refuse or root.handle != guard.root.handle) return error.UnsupportedBoundary;
    }
};

fn eventTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return stamp;
}

fn runTime(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return stamp;
}
