const std = @import("std");
const db = @import("../database.zig");
const artifacts = @import("../artifacts.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const migrations = @import("migrations.zig");
const cache_schema = @import("step_cache_fold_sql.zig");
const native = @import("artifact_gc.zig");

const Allocator = std.mem.Allocator;
const allocator = std.testing.allocator;
const expect = std.testing.expect;
const equal = std.testing.expectEqual;
const expectError = std.testing.expectError;
const Files = artifacts.filesystem.FileStore;
const Digest = artifacts.Digest;
const Io = std.Io;
const Tx = db.Transaction;
const DbError = db.DatabaseError;
const infinite_age = 1_740_000_000_000;
const run_id = "artifact-gc-fixture-run";
const state = "{\"version\":1,\"flowName\":\"GcFixture\",\"payload\":null}";
const observer: db.WriteObserver = .{ .context = null, .event = observe };

pub fn runSqlite(gpa: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("artifact GC fixture SQLite close: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = gpa, .observer = observer };
    try migrateAndVerify(&writer);
}

pub fn runPostgres(gpa: Allocator, io: Io, library_path: []const u8, socket: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    var options: postgres.Options = .{ .socket_dir = socket, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&library, gpa, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(gpa, io, "CREATE SCHEMA artifact_gc_fixture", &.{}, null);
    }
    options.schema = "artifact_gc_fixture";
    var connection = try postgres.Connection.open(&library, gpa, io, .system, options);
    defer connection.close();
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = gpa, .observer = observer };
    try migrateAndVerify(&writer);
}

fn migrateAndVerify(writer: *db.DurableWriter) !void {
    var applied = try migrations.run(writer.allocator, writer, .{ .additional_sets = &.{cache_schema.migrations} });
    defer applied.deinit();
    try verify(writer);
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: DbError) void {}

/// The caller opens a disposable migrated engine and step-cache schema.
pub fn verify(writer: *db.DurableWriter) !void {
    const runtime = artifacts.runtime(writer.io, .standard);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var files = try Files.open(runtime, tmp.dir, artifacts.filesystem.default_directory, .{});
    defer files.deinit(runtime);
    var time: Time = .{};
    var store: native.Store = .{
        .writer = writer,
        .runtime = runtime,
        .sweep = native.Sweep.fileSystem(&files),
        .clock = time.service(),
        .page_size = 1,
    };
    {
        var empty = try store.gc(allocator, .{});
        defer empty.deinit();
        try equal(@as(usize, 0), empty.value.scanned_blobs);
        try equal(@as(usize, 0), empty.value.live_digests);
    }
    try rootsAndPolicy(store, &time, &files);
    try failClosed(store, &files);
    try leaseAndRetry(store, &files, tmp.dir);
    try ageAndRefresh(store, &files);
    try publicationAfterMark(store, &files);

    // The default age gives a live, unreferenced publication a two-week window.
    const default_equal = try publish(&files, runtime, "default cutoff equality", infinite_age - native.default_grace_ms);
    const default_older = try publish(&files, runtime, "older than default cutoff", infinite_age - native.default_grace_ms - 1);
    var default = try store.gc(allocator, .{});
    defer default.deinit();
    try expect(contains(default.value.swept_digests, default_older));
    try expect(!contains(default.value.swept_digests, default_equal));
    try present(&files, runtime, default_equal, true);
    try present(&files, runtime, default_older, false);

    store.policy.grace_ms = -1;
    try expectError(error.InvalidOptions, store.gc(allocator, .{}));
}

fn rootsAndPolicy(store_: native.Store, time: *Time, files: *Files) !void {
    const runtime = store_.runtime;
    const cache_a = try publish(files, runtime, "stored old cache output A", 10);
    const cache_b = try publish(files, runtime, "stored old cache output B", 10);
    const attempt = try publish(files, runtime, "stored old attempt output", 10);
    const checkpoint = try publish(files, runtime, "attempt checkpoint only", 10);
    const pinned_call = try publish(files, runtime, "explicitly pinned output", 10);
    const pinned_policy = try publish(files, runtime, "policy pinned output", 10);
    const inline_output = try publish(files, runtime, "recorded inline copy", 10);
    const orphan = try publish(files, runtime, "unreferenced old output", infinite_age - 6);
    const threshold = try publish(files, runtime, "unreferenced cutoff equality", infinite_age - 5);

    var seed: RootRows = .{ .cache_a = cache_a, .cache_b = cache_b, .attempt = attempt, .checkpoint = checkpoint, .inline_output = inline_output };
    try store_.writer.write(.{ .context = &seed, .run = RootRows.insert });
    try files.root.writeFile(runtime.io, .{ .sub_path = "foreign-artifact-gc-fixture", .data = "foreign bytes" });
    const name = pinned_policy.text();
    const supplied = pinned_call.text();
    var pins: Pins = .{ .time = time, .digest = name };
    const call: []const []const u8 = &.{ &supplied, "foreign pin", &supplied };
    var store = store_;
    store.policy = .{ .grace_ms = 10, .pins = .{ .context = &pins, .resolve = Pins.resolve } };

    const samples = time.samples;
    for ([_]f64{ -1, 0, 1.5, std.math.nan(f64), std.math.inf(f64), 9007199254740992 }) |bad| {
        var invalid = store;
        invalid.page_size = bad;
        try expectError(error.InvalidOptions, invalid.gc(allocator, .{}));
    }
    for ([_]f64{ -1, 1.5, std.math.nan(f64), std.math.inf(f64), 9007199254740992 }) |bad|
        try expectError(error.InvalidOptions, store.gc(allocator, .{ .grace_ms = bad }));
    try equal(samples, time.samples);
    try equal(@as(usize, 0), pins.invocations);

    // Omitted call bound uses policy. Tightened call grace takes precedence.
    var policy_preview = try store.gc(allocator, .{ .pins = call, .dry_run = true });
    defer policy_preview.deinit();
    try equal(@as(usize, 1), policy_preview.value.swept_digests.len);
    try expect(contains(policy_preview.value.swept_digests, inline_output));
    try equal(@as(usize, 2), policy_preview.value.kept_by_grace);

    var preview = try store.gc(allocator, .{ .grace_ms = 5, .pins = call, .dry_run = true });
    defer preview.deinit();
    try equal(@as(usize, 9), preview.value.scanned_blobs);
    try equal(@as(usize, 7), preview.value.live_digests);
    try equal(@as(usize, 1), preview.value.kept_by_grace);
    try equal(@as(usize, 2), preview.value.swept_digests.len);
    try expect(contains(preview.value.swept_digests, orphan));
    try expect(contains(preview.value.swept_digests, inline_output));
    try equal(@as(u128, "unreferenced old output".len + "recorded inline copy".len), preview.value.reclaimed_bytes);
    try expect(preview.value.dry_run);
    try present(files, runtime, orphan, true);

    var report = try store.gc(allocator, .{ .grace_ms = 5, .pins = call });
    defer report.deinit();
    try equal(preview.value.reclaimed_bytes, report.value.reclaimed_bytes);
    try equal(samples + 3, time.samples);
    try equal(@as(usize, 3), pins.invocations);
    try expect(!report.value.dry_run);
    for ([_]Digest{ cache_a, cache_b, attempt, checkpoint, pinned_call, pinned_policy, threshold }) |address|
        try present(files, runtime, address, true);
    for ([_]Digest{ orphan, inline_output }) |address| try present(files, runtime, address, false);

    var repeated = try store.gc(allocator, .{ .grace_ms = 5, .pins = call });
    defer repeated.deinit();
    try equal(@as(usize, 0), repeated.value.swept_digests.len);
    try equal(@as(u128, 0), repeated.value.reclaimed_bytes);
    const foreign = try files.root.statFile(runtime.io, "foreign-artifact-gc-fixture", .{ .follow_symlinks = false });
    try equal(@as(u64, "foreign bytes".len), foreign.size);

    // Release only fixture pins so later cases have isolated inventories.
    try setAge(files, runtime, pinned_call, infinite_age);
    try setAge(files, runtime, pinned_policy, infinite_age);
    try setAge(files, runtime, threshold, infinite_age);
}

fn failClosed(store_: native.Store, files: *Files) !void {
    const runtime = store_.runtime;
    const garbage = try publish(files, runtime, "old output protected by incomplete mark", 10);
    var sweep: Hook = .{ .files = files };
    var report: Diagnostic = .{};
    var store = store_;
    store.sweep = sweep.service();
    store.observer = report.service();
    try store.writer.write(.{ .context = null, .run = badBoundary });
    try expectError(error.MarkFailed, store.gc(allocator, .{ .grace_ms = 0 }));
    try equal(.step_cache, report.last.?.phase);
    try equal(error.ArtifactRootDecodeError, report.last.?.cause);
    try equal(@as(usize, 0), sweep.inventoried);
    try equal(@as(usize, 0), sweep.removed);
    try present(files, runtime, garbage, true);
    try store.writer.write(.{ .context = null, .run = clearBoundary });
    if (store.writer.client.dialect == .sqlite) {
        try store.writer.write(.{ .context = null, .run = badCheckpoint });
        try expectError(error.MarkFailed, store.gc(allocator, .{ .grace_ms = 0 }));
        try equal(.attempts, report.last.?.phase);
        try equal(error.ArtifactRootDecodeError, report.last.?.cause);
        try equal(@as(usize, 0), sweep.inventoried);
        try store.writer.write(.{ .context = null, .run = clearCheckpoint });
    }

    sweep.fail_inventory = true;
    try expectError(error.SweepFailed, store.gc(allocator, .{ .grace_ms = 0 }));
    try equal(.inventory, report.last.?.phase);
    try equal(@as(usize, 0), sweep.removed);
    try present(files, runtime, garbage, true);
    sweep.fail_inventory = false;

    const other = try publish(files, runtime, "another unreferenced old output for restart", 10);
    sweep.fail_remove_after = 1;
    try expectError(error.SweepFailed, store.gc(allocator, .{ .grace_ms = 0 }));
    try equal(.remove, report.last.?.phase);
    try expect(report.last.?.digest != null);
    try equal(@as(usize, 1), sweep.removed);
    const first_present = try files.store().has(runtime, allocator, &garbage.text());
    const second_present = try files.store().has(runtime, allocator, &other.text());
    try expect(first_present != second_present);
    sweep.fail_remove_after = null;
    var resumed = try store.gc(allocator, .{ .grace_ms = 0 });
    defer resumed.deinit();
    try equal(@as(usize, 1), resumed.value.swept_digests.len);
    try present(files, runtime, garbage, false);
    try present(files, runtime, other, false);
}

fn leaseAndRetry(store: native.Store, files: *Files, workspace: Io.Dir) !void {
    const runtime = store.runtime;
    const garbage = try publish(files, runtime, "old output held by active backup", 10);
    var backup = try Files.open(runtime, workspace, artifacts.filesystem.default_directory, .{});
    defer backup.deinit(runtime);
    {
        const lease = (try backup.tryBackupLease(runtime)) orelse return error.TestUnexpectedResult;
        defer lease.release(runtime);
        var retained = try store.gc(allocator, .{ .grace_ms = 0 });
        defer retained.deinit();
        try equal(@as(usize, 0), retained.value.swept_digests.len);
        try equal(@as(u128, 0), retained.value.reclaimed_bytes);
        try present(files, runtime, garbage, true);
    }
    var retried = try store.gc(allocator, .{ .grace_ms = 0 });
    defer retried.deinit();
    try equal(@as(usize, 1), retried.value.swept_digests.len);
    try expect(contains(retried.value.swept_digests, garbage));
    try present(files, runtime, garbage, false);
}

fn ageAndRefresh(store_: native.Store, files: *Files) !void {
    const runtime = store_.runtime;
    const freshened_bytes = "stale output re-published after inventory";
    const freshened = try publish(files, runtime, freshened_bytes, 10);
    const equality = try publish(files, runtime, "exactly at mark start", infinite_age);
    const below = try publish(files, runtime, "one nanosecond before mark start", infinite_age - 1);
    try setTime(files, runtime, below, .fromNanoseconds(@as(i96, infinite_age) * std.time.ns_per_ms - 1));

    var sweep: Hook = .{ .files = files, .refresh = freshened_bytes };
    var store = store_;
    store.sweep = sweep.service();
    var result = try store.gc(allocator, .{ .grace_ms = 0 });
    defer result.deinit();
    try equal(@as(usize, 1), result.value.swept_digests.len);
    try expect(contains(result.value.swept_digests, below));
    try equal(@as(usize, 1), sweep.removed);
    try present(files, runtime, freshened, true);
    try present(files, runtime, equality, true);
    try present(files, runtime, below, false);
}

fn publicationAfterMark(store_: native.Store, files: *Files) !void {
    const NewRoot = struct {
        const content = "published and rooted after the mark";
        files: *Files,
        writer: *db.DurableWriter,
        address: ?Digest = null,

        fn inventory(context: *anyopaque, runtime: artifacts.Runtime, scratch: std.mem.Allocator) artifacts.ArtifactStoreError![]native.Sweep.Blob {
            const fixture: *@This() = @ptrCast(@alignCast(context));
            fixture.address = try fixture.files.store().put(runtime, scratch, content);
            fixture.writer.write(.{ .context = fixture, .run = record }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Canceled => return error.Canceled,
                else => return error.Unavailable,
            };
            return fixture.files.list(runtime, scratch);
        }

        fn refuse(_: *anyopaque, _: artifacts.Runtime, _: Digest, _: Io.Timestamp) artifacts.ArtifactStoreError!bool {
            return error.Unavailable;
        }

        fn record(context: ?*anyopaque, tx: *Tx) DbError!void {
            const fixture: *const @This() = @ptrCast(@alignCast(context.?));
            var buffer: [512]u8 = undefined;
            const meta = try output(&buffer, fixture.address orelse return error.InvalidStatement, false);
            try cacheRow(tx, "artifact-gc-published-after-mark", meta);
        }
    };

    var root: NewRoot = .{ .files = files, .writer = store_.writer };
    var store = store_;
    store.sweep = .{ .context = &root, .inventory = NewRoot.inventory, .remove = NewRoot.refuse };
    var before = try store.gc(allocator, .{ .grace_ms = 1 });
    defer before.deinit();
    try equal(@as(usize, 4), before.value.live_digests);
    try equal(@as(usize, 0), before.value.swept_digests.len);
    const address = root.address orelse return error.TestUnexpectedResult;
    try present(files, store.runtime, address, true);

    // Backdate only the fixture file. Its committed root now protects it
    // independently of the age evidence used by the first collection.
    try setAge(files, store.runtime, address, 10);
    var after = try store_.gc(allocator, .{ .grace_ms = 1 });
    defer after.deinit();
    try equal(@as(usize, 5), after.value.live_digests);
    try equal(@as(usize, 0), after.value.swept_digests.len);
    try present(files, store.runtime, address, true);
}

fn publish(files: *Files, runtime: artifacts.Runtime, bytes: []const u8, modified_at: i64) !Digest {
    const address = try files.store().put(runtime, allocator, bytes);
    try setAge(files, runtime, address, modified_at);
    return address;
}

fn setAge(files: *Files, runtime: artifacts.Runtime, address: Digest, time: i64) !void {
    try setTime(files, runtime, address, .fromNanoseconds(@as(i96, time) * std.time.ns_per_ms));
}

fn setTime(files: *Files, runtime: artifacts.Runtime, address: Digest, time: Io.Timestamp) !void {
    const name = address.text();
    var buffer: [67]u8 = undefined;
    const path = try std.fmt.bufPrint(&buffer, "{s}/{s}", .{ name[0..2], &name });
    const file = try files.root.openFile(runtime.io, path, .{ .follow_symlinks = false });
    defer file.close(runtime.io);
    try file.setTimestamps(runtime.io, .{ .modify_timestamp = .{ .new = time } });
}

fn present(files: *Files, runtime: artifacts.Runtime, address: Digest, expected: bool) !void {
    try equal(expected, try files.store().has(runtime, allocator, &address.text()));
}

fn contains(values: []const Digest, address: Digest) bool {
    for (values) |digest| if (digest.eql(address)) return true;
    return false;
}

const Time = struct {
    samples: usize = 0,

    fn service(time: *Time) native.Clock {
        return .{ .context = time, .now_ms = now };
    }

    fn now(context: ?*anyopaque, io: Io) Io.Cancelable!i64 {
        try io.checkCancel();
        const time: *Time = @ptrCast(@alignCast(context.?));
        time.samples += 1;
        return infinite_age;
    }
};

const Pins = struct {
    time: *Time,
    digest: [64]u8,
    invocations: usize = 0,
    last_sample: usize = 0,

    fn resolve(context: ?*anyopaque, arena: std.mem.Allocator, io: Io) (std.mem.Allocator.Error || Io.Cancelable || error{PolicyUnavailable})![]const []const u8 {
        try io.checkCancel();
        const pins: *Pins = @ptrCast(@alignCast(context.?));
        if (pins.last_sample >= pins.time.samples) return error.PolicyUnavailable;
        pins.last_sample = pins.time.samples;
        pins.invocations += 1;
        return arena.dupe([]const u8, &.{ &pins.digest, "foreign pin" });
    }
};

const Diagnostic = struct {
    last: ?native.Failure = null,

    fn service(diagnostic: *Diagnostic) native.Observer {
        return .{ .context = diagnostic, .record = record };
    }

    fn record(context: ?*anyopaque, failure: native.Failure) void {
        const diagnostic: *Diagnostic = @ptrCast(@alignCast(context.?));
        diagnostic.last = failure;
    }
};

const Hook = struct {
    files: *Files,
    inventoried: usize = 0,
    removed: usize = 0,
    fail_inventory: bool = false,
    fail_remove_after: ?usize = null,
    refresh: ?[]const u8 = null,

    fn service(hook: *Hook) native.Sweep {
        return .{ .context = hook, .inventory = inventory, .remove = remove };
    }

    fn inventory(context: *anyopaque, runtime: artifacts.Runtime, scratch: std.mem.Allocator) artifacts.ArtifactStoreError![]native.Sweep.Blob {
        const hook: *Hook = @ptrCast(@alignCast(context));
        hook.inventoried += 1;
        if (hook.fail_inventory) return error.Unavailable;
        const blobs = try hook.files.list(runtime, scratch);
        errdefer scratch.free(blobs);
        if (hook.refresh) |bytes| _ = try hook.files.store().put(runtime, scratch, bytes);
        return blobs;
    }

    fn remove(context: *anyopaque, runtime: artifacts.Runtime, address: Digest, before: Io.Timestamp) artifacts.ArtifactStoreError!bool {
        const hook: *Hook = @ptrCast(@alignCast(context));
        if (hook.fail_remove_after) |limit| if (hook.removed >= limit) return error.Unavailable;
        const receipt = try hook.files.deleteIfOlder(runtime, address, before);
        if (receipt == .removed) hook.removed += 1;
        return receipt == .removed;
    }
};

const RootRows = struct {
    cache_a: Digest,
    cache_b: Digest,
    attempt: Digest,
    checkpoint: Digest,
    inline_output: Digest,

    fn insert(context: ?*anyopaque, tx: *Tx) DbError!void {
        const seed: *const RootRows = @ptrCast(@alignCast(context.?));
        _ = try tx.execute("INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES ('" ++ run_id ++ "','completed',1,'" ++ state ++ "')", &.{}, null);
        var buffer: [512]u8 = undefined;
        try cacheRow(tx, "artifact-gc-a", try output(&buffer, seed.cache_a, false));
        try cacheRow(tx, "artifact-gc-b", try output(&buffer, seed.cache_b, false));
        try cacheRow(tx, "artifact-gc-inline", try output(&buffer, seed.inline_output, true));
        try cacheRow(tx, "artifact-gc-foreign", "{\"report\":\"unrelated metadata\"}");
        try attemptRow(tx, 0, try output(&buffer, seed.attempt, false), null);
        const checkpoint = std.fmt.bufPrint(&buffer, "{{\"nested\":[[null,{{\"stored\":\"{s}\"}}]]}}", .{&seed.checkpoint.text()}) catch return error.InvalidStatement;
        try attemptRow(tx, 1, "{}", checkpoint);
    }
};

fn output(buffer: []u8, digest: Digest, inlined: bool) DbError![]u8 {
    const text = digest.text();
    return std.fmt.bufPrint(buffer, "{{\"boundary\":{{\"diffIdentity\":\"fixture\",\"declaredOutputs\":{{\"outputs\":[{{\"path\":\"output.txt\",\"digest\":\"{s}\"{s}}}]}}}}}}", .{ &text, if (inlined) ",\"content\":\"YWJj\"" else "" }) catch error.InvalidStatement;
}

fn cacheRow(tx: *Tx, key: []const u8, meta: []const u8) DbError!void {
    const statement = if (tx.writer.client.dialect == .sqlite)
        "INSERT INTO flows_step_cache (key_digest,result_json,meta_json,created_at_ms,recorded_run_id,recorded_event_seq) VALUES (?1,'null',?2,1,'" ++ run_id ++ "',0)"
    else
        "INSERT INTO flows_step_cache (key_digest,result_json,meta_json,created_at_ms,recorded_run_id,recorded_event_seq) VALUES ($1,'null',$2,1,'" ++ run_id ++ "',0)";
    _ = try tx.execute(statement, &.{ .{ .text = key }, .{ .text = meta } }, null);
}

fn attemptRow(tx: *Tx, number: i64, meta: []const u8, checkpoint: ?[]const u8) DbError!void {
    const statement = if (tx.writer.client.dialect == .sqlite)
        "INSERT INTO flows_attempts (run_id,step_key_digest,attempt,state,started_at_ms,meta_json,checkpoint_json) VALUES ('" ++ run_id ++ "','step',?1,'succeeded',1,?2,?3)"
    else
        "INSERT INTO flows_attempts (run_id,step_key_digest,attempt,state,started_at_ms,meta_json,checkpoint_json) VALUES ('" ++ run_id ++ "','step',$1,'succeeded',1,$2,$3)";
    _ = try tx.execute(statement, &.{
        .{ .integer = number },
        .{ .text = meta },
        if (checkpoint) |bytes| .{ .text = bytes } else .null,
    }, null);
}

fn badBoundary(_: ?*anyopaque, tx: *Tx) DbError!void {
    try cacheRow(tx, "artifact-gc-invalid", "{\"boundary\":{\"diffIdentity\":\"\"}}");
}

fn clearBoundary(_: ?*anyopaque, tx: *Tx) DbError!void {
    _ = try tx.execute("DELETE FROM flows_step_cache WHERE key_digest='artifact-gc-invalid'", &.{}, null);
}

fn badCheckpoint(_: ?*anyopaque, tx: *Tx) DbError!void {
    _ = try tx.execute("PRAGMA ignore_check_constraints=ON", &.{}, null);
    const inserted = attemptRow(tx, 2, "{}", "{invalid");
    _ = try tx.execute("PRAGMA ignore_check_constraints=OFF", &.{}, null);
    try inserted;
}

fn clearCheckpoint(_: ?*anyopaque, tx: *Tx) DbError!void {
    _ = try tx.execute("DELETE FROM flows_attempts WHERE run_id='" ++ run_id ++ "' AND step_key_digest='step' AND attempt=2", &.{}, null);
}
