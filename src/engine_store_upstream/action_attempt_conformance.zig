//! Isolated SQLite and PostgreSQL verification of the keyed action attempt boundary.
const std = @import("std");
const action_context = @import("../action_context.zig");
const action_key = @import("../action_key.zig");
const capability = @import("../capability.zig");
const native = @import("action_attempt.zig");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const sqlite = @import("../database_sqlite.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Tx = db.Transaction;
const testing = std.testing;
const owner: runs.OwnerId = .{ .host_id = "action-fixture", .pid = 15, .nonce = "old" };
const replacement: runs.OwnerId = .{ .host_id = "action-fixture", .pid = 16, .nonce = "new" };
const flow = "Keyed fixture";
const run = "general-action-run";
const stored_key = "key1_08584ed1fd3f7ef169ecd54d95d42666fa461231618e4aca4145682aef00010a";
const step_digest = "0e73ba0acc513f8a9fbaa5193428b1fe26df0ce7713509e024eb3a7a76f03298";
const result = "{ \"value\": true, \"stored\":\"fixture-private-result\" }";
const typed_failure = "{ \"reasons\": [{\"_tag\":\"Fail\",\"error\":{\"_tag\":\"FixtureError\",\"code\":\"refused\"},\"failureSite\":{\"executionId\":\"general-action-run\",\"action\":\"Fixture\",\"attempts\":2,\"nodeId\":\"branch\"}},{\"_tag\":\"Interrupt\",\"fiberId\":14}] }";
const interrupted = "{\"reasons\":[{\"_tag\":\"Interrupt\",\"fiberId\":null}]}";
const state = "{\"version\":1,\"flowName\":\"Keyed fixture\",\"payload\":{}}";

pub fn verify(writer: *db.DurableWriter) !void {
    var harness: Harness = .{};
    const store = harness.store(writer);
    try checkRecorded(&harness, store, writer);
    try checkRecovery(&harness, store, writer);
    try checkRollback(&harness, store, writer);
    try checkReplayKeys(&harness, store, writer);
}

pub fn verifyReader(writer: *db.DurableWriter) !void {
    var harness: Harness = .{};
    const store = harness.store(writer);
    var read = try store.apply(writer.allocator, try invocation(writer.allocator, run, 1), .observe);
    defer read.deinit();
    try testing.expectEqualStrings(result, read.value.observed.state.succeeded.?);
    try testing.expectEqualDeep(native.Survivors{ .earliest_attempt = 1, .earliest_started_at_ms = 2_000, .latest = 5 }, (try store.attemptSurvivors(null, run, try @import("../keys.zig").StoredKey.parse(stored_key))).?);
    try testing.expectError(error.InvalidTransaction, store.apply(writer.allocator, try invocation(writer.allocator, run, 1), .{ .begin = owner }));
}

fn checkReplayKeys(harness: *Harness, store: native.Store, writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const child = "key-replay-child";
    const parent = "key-replay-parent";
    const declaration: action_key.ActionIdentity = .{
        .name = "Replay/action",
        .idempotency_key = .{ .object = .empty },
        .schemas = .{ .current = .{ .success = .null, .failure = .null } },
    };
    var authored: native.replay_key.Authored = .{ .action = declaration, .digest = .standard, .ordinal_scope = "unused", .ordinal = 1 };
    const derive = authored.derivation();
    const run_store = harness.runsStore(writer);
    try create(run_store, child, owner);
    try create(run_store, parent, owner);
    const own = try declaration.candidates(allocator, .standard, child, "unused", 1);
    const inherited = try declaration.candidates(allocator, .standard, parent, "unused", 1);
    const older = inherited.older()[1];
    var attempt: native.Invocation = .{ .flow = flow, .run = parent, .key = older, .number = 32, .tier = .sealed };
    var parent_record = try store.apply(allocator, attempt, .{ .begin = owner });
    defer parent_record.deinit();
    try testing.expectEqual(own.current, try store.resolveReplayKey(null, allocator, child, &.{parent}, derive));

    attempt.run = child;
    harness.time += 1;
    const started = harness.time;
    for ([_]u53{ 32, 33, 35 }) |number| {
        attempt.number = number;
        var copied = try store.apply(allocator, attempt, .{ .begin = owner });
        defer copied.deinit();
        try testing.expect(copied.value == .started);
        harness.time += 1;
    }
    try testing.expectEqualDeep(native.Survivors{ .earliest_attempt = 32, .earliest_started_at_ms = started, .latest = 33 }, (try store.attemptSurvivors(null, child, older)).?);
    try testing.expectEqual(older, try store.resolveReplayKey(null, allocator, child, &.{parent}, derive));

    attempt.key = own.older()[0];
    attempt.number = 33;
    var pruned = try store.apply(allocator, attempt, .{ .begin = owner });
    defer pruned.deinit();
    try testing.expect((try store.attemptSurvivors(null, child, attempt.key)) == null);
    try testing.expectEqual(own.current, try store.resolveReplayKey(null, allocator, child, &.{}, derive));
    try testing.expectEqual(older, try store.resolveReplayKey(null, allocator, child, &.{parent}, derive));
    attempt.key = own.older()[1];
    attempt.number = 1;
    var historic = try store.apply(allocator, attempt, .{ .begin = owner });
    defer historic.deinit();
    try testing.expectEqual(attempt.key, try store.resolveReplayKey(null, allocator, child, &.{}, derive));
    try testing.expectEqual(attempt.key, try store.resolveReplayKey(null, allocator, child, &.{parent}, derive));

    var ceiling = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    authored.cache = .{ .environment = .{ .layers = &.{"authored-runtime/1"}, .capabilities = &.{} }, .ceiling = &ceiling };
    const composed = try declaration.compositionCandidates(allocator, .standard, child, "unused", 1, authored.cache);
    const environment_run = "key-replay-environment";
    try create(run_store, environment_run, owner);
    attempt.run = environment_run;
    attempt.key = composed.older()[0];
    var cache_record = try store.apply(allocator, attempt, .{ .begin = owner });
    defer cache_record.deinit();
    try testing.expectEqual(attempt.key, try store.resolveReplayKey(null, allocator, environment_run, &.{}, derive));
    try testing.expectEqual(attempt.key, try store.resolveReplayKey(null, allocator, environment_run, &.{parent}, derive));
}

pub fn verifySqliteFile(allocator: Allocator, io: Io, library: *const sqlite.Library, path: [:0]const u8) !void {
    {
        var file = try sqlite.Connection.open(library, io, path, .{ .no_follow = true });
        defer file.close() catch |err| std.log.err("action fixture SQLite close: {s}", .{@errorName(err)});
        var writer = testWriter(allocator, io, file.service());
        _ = try writer.client.execute(allocator, io, "PRAGMA foreign_keys=ON", &.{}, null);
        var migrated = try @import("migrations.zig").run(allocator, &writer, .{});
        defer migrated.deinit();
        try verify(&writer);
    }
    var restored = try sqlite.Connection.open(library, io, path, .{ .no_follow = true, .create = false, .read_only = true });
    defer restored.close() catch |err| std.log.err("action fixture SQLite read close: {s}", .{@errorName(err)});
    var reader = testWriter(allocator, io, restored.service());
    try verifyReader(&reader);
}

fn checkRecorded(harness: *Harness, store: native.Store, writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const run_store = harness.runsStore(writer);
    try checkKeys(allocator);
    try create(run_store, run, owner);
    const keyed = try invocation(allocator, run, 1);
    try testing.expectEqualStrings(stored_key, &keyed.key.text());
    var first = try store.apply(allocator, keyed, .{ .begin = owner });
    defer first.deinit();
    try testing.expect(first.value == .started and first.value.started.state == .running);
    try testing.expectEqualStrings(step_digest, &first.value.started.step_key_digest);
    try guardedWrites(writer, first.value.started.step_key_digest, true);
    var duplicate = try store.apply(allocator, keyed, .{ .begin = owner });
    defer duplicate.deinit();
    try testing.expect(duplicate.value == .observed and duplicate.value.observed.state == .running);
    try testing.expectError(error.FenceLost, store.apply(allocator, keyed, .{ .finish = .{ .owner = replacement, .result = .{ .succeeded = result } } }));
    const complete = native.Command{ .finish = .{ .owner = owner, .result = .{ .succeeded = result } } };
    harness.time = 2_002;
    var success = try store.apply(allocator, keyed, complete);
    defer success.deinit();
    try testing.expectEqualStrings(result, success.value.finished.state.succeeded.?);
    try testing.expectEqual(@as(?i64, 2_002), success.value.finished.finished_at_ms);
    try guardedWrites(writer, first.value.started.step_key_digest, false);
    harness.time = 2_003;
    var replay = try store.apply(allocator, keyed, complete);
    defer replay.deinit();
    try testing.expectEqualDeep(success.value.finished, replay.value.observed);
    try testing.expectError(error.AttemptConflict, store.apply(allocator, keyed, .{ .finish = .{ .owner = owner, .result = .{ .succeeded = "false" } } }));
    var other = keyed;
    other.flow = "foreign-flow";
    var foreign = try store.apply(allocator, other, .observe);
    defer foreign.deinit();
    try testing.expect(foreign.value == .missing);
    try expectEvents(store, keyed, &.{ "started", "snapshot", "finished" });

    var rejected = keyed;
    rejected.number = 2;
    var staged = try store.apply(allocator, rejected, .{ .begin = owner });
    defer staged.deinit();
    var failing = store;
    failing.history.services.redactor = .{ .context = null, .apply_fn = failFinish };
    const failure = native.Command{ .finish = .{ .owner = owner, .result = .{ .failed = typed_failure } } };
    try testing.expectError(error.InvalidEvent, failing.apply(allocator, rejected, failure));
    var saved = try store.apply(allocator, rejected, .observe);
    defer saved.deinit();
    try testing.expect(saved.value.observed.state == .running);
    try testing.expectError(error.InvalidAttempt, store.apply(allocator, rejected, .{ .finish = .{ .owner = owner, .result = .{ .failed = interrupted } } }));
    var failed = try store.apply(allocator, rejected, failure);
    defer failed.deinit();
    try testing.expectEqualStrings(typed_failure, failed.value.finished.state.failed);
    var cause = try native.cause.Owned.parse(allocator, failed.value.finished.state.failed, .recorded);
    defer cause.deinit();
    try testing.expectEqual(@as(usize, 2), cause.reasons.len);
    try testing.expectEqualStrings("FixtureError", cause.reasons[0].cause.fail.object.get("_tag").?.string);
    try testing.expectEqualStrings("branch", cause.reasons[0].site.?.node_id.?);
    try testing.expectEqual(@as(?f64, 14), cause.reasons[1].cause.interrupt);
    try expectEvents(store, rejected, &.{ "started", "snapshot", "finished" });

    var void_result = keyed;
    void_result.number = 7;
    var void_started = try store.apply(allocator, void_result, .{ .begin = owner });
    defer void_started.deinit();
    var void_done = try store.apply(allocator, void_result, .{ .finish = .{ .owner = owner, .result = .{ .succeeded = null } } });
    defer void_done.deinit();
    try testing.expect(void_done.value.finished.state.succeeded == null);
    try testing.expectError(error.AttemptConflict, store.apply(allocator, void_result, .{ .finish = .{ .owner = owner, .result = .{ .succeeded = "null" } } }));

    var scoped = keyed;
    scoped.number = 8;
    scoped.nondeterministic = true;
    scoped.cache_key = @splat('a');
    var scoped_started = try store.apply(allocator, scoped, .{ .begin = owner });
    defer scoped_started.deinit();
    try testing.expect(std.mem.indexOf(u8, scoped_started.value.started.metadata_json, "\"nondeterministic\":true") != null);
    var mismatch = scoped;
    mismatch.nondeterministic = false;
    try testing.expectError(error.AttemptConflict, store.apply(allocator, mismatch, .observe));
    var page = try store.history.store.entries(allocator, .{ .run_id = run, .limit = 32 }, null);
    defer page.deinit();
    var counted: usize = 0;
    for (page.entries) |entry| {
        if (!std.mem.endsWith(u8, entry.source_id, ":8:started")) continue;
        try testing.expect(std.mem.indexOf(u8, entry.meta_json, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") != null);
        counted += 1;
    }
    try testing.expectEqual(@as(usize, 1), counted);
}

fn guardedWrites(writer: *db.DurableWriter, digest: [64]u8, running: bool) !void {
    const Probe = struct {
        sql: []const u8,
        args: []const db.Value,
        changed: u64 = 0,

        fn runStatement(context: ?*anyopaque, tx: *Tx) db.DatabaseError!void {
            const probe: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            probe.changed = try tx.execute(probe.sql, probe.args, null);
        }
    };
    const allocator = writer.allocator;
    if (running) _ = try writer.client.execute(allocator, writer.io, "CREATE TABLE owned_attempt_fixture (id BIGINT PRIMARY KEY, writes BIGINT NOT NULL)", &.{}, null);
    if (running) _ = try writer.client.execute(allocator, writer.io, "INSERT INTO owned_attempt_fixture VALUES (1,0)", &.{}, null);
    const qualified: ?[]const u8 = if (writer.client.dialect == .sqlite) "main" else null;
    const prefix = switch (writer.client.dialect) {
        .sqlite => "UPDATE owned_attempt_fixture SET writes=writes+1 WHERE id=?1 AND ",
        .postgres => "UPDATE owned_attempt_fixture SET writes=writes+1 WHERE id=$1 AND ",
    };
    const fence: action_context.Fence = .{ .run_id = run, .step_key_digest = digest, .attempt = 1, .owner = owner };
    var stale = fence;
    stale.owner = replacement;
    var options: runs.OwnedAttempt.Options = .{ .first_parameter = 2, .schema = qualified };
    for ([_]action_context.Fence{ fence, stale, fence, fence }, 0..) |current, i| {
        if (i == 2) options.in_progress_states = &.{ "staged", "running" };
        if (i == 3) options.in_progress_states = &.{};
        var predicate = try runs.owned(allocator, writer.client.dialect, current, options);
        defer predicate.deinit();
        const sql = try std.mem.concat(allocator, u8, &.{ prefix, predicate.sql });
        defer allocator.free(sql);
        const args = try allocator.alloc(db.Value, predicate.arguments.len + 1);
        defer allocator.free(args);
        args[0] = .{ .integer = 1 };
        @memcpy(args[1..], predicate.arguments);
        var probe: Probe = .{ .sql = sql, .args = args };
        try writer.write(.{ .context = &probe, .run = Probe.runStatement });
        try testing.expectEqual(@as(u64, @intFromBool(running and (i == 0 or i == 2))), probe.changed);
    }
}

fn checkKeys(allocator: Allocator) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, "{\"namespace\":\"fixture\",\"local\":9}", .{});
    defer parsed.deinit();
    const legacy = try native.local_key.derive(allocator, .standard, run, .{
        .encoding = .v2,
        .declaration = .{ .caller = parsed.value },
    });
    try testing.expectEqualStrings("key1_acbd1e7a94da92577cc826831258e9bf86aa3484f9c307a2f81d6c1cafa55bd6", &legacy.text());
    const declared = try native.local_key.derive(allocator, .standard, run, .{
        .implementation_version = "7",
        .declaration = .{ .declared = .{
            .action = "Fixture",
            .idempotency_key = "utc-fixture",
            .declaration_key = .{ .hash = @splat('7') },
        } },
    });
    try testing.expectEqualStrings("key1_820774b6fe882be742f5c9653113b9539de8e03bbfc1c9f393c39a34ef172ff9", &declared.text());
}

fn checkRecovery(harness: *Harness, store: native.Store, writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const run_store = harness.runsStore(writer);
    const pending = try invocation(allocator, run, 3);
    harness.time = 2_020;
    var acquired = try store.apply(allocator, pending, .{ .begin = owner });
    defer acquired.deinit();
    for ([_]native.Disposition{ .parked, .released }) |kind| {
        var keep = try store.apply(allocator, pending, .{ .finish = .{ .owner = owner, .result = .{ .interrupted = .{
            .disposition = kind,
            .cause_json = interrupted,
        } } } });
        defer keep.deinit();
        try testing.expect(keep.value == .preserved and keep.value.preserved.finished_at_ms == null);
    }
    try expectEvents(store, pending, &.{ "started", "snapshot" });
    const release = try run_store.apply(run, .{ .release = .{ .owner = owner, .to = .suspended } });
    try testing.expect(release.release == .transitioned);
    try claim(run_store, run, replacement);
    const cancel = native.Command{ .finish = .{ .owner = replacement, .result = .{ .interrupted = .{ .disposition = .cancelled, .cause_json = interrupted } } } };
    try testing.expectError(error.FenceLost, store.apply(allocator, pending, cancel));
    const recover = native.Command{ .recover = .{ .owner = replacement, .permit = .{ .context = harness, .verify = Harness.permit } } };
    try testing.expectError(error.AttemptAdmissionRejected, store.apply(allocator, pending, recover));
    harness.quiescent = true;
    harness.time = 2_030;
    var adopted = try store.apply(allocator, pending, recover);
    defer adopted.deinit();
    try testing.expectEqual(@as(i64, 2_020), adopted.value.adopted.started_at_ms);
    try testing.expect(std.mem.indexOf(u8, adopted.value.adopted.metadata_json, "\"nonce\":\"new\"") != null);
    var settled = try store.apply(allocator, pending, cancel);
    defer settled.deinit();
    try testing.expectEqualStrings(interrupted, settled.value.finished.state.failed);
    try expectEvents(store, pending, &.{ "started", "snapshot", "finished" });

    var crossing = pending;
    crossing.number = 4;
    crossing.tier = .irreversible;
    try seed(writer, crossing, "running", null, result, null, "{\"tier\":\"irreversible\",\"keyed\":true,\"admittedBy\":{\"hostId\":\"action-fixture\",\"pid\":15,\"nonce\":\"old\"},\"effectCrossing\":\"succeeded\"}");
    var reconciled = try store.apply(allocator, crossing, recover);
    defer reconciled.deinit();
    try testing.expectEqualStrings(result, reconciled.value.finished.state.succeeded.?);
    try testing.expect(std.mem.indexOf(u8, reconciled.value.finished.metadata_json, "\"effectCrossing\":\"succeeded\"") != null);
    try expectEvents(store, crossing, &.{"finished"});

    var legacy = pending;
    legacy.number = 5;
    const legacy_error = "{ \"message\":\"legacy defect\" }";
    try seed(writer, legacy, "failed", 68, null, legacy_error, "{\"tier\":\"sealed\",\"keyed\":true}");
    var repaired = try store.apply(allocator, legacy, .{ .converge = replacement });
    defer repaired.deinit();
    try testing.expectEqual(@as(?i64, 68), repaired.value.observed.finished_at_ms);
    try testing.expectEqualStrings(legacy_error, repaired.value.observed.state.failed);
    var decoded = try native.cause.Owned.parse(allocator, repaired.value.observed.state.failed, .recorded);
    defer decoded.deinit();
    try testing.expectEqualStrings("legacy defect", decoded.legacy_defect.?.object.get("message").?.string);
    try expectEvents(store, legacy, &.{"finished"});
}

fn checkRollback(_: *Harness, store: native.Store, writer: *db.DurableWriter) !void {
    const input = try invocation(writer.allocator, run, 6);
    var staged: Rollback = .{ .store = store, .invocation = input };
    try testing.expectError(error.Canceled, writer.write(.{ .context = &staged, .run = Rollback.apply }));
    var absent = try store.apply(writer.allocator, input, .observe);
    defer absent.deinit();
    try testing.expect(absent.value == .missing);
    try expectEvents(store, input, &.{});
}

const Rollback = struct {
    store: native.Store,
    invocation: native.Invocation,

    fn apply(context: ?*anyopaque, tx: *Tx) db.DatabaseError!void {
        const rollback: *Rollback = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        var started = rollback.store.applyInTransaction(tx, tx.writer.allocator, rollback.invocation, .{ .begin = replacement }) catch return error.InvalidStatement;
        defer started.deinit();
        var seen = rollback.store.applyInTransaction(tx, tx.writer.allocator, rollback.invocation, .observe) catch return error.InvalidStatement;
        defer seen.deinit();
        if (started.value != .started or seen.value != .observed or seen.value.observed.state != .running) return error.InvalidStatement;
        return error.Canceled;
    }
};

const Harness = struct {
    time: i64 = 2_000,
    quiescent: bool = false,

    fn store(harness: *Harness, writer: *db.DurableWriter) native.Store {
        return .{ .history = .{ .store = .{ .writer = writer, .consensus = .sql }, .source = "fixture-action", .services = .{
            .clock = .{ .context = harness, .now = journalTime },
            .redactor = .structural,
            .digest = .standard,
        } }, .clock = .{ .context = harness, .now_ms = now }, .consensus = .sql };
    }

    fn runsStore(harness: *Harness, writer: *db.DurableWriter) runs.Store {
        return .{ .writer = writer, .clock = .{ .context = harness, .now_ms = now }, .consensus = .sql, .transitions = .none };
    }

    fn permit(context: ?*anyopaque, _: *Tx, _: native.Invocation, prior: runs.OwnerId, current: runs.OwnerId) native.Error!bool {
        const harness: *const Harness = @ptrCast(@alignCast(context orelse return error.InvalidAttempt));
        return harness.quiescent and prior.eql(owner) and current.eql(replacement);
    }

    fn now(context: ?*anyopaque, io: Io) runs.RunStoreError!i64 {
        try io.checkCancel();
        return (@as(*const Harness, @ptrCast(@alignCast(context orelse return error.PersistenceFailed)))).time;
    }

    fn journalTime(context: ?*anyopaque, io: Io) journal.JournalError!u64 {
        return @intCast(now(context, io) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.SinkFailed,
        });
    }
};

fn invocation(allocator: Allocator, execution: []const u8, number: u53) !native.Invocation {
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, "{\"namespace\":\"fixture\",\"local\":9}", .{});
    defer parsed.deinit();
    return .{ .flow = flow, .run = execution, .number = number, .tier = .sealed, .key = try native.local_key.derive(allocator, .standard, execution, .{ .declaration = .{ .caller = parsed.value } }) };
}

fn create(store: runs.Store, id: []const u8, actor: runs.OwnerId) !void {
    try testing.expectEqual(.created, try store.apply(id, .{ .create = state }));
    try claim(store, id, actor);
}

fn claim(store: runs.Store, id: []const u8, actor: runs.OwnerId) !void {
    var present = try store.get(store.writer.allocator, id);
    defer present.deinit();
    const stamp = try store.clock.now_ms(store.clock.context, store.writer.io);
    const output = try store.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = present.row.snapshot, .claimant = actor, .now_ms = stamp } } });
    try testing.expect(output.claim_and_own == .activated);
}

fn seed(writer: *db.DurableWriter, address: native.Invocation, status: []const u8, finished: ?i64, success: ?[]const u8, failed: ?[]const u8, meta: []const u8) !void {
    const sql = switch (writer.client.dialect) {
        .sqlite => "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,finished_at_ms,outcome_json,error_json,meta_json) VALUES(?1,?2,?3,?4,67,?5,?6,?7,?8)",
        .postgres => "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,finished_at_ms,outcome_json,error_json,meta_json) VALUES($1,$2,$3,$4,67,$5,$6,$7,$8)",
    };
    _ = try writer.client.execute(writer.allocator, writer.io, sql, &.{
        .{ .text = address.run },                               .{ .text = step_digest },                           .{ .integer = address.number },                    .{ .text = status },
        if (finished) |value| .{ .integer = value } else .null, if (success) |value| .{ .text = value } else .null, if (failed) |value| .{ .text = value } else .null, .{ .text = meta },
    }, null);
}

fn expectEvents(store: native.Store, address: native.Invocation, phases: []const []const u8) !void {
    const allocator = store.history.store.writer.allocator;
    var page = try store.history.store.entries(allocator, .{ .run_id = address.run, .limit = 32 }, null);
    defer page.deinit();
    const prefix = try std.fmt.allocPrint(allocator, "fixture-action:attempt:{s}:{d}:", .{ step_digest, address.number });
    defer allocator.free(prefix);
    var index: usize = 0;
    for (page.entries) |event| {
        if (!std.mem.startsWith(u8, event.source_id, prefix)) continue;
        try testing.expect(index < phases.len);
        try testing.expectEqualStrings(phases[index], event.source_id[prefix.len..]);
        try testing.expectEqual(@as(usize, 0), event.source_seq);
        try testing.expect(std.mem.indexOf(u8, event.payload_json, "fixture-private-result") == null);
        try testing.expect(std.mem.indexOf(u8, event.payload_json, "FixtureError") == null);
        index += 1;
    }
    try testing.expectEqual(phases.len, index);
}

fn failFinish(_: ?*anyopaque, allocator: Allocator, value: std.json.Value, budget: usize) journal.JournalError!std.json.Value {
    if (value == .object and value.object.contains("state")) return error.ProjectionFailed;
    return @import("../journal/redaction.zig").Redactor.structural.apply(allocator, value, budget);
}

fn testWriter(allocator: Allocator, io: Io, client: db.SqlClient) db.DurableWriter {
    return .{ .client = client, .allocator = allocator, .io = io, .observer = .{ .context = null, .event = ignore } };
}

fn ignore(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
