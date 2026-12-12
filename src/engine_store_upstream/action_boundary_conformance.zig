//! Synthetic host capture through pinned attempts and the native SQL cache.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const attempt = @import("action_attempt.zig");
const publication = @import("step_cache_publish.zig");
const replay = @import("step_cache_replay.zig");
const native = @import("action_boundary.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const JSON = std.json.Value;
const testing = std.testing;
const actor: runs.OwnerId = .{ .host_id = "boundary-fixture", .pid = 27, .nonce = "native-owner" };
const successor: runs.OwnerId = .{ .host_id = "boundary-fixture", .pid = 28, .nonce = "new-owner" };
const stamp = 9_100;
const flow = "Boundary fixture";
const state = "{\"version\":1,\"flowName\":\"Boundary fixture\",\"payload\":{}}";
const normal_result = "{ \"completed\": true }";
const cached_result = "{\"completed\":true}";
const missing = "{\"reasons\":[{\"_tag\":\"Fail\",\"error\":{\"_tag\":\"@smthrs/engine-store/MissingDeclaredOutput\",\"code\":\"missing_declared_output\",\"paths\":[\"out.txt\"],\"diffIdentity\":\"test-diff\"}}]}";
const unsupported = "{\"reasons\":[{\"_tag\":\"Fail\",\"error\":{\"_tag\":\"@smthrs/engine-store/UnsupportedBoundary\",\"code\":\"unsupported_boundary\",\"message\":\"synthetic measurement refused\"}}]}";
const interrupted = "{\"reasons\":[{\"_tag\":\"Interrupt\",\"fiberId\":null}]}";
const expected_read = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const other_read = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const output = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const completion_meta = "{\"tier\":\"sealed\",\"keyed\":true,\"boundary\":{\"declaredOutputs\":{\"outputs\":[{\"path\":\"out.txt\",\"digest\":\"" ++
    output ++ "\"}]},\"diffIdentity\":\"test-diff\",\"wholeTreeWritesVerified\":true,\"hermeticReadsVerified\":true},\"readSetVerified\":true}";
const descriptor: native.Descriptor = .{
    .mode = .hard,
    .reads = &.{.{ .path = "in.txt", .digest = expected_read }},
    .writes = &.{.{ .path = "out.txt" }},
};

pub fn verify(writer: *db.DurableWriter) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    var harness: Harness = .{ .writer = writer };
    try fullCompletion(&harness);
    try partialCompletion(&harness);
    try refusals(&harness);
    try fencing(&harness);
    try expectedMode(&harness);
}

fn fullCompletion(harness: *Harness) !void {
    const allocator = harness.writer.allocator;
    const key: [64]u8 = @splat('1');
    const request = try harness.request("boundary-verified", key);
    const store = harness.store();
    var ready = try store.prepare(allocator, request);
    defer ready.deinit();
    const prepared = native.recordOf(ready.value).?.preparation.?;
    try testing.expectEqualStrings("fixture-preparation", prepared.handle);
    try testing.expect(prepared.read_set_verified);
    try testing.expectEqual(@as(usize, 1), harness.measured);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='boundary-verified' AND state='running' AND meta_json LIKE '%nativeBoundaryPreparation%'", 1);
    var parked = try store.settle(allocator, request, prepared, .{ .interrupted = .{ .disposition = .parked, .cause_json = interrupted } });
    defer parked.deinit();
    try testing.expect(parked.value == .preserved);
    try testing.expectEqualDeep(prepared, parked.value.preserved.preparation.?);
    try testing.expectError(error.UnsupportedBoundary, store.attempts.apply(allocator, request.invocation, .{
        .finish = .{ .owner = actor, .result = .{ .succeeded = normal_result } },
    }));

    var forged = prepared;
    forged.handle = "wrong-handle";
    try testing.expectError(error.BoundaryPreparationChanged, store.settle(allocator, request, forged, .{ .succeeded = normal_result }));
    var wrong = request;
    wrong.descriptor.reads = &.{.{ .path = "in.txt", .digest = other_read }};
    try testing.expectError(error.BoundaryPreparationChanged, store.prepare(allocator, wrong));
    try testing.expectEqual(@as(usize, 0), harness.settled);

    var captured = try store.settle(allocator, request, prepared, .{ .succeeded = normal_result });
    defer captured.deinit();
    try testing.expect(captured.value == .finished and captured.value.finished.state == .succeeded);
    const record = captured.value.finished;
    try testing.expect(record.preparation == null);
    try testing.expectEqualStrings(normal_result, record.state.succeeded.?);
    try testing.expectEqualStrings(completion_meta, record.metadata_json);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id='boundary-verified'", 0);
    const published = (try store.publishCompletion(allocator, request, .{ .context = harness, .verify = Harness.artifacts })).?;
    try testing.expectEqual(.inserted, published.outcome);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id='boundary-verified'", 1);

    var again = try store.settle(allocator, request, prepared, .{ .succeeded = normal_result });
    defer again.deinit();
    try testing.expect(again.value == .observed);
    try testing.expectEqualStrings(completion_meta, again.value.observed.metadata_json);
    try testing.expectEqual(@as(usize, 1), harness.settled);
    try testing.expectError(error.AttemptConflict, store.settle(allocator, request, prepared, .{ .succeeded = "false" }));

    const consumer = try harness.request("boundary-reuses", key);
    const reader: replay.Store = .{
        .publisher = store.publisher,
        .host = .{ .context = null, .measure = replayRead, .materialize = replayOutputs },
    };
    var hit = (try reader.lookup(allocator, .{
        .fence = consumer.fence,
        .invocation = consumer.invocation,
        .source_id = "boundary-fixture",
        .declaration = consumer.descriptor,
    })).hit;
    defer hit.deinit();
    try testing.expectEqualStrings(cached_result, hit.result_json);
}

fn partialCompletion(harness: *Harness) !void {
    const allocator = harness.writer.allocator;
    const store = harness.store();
    const request = try harness.request("boundary-partial", @splat('2'));
    harness.mode = .partial;
    var ready = try store.prepare(allocator, request);
    defer ready.deinit();
    var settled = try store.settle(allocator, request, native.recordOf(ready.value).?.preparation.?, .{ .succeeded = normal_result });
    defer settled.deinit();
    try testing.expect(settled.value == .finished and settled.value.finished.state == .succeeded);
    try testing.expectEqualStrings(normal_result, settled.value.finished.state.succeeded.?);
    try testing.expect(std.mem.indexOf(u8, settled.value.finished.metadata_json, "wholeTreeWritesVerified") == null);
    try testing.expect(std.mem.indexOf(u8, settled.value.finished.metadata_json, "\"readSetVerified\":true") != null);
    try testing.expect((try store.publishCompletion(allocator, request, .{ .context = harness, .verify = Harness.artifacts })) == null);

    const stale = try harness.request("boundary-read-mismatch", @splat('3'));
    harness.mode = .stale_reads;
    var before = try store.prepare(allocator, stale);
    defer before.deinit();
    const prepared = native.recordOf(before.value).?.preparation.?;
    try testing.expect(!prepared.read_set_verified);
    var done = try store.settle(allocator, stale, prepared, .{ .succeeded = normal_result });
    defer done.deinit();
    try testing.expect(done.value == .finished and done.value.finished.state == .succeeded);
    try testing.expect(std.mem.indexOf(u8, done.value.finished.metadata_json, "readSetVerified") == null);
    try testing.expect((try store.publishCompletion(allocator, stale, .{ .context = harness, .verify = Harness.artifacts })) == null);
    try testing.expectEqual(@as(usize, 1), harness.proofs);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='boundary-read-mismatch' AND payload_json LIKE '%\"action\":\"unverified_read_set\"%'", 1);
    harness.mode = .normal;
}

fn refusals(harness: *Harness) !void {
    const allocator = harness.writer.allocator;
    const store = harness.store();
    const host = try harness.request("boundary-unavailable", @splat('4'));
    harness.mode = .prepare_refused;
    var unavailable = try store.prepare(allocator, host);
    defer unavailable.deinit();
    try testing.expect(unavailable.value == .finished and unavailable.value.finished.state == .failed);
    try testing.expectEqualStrings(unsupported, unavailable.value.finished.state.failed);
    try testing.expect(std.mem.indexOf(u8, unavailable.value.finished.metadata_json, "hardViolation") == null);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='boundary-unavailable' AND event_type='flows.engine.hard-violation'", 0);

    harness.mode = .hard_refusal;
    const request = try harness.request("boundary-hard-refusal", @splat('5'));
    var ready = try store.prepare(allocator, request);
    defer ready.deinit();
    const prepared = native.recordOf(ready.value).?.preparation.?;
    var failing = store;
    failing.attempts.history.services.redactor = .{ .context = null, .apply_fn = rejectFinish };
    try testing.expectError(error.InvalidEvent, failing.settle(allocator, request, prepared, .{ .succeeded = normal_result }));
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='boundary-hard-refusal' AND state='running' AND meta_json LIKE '%nativeBoundaryPreparation%'", 1);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='boundary-hard-refusal' AND event_type='flows.engine.hard-violation'", 0);
    var settled = try store.settle(allocator, request, prepared, .{ .succeeded = normal_result });
    defer settled.deinit();
    try testing.expect(settled.value == .finished and settled.value.finished.state == .failed);
    try testing.expectEqualStrings(missing, settled.value.finished.state.failed);
    try testing.expectEqualStrings("{\"tier\":\"sealed\",\"keyed\":true,\"hardViolation\":true}", settled.value.finished.metadata_json);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='boundary-hard-refusal' AND event_type='flows.engine.hard-violation' AND source_id LIKE '%:hard-violation'", 1);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='boundary-hard-refusal' AND event_type='flows.engine.attempt-finished'", 1);
    harness.mode = .normal;
}

fn fencing(harness: *Harness) !void {
    const allocator = harness.writer.allocator;
    const request = try harness.request("boundary-rewind", @splat('6'));
    var ready = try harness.store().prepare(allocator, request);
    defer ready.deinit();
    const old = native.recordOf(ready.value).?.preparation.?;
    harness.mode = .rewind;
    try testing.expectError(error.GenerationChanged, harness.store().settle(allocator, request, old, .{ .succeeded = normal_result }));
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='boundary-rewind' AND state='running'", 1);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='boundary-rewind' AND event_type='flows.engine.attempt-finished'", 0);

    const runs_store = harness.runStore();
    const released = try runs_store.apply(request.fence.scope.execution, .{ .release = .{ .owner = actor, .to = .suspended } });
    try testing.expect(released.release == .transitioned);
    try harness.claim(request.fence.scope.execution, successor);
    var new = request;
    new.fence = try harness.store().publisher.capture(.{ .owner = successor, .execution = request.fence.scope.execution, .flow = flow });
    harness.mode = .normal;
    const calls = harness.measured;
    try testing.expectError(error.FenceLost, harness.store().prepare(allocator, new));
    try testing.expectEqual(calls, harness.measured);
    var adopted = try harness.store().attempts.apply(allocator, new.invocation, .{
        .recover = .{ .owner = successor, .permit = .{ .context = null, .verify = quiescent } },
    });
    defer adopted.deinit();
    try testing.expect(adopted.value == .adopted and adopted.value.adopted.preparation == null);
    var refreshed = try harness.store().prepare(allocator, new);
    defer refreshed.deinit();
    try testing.expectEqual(calls + 1, harness.measured);
    try testing.expectEqual(@as(u53, 1), native.recordOf(refreshed.value).?.preparation.?.generation);
}

fn expectedMode(harness: *Harness) !void {
    const allocator = harness.writer.allocator;
    var store = harness.store();
    var request = try harness.request("boundary-expected-outside", @splat('8'));
    request.descriptor.mode = .expected;
    harness.mode = .unexpected_write;
    try testing.expectError(error.UnsupportedBoundary, store.prepare(allocator, request));
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='boundary-expected-outside'", 0);

    store.allow_expected = true;
    var prepared = try store.prepare(allocator, request);
    defer prepared.deinit();
    const marker = native.recordOf(prepared.value).?.preparation.?;
    try testing.expectEqual(.expected, marker.mode);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='boundary-expected-outside' AND meta_json LIKE '%boundaryMode%expected%'", 1);
    var failing = store;
    failing.attempts.history.services.redactor = .{ .context = null, .apply_fn = rejectFinish };
    try testing.expectError(error.InvalidEvent, failing.settle(allocator, request, marker, .{ .succeeded = normal_result }));
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='boundary-expected-outside' AND event_type='flows.engine.expected-set-deviation'", 0);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='boundary-expected-outside' AND state='running'", 1);

    var done = try store.settle(allocator, request, marker, .{ .succeeded = normal_result });
    defer done.deinit();
    try testing.expect(done.value == .finished and done.value.finished.state == .succeeded);
    try testing.expectEqualStrings(normal_result, done.value.finished.state.succeeded.?);
    try verifyDeviation(store, request, done.value.finished, "ExpectedSetDeviation", "isolated-bundle", &.{ "extra.txt", "another.txt" });
    try testing.expect((try store.publishCompletion(allocator, request, .{ .context = harness, .verify = Harness.artifacts })) == null);

    const before = harness.settled;
    harness.mode = .normal;
    var replayed = try store.settle(allocator, request, marker, .{ .succeeded = normal_result });
    defer replayed.deinit();
    try testing.expect(replayed.value == .observed and replayed.value.observed.state == .succeeded);
    try testing.expectEqual(before, harness.settled);
    try verifyDeviation(store, request, replayed.value.observed, "ExpectedSetDeviation", "isolated-bundle", &.{ "extra.txt", "another.txt" });

    // A legacy completion may already hold its finished receipt while the
    // deviation is missing. Rebuild it from the first saved proof.
    _ = try harness.writer.client.execute(allocator, harness.writer.io, "DELETE FROM flows_journal_events WHERE run_id='boundary-expected-outside' AND event_type='flows.engine.expected-set-deviation'", &.{}, null);
    var repaired = try store.prepare(allocator, request);
    defer repaired.deinit();
    try testing.expect(repaired.value == .observed and repaired.value.observed.state == .succeeded);
    try testing.expectEqual(before, harness.settled);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='boundary-expected-outside' AND event_type='flows.engine.expected-set-deviation' AND source_seq=0 AND payload_json LIKE '%isolated-bundle%'", 1);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='boundary-expected-outside' AND event_type='flows.engine.attempt-finished'", 1);

    harness.mode = .missing_output;
    request = try harness.request("boundary-expected-missing", @splat('9'));
    request.descriptor.mode = .expected;
    try settleDeviation(store, allocator, request, "MissingDeclaredOutput", &.{"out.txt"});

    harness.mode = .surviving_removal;
    request = try harness.request("boundary-expected-removal", @splat('a'));
    request.descriptor.mode = .expected;
    request.descriptor.removes = &.{"stale.txt"};
    try settleDeviation(store, allocator, request, "SurvivingDeclaredRemoval", &.{"stale.txt"});

    harness.mode = .stale_reads;
    request = try harness.request("boundary-expected-clean", @splat('d'));
    request.descriptor.mode = .expected;
    var clean = try store.prepare(allocator, request);
    defer clean.deinit();
    var complete = try store.settle(allocator, request, native.recordOf(clean.value).?.preparation.?, .{ .succeeded = normal_result });
    defer complete.deinit();
    try testing.expect(complete.value == .finished and complete.value.finished.state == .succeeded);
    try testing.expect((try store.publishCompletion(allocator, request, .{ .context = harness, .verify = Harness.artifacts })) == null);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id LIKE 'boundary-expected-%'", 0);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id LIKE 'boundary-expected-%' AND payload_json LIKE '%unverified_read_set%'", 0);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id LIKE 'boundary-expected-%' AND event_type='flows.engine.hard-violation'", 0);

    request = try harness.request("boundary-hard-reject-soft", @splat('e'));
    harness.mode = .unexpected_write;
    var hard = try store.prepare(allocator, request);
    defer hard.deinit();
    const hard_marker = native.recordOf(hard.value).?.preparation.?;
    try testing.expectEqual(.hard, hard_marker.mode);
    try testing.expectError(error.InvalidBoundaryEvidence, store.settle(allocator, request, hard_marker, .{ .succeeded = normal_result }));
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='boundary-hard-reject-soft' AND state='running'", 1);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='boundary-hard-reject-soft' AND event_type='flows.engine.expected-set-deviation'", 0);
    harness.mode = .normal;
}

fn settleDeviation(store: native.Store, allocator: Allocator, request: native.Request, tag: []const u8, paths: []const []const u8) !void {
    var ready = try store.prepare(allocator, request);
    defer ready.deinit();
    var done = try store.settle(allocator, request, native.recordOf(ready.value).?.preparation.?, .{ .succeeded = normal_result });
    defer done.deinit();
    try testing.expect(done.value == .finished and done.value.finished.state == .succeeded);
    try verifyDeviation(store, request, done.value.finished, tag, "test-diff", paths);
}

fn verifyDeviation(store: native.Store, request: native.Request, record: attempt.Record, tag: []const u8, diff: []const u8, paths: []const []const u8) !void {
    const allocator = store.attempts.history.store.writer.allocator;
    const run = request.fence.scope.execution;
    var document = try attempt.cause.parseJson(allocator, record.metadata_json, false);
    defer document.deinit();
    const boundary_meta = document.value.object.get("boundary").?.object;
    try testing.expectEqualStrings("test-diff", boundary_meta.get("diffIdentity").?.string);
    const nested = boundary_meta.get("deviation").?.object;
    try testing.expectEqualStrings(tag, nested.get("_tag").?.string);
    try testing.expectEqualStrings(diff, nested.get("diffIdentity").?.string);

    var page = try store.attempts.history.store.entries(allocator, .{ .run_id = run, .limit = 8 }, null);
    defer page.deinit();
    try testing.expectEqual(@as(usize, 4), page.entries.len);
    const evidence = page.entries[2];
    try testing.expectEqualStrings("flows.engine.expected-set-deviation", evidence.event_type);
    try testing.expectEqualStrings("flows.engine.attempt-finished", page.entries[3].event_type);
    try testing.expectEqual(@as(u64, 0), evidence.source_seq);
    const source = try std.fmt.allocPrint(allocator, "boundary-fixture:attempt:{s}:1:deviation", .{&record.step_key_digest});
    defer allocator.free(source);
    try testing.expectEqualStrings(source, evidence.source_id);
    const typed = try std.json.parseFromSlice(struct {
        _tag: []const u8,
        attempt: u32,
        diffIdentity: []const u8,
        paths: []const []const u8,
        runId: []const u8,
        stepKeyDigest: []const u8,
    }, allocator, evidence.payload_json, .{});
    defer typed.deinit();
    try testing.expectEqualStrings(tag, typed.value._tag);
    try testing.expectEqual(@as(u32, 1), typed.value.attempt);
    try testing.expectEqualStrings(diff, typed.value.diffIdentity);
    try testing.expectEqualDeep(paths, typed.value.paths);
    try testing.expectEqualStrings(run, typed.value.runId);
    try testing.expectEqualStrings(&record.step_key_digest, typed.value.stepKeyDigest);
    const cache_key = request.invocation.cache_key.?;
    const meta = try std.fmt.allocPrint(allocator, "{{\"cacheKey\":\"{s}\",\"lineageId\":\"smithers-journal-lineage/v1:[\\\"{s}\\\"]\"}}", .{ &cache_key, run });
    defer allocator.free(meta);
    try testing.expectEqualStrings(meta, evidence.meta_json);
}

pub const Reopen = struct {
    request: native.Request,
    descriptor_digest: [64]u8,
};

/// Reopens the private prepared record through a second independently
/// connected writer without re-running the boundary preparation.
pub fn verifyReopen(primary: *db.DurableWriter, reopened: *db.DurableWriter) !void {
    try verifyResumed(reopened, try stageReopen(primary));
}

pub fn stageReopen(primary: *db.DurableWriter) !Reopen {
    var first: Harness = .{ .writer = primary };
    const request = try first.request("boundary-reopen", @splat('7'));
    var saved = try first.store().prepare(primary.allocator, request);
    defer saved.deinit();
    return .{ .request = request, .descriptor_digest = native.recordOf(saved.value).?.preparation.?.descriptor_digest };
}

pub fn verifyResumed(reopened: *db.DurableWriter, stage: Reopen) !void {
    const allocator = reopened.allocator;
    var resumed: Harness = .{ .writer = reopened, .expect_mask = true };
    var recovered = try resumed.store().prepare(allocator, stage.request);
    defer recovered.deinit();
    const pending = native.recordOf(recovered.value).?.preparation.?;
    try testing.expectEqual(stage.descriptor_digest, pending.descriptor_digest);
    try testing.expectEqualStrings("fixture-preparation", pending.handle);
    try testing.expectEqual(@as(usize, 0), resumed.measured);
    var task = try reopened.io.concurrent(native.Store.settle, .{ resumed.store(), allocator, stage.request, pending, @as(attempt.Settlement, .{ .succeeded = normal_result }) });
    var completed = try task.await(reopened.io);
    defer completed.deinit();
    try testing.expect(completed.value == .finished and completed.value.finished.state == .succeeded);
    try testing.expectEqualStrings(completion_meta, completed.value.finished.metadata_json);
}

const Harness = struct {
    writer: *db.DurableWriter,
    measured: usize = 0,
    settled: usize = 0,
    proofs: usize = 0,
    expect_mask: bool = false,
    mode: enum { normal, partial, stale_reads, prepare_refused, hard_refusal, rewind, unexpected_write, missing_output, surviving_removal } = .normal,

    fn store(harness: *Harness) native.Store {
        const writer = harness.writer;
        const history: attempt.History = .{
            .store = .{ .writer = writer, .consensus = .sql },
            .source = "boundary-fixture",
            .services = .{ .clock = .{ .context = null, .now = jtime }, .digest = .standard, .redactor = .structural },
        };
        const clock = harness.runStore().clock;
        return .{
            .attempts = .{ .history = history, .clock = clock, .consensus = .sql },
            .publisher = .{ .journal_store = history.store, .journal_services = history.services, .clock = clock, .consensus = .sql },
            .host = .{ .context = harness, .prepare = measure, .settle = capture },
        };
    }

    fn runStore(harness: *Harness) runs.Store {
        return .{
            .writer = harness.writer,
            .clock = .{ .context = null, .now_ms = time },
            .consensus = .sql,
            .transitions = .none,
        };
    }

    fn request(harness: *Harness, run: []const u8, key: [64]u8) !native.Request {
        try testing.expectEqual(.created, try harness.runStore().apply(run, .{ .create = state }));
        try harness.claim(run, actor);
        const invocation: attempt.Invocation = .{ .run = run, .flow = flow, .tier = .sealed, .number = 1, .key = .{ .hash = @splat('b') }, .cache_key = key };
        const fence = try harness.store().publisher.capture(.{ .owner = actor, .execution = run, .flow = flow });
        return .{ .fence = fence, .invocation = invocation, .descriptor = descriptor };
    }

    fn claim(harness: *Harness, run: []const u8, owner: runs.OwnerId) !void {
        const store_runs = harness.runStore();
        var before = try store_runs.get(harness.writer.allocator, run);
        defer before.deinit();
        const claimed = try store_runs.apply(run, .{ .claim_and_own = .{ .claim = .{ .expected = before.row.snapshot, .claimant = owner, .now_ms = stamp } } });
        try testing.expect(claimed.claim_and_own == .activated);
    }

    fn measure(context: ?*anyopaque, _: Allocator, io: Io, _: native.Request) (Allocator.Error || Io.Cancelable)!native.Preparation {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return .{ .refused = .{ .cause_json = unsupported } }));
        try io.checkCancel();
        harness.measured += 1;
        if (harness.mode == .prepare_refused) return .{ .refused = .{ .cause_json = unsupported } };
        const snapshot = if (harness.mode == .stale_reads) &[_]native.Read{.{ .path = "in.txt", .digest = other_read }} else &[_]native.Read{ .{ .path = "in.txt", .digest = expected_read }, .{ .path = "incidental", .digest = other_read } };
        return .{ .measured = .{ .handle = "fixture-preparation", .reads = snapshot } };
    }

    fn capture(context: ?*anyopaque, allocator: Allocator, io: Io, _: native.Request, prepared: native.Prepared) (Allocator.Error || Io.Cancelable)!native.Settlement {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return .{ .refused = .{ .cause_json = unsupported } }));
        try io.checkCancel();
        harness.settled += 1;
        if (harness.expect_mask) {
            const protection = io.swapCancelProtection(.blocked);
            _ = io.swapCancelProtection(protection);
            if (protection != .blocked) return .{ .refused = .{ .cause_json = unsupported } };
        }
        if (!std.mem.eql(u8, prepared.handle, "fixture-preparation")) return .{ .refused = .{ .cause_json = unsupported } };
        if (harness.mode == .hard_refusal) return .{ .refused = .{ .cause_json = missing } };
        if (harness.mode == .rewind) {
            harness.writer.write(.{ .context = null, .run = rewind }) catch |err| switch (err) {
                error.Canceled, error.OutOfMemory => |cause| return cause,
                else => return .{ .refused = .{ .cause_json = unsupported } },
            };
        }
        const normal = "{\"path\":\"out.txt\",\"digest\":\"" ++ output ++ "\"}";
        const manifest = switch (harness.mode) {
            .missing_output => "{\"outputs\":[{\"path\":\"out.txt\",\"digest\":null}]}",
            .surviving_removal => "{\"outputs\":[" ++ normal ++ ",{\"path\":\"stale.txt\",\"digest\":\"" ++ output ++ "\"}]}",
            else => "{\"outputs\":[" ++ normal ++ "]}",
        };
        const outputs = std.json.parseFromSliceLeaky(JSON, allocator, manifest, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .refused = .{ .cause_json = unsupported } },
        };
        const deviation: ?native.Deviation = switch (harness.mode) {
            .unexpected_write => .{ .kind = .expected_set_deviation, .paths = &.{ "extra.txt", "another.txt" }, .diff_identity = "isolated-bundle" },
            .missing_output => .{ .kind = .missing_declared_output, .paths = &.{"out.txt"}, .diff_identity = "test-diff" },
            .surviving_removal => .{ .kind = .surviving_declared_removal, .paths = &.{"stale.txt"}, .diff_identity = "test-diff" },
            else => null,
        };
        return .{ .settled = .{
            .declared_outputs = outputs,
            .diff_identity = "test-diff",
            .proof = if (harness.mode == .partial) .partial else .complete,
            .deviation = deviation,
        } };
    }

    fn artifacts(context: ?*anyopaque, _: Allocator, _: Io, candidate: publication.Candidate) (Allocator.Error || Io.Cancelable)!bool {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return false));
        harness.proofs += 1;
        return std.mem.eql(u8, candidate.raw_meta_json, completion_meta) and
            std.mem.eql(u8, candidate.raw_result_json, normal_result);
    }
};

fn replayRead(_: ?*anyopaque, _: Allocator, _: Io, _: replay.Descriptor) (Allocator.Error || Io.Cancelable)!?[]const replay.Read {
    return &.{.{ .path = "in.txt", .digest = expected_read }};
}

fn replayOutputs(_: ?*anyopaque, _: Allocator, _: Io, candidate: replay.Candidate) (Allocator.Error || Io.Cancelable)!replay.Materialization {
    return if (candidate.approved.names("out.txt", output.*)) .restored else .host;
}

fn rewind(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_journal_generations(run_id,generation,after_seq) VALUES('boundary-rewind',1,-1)", &.{}, null);
}

fn quiescent(_: ?*anyopaque, _: *db.Transaction, _: attempt.Invocation, before: runs.OwnerId, after: runs.OwnerId) attempt.Error!bool {
    return before.eql(actor) and after.eql(successor);
}

fn rejectFinish(_: ?*anyopaque, allocator: Allocator, value: JSON, budget: usize) journal.JournalError!JSON {
    if (value == .object and value.object.contains("state")) return error.ProjectionFailed;
    return @import("../journal/redaction.zig").Redactor.structural.apply(allocator, value, budget);
}

fn jtime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return stamp;
}

fn time(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return stamp;
}

fn expectCount(writer: *db.DurableWriter, query: []const u8, expected: i64) !void {
    var found: ?i64 = null;
    try writer.query(query, &.{}, .{ .context = &found, .row = number });
    try testing.expectEqual(@as(?i64, expected), found);
}

fn number(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const destination: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (fields.len != 1 or fields[0].value != .integer or destination.* != null) return error.Schema;
    destination.* = fields[0].value.integer;
}
