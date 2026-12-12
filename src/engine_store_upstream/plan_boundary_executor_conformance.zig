//! The real scheduler with synthetic filesystem ports and isolated SQL storage.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const plan = @import("../plan.zig");
const dispatch = @import("../engine_plan_dispatch.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const boundary = @import("action_boundary.zig");
const attempts = @import("action_attempt.zig");
const native = @import("plan_boundary_executor.zig");
const records = @import("plan_scheduler_journal.zig");
const scalar = @import("plan_result_executor.zig");
const scheduler = @import("plan_scheduler.zig");
const publisher = @import("step_cache_publish.zig");
const replay = @import("step_cache_replay.zig");
const evidence = @import("step_cache_replay_evidence.zig");
const conflict_history = @import("plan_boundary_executor_history.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const JSON = std.json.Value;
const testing = std.testing;
const actor: runs.OwnerId = .{ .host_id = "plan-boundary-fixture", .pid = 53, .nonce = "executor" };
const flow = "Plan boundary fixture";
const before_pin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const after_pin = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const artifact_digest = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const result = "{ \"value\": 1 }";
const changed_result = "{ \"value\": 2 }";
const materialization = "{\"reasons\":[{\"_tag\":\"Fail\",\"error\":{\"_tag\":\"@smthrs/engine-store/MaterializationConflict\",\"paths\":[\"out.txt\"],\"message\":\"The captured base changed\"}}]}";
const malformed_conflict = "{\"reasons\":[{\"_tag\":\"Fail\",\"error\":{\"_tag\":\"@smthrs/engine-store/MaterializationConflict\",\"paths\":[\"\"],\"message\":\"The captured base changed\"}}]}";
const interruption = "{\"reasons\":[{\"_tag\":\"Interrupt\",\"fiberId\":null}]}";
const clock_ms = 23_400;

pub fn verify(writer: *db.DurableWriter) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    const allocator = writer.allocator;
    const io = writer.io;
    var harness: Harness = .{
        .writer = writer,
        .steps = .init(allocator, io),
        .cache_addresses = .init(allocator, io),
    };
    defer harness.steps.deinit() catch |err| std.log.err("fixture plan admission: {s}", .{@errorName(err)});
    defer harness.cache_addresses.deinit() catch |err| std.log.err("fixture cache admission: {s}", .{@errorName(err)});
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "measured-boundary-fixture",
        .flow = flow,
        .nodes = &.{.{
            .id = "physical",
            .material = .{ .body = .{ .string = "fixture argument" } },
            .effects = .{ .reads = &.{.{ .path = "in.txt" }}, .writes = &.{.{ .path = "out.txt" }} },
        }},
    });
    defer compiled.deinit();
    try verifyCache(&harness, compiled);
    try verifyRecovery(&harness, compiled);
    try verifyConflict(&harness, compiled);
    try verifyScalar(&harness, allocator);
    try verifyMissingPins(&harness, allocator);
    try verifyExpected(&harness, allocator);
}

fn verifyCache(harness: *Harness, compiled: plan.Plan) !void {
    const writer = harness.writer;
    const origin = "plan-boundary-origin";
    try harness.create(origin);
    var first = try harness.run(compiled, origin, false);
    defer first.deinit();
    try testing.expectEqual(.built, first.settlements[0].outcome);
    try checkValue(first.values[0], 1);
    try testing.expectEqual(@as(usize, 1), harness.bodies);
    try testing.expectEqual(@as(usize, 1), harness.prepared);
    try expectCount(writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id='plan-boundary-origin'", 1);
    try expectCount(writer, "SELECT count(*) FROM flows_attempts WHERE run_id='plan-boundary-origin' AND state='succeeded' AND meta_json LIKE '%wholeTreeWritesVerified%'", 1);

    var own = try harness.run(compiled, origin, true);
    defer own.deinit();
    try testing.expectEqual(.clean, own.settlements[0].outcome);
    try checkValue(own.values[0], 1);
    try testing.expectEqual(@as(usize, 1), harness.restored_missing);
    try testing.expectEqual(@as(usize, 1), harness.bodies);
    try expectCount(writer, "SELECT count(*) FROM flows_step_cache_recorded WHERE recorded_run_id='plan-boundary-origin'", 1);

    const consumer = "plan-boundary-consumer";
    try harness.create(consumer);
    var hit = try harness.run(compiled, consumer, true);
    defer hit.deinit();
    try testing.expectEqual(.clean, hit.settlements[0].outcome);
    try checkValue(hit.values[0], 1);
    try testing.expectEqual(@as(usize, 1), harness.restored_shared);
    try testing.expectEqual(@as(usize, 1), harness.bodies);
    try testing.expectEqual(@as(usize, 1), harness.prepared);
    try expectCount(writer, "SELECT count(*) FROM flows_attempts WHERE run_id='plan-boundary-consumer' AND state='succeeded' AND meta_json NOT LIKE '%declaredOutputs%'", 1);
    try expectCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='plan-boundary-consumer' AND event_type='flows.engine.cache-provenance' AND source_id LIKE '%:hit:%'", 1);

    const contender = "plan-boundary-divergent";
    try harness.create(contender);
    harness.mode = .divergent;
    var conflicting = try harness.run(compiled, contender, false);
    defer conflicting.deinit();
    try testing.expectEqual(.failed, conflicting.settlements[0].outcome);
    try expectCount(writer, "SELECT count(*) FROM flows_attempts WHERE run_id='plan-boundary-divergent' AND state='succeeded' AND outcome_json LIKE '%2%'", 1);
    try expectCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='plan-boundary-divergent' AND event_type='flows.engine.cache-conflict' AND payload_json LIKE '%\"verdict\":\"fail\"%'", 1);
    try expectCount(writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id='plan-boundary-origin'", 1);

    harness.cache_enabled = false;
    harness.mode = .normal;
    const empty = "plan-boundary-replay-miss";
    try harness.create(empty);
    try testing.expectError(error.ReplayRequired, harness.run(compiled, empty, true));
    try expectCount(writer, "SELECT count(*) FROM flows_attempts WHERE run_id='plan-boundary-replay-miss'", 0);
}

fn verifyRecovery(harness: *Harness, compiled: plan.Plan) !void {
    const run_id = "plan-boundary-recover";
    try harness.create(run_id);
    harness.mode = .park;
    try testing.expectError(error.AttemptSuspended, harness.run(compiled, run_id, false));
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='plan-boundary-recover' AND state='running' AND meta_json LIKE '%nativeBoundaryPreparation%'", 1);
    const initial = harness.prepared;
    harness.mode = .normal;
    try testing.expectError(error.AttemptAdmissionRejected, harness.run(compiled, run_id, false));
    try testing.expectEqual(initial, harness.prepared);
    harness.allow_recover = true;
    var adopted = try harness.run(compiled, run_id, false);
    defer adopted.deinit();
    try testing.expectEqual(.built, adopted.settlements[0].outcome);
    try testing.expectEqual(@as(u32, 1), adopted.settlements[0].attempts);
    try testing.expectEqual(initial + 1, harness.prepared);
    try testing.expectEqual(@as(usize, 1), harness.adopted);
    try testing.expectEqual(@as(usize, 1), harness.redispatched);
    harness.allow_recover = false;
}

fn verifyConflict(harness: *Harness, compiled: plan.Plan) !void {
    const run_id = "plan-boundary-rebase";
    try harness.create(run_id);
    harness.mode = .rebase;
    const before = harness.bodies;
    var rebuilt = try harness.run(compiled, run_id, false);
    defer rebuilt.deinit();
    try testing.expectEqual(.built, rebuilt.settlements[0].outcome);
    try testing.expectEqual(@as(u32, 2), rebuilt.settlements[0].attempts);
    try testing.expectEqual(@as(u32, 1), rebuilt.settlements[0].rebases);
    try testing.expectEqual(before + 2, harness.bodies);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='plan-boundary-rebase' AND state='failed' AND error_json LIKE '%MaterializationConflict%'", 1);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='plan-boundary-rebase' AND state='succeeded' AND attempt=2", 1);
    try expectCount(harness.writer, "SELECT CAST(count(DISTINCT step_key_digest) AS BIGINT) FROM flows_attempts WHERE run_id='plan-boundary-rebase'", 2);

    const invalid = "plan-boundary-invalid-conflict";
    try harness.create(invalid);
    harness.mode = .invalid_conflict;
    var refused = try harness.run(compiled, invalid, false);
    defer refused.deinit();
    try testing.expectEqual(.failed, refused.settlements[0].outcome);
    try testing.expectEqual(@as(u32, 1), refused.settlements[0].attempts);
    try testing.expectEqual(@as(u32, 0), refused.settlements[0].rebases);
    const allocator = harness.writer.allocator;
    try testing.expectEqual(.failed, try conflict_history.classifyFailure(allocator, malformed_conflict));
    try testing.expectEqual(.conflicted, try conflict_history.classifyFailure(allocator, materialization));
    try testing.expectError(error.Canceled, conflict_history.classifyFailure(allocator, interruption));
    harness.mode = .normal;
}

fn verifyScalar(harness: *Harness, allocator: Allocator) !void {
    try harness.create("plan-boundary-scalar-fallback");
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "plain-result",
        .flow = flow,
        .nodes = &.{.{ .id = "scalar", .material = .{ .body = .{ .bool = true } } }},
    });
    defer compiled.deinit();
    const before = harness.bodies;
    var report = try harness.run(compiled, "plan-boundary-scalar-fallback", false);
    defer report.deinit();
    try testing.expectEqual(.built, report.settlements[0].outcome);
    try testing.expect(report.values[0] != null and report.values[0].? == .bool and report.values[0].?.bool);
    try testing.expectEqual(before, harness.bodies);
    try testing.expectEqual(@as(usize, 1), harness.scalar_bodies);
}

fn verifyMissingPins(harness: *Harness, allocator: Allocator) !void {
    const run_id = "plan-boundary-missing-pins";
    try harness.create(run_id);
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "read-only-boundary",
        .flow = flow,
        .nodes = &.{.{
            .id = "physical",
            .material = .{ .body = .null },
            .effects = .{ .reads = &.{.{ .path = "in.txt" }} },
        }},
    });
    defer compiled.deinit();
    harness.mode = .missing_pins;
    try testing.expectError(error.InvalidBoundary, harness.run(compiled, run_id, false));
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='plan-boundary-missing-pins'", 0);
}

fn verifyExpected(harness: *Harness, allocator: Allocator) !void {
    const run_id = "plan-boundary-expected";
    try harness.create(run_id);
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "expected-boundary-fixture",
        .flow = flow,
        .nodes = &.{.{
            .id = "physical",
            .material = .{ .body = .{ .string = "fixture expected boundary" } },
            .effects = .{
                .boundary_mode = .expected,
                .reads = &.{.{ .path = "in.txt" }},
                .writes = &.{.{ .path = "out.txt" }},
            },
        }},
    });
    defer compiled.deinit();
    harness.mode = .expected_deviation;
    harness.cache_enabled = true;
    harness.expected_allowed = null;
    const bodies = harness.bodies;
    const prepared = harness.prepared;
    const cache_selections = harness.cache_selections;
    try testing.expectError(error.BoundaryUnavailable, harness.run(compiled, run_id, false));
    harness.expected_allowed = false;
    try testing.expectError(error.BoundaryUnavailable, harness.run(compiled, run_id, false));
    try testing.expectEqual(bodies, harness.bodies);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='plan-boundary-expected'", 0);

    harness.expected_allowed = true;
    var built = try harness.run(compiled, run_id, false);
    defer built.deinit();
    try testing.expectEqual(.built, built.settlements[0].outcome);
    try checkValue(built.values[0], 1);
    try testing.expectEqual(bodies + 1, harness.bodies);
    try testing.expectEqual(prepared + 1, harness.prepared);
    try testing.expectEqual(cache_selections, harness.cache_selections);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id='plan-boundary-expected'", 0);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='plan-boundary-expected' AND state='succeeded' AND meta_json LIKE '%ExpectedSetDeviation%'", 1);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='plan-boundary-expected' AND event_type='flows.engine.expected-set-deviation' AND source_seq=0 AND source_id LIKE 'plan-boundary-fixture/node/physical:attempt:%:1:deviation'", 1);

    var replayed = try harness.run(compiled, run_id, true);
    defer replayed.deinit();
    try testing.expectEqual(.clean, replayed.settlements[0].outcome);
    try testing.expectEqual(bodies + 1, harness.bodies);
    try testing.expectEqual(prepared + 1, harness.prepared);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='plan-boundary-expected' AND event_type='flows.engine.expected-set-deviation'", 1);
}

const Harness = struct {
    writer: *db.DurableWriter,
    steps: scalar.AdmissionGate,
    cache_addresses: scalar.AdmissionGate,
    mode: enum { normal, divergent, park, rebase, invalid_conflict, missing_pins, expected_deviation } = .normal,
    cache_enabled: bool = true,
    expected_allowed: ?bool = null,
    cache_selections: usize = 0,
    allow_recover: bool = false,
    moved: bool = false,
    bodies: usize = 0,
    prepared: usize = 0,
    adopted: usize = 0,
    redispatched: usize = 0,
    scalar_bodies: usize = 0,
    restored_missing: usize = 0,
    restored_shared: usize = 0,

    fn run(harness: *Harness, compiled: plan.Plan, id: []const u8, replay_only: bool) !scheduler.Report {
        const publisher_store = harness.publisherStore();
        const durable: attempts.Store = .{
            .history = .{ .store = publisher_store.journal_store, .services = publisher_store.journal_services, .source = "fixture" },
            .clock = publisher_store.clock,
            .consensus = .sql,
        };
        const fallback: scalar.Executor = .{
            .store = durable,
            .admission_gate = &harness.steps,
            .handler = .{ .context = harness, .run = scalarBody },
            .replay_only = replay_only,
        };
        const store: native.Executor = .{
            .scalars = fallback.service(),
            .store = durable,
            .publisher = publisher_store,
            .attempt_gate = &harness.steps,
            .host = .{ .context = harness, .boundary_host = bind, .run = body, .adopt = adopt, .restore_missing = restoreMissing },
            .cache = .{ .gate = &harness.cache_addresses, .context = harness, .select = selectCache },
            .expected = if (harness.expected_allowed != null) .{ .context = harness, .admit = admitExpected } else null,
            .recover = if (harness.allow_recover) .{ .context = harness, .verify = verifyRecoveryPermit } else null,
            .replay_only = replay_only,
        };
        const recorder: records.Journal = .{
            .journal_store = publisher_store.journal_store,
            .services = publisher_store.journal_services,
        };
        return scheduler.run(harness.writer.allocator, harness.writer.io, compiled, .{
            .run_id = id,
            .source_id = "plan-boundary-fixture",
            .owner = actor,
            .steps = 1,
        }, .{
            .digest = .standard,
            .executor = store.service(),
            .recorder = recorder.recorder(),
            .boundary = .{ .measure = .{ .context = harness, .measure = observe }, .environment = .{ .declared = true } },
        });
    }

    fn publisherStore(harness: *Harness) publisher.Publisher {
        return .{
            .journal_store = .{ .writer = harness.writer, .consensus = .sql },
            .journal_services = .{ .clock = .{ .context = null, .now = eventTime }, .redactor = .structural, .digest = .standard },
            .clock = .{ .context = null, .now_ms = runTime },
            .consensus = .sql,
        };
    }

    fn create(harness: *Harness, id: []const u8) !void {
        const store: runs.Store = .{ .writer = harness.writer, .clock = harness.publisherStore().clock, .consensus = .sql, .transitions = .none };
        try testing.expectEqual(.created, try store.apply(id, .{ .create = "{\"version\":1,\"flowName\":\"" ++ flow ++ "\",\"payload\":null}" }));
        var current = try store.get(harness.writer.allocator, id);
        defer current.deinit();
        const claim = try store.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = current.row.snapshot, .claimant = actor, .now_ms = clock_ms } } });
        try testing.expect(claim.claim_and_own == .activated);
    }

    fn observe(context: ?*anyopaque, _: Allocator, _: Io, input: dispatch.BoundaryRequest) dispatch.SchedulerError![]const plan.dispatch_identity.Hermetic.Read {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return error.BoundaryUnavailable));
        if (input.step.effects.reads.len == 0 or harness.mode == .missing_pins) return &.{};
        return if (harness.moved)
            &.{.{ .path = "in.txt", .digest = after_pin }}
        else
            &.{.{ .path = "in.txt", .digest = before_pin }};
    }

    fn bind(context: ?*anyopaque, _: Allocator, work: native.Work) scheduler.Error!boundary.Host {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
        if (!std.mem.eql(u8, work.scheduled.node.id, "physical")) return error.InvalidBoundary;
        return .{ .context = harness, .prepare = measure, .settle = capture };
    }

    fn measure(context: ?*anyopaque, _: Allocator, io: Io, _: boundary.Request) (Allocator.Error || Io.Cancelable)!boundary.Preparation {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return error.Canceled));
        try io.checkCancel();
        harness.prepared += 1;
        const pins: []const boundary.Read = if (harness.moved)
            &.{.{ .path = "in.txt", .digest = after_pin }}
        else
            &.{.{ .path = "in.txt", .digest = before_pin }};
        return .{ .measured = .{ .handle = "plan-boundary-fixture-handle", .reads = pins } };
    }

    fn capture(context: ?*anyopaque, alloc: Allocator, _: Io, _: boundary.Request, _: boundary.Prepared) (Allocator.Error || Io.Cancelable)!boundary.Settlement {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return error.Canceled));
        const declared = std.json.parseFromSliceLeaky(JSON, alloc, "{\"outputs\":[{\"path\":\"out.txt\",\"digest\":\"" ++ artifact_digest ++ "\"}]}", .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.Canceled,
        };
        const deviation: ?boundary.Deviation = if (harness.mode == .expected_deviation)
            .{ .kind = .expected_set_deviation, .paths = &.{"observed-extra.txt"}, .diff_identity = "fixture-bundle" }
        else
            null;
        return .{ .settled = .{
            .declared_outputs = declared,
            .diff_identity = "fixture-tree",
            .proof = .complete,
            .deviation = deviation,
        } };
    }

    fn body(context: ?*anyopaque, _: Allocator, io: Io, work: native.Work, marker: boundary.Prepared) scheduler.Error!attempts.Settlement {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
        try io.checkCancel();
        if (!marker.read_set_verified or !std.mem.eql(u8, marker.handle, "plan-boundary-fixture-handle")) return error.InvalidBoundary;
        const fence = work.scheduled.action_context.fence orelse return error.AttemptAdmissionRejected;
        const digest = try @import("../crypto.zig").Digest.standard.digest(&work.scheduled.dispatch.key.text());
        if (!fence.owner.eql(actor) or fence.attempt != work.scheduled.attempt or
            !std.mem.eql(u8, fence.run_id, work.scheduled.run.run_id) or
            !std.mem.eql(u8, &fence.step_key_digest, &digest)) return error.AttemptAdmissionRejected;
        if (work.scheduled.action_context.redispatch) {
            if (!harness.allow_recover) return error.AttemptAdmissionRejected;
            harness.redispatched += 1;
        }
        harness.bodies += 1;
        return switch (harness.mode) {
            .normal, .expected_deviation => .{ .succeeded = result },
            .divergent => .{ .succeeded = changed_result },
            .park => .{ .interrupted = .{ .disposition = .parked, .cause_json = interruption } },
            .invalid_conflict => .{ .failed = malformed_conflict },
            .missing_pins => return error.InvalidBoundary,
            .rebase => blk: {
                if (work.scheduled.attempt != 1) break :blk .{ .succeeded = result };
                harness.moved = true;
                break :blk .{ .failed = materialization };
            },
        };
    }

    fn scalarBody(context: ?*anyopaque, _: Allocator, _: Io, _: scheduler.Invocation) scheduler.Error!scalar.Result {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
        harness.scalar_bodies += 1;
        return .{ .succeeded = .{ .bool = true } };
    }

    fn verifyRecoveryPermit(context: ?*anyopaque, _: *db.Transaction, _: attempts.Invocation, previous: runs.OwnerId, next: runs.OwnerId) attempts.Error!bool {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return false));
        return harness.allow_recover and previous.eql(actor) and next.eql(actor);
    }

    fn adopt(context: ?*anyopaque, _: Allocator, _: Io, _: native.Work, previous: attempts.Record) scheduler.Error!void {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
        const marker = previous.preparation orelse return error.AttemptAdmissionRejected;
        if (!std.mem.eql(u8, marker.handle, "plan-boundary-fixture-handle")) return error.AttemptAdmissionRejected;
        harness.adopted += 1;
    }

    fn admitExpected(context: ?*anyopaque, _: Allocator, _: Io, invocation: scheduler.Invocation) scheduler.Error!bool {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
        return invocation.run.owner.eql(actor) and invocation.dispatch.boundary.boundary_mode == .expected and
            (harness.expected_allowed orelse false);
    }

    fn selectCache(context: ?*anyopaque, _: Allocator, _: scheduler.Invocation) scheduler.Error!?native.CacheSelection {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
        harness.cache_selections += 1;
        if (!harness.cache_enabled) return null;
        return .{
            .policy = .{ .scope = .flow, .ttl_ms = 100 },
            .host = .{ .context = harness, .measure = cacheReads, .materialize = restoreShared },
            .artifacts = .{ .context = null, .verify = artifactProof },
        };
    }

    fn cacheReads(context: ?*anyopaque, _: Allocator, _: Io, _: replay.Descriptor) (Allocator.Error || Io.Cancelable)!?[]const replay.Read {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return null));
        if (harness.mode == .divergent) return null;
        return &.{.{ .path = "in.txt", .digest = before_pin }};
    }

    fn restoreMissing(context: ?*anyopaque, _: Allocator, _: Io, _: native.Work, candidate: evidence.Approved) scheduler.Error!replay.Materialization {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
        if (!candidate.names("out.txt", artifact_digest.*)) return error.InvalidBoundary;
        harness.restored_missing += 1;
        return .restored;
    }

    fn restoreShared(context: ?*anyopaque, _: Allocator, _: Io, candidate: replay.Candidate) (Allocator.Error || Io.Cancelable)!replay.Materialization {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return .host));
        if (!candidate.approved.names("out.txt", artifact_digest.*)) return .host;
        harness.restored_shared += 1;
        return .restored;
    }

    fn artifactProof(_: ?*anyopaque, _: Allocator, _: Io, candidate: publisher.Candidate) (Allocator.Error || Io.Cancelable)!bool {
        return std.mem.indexOf(u8, candidate.raw_meta_json, artifact_digest) != null;
    }
};

fn checkValue(value: ?JSON, expected: i64) !void {
    const actual = value orelse return error.TestUnexpectedResult;
    try testing.expect(actual == .object);
    const child = actual.object.get("value") orelse return error.TestUnexpectedResult;
    try testing.expect(child == .integer);
    try testing.expectEqual(expected, child.integer);
}

fn expectCount(writer: *db.DurableWriter, sql: []const u8, expected: i64) !void {
    var found: ?i64 = null;
    try writer.query(sql, &.{}, .{ .context = &found, .row = count });
    try testing.expectEqual(@as(?i64, expected), found);
}

fn count(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const value: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (value.* != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
    value.* = fields[0].value.integer;
}

fn eventTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return clock_ms;
}

fn runTime(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return clock_ms;
}
