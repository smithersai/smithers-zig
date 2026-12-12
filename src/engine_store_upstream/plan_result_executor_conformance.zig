//! Physical SQLite and PostgreSQL use of the coordinator's keyed result driver.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const scope = @import("../run_store_upstream/model.zig");
const plan = @import("../plan.zig");
const dispatch = @import("../engine_plan_dispatch.zig");
const attempts = @import("action_attempt.zig");
const scheduler = @import("plan_scheduler.zig");
const records = @import("plan_scheduler_journal.zig");
const native = @import("plan_result_executor.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const owner: runs.OwnerId = .{ .host_id = "plan-executor-fixture-host", .pid = 31, .nonce = "plan-executor-owner" };
const run_id = "plan-keyed-executor-fixture";
const flow = "PlanKeyedFixture";

pub fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const io = writer.io;
    const run_store: runs.Store = .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = now },
        .consensus = .sql,
        .transitions = .{ .context = null, .record = ignore },
    };
    try create(run_store, run_id);
    try create(run_store, "plan-keyed-executor-empty");
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "plan-result",
        .flow = flow,
        .nodes = &.{
            .{ .id = "one", .material = .{ .body = .null } },
            .{ .id = "two", .material = .{ .body = .null } },
            .{ .id = "failure", .material = .{ .body = .{ .bool = false } } },
            .{ .id = "skip", .material = .{ .body = .null, .inputs = &.{.{ .pending = "failure" }} } },
        },
    });
    defer compiled.deinit();
    const recorder: records.Journal = .{
        .journal_store = .{ .writer = writer, .consensus = .sql },
        .services = .{ .clock = .{ .context = null, .now = clock }, .redactor = .structural, .digest = .standard },
    };
    var gate = native.AdmissionGate.init(allocator, io);
    defer gate.deinit() catch |err| std.log.err("plan result fixture admissions: {t}", .{err});
    var calls: std.atomic.Value(usize) = .init(0);
    var executor: native.Executor = .{
        .store = .{
            .history = .{ .store = recorder.journal_store, .services = recorder.services, .source = "fixture-result" },
            .clock = run_store.clock,
            .consensus = .sql,
        },
        .admission_gate = &gate,
        .handler = .{ .context = &calls, .run = produce },
    };
    const services: scheduler.Services = .{
        .digest = .standard,
        .boundary = .{ .measure = .{ .context = null, .measure = measure }, .environment = .{ .declared = true } },
        .executor = executor.service(),
        .recorder = recorder.recorder(),
    };
    var options: scheduler.Options = .{ .run_id = run_id, .source_id = "fixture-result", .owner = owner, .steps = 3 };
    var built = try scheduler.run(allocator, io, compiled, options, services);
    defer built.deinit();
    const first = built.settlements[0].outcome;
    const second = built.settlements[1].outcome;
    try std.testing.expect((first == .built and second == .clean) or (first == .clean and second == .built));
    try std.testing.expect(built.values[0].? == .null and built.values[1].? == .null);
    try std.testing.expectEqual(built.settlements[0].dispatch_key.?, built.settlements[1].dispatch_key.?);
    try std.testing.expectEqual(.failed, built.settlements[2].outcome);
    try std.testing.expectEqual(.skipped, built.settlements[3].outcome);
    try std.testing.expectEqual(@as(usize, 2), calls.load(.acquire));
    try verifyFailure(allocator, executor.store, built.settlements[2].dispatch_key.?);

    executor.replay_only = true;
    var replayed = try scheduler.run(allocator, io, compiled, options, services);
    defer replayed.deinit();
    try std.testing.expectEqual(.clean, replayed.settlements[0].outcome);
    try std.testing.expectEqual(.clean, replayed.settlements[1].outcome);
    try std.testing.expectEqual(.failed, replayed.settlements[2].outcome);
    try std.testing.expectEqual(.skipped, replayed.settlements[3].outcome);
    options.run_id = "plan-keyed-executor-empty";
    try std.testing.expectError(error.ReplayRequired, scheduler.run(allocator, io, compiled, options, services));
    try std.testing.expectEqual(@as(usize, 2), calls.load(.acquire));
}

fn verifyFailure(allocator: Allocator, store: attempts.Store, key: @import("../keys.zig").StoredKey) !void {
    var observed = try store.apply(allocator, .{ .flow = flow, .run = run_id, .key = key, .number = 1, .tier = .sealed }, .observe);
    defer observed.deinit();
    try std.testing.expect(observed.value == .observed);
    const row = observed.value.observed;
    try std.testing.expect(row.state == .failed);
    var cause = try attempts.cause.Owned.parse(allocator, row.state.failed, .recorded);
    defer cause.deinit();
    try std.testing.expectEqual(@as(usize, 1), cause.reasons.len);
    try std.testing.expectEqualStrings("failure", cause.reasons[0].site.?.node_id.?);
    try std.testing.expectEqualStrings("fixture-error", cause.reasons[0].cause.fail.string);
}

fn measure(_: ?*anyopaque, _: Allocator, _: Io, _: dispatch.BoundaryRequest) dispatch.SchedulerError![]const plan.dispatch_identity.Hermetic.Read {
    return &.{};
}

fn produce(context: ?*anyopaque, _: Allocator, _: Io, request: scheduler.Invocation) scheduler.Error!native.Result {
    const calls: *std.atomic.Value(usize) = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
    const fence = request.action_context.fence orelse return error.AttemptAdmissionRejected;
    const digest = try @import("../crypto.zig").Digest.standard.digest(&request.dispatch.key.text());
    if (request.action_context.redispatch or !fence.owner.eql(owner) or fence.attempt != request.attempt or
        !std.mem.eql(u8, fence.run_id, request.run.run_id) or
        !std.mem.eql(u8, &fence.step_key_digest, &digest)) return error.AttemptAdmissionRejected;
    _ = calls.fetchAdd(1, .acq_rel);
    if (std.mem.eql(u8, request.node.id, "failure")) return .{ .failed = .{ .string = "fixture-error" } };
    if (std.mem.eql(u8, request.node.id, "skip")) return error.DispatchFailed;
    return .{ .succeeded = @as(std.json.Value, .null) };
}

fn create(store: runs.Store, id: []const u8) !void {
    try std.testing.expectEqual(.created, try store.apply(id, .{ .create = "{\"version\":1,\"flowName\":\"" ++ flow ++ "\",\"payload\":null}" }));
    var initial = try store.get(store.writer.allocator, id);
    defer initial.deinit();
    const outcome = try store.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = initial.row.snapshot, .claimant = owner, .now_ms = 1150 } } });
    try std.testing.expect(outcome.claim_and_own == .activated);
}

fn ignore(_: ?*anyopaque, _: *db.Transaction, _: []const u8, _: scope.Fact, _: runs.OwnerId, _: ?i64) db.DatabaseError!void {}

fn clock(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return 1151;
}

fn now(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return 1150;
}

pub fn verifyCache(writer: *db.DurableWriter) !void {
    const Replay = @import("step_cache_replay.zig");
    const Publisher = @import("step_cache_publish.zig").Publisher;
    const allocator = writer.allocator;
    const io = writer.io;
    const origin = "plan-result-cache-origin";
    const consumer = "plan-result-cache-consumer";
    const Setup = struct {
        measured: usize = 0,
        materialized: usize = 0,

        fn unused(_: ?*const anyopaque, _: []const u8) plan.dispatch_identity.Results.Lookup {
            return .absent;
        }

        fn policy(_: ?*anyopaque, _: Allocator, _: Io, _: scheduler.Invocation) scheduler.Error!?native.CachePolicy {
            return .{ .scope = .flow, .ttl_ms = 100 };
        }

        fn measureReads(context: ?*anyopaque, _: Allocator, _: Io, _: Replay.Descriptor) (Allocator.Error || Io.Cancelable)!?[]const Replay.Read {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.measured += 1;
            return &.{};
        }

        fn materialize(context: ?*anyopaque, _: Allocator, _: Io, candidate: Replay.Candidate) (Allocator.Error || Io.Cancelable)!Replay.Materialization {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.materialized += 1;
            if (candidate.approved.outputs.len != 0 or candidate.approved.trees.len != 0) return .host;
            return .restored;
        }

        fn proof(_: ?*anyopaque, _: Allocator, _: Io, _: @import("step_cache_publish.zig").Candidate) (Allocator.Error || Io.Cancelable)!bool {
            return true;
        }

        fn shouldNotRun(_: ?*anyopaque, _: Allocator, _: Io, _: scheduler.Invocation) scheduler.Error!native.Result {
            return error.DispatchFailed;
        }
    };
    const run_store: runs.Store = .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = now },
        .consensus = .sql,
        .transitions = .{ .context = null, .record = ignore },
    };
    try create(run_store, origin);
    try create(run_store, consumer);
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "cache-plan",
        .flow = flow,
        .nodes = &.{.{ .id = "read", .material = .{ .body = .{ .string = "cache fixture" } } }},
    });
    defer compiled.deinit();
    const policy: dispatch.Policy = .{ .measure = .{ .context = null, .measure = measure }, .environment = .{ .declared = true } };
    const environment = try dispatch.environmentKey(allocator, .standard, policy.capture(origin));
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    const arena = temporary.allocator();
    const key = try dispatch.prepare(arena, io, .standard, policy, .{
        .compiled = &compiled,
        .step = &compiled.nodes[0],
        .execution_id = origin,
        .environment_digest = environment,
        .authority = null,
    }, .{ .context = null, .find = Setup.unused }, null);
    const origin_run: scheduler.RunIdentity = .{
        .run_id = origin,
        .source_id = "fixture-cache-coordinator",
        .flow = flow,
        .owner = owner,
        .plan_id = compiled.plan_id,
        .plan_key = compiled.digest,
        .environment = environment,
    };
    const address = (try native.scopedCacheKey(arena, .standard, .{
        .run = origin_run,
        .node = &compiled.nodes[0],
        .attempt = 1,
        .dispatch = key,
        .inputs = &.{},
        .authority = null,
    }, .flow)).?;
    const stored = key.key.text();
    const unscoped = try @import("../crypto.zig").Digest.standard.digest(&stored);
    try std.testing.expect(!std.mem.eql(u8, &address, &unscoped));
    const evidence = "{\"tier\":\"sealed\",\"keyed\":true,\"readSetVerified\":true," ++
        "\"boundary\":{\"hermeticReadsVerified\":true,\"wholeTreeWritesVerified\":true," ++
        "\"diffIdentity\":\"fixture-empty-output\",\"declaredOutputs\":{\"outputs\":[]}}}";
    const insert = switch (writer.client.dialect) {
        .sqlite => "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,finished_at_ms,outcome_json,meta_json) " ++
            "VALUES(?1,?2,1,'succeeded',1140,1150,?3,?4)",
        .postgres => "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,finished_at_ms,outcome_json,meta_json) " ++
            "VALUES($1,$2,1,'succeeded',1140,1150,$3,$4)",
    };
    _ = try writer.client.execute(allocator, io, insert, &.{ .{ .text = origin }, .{ .text = &unscoped }, .{ .text = "41" }, .{ .text = evidence } }, null);
    const journal_port: records.Journal = .{
        .journal_store = .{ .writer = writer, .consensus = .sql },
        .services = .{ .clock = .{ .context = null, .now = clock }, .redactor = .structural, .digest = .standard },
    };
    const publisher: Publisher = .{
        .journal_store = journal_port.journal_store,
        .journal_services = journal_port.services,
        .consensus = .sql,
        .clock = run_store.clock,
    };
    const fence = try publisher.capture(.{ .flow = flow, .execution = origin, .owner = owner });
    const saved = try publisher.publish(allocator, .{
        .fence = fence,
        .invocation = .{ .flow = flow, .run = origin, .key = key.key, .number = 1, .tier = .sealed, .cache_key = address },
        .key_digest = &address,
        .source_id = "fixture-cache-origin",
        .artifacts = .{ .context = null, .verify = Setup.proof },
    });
    try std.testing.expectEqual(.inserted, saved.outcome);
    var state: Setup = .{};
    var gate = native.AdmissionGate.init(allocator, io);
    defer gate.deinit() catch |err| std.log.err("cached plan admission cleanup: {t}", .{err});
    const executor: native.Executor = .{
        .store = .{
            .history = .{ .store = publisher.journal_store, .services = publisher.journal_services, .source = "fixture-cache" },
            .clock = publisher.clock,
            .consensus = .sql,
        },
        .admission_gate = &gate,
        .handler = .{ .context = null, .run = Setup.shouldNotRun },
        .cache = .{
            .store = .{ .publisher = publisher, .host = .{ .context = &state, .measure = Setup.measureReads, .materialize = Setup.materialize } },
            .context = null,
            .policy = Setup.policy,
        },
        .replay_only = true,
    };
    const services: scheduler.Services = .{ .digest = .standard, .boundary = policy, .executor = executor.service(), .recorder = journal_port.recorder() };
    const options: scheduler.Options = .{ .run_id = consumer, .source_id = "fixture-cache-coordinator", .owner = owner, .steps = 1 };
    var hit = try scheduler.run(allocator, io, compiled, options, services);
    defer hit.deinit();
    try std.testing.expectEqual(.clean, hit.settlements[0].outcome);
    try std.testing.expectEqual(@as(i64, 41), hit.values[0].?.integer);
    try std.testing.expectEqual(@as(usize, 1), state.measured);
    try std.testing.expectEqual(@as(usize, 1), state.materialized);

    const retired = try publisher.retire(allocator, .{
        .fence = fence,
        .ref = .{ .key_digest = &address, .recorded_by = .{ .run_id = origin, .event_seq = saved.recorded_event_seq } },
        .reason = .stale_read_set,
    });
    try std.testing.expect(retired.evicted);
    var replayed = try scheduler.run(allocator, io, compiled, options, services);
    defer replayed.deinit();
    try std.testing.expectEqual(.clean, replayed.settlements[0].outcome);
    try std.testing.expectEqual(@as(i64, 41), replayed.values[0].?.integer);
    try std.testing.expectEqual(@as(usize, 1), state.materialized);
}
