//! Compensable execution through the native scheduler and pinned SQL tables.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const plan = @import("../plan.zig");
const dispatch = @import("../engine_plan_dispatch.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const admission = @import("attempt_admission.zig");
const attempt = @import("action_attempt.zig");
const compensation = @import("action_compensation.zig");
const native = @import("plan_compensation_executor.zig");
const records = @import("plan_scheduler_journal.zig");
const scalar = @import("plan_result_executor.zig");
const scheduler = @import("plan_scheduler.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const owner: runs.OwnerId = .{ .host_id = "compensation-fixture", .pid = 68, .nonce = "claimed" };
const flow = "Compensable plan fixture";
const timestamp = 17_912;
const output = "{ \"value\": 14 }";
const failure = "{\"reasons\":[{\"_tag\":\"Fail\",\"error\":\"synthetic domain fault\"}]}";
const interrupt = "{\"reasons\":[{\"_tag\":\"Interrupt\",\"fiberId\":null}]}";
const mixed = "{\"reasons\":[{\"_tag\":\"Fail\",\"error\":\"synthetic fault\"},{\"_tag\":\"Interrupt\",\"fiberId\":null}]}";

pub fn verify(writer: *db.DurableWriter) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    const allocator = writer.allocator;
    var harness: Harness = .{
        .writer = writer,
        .gate = .init(allocator, writer.io),
        .workspace_gate = .init(allocator, writer.io),
    };
    defer harness.gate.deinit() catch |err| std.log.err("compensable dispatch fixture gate: {s}", .{@errorName(err)});
    defer harness.workspace_gate.deinit() catch |err| std.log.err("compensable workspace fixture gate: {s}", .{@errorName(err)});
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "compensable-plan",
        .flow = flow,
        .nodes = &.{.{
            .id = "modify-note",
            .material = .{ .kind = .compensable, .body = .{ .string = "authored note update" } },
        }},
    });
    defer compiled.deinit();

    try verifyReplay(&harness, compiled);
    try verifyMissing(&harness, compiled);
    try verifyAdoption(&harness, compiled);
    try verifyCrossing(&harness, compiled);
    try verifyCauses(&harness, compiled);
    try verifyFallback(&harness);
}

fn verifyReplay(harness: *Harness, compiled: plan.Plan) !void {
    const run = "plan-compensable-replay";
    try harness.create(run);
    var built = try harness.run(compiled, run, false);
    defer built.deinit();
    try expectValue(built, .built);
    try testing.expectEqual(@as(usize, 1), harness.bodies);
    try testing.expectEqual(@as(usize, 1), harness.binds);
    try testing.expectEqual(@as(usize, 1), harness.workspace_pins);
    try testing.expectEqual(@as(usize, 1), harness.diffs);
    try testing.expect(harness.workspace_lease == null);
    try harness.expectCount(run, "flows_attempts", "state='succeeded' AND meta_json LIKE '%snapshotId%' AND outcome_json='{ \"value\": 14 }'", 1);
    try harness.expectCount(run, "flows_journal_events", "event_type='flows.time-travel.effect-boundary' AND source_id LIKE 'compensable-scheduler/node/modify-note:effect:plan-compensable-replay:%:1:succeeded' AND payload_json LIKE '%\"kind\":\"edit-note\"%' AND payload_json LIKE '%\"idempotencyKey\":\"test-note-write\"%'", 1);

    harness.selection = .erased;
    var replayed = try harness.run(compiled, run, true);
    defer replayed.deinit();
    try expectValue(replayed, .clean);
    var replayed_live = try harness.run(compiled, run, false);
    defer replayed_live.deinit();
    try expectValue(replayed_live, .clean);
    try testing.expectEqual(@as(usize, 1), harness.bodies);
    try testing.expectEqual(@as(usize, 1), harness.binds);
    try testing.expectEqual(@as(usize, 1), harness.workspace_pins);
    try testing.expectEqual(@as(usize, 1), harness.diffs);
    try harness.expectCount(run, "flows_journal_events", "event_type='flows.engine.snapshot-identified'", 1);
    try harness.expectCount(run, "flows_journal_events", "event_type='flows.engine.attempt-finished'", 1);
}

fn verifyMissing(harness: *Harness, compiled: plan.Plan) !void {
    const before = harness.binds;
    const fresh = "plan-compensable-fresh-replay";
    try harness.create(fresh);
    try testing.expectError(error.ReplayRequired, harness.run(compiled, fresh, true));
    try harness.expectCount(fresh, "flows_attempts", "1=1", 0);
    try testing.expectEqual(before, harness.binds);

    try testing.expectError(error.DispatchFailed, harness.run(compiled, fresh, false));
    try harness.expectCount(fresh, "flows_attempts", "1=1", 0);
    harness.selection = .unavailable;
    try testing.expectError(error.BoundaryUnavailable, harness.run(compiled, fresh, false));
    try harness.expectCount(fresh, "flows_attempts", "1=1", 0);
    try testing.expectEqual(@as(usize, 1), harness.workspace_pins);
    try testing.expectEqual(@as(usize, 1), harness.bodies);

    const lost = "plan-compensable-lost-fence";
    try harness.create(lost);
    harness.selection = .lose_fence;
    try testing.expectError(error.Canceled, harness.run(compiled, lost, false));
    try harness.expectCount(lost, "flows_attempts", "1=1", 0);
    try testing.expect(harness.workspace_lease == null);
    try testing.expectEqual(@as(usize, 1), harness.boundary_captures);
    try testing.expectEqual(@as(usize, 1), harness.bodies);
    harness.selection = .normal;
}

fn verifyAdoption(harness: *Harness, compiled: plan.Plan) !void {
    const run = "plan-compensable-adoption";
    try harness.create(run);
    harness.response = .{ .interrupted = .{ .disposition = .parked, .cause_json = interrupt } };
    try testing.expectError(error.AttemptSuspended, harness.run(compiled, run, false));
    try harness.expectCount(run, "flows_attempts", "state='running' AND meta_json LIKE '%\"effectCrossing\":\"parked\"%'", 1);

    const binds = harness.binds;
    const bodies = harness.bodies;
    try testing.expectError(error.ReplayRequired, harness.run(compiled, run, true));
    try testing.expectEqual(binds, harness.binds);
    harness.quiet = false;
    try testing.expectError(error.AttemptAdmissionRejected, harness.run(compiled, run, false));
    try testing.expectEqual(bodies, harness.bodies);
    try testing.expect(harness.workspace_lease == null);

    harness.quiet = true;
    harness.response = .{ .succeeded = output };
    var resumed = try harness.run(compiled, run, false);
    defer resumed.deinit();
    try expectValue(resumed, .built);
    try testing.expectEqual(bodies + 1, harness.bodies);
    try testing.expectEqual(@as(usize, 1), harness.redispatched);
    try testing.expectEqual(@as(usize, 1), harness.boundary_restores);
    try testing.expectEqual(@as(usize, 1), harness.commit_restores);
    try harness.expectCount(run, "flows_attempts", "state='succeeded'", 1);
    try harness.expectCount(run, "flows_journal_events", "event_type='flows.engine.attempt-started'", 1);
    try harness.expectCount(run, "flows_journal_events", "event_type='flows.engine.snapshot-identified'", 1);
}

fn verifyCrossing(harness: *Harness, compiled: plan.Plan) !void {
    const run = "plan-compensable-crossed";
    try harness.create(run);
    harness.fail_finish = true;
    try testing.expectError(error.InvalidSettlement, harness.run(compiled, run, false));
    try harness.expectCount(run, "flows_attempts", "state='running' AND meta_json LIKE '%\"effectCrossing\":\"succeeded\"%'", 1);
    try harness.expectCount(run, "flows_journal_events", "event_type='flows.engine.attempt-finished'", 0);
    harness.fail_finish = false;
    harness.failed_clock = false;
    harness.selection = .unavailable;
    const bound = harness.binds;
    const bodies = harness.bodies;
    var sealed = try harness.run(compiled, run, true);
    defer sealed.deinit();
    try expectValue(sealed, .clean);
    try testing.expectEqual(bound, harness.binds);
    try testing.expectEqual(bodies, harness.bodies);
    try harness.expectCount(run, "flows_attempts", "state='succeeded'", 1);
    try harness.expectCount(run, "flows_journal_events", "event_type='flows.engine.attempt-finished'", 1);
    harness.selection = .normal;
}

fn verifyCauses(harness: *Harness, compiled: plan.Plan) !void {
    const run = "plan-compensable-domain-failure";
    try harness.create(run);
    harness.response = .{ .failed = failure };
    var failed = try harness.run(compiled, run, false);
    defer failed.deinit();
    try testing.expectEqual(.failed, failed.settlements[0].outcome);
    const bodies = harness.bodies;
    var replayed = try harness.run(compiled, run, true);
    defer replayed.deinit();
    try testing.expectEqual(.failed, replayed.settlements[0].outcome);
    try testing.expectEqual(bodies, harness.bodies);

    const cancelled = "plan-compensable-interrupted";
    try harness.create(cancelled);
    harness.response = .{ .failed = mixed };
    try testing.expectError(error.Canceled, harness.run(compiled, cancelled, false));
    try testing.expectError(error.Canceled, harness.run(compiled, cancelled, true));
    try harness.expectCount(cancelled, "flows_attempts", "state='failed' AND error_json LIKE '%Interrupt%'", 1);
}

fn verifyFallback(harness: *Harness) !void {
    const run = "plan-compensable-fallback";
    try harness.create(run);
    var compiled = try plan.compile(harness.writer.allocator, .standard, .{
        .plan_id = "compensation-outer-fallback",
        .flow = flow,
        .nodes = &.{
            .{ .id = "scalar", .material = .{ .body = .{ .integer = 9 } } },
            .{ .id = "irreversible", .material = .{ .kind = .irreversible, .body = .{ .integer = 10 } } },
        },
    });
    defer compiled.deinit();
    const before = harness.binds;
    var report = try harness.run(compiled, run, false);
    defer report.deinit();
    try testing.expectEqual(@as(usize, 2), report.settlements.len);
    for (report.settlements) |value| try testing.expectEqual(.built, value.outcome);
    try testing.expectEqual(before, harness.binds);
    try testing.expectEqual(@as(usize, 2), harness.fallback_bodies);
}

fn expectValue(report: scheduler.Report, expected: @FieldType(scheduler.Settlement, "outcome")) !void {
    try testing.expectEqual(@as(usize, 1), report.settlements.len);
    try testing.expectEqual(expected, report.settlements[0].outcome);
    try testing.expectEqual(@as(i64, 14), report.values[0].?.object.get("value").?.integer);
}

const Harness = struct {
    writer: *db.DurableWriter,
    gate: admission.Gate,
    workspace_gate: admission.Gate,
    workspace_lease: ?admission.Lease = null,
    selection: enum { normal, erased, unavailable, lose_fence } = .normal,
    quiet: bool = true,
    fail_finish: bool = false,
    failed_clock: bool = false,
    response: attempt.Settlement = .{ .succeeded = output },
    binds: usize = 0,
    workspace_pins: usize = 0,
    boundary_captures: usize = 0,
    boundary_restores: usize = 0,
    commit_restores: usize = 0,
    diffs: usize = 0,
    bodies: usize = 0,
    fallback_bodies: usize = 0,
    redispatched: usize = 0,

    fn attempts(self: *Harness) attempt.Store {
        return .{
            .history = .{
                .store = .{ .writer = self.writer, .consensus = .sql },
                .source = "fixture",
                .services = .{ .clock = .{ .context = null, .now = journalTime }, .digest = .standard, .redactor = .structural },
            },
            .clock = .{ .context = self, .now_ms = now },
            .consensus = .sql,
        };
    }

    fn runsStore(self: *Harness) runs.Store {
        return .{ .writer = self.writer, .clock = self.attempts().clock, .consensus = .sql, .transitions = .none };
    }

    fn create(self: *Harness, run_id: []const u8) !void {
        const store = self.runsStore();
        try testing.expectEqual(.created, try store.apply(run_id, .{ .create = "{\"version\":1,\"flowName\":\"" ++ flow ++ "\",\"payload\":null}" }));
        var original = try store.get(self.writer.allocator, run_id);
        defer original.deinit();
        const claim = try store.apply(run_id, .{ .claim_and_own = .{ .claim = .{ .expected = original.row.snapshot, .claimant = owner, .now_ms = timestamp } } });
        try testing.expectEqual(.activated, claim.claim_and_own);
    }

    fn run(self: *Harness, compiled: plan.Plan, run_id: []const u8, replay_only: bool) !scheduler.Report {
        const store = self.attempts();
        const fallback: scalar.Executor = .{
            .store = store,
            .admission_gate = &self.gate,
            .handler = .{ .context = self, .run = scalarBody },
            .replay_only = replay_only,
        };
        const executor: native.Executor = .{
            .fallback = fallback.service(),
            .store = store,
            .gate = &self.gate,
            .selection = .{ .context = self, .bind = bind },
            .replay_only = replay_only,
        };
        const recorder: records.Journal = .{ .journal_store = store.history.store, .services = store.history.services };
        return scheduler.run(self.writer.allocator, self.writer.io, compiled, .{
            .run_id = run_id,
            .source_id = "compensable-scheduler",
            .owner = owner,
            .steps = 1,
        }, .{
            .digest = .standard,
            .executor = executor.service(),
            .recorder = recorder.recorder(),
            .boundary = .{ .measure = .{ .context = self, .measure = observe }, .environment = .{ .declared = true } },
        });
    }

    fn bind(context: ?*anyopaque, _: Allocator, _: Io, work: native.Work) scheduler.Error!?native.Binding {
        const self = get(context);
        if (!work.durable.owner.eql(owner) or work.durable.generation != 0 or
            work.durable.invocation.number != work.scheduled.attempt or !self.dispatchHeld()) return error.DispatchFailed;
        self.binds += 1;
        if (self.selection == .unavailable) return null;
        if (self.selection == .lose_fence) {
            const released = self.runsStore().apply(work.durable.invocation.run, .{ .release = .{ .owner = work.durable.owner, .to = .suspended } }) catch return error.DispatchFailed;
            if (released.release != .transitioned) return error.DispatchFailed;
        }
        return .{
            .action_kind = "edit-note",
            .idempotency_key = "test-note-write",
            .host = .{
                .context = self,
                .restore_boundary = restoreBoundary,
                .snapshot_boundary = snapshotBoundary,
                .restore_commit = restoreCommit,
                .snapshot_commit = snapshotCommit,
                .diff = diff,
            },
            .permit = .{ .context = self, .acquire = acquire, .release = release, .quiescent = quiescent },
            .handler = if (self.selection != .erased) .{ .context = self, .run = body } else null,
        };
    }

    fn observe(_: ?*anyopaque, _: Allocator, _: Io, _: dispatch.BoundaryRequest) dispatch.SchedulerError![]const plan.dispatch_identity.Hermetic.Read {
        return &.{};
    }

    fn now(context: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
        return if (get(context).failed_clock) error.InvalidRun else timestamp;
    }

    fn journalTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
        return timestamp;
    }

    fn acquire(context: ?*anyopaque, _: Io, request: compensation.Request) compensation.Error!bool {
        const self = get(context);
        if (self.workspace_lease != null or !self.dispatchHeld()) return error.AttemptAdmissionRejected;
        self.workspace_lease = self.workspace_gate.acquire(self.writer.allocator, request.invocation.run, request.invocation.key) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |problem| return problem,
            error.AttemptAdmissionBusy => return error.AttemptAdmissionRejected,
        };
        self.workspace_pins += 1;
        return true;
    }

    fn release(context: ?*anyopaque, _: Io, _: compensation.Request) void {
        const self = get(context);
        if (self.workspace_lease) |*lease| lease.release();
        self.workspace_lease = null;
    }

    fn quiescent(context: ?*anyopaque, _: *db.Transaction, request: compensation.Request, old: runs.OwnerId) compensation.Error!bool {
        const self = get(context);
        if (self.workspace_lease == null or !old.eql(request.owner)) return error.AttemptAdmissionRejected;
        return self.quiet;
    }

    fn restoreBoundary(context: ?*anyopaque, _: Io, _: compensation.Request, handle: compensation.Handle) compensation.Error!void {
        const self = get(context);
        if (self.workspace_lease == null or handle != .undefined) return error.SnapshotUnavailable;
        self.boundary_restores += 1;
    }

    fn snapshotBoundary(context: ?*anyopaque, _: Allocator, _: Io, _: compensation.Request) compensation.Error!compensation.Handle {
        const self = get(context);
        if (self.workspace_lease == null) return error.SnapshotUnavailable;
        self.boundary_captures += 1;
        return .undefined;
    }

    fn restoreCommit(context: ?*anyopaque, _: Io, _: compensation.Request, commit: []const u8) compensation.Error!void {
        const self = get(context);
        if (self.workspace_lease == null or !std.mem.eql(u8, commit, "original-note")) return error.SnapshotUnavailable;
        self.commit_restores += 1;
    }

    fn snapshotCommit(context: ?*anyopaque, _: Allocator, _: Io, _: compensation.Request, _: []const u8) compensation.Error!compensation.Snapshot {
        if (get(context).workspace_lease == null) return error.SnapshotUnavailable;
        return .{ .commit_id = "original-note", .operation_id = "note-operation" };
    }

    fn diff(context: ?*anyopaque, _: Io, _: compensation.Request, handle: compensation.Handle) void {
        const self = get(context);
        if (self.workspace_lease != null and self.dispatchHeld() and handle == .undefined) self.diffs += 1;
    }

    fn body(context: ?*anyopaque, _: Allocator, _: Io, work: native.Work, adopted: bool) compensation.Error!attempt.Settlement {
        const self = get(context);
        if (self.workspace_lease == null or !self.dispatchHeld() or !work.durable.owner.eql(owner)) return error.AttemptAdmissionRejected;
        const fence = work.scheduled.action_context.fence orelse return error.AttemptAdmissionRejected;
        const digest = try @import("../crypto.zig").Digest.standard.digest(&work.scheduled.dispatch.key.text());
        if (work.scheduled.action_context.redispatch != adopted or !fence.owner.eql(owner) or
            fence.attempt != work.scheduled.attempt or !std.mem.eql(u8, fence.run_id, work.scheduled.run.run_id) or
            !std.mem.eql(u8, &fence.step_key_digest, &digest)) return error.AttemptAdmissionRejected;
        self.bodies += 1;
        if (adopted) self.redispatched += 1;
        if (self.fail_finish) self.failed_clock = true;
        return self.response;
    }

    fn scalarBody(context: ?*anyopaque, _: Allocator, _: Io, request: scheduler.Invocation) scheduler.Error!scalar.Result {
        const self = get(context);
        self.fallback_bodies += 1;
        return .{ .succeeded = request.node.material.body };
    }

    fn dispatchHeld(self: *Harness) bool {
        self.gate.mutex.lockUncancelable(self.gate.io);
        defer self.gate.mutex.unlock(self.gate.io);
        return self.gate.active.count() == 1;
    }

    fn expectCount(self: *Harness, run_id: []const u8, table: []const u8, filter: []const u8, expected: i64) !void {
        const p = if (self.writer.client.dialect == .postgres) "$1" else "?1";
        const sql = try std.fmt.allocPrint(self.writer.allocator, "SELECT count(*) FROM {s} WHERE run_id={s} AND ({s})", .{ table, p, filter });
        defer self.writer.allocator.free(sql);
        var value: ?i64 = null;
        try self.writer.query(sql, &.{.{ .text = run_id }}, .{ .context = &value, .row = count });
        try testing.expectEqual(@as(?i64, expected), value);
    }

    fn get(context: ?*anyopaque) *Harness {
        return @ptrCast(@alignCast(context.?));
    }
};

fn count(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const value: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (value.* != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
    value.* = fields[0].value.integer;
}
