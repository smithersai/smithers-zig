//! Exercises Control admission, its durable receipt and recovery against SQLite.
const std = @import("std");
const database = @import("../database.zig");
const claimed = @import("../claimed_runtime.zig");
const engine = @import("../engine.zig");
const plan = @import("../plan.zig");
const runs = @import("../run_store.zig");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");
const approval = @import("plan_approval.zig");
const launch = @import("launch.zig");
const driver = @import("drive.zig");
const worker = @import("worker.zig");
const SqlCatalog = @import("sql_catalog.zig").SqlCatalog;
const capability = @import("../capability.zig");
const cards = @import("plan_card.zig");
const pause = @import("pause.zig");
const resuming = @import("resume.zig");
const protocol = @import("protocol.zig");

pub fn verify(allocator: std.mem.Allocator, io: std.Io, store: runs.RunStore, history: *journal.SqliteStore, decisions: approval.Port) !void {
    var owned: std.heap.ArenaAllocator = .init(allocator);
    defer owned.deinit();
    const scratch = owned.allocator();
    const Seed = struct {
        card: []const u8,
        request: []const u8,
        pin: []const u8 = "execution-fixture",

        fn install(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            const seed: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            _ = try tx.execute("INSERT INTO control_sequences VALUES('run',0)", &.{}, null);
            _ = try tx.execute("INSERT INTO control_plans VALUES('launch-fixture',?1,?2,'pending')", &.{
                .{ .text = seed.card },
                .{ .text = "{\"trigger\":{\"event\":\"fixture\"},\"payload\":7}" },
            }, null);
            _ = try tx.execute("INSERT INTO control_tokens VALUES('Plan','','launch-fixture','launch-fixture',?1,0,NULL,NULL)", &.{
                .{ .text = seed.request },
            }, null);
            try failAdmission(null, tx);
        }

        fn failAdmission(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute(
                "CREATE TRIGGER fail_admission BEFORE INSERT ON flows_journal_events WHEN NEW.event_type='control.run.accepted' " ++
                    "BEGIN SELECT RAISE(ABORT,'fixture'); END",
                &.{},
                null,
            );
        }

        fn repair(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute("DROP TRIGGER fail_admission", &.{}, null);
        }

        fn drift(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            const seed: *const @This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            const affected = try tx.execute(
                "UPDATE control_plans SET card_json=json_set(card_json,'$.executionDigest',?1) WHERE plan_id='launch-fixture'",
                &.{.{ .text = seed.pin }},
                null,
            );
            if (affected != 1) return error.Constraint;
        }
    };

    const ID = "launch-fixture";
    var compiled = try plan.compile(scratch, .standard, .{
        .flow = "review-native",
        .plan_id = ID,
        .nodes = &.{
            .{ .id = "first-fixture", .material = .{ .body = .null } },
            .{ .id = "step-fixture", .material = .{ .body = .null, .inputs = &.{.{ .ref = .{ .from = "first-fixture" } }} } },
        },
    });
    defer compiled.deinit();
    const graph = try std.json.parseFromSliceLeaky(json.Json, scratch, try compiled.encode(scratch), .{});
    const envelope = try protocol.objectFrom(scratch, .{
        .capabilities = [_][]const u8{"fs:read:fixture/**"},
        .flows = [_][]const u8{},
        .budget = @as(json.Json, .{ .object = .empty }),
    });
    const payload = try std.json.parseFromSliceLeaky(json.Json, scratch, "{\"trigger\":{\"event\":\"fixture\"},\"payload\":7}", .{});
    const card = try cards.make(scratch, .standard, .{
        .id = ID,
        .flow = "review-native",
        .payload = payload,
        .envelope = envelope,
        .deploy = false,
        .execution_digest = "execution-fixture",
        .compiled = graph,
        .key = "review-once",
    });
    const review_digest = try json.field(card.object, "digest");
    const target = card.object.get("approval").?.object.get("target").?;
    const decision = card.object.get("approval").?;
    var seed: Seed = .{
        .card = try std.json.Stringify.valueAlloc(scratch, card, .{}),
        .request = try std.json.Stringify.valueAlloc(scratch, target, .{}),
    };
    try history.writer.write(.{ .context = &seed, .run = Seed.install });

    const Fixture = struct {
        store: runs.RunStore,
        wakes: usize = 0,
        calls: usize = 0,
        transitions: usize = 0,
        approvals: usize = 0,
        fail_action: bool = false,
        executable: []const u8 = "changed-executable",

        fn pin(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, flow: []const u8) resuming.Error!?[]const u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return null));
            if (!std.mem.eql(u8, flow, "review-native")) return null;
            return fixture.executable;
        }

        fn approve(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, principal: protocol.Principal, reviewed: launch.Review) launch.ApprovalError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Unauthorized));
            fixture.approvals += 1;
            if (!std.mem.eql(u8, principal.actor.id, "local") or !std.mem.eql(u8, principal.actor.kind, "operator"))
                return error.Unauthorized;
            if (!std.mem.eql(u8, reviewed.execution_digest orelse return error.Unauthorized, "execution-fixture") or
                !std.mem.eql(u8, reviewed.flow, "review-native")) return error.Unauthorized;
        }

        fn wake(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, id: []const u8) launch.AdmissionError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.LaunchFailed));
            var row = fixture.store.get(id) catch return error.LaunchFailed;
            defer row.deinit();
            if (row.row().snapshot.status != .pending) return error.LaunchFailed;
            fixture.wakes += 1;
            if (fixture.wakes == 1) return error.LaunchFailed;
        }

        fn run(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, action: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
            fixture.calls += 1;
            const rights = action.authority orelse return error.CapabilityOutsideGrant;
            if (!rights.allows(.{ .action = .@"fs:read", .resource = "fixture/allowed" }) or
                rights.allows(.{ .action = .@"fs:read", .resource = "fixture/other" }) or
                rights.allows(.{ .action = .@"fs:read", .resource = "outside" })) return error.CapabilityOutsideGrant;
            if (std.mem.eql(u8, action.step.id, "first-fixture")) return .{ .success = .{ .integer = 3 } };
            if (action.input.len != 1) return error.ActionDispatchFailed;
            const prior = action.input[0] orelse return error.ActionDispatchFailed;
            if (prior != .integer or prior.integer != 3) return error.ActionDispatchFailed;
            if (fixture.fail_action) return .{ .failure = .{ .string = "synthetic failure" } };
            return .{ .success = .{ .integer = 5 } };
        }

        fn observe(context: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.transitions += 1;
        }
    };
    var fixture: Fixture = .{ .store = store };
    var random = std.Random.DefaultPrng.init(1895);
    const runtime: claimed.ClaimedRuntime = .{
        .run_store = store,
        .actions = .{ .context = &fixture, .run = Fixture.run },
        .observer = .{ .context = &fixture, .transition = Fixture.observe },
        .random = random.random(),
        .policy = .{ .initial_ms = 10, .factor = 1, .max_ms = 10, .max_attempts = 2 },
    };
    const admission: launch.NativeAdmission = .{ .runtime = runtime };
    const service: launch.SqliteService = .{
        .history = history,
        .clock = store.clock,
        .digest = .standard,
        .redactor = .structural,
        .approval = .{ .context = &fixture, .authorize = Fixture.approve },
        .admission = admission.service(),
        .handoff = .{ .context = &fixture, .wake = Fixture.wake },
    };
    const port = service.service();
    const principal: protocol.Principal = .{ .actor = .{ .id = "local", .kind = "operator" }, .stamped_at = 0 };
    const access: protocol.Access = .{ .principal = principal };
    const retry = service.retryService();
    var retry_input: launch.RetryInput = .{ .run_id = "run-1", .step = "step-fixture", .key = "retry-once" };
    try std.testing.expect((try retry.retry(retry.context, scratch, io, access, retry_input)).fail == .RunNotFound);
    const input = try launch.Input.decode(scratch, (try protocol.objectFrom(scratch, .{
        .planId = ID,
        .digest = review_digest,
        .idempotencyKey = "launch-once",
        .envelope = envelope,
    })).object);
    const parked = (try port.launch(port.context, scratch, io, principal, input)).receipt.object;
    try std.testing.expectEqualStrings("Parked", try json.field(parked, "_tag"));
    try std.testing.expectEqualStrings("launch-once", try json.field(parked, "receiptId"));
    try std.testing.expectEqual(@as(usize, 0), fixture.approvals);
    try std.testing.expectError(error.NotFoundRow, store.get("run-1"));

    const vote = try approval.Input.decode(scratch, decision, principal, .approved);
    try std.testing.expectEqualStrings("Accepted", try json.field((try decisions.decide(decisions.context, scratch, io, vote)).receipt.object, "_tag"));
    var changed = input;
    changed.digest = "changed";
    try std.testing.expect((try port.launch(port.context, scratch, io, principal, changed)).fail == .PlanDigestMismatch);
    changed = input;
    changed.envelope = try protocol.objectFrom(scratch, .{ .capabilities = [_][]const u8{}, .flows = [_][]const u8{}, .budget = @as(json.Json, .{ .object = .empty }) });
    try std.testing.expect((try port.launch(port.context, scratch, io, principal, changed)).fail == .EnvelopeMismatch);
    var foreign = principal;
    foreign.actor.kind = "user";
    try std.testing.expect((try port.launch(port.context, scratch, io, foreign, input)).fail == .Unauthorized);
    try std.testing.expect((try port.launch(port.context, scratch, io, principal, input)).fail == .PersistenceError);
    try std.testing.expectError(error.NotFoundRow, store.get("run-1"));
    try std.testing.expectEqual(@as(usize, 0), fixture.wakes);
    try history.writer.write(.{ .context = null, .run = Seed.repair });

    const wake_failure = (try port.launch(port.context, scratch, io, principal, input)).fail;
    try std.testing.expectEqualStrings("run-1", wake_failure.LaunchFailed);
    seed.pin = "different-fixture";
    try history.writer.write(.{ .context = &seed, .run = Seed.drift });
    try std.testing.expect((try port.launch(port.context, scratch, io, principal, input)).fail == .LaunchFailed);
    try std.testing.expectEqual(@as(usize, 1), fixture.wakes);
    seed.pin = "execution-fixture";
    try history.writer.write(.{ .context = &seed, .run = Seed.drift });
    const repeated = (try port.launch(port.context, scratch, io, principal, input)).receipt.object;
    try std.testing.expectEqualStrings("AlreadyApplied", try json.field(repeated, "_tag"));
    try std.testing.expectEqualStrings("run-1", try json.field(repeated, "runId"));
    try std.testing.expectEqual(@as(usize, 2), fixture.wakes);
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    try std.testing.expectEqual(@as(usize, 0), fixture.transitions);
    try std.testing.expect((try retry.retry(retry.context, scratch, io, access, retry_input)).fail == .InvalidInput);
    try std.testing.expect((try port.launch(port.context, scratch, io, foreign, input)).fail == .Unauthorized);
    try std.testing.expectEqualStrings("Conflict", try json.field((try port.launch(port.context, scratch, io, principal, changed)).receipt.object, "_tag"));
    try std.testing.expectError(error.NotFoundRow, store.get("run-2"));

    const Receipt = struct {
        found: bool = false,

        fn read(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
            const receipt: *@This() = @ptrCast(@alignCast(context orelse return error.Schema));
            if (receipt.found or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
            receipt.found = true;
        }
    };
    var receipt: Receipt = .{};
    const fingerprint_wire = try std.fmt.allocPrint(scratch, "{{\"actor\":{{\"id\":\"local\",\"kind\":\"operator\"}},\"intent\":{{\"_tag\":\"Plan\",\"digest\":\"{s}\",\"envelope\":{{\"budget\":{{}},\"capabilities\":[\"fs:read:fixture/**\"],\"flows\":[]}},\"idempotencyKey\":\"launch-once\",\"planId\":\"launch-fixture\"}},\"operation\":\"run\"}}", .{review_digest});
    const fingerprint_digest = try @import("../crypto.zig").Digest.standard.digest(fingerprint_wire);
    const fingerprint = try std.fmt.allocPrint(scratch, "control-mutation:v2:{s}", .{&fingerprint_digest});
    try history.writer.query("SELECT 1 FROM control_mutations WHERE mutation_key=?1 AND fingerprint=?2", &.{
        .{ .text = "run:actor:0829c72cd461579d030ed810aa336096662df97ca838cbc236e14f19b90445dd:launch-once" },
        .{ .text = fingerprint },
    }, .{ .context = &receipt, .row = Receipt.read });
    try std.testing.expect(receipt.found);
    const log: journal.Journal = .{ .io = io, .store = history.service(), .digest = .standard, .redactor = .structural };
    var events = try log.entries(allocator, .{ .run_id = "run-1", .limit = 10 });
    defer events.deinit();
    try std.testing.expectEqual(@as(usize, 1), events.entries.len);
    const entry = events.entries[0];
    try std.testing.expectEqualStrings("control.run.accepted", entry.event_type);
    const fact = (try std.json.parseFromSliceLeaky(json.Json, scratch, entry.payload_json, .{})).object;
    try std.testing.expectEqualStrings("created", try json.field(fact, "baseline"));
    try std.testing.expectEqualStrings("fixture", try json.field(fact.get("trigger").?.object, "event"));
    const summary = fact.get("run").?.object;
    try std.testing.expectEqualStrings("operator", try json.field(summary.get("launchedBy").?.object, "kind"));
    try std.testing.expectEqualStrings("execution-fixture", try json.field(summary, "executionDigest"));

    const claim: claimed.Claim = .{ .owner = .{ .host_id = "fixture", .pid = 7, .nonce = "lease" } };
    try pauseThenResume(scratch, io, store, history, runtime, compiled, claim, principal);
    var host_ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{
        try capability.parsePattern("fs:read:fixture/allowed"),
    });
    defer host_ceiling.deinit();
    var host_runtime = runtime;
    host_runtime.authority = &host_ceiling;
    const executor: driver.Driver = .{
        .review_store = history.writer,
        .runtime = host_runtime,
        .pins = .{ .context = &fixture, .current = Fixture.pin },
    };
    const drift = (try executor.advance(allocator, scratch, io, "run-1", claim)).fail.CodeDrift;
    try std.testing.expectEqualStrings("execution-fixture", drift.recorded);
    try std.testing.expectEqualStrings("changed-executable", drift.current.?);
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    fixture.executable = "execution-fixture";
    const Rewrite = struct {
        payload: []const u8,

        fn write(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            const changed_payload: *const @This() = @ptrCast(@alignCast(context orelse return error.Schema));
            const affected = try tx.execute("UPDATE control_plans SET decoded_input_json=?1 WHERE plan_id='launch-fixture'", &.{
                .{ .text = changed_payload.payload },
            }, null);
            if (affected != 1) return error.Constraint;
        }
    };
    var rewrite: Rewrite = .{ .payload = "{}" };
    try history.writer.write(.{ .context = &rewrite, .run = Rewrite.write });
    try std.testing.expect((try executor.advance(allocator, scratch, io, "run-1", claim)).fail == .LaunchFailed);
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    rewrite.payload = try std.json.Stringify.valueAlloc(scratch, payload, .{});
    try history.writer.write(.{ .context = &rewrite, .run = Rewrite.write });
    try std.testing.expectEqual(engine.Status.pending, (try executor.advance(allocator, scratch, io, "run-1", claim)).status);
    try std.testing.expectEqual(engine.Status.completed, (try executor.advance(allocator, scratch, io, "run-1", claim)).status);
    try std.testing.expectEqual(engine.Status.completed, (try executor.advance(allocator, scratch, io, "run-1", claim)).status);
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);
    try std.testing.expectEqualStrings("AlreadyApplied", try json.field((try port.launch(port.context, scratch, io, principal, input)).receipt.object, "_tag"));
    try std.testing.expectEqual(@as(usize, 2), fixture.wakes);

    try std.testing.expect((try retry.retry(retry.context, scratch, io, .{ .principal = foreign }, retry_input)).fail == .RunNotFound);
    retry_input.step = null;
    try std.testing.expect((try retry.retry(retry.context, scratch, io, access, retry_input)).fail == .InvalidInput);
    retry_input.step = "missing-fixture";
    try std.testing.expect((try retry.retry(retry.context, scratch, io, access, retry_input)).fail == .InvalidInput);
    retry_input.step = "step-fixture";
    retry_input.key = input.key;
    try std.testing.expectEqualStrings("Conflict", try json.field((try retry.retry(retry.context, scratch, io, access, retry_input)).receipt.object, "_tag"));
    retry_input.key = "retry-once";

    try history.writer.write(.{ .context = &seed, .run = Seed.failAdmission });
    try std.testing.expect((try retry.retry(retry.context, scratch, io, access, retry_input)).fail == .PersistenceError);
    try std.testing.expectError(error.NotFoundRow, store.get("run-2"));
    try std.testing.expectEqual(@as(usize, 2), fixture.wakes);
    try history.writer.write(.{ .context = null, .run = Seed.repair });

    const accepted = (try retry.retry(retry.context, scratch, io, access, retry_input)).receipt.object;
    try std.testing.expectEqualStrings("Accepted", try json.field(accepted, "_tag"));
    try std.testing.expectEqualStrings("run-2", try json.field(accepted, "runId"));
    const replay = (try retry.retry(retry.context, scratch, io, access, retry_input)).receipt.object;
    try std.testing.expectEqualStrings("AlreadyApplied", try json.field(replay, "_tag"));
    try std.testing.expectEqualStrings("run-2", try json.field(replay, "runId"));
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);
    var inherited = try store.get("run-2");
    defer inherited.deinit();
    const state = try std.json.parseFromSliceLeaky(engine.State, scratch, inherited.row().stateJson, .{});
    try std.testing.expectEqualStrings("run-1", state.retryOf.?.runId);
    try std.testing.expectEqualStrings("step-fixture", state.retryOf.?.step);
    try std.testing.expectEqual(@as(usize, 1), state.settled.len);
    try std.testing.expectEqual(@as(i64, 3), state.settled[0].integer);
    var retry_events = try log.entries(allocator, .{ .run_id = "run-2", .limit = 10 });
    defer retry_events.deinit();
    try std.testing.expectEqual(@as(usize, 1), retry_events.entries.len);
    const accepted_fact = (try std.json.parseFromSliceLeaky(json.Json, scratch, retry_events.entries[0].payload_json, .{})).object;
    const origin = accepted_fact.get("retryOf").?.object;
    try std.testing.expectEqualStrings("run-1", try json.field(origin, "runId"));
    try std.testing.expectEqualStrings("step-fixture", try json.field(origin, "step"));

    var failed_executor = executor;
    failed_executor.runtime.policy.max_attempts = 1;
    fixture.fail_action = true;
    try std.testing.expectEqual(engine.Status.failed, (try failed_executor.advance(allocator, scratch, io, "run-2", claim)).status);
    try std.testing.expectEqual(@as(usize, 3), fixture.calls);
    retry_input = .{ .run_id = "run-2", .step = "first-fixture", .key = "retry-again" };
    try std.testing.expect((try retry.retry(retry.context, scratch, io, access, retry_input)).fail == .InvalidInput);
    retry_input.step = null;
    var original = try store.get("run-2");
    defer original.deinit();
    const source_key = try store.key("run-2");
    var damaged = original.row().*;
    var prefix = try std.json.parseFromSliceLeaky(engine.State, scratch, damaged.stateJson, .{});
    prefix.settled = &.{.{ .integer = 99 }};
    damaged.stateJson = try std.json.Stringify.valueAlloc(scratch, prefix, .{});
    const damaged_bytes = try std.json.Stringify.valueAlloc(scratch, damaged, .{});
    const damaged_revision = try store.backend.commit(scratch, io, &source_key, original.revision, damaged_bytes);
    try std.testing.expect((try retry.retry(retry.context, scratch, io, access, retry_input)).fail == .LaunchFailed);
    try std.testing.expectError(error.NotFoundRow, store.get("run-3"));
    const original_bytes = try std.json.Stringify.valueAlloc(scratch, original.row().*, .{});
    _ = try store.backend.commit(scratch, io, &source_key, damaged_revision, original_bytes);
    const latest = (try retry.retry(retry.context, scratch, io, access, retry_input)).receipt.object;
    try std.testing.expectEqualStrings("run-3", try json.field(latest, "runId"));
    fixture.fail_action = false;
    var archived = try store.get("run-3");
    defer archived.deinit();
    const key = try store.key("run-3");
    var tampered = archived.row().*;
    var edited = try std.json.parseFromSliceLeaky(engine.State, scratch, tampered.stateJson, .{});
    edited.settled = &.{.{ .integer = 99 }};
    tampered.stateJson = try std.json.Stringify.valueAlloc(scratch, edited, .{});
    const bytes = try std.json.Stringify.valueAlloc(scratch, tampered, .{});
    _ = try store.backend.commit(scratch, io, &key, archived.revision, bytes);
    try std.testing.expect((try executor.advance(allocator, scratch, io, "run-3", claim)).fail == .PersistenceError);
    try std.testing.expectEqual(@as(usize, 3), fixture.calls);
    var current = try store.get("run-3");
    defer current.deinit();
    var repaired = current.row().*;
    repaired.stateJson = archived.row().stateJson;
    _ = try store.backend.commit(scratch, io, &key, current.revision, try std.json.Stringify.valueAlloc(scratch, repaired, .{}));
    const old: runs.OwnerId = .{ .host_id = "fixture", .pid = 39, .nonce = "old-fixture" };
    const now = store.clock.now_ms(store.clock.context, io);
    try std.testing.expectEqual(.activated, try store.claimAndOwn("run-3", repaired.snapshot, old, now, null));

    const Orders = struct {
        refusals: usize = 0,
        completed: usize = 0,
        probes: usize = 0,
        fault: ?std.meta.Tag(protocol.ControlError) = null,

        fn record(context: ?*anyopaque, event: worker.Observer.Event) void {
            const orders: *@This() = @ptrCast(@alignCast(context.?));
            if (event != .run or !std.mem.eql(u8, event.run.id, "run-3")) return;
            switch (event.run.result) {
                .observed => |status| if (status == .completed) {
                    orders.completed += 1;
                },
                .refused => |fault| {
                    orders.refusals += 1;
                    orders.fault = fault;
                },
                .read_failed => {},
            }
        }

        fn probe(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, id: []const u8, incumbent: runs.OwnerId, evidence: runs.ownership.LivenessContext) claimed.Error!?runs.ownership.LivenessEvidence {
            const orders: *@This() = @ptrCast(@alignCast(context.?));
            if (!std.mem.eql(u8, id, "run-3") or !std.mem.eql(u8, incumbent.nonce, "old-fixture") or evidence.claimant.pid != 7)
                return error.EvidenceRequired;
            orders.probes += 1;
            return .{ .expected_owner = incumbent, .checked_at_ms = evidence.now_ms, .kind = .@"same-host-pid-dead" };
        }
    };
    var orders: Orders = .{};
    const catalog: SqlCatalog = .{ .writer = history.writer, .digest = store.digest };
    var recovery: worker.Worker = .{
        .catalog = catalog.service(),
        .driver = executor,
        .claim = claim,
        .observer = .{ .context = &orders, .outcome = Orders.record },
        .page_size = 1,
        .sweep_interval_ms = 0,
    };
    try std.testing.expectError(error.InvalidOptions, recovery.run(allocator, io));
    fixture.executable = "changed-again";
    var cursor: worker.Cursor = .{};
    try std.testing.expect(try recovery.tick(allocator, io, &cursor));
    try std.testing.expect(try recovery.tick(allocator, io, &cursor));
    try std.testing.expect(try recovery.tick(allocator, io, &cursor));
    try std.testing.expectEqual(.CodeDrift, orders.fault.?);
    try std.testing.expectEqual(@as(usize, 3), fixture.calls);
    fixture.executable = "execution-fixture";

    recovery.page_size = protocol.max_limit;
    cursor = .{};
    try std.testing.expect(!(try recovery.tick(allocator, io, &cursor)));
    try std.testing.expectEqual(.ClaimLost, orders.fault.?);
    try std.testing.expectEqual(@as(usize, 2), orders.refusals);
    try std.testing.expectEqual(@as(usize, 3), fixture.calls);
    recovery.claim.evidence_source = .{ .context = &orders, .probe = Orders.probe };
    try std.testing.expect(!(try recovery.tick(allocator, io, &cursor)));
    try std.testing.expectEqual(@as(usize, 1), orders.probes);
    try std.testing.expectEqual(@as(usize, 1), orders.completed);
    try std.testing.expectEqual(@as(usize, 4), fixture.calls);
    var recovered = try store.get("run-3");
    defer recovered.deinit();
    try std.testing.expectEqual(.completed, recovered.row().snapshot.status);
}

fn pauseThenResume(arena: std.mem.Allocator, io: std.Io, store: runs.RunStore, history: *journal.SqliteStore, runtime: claimed.ClaimedRuntime, compiled: plan.Plan, claim: claimed.Claim, principal: protocol.Principal) !void {
    const Step = struct {
        fn failPause(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute(
                "CREATE TRIGGER fail_native_pause BEFORE INSERT ON flows_journal_events WHEN NEW.event_type='control.run.parked' " ++
                    "BEGIN SELECT RAISE(ABORT,'fixture'); END",
                &.{},
                null,
            );
        }

        fn repair(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute("DROP TRIGGER fail_native_pause", &.{}, null);
        }

        fn pin(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, flow: []const u8) (resuming.Error || error{RegistryUnavailable})!?[]const u8 {
            return if (std.mem.eql(u8, flow, "review-native")) "execution-fixture" else null;
        }
    };
    const access: protocol.Access = .{ .principal = principal };
    const pausing: pause.SqliteService = .{ .history = history, .store = store, .redactor = .structural };
    const pauser = pausing.service();
    const stop: pause.Input = .{ .run_id = "run-1", .key = "pause-fixture", .reason = "synthetic pause" };
    try history.writer.write(.{ .context = null, .run = Step.failPause });
    try std.testing.expect((try pauser.request(pauser.context, arena, io, access, stop)).fail == .PersistenceError);
    var rolled_back = try store.get("run-1");
    defer rolled_back.deinit();
    try std.testing.expectEqual(.pending, rolled_back.row().snapshot.status);
    try std.testing.expect(!rolled_back.row().controlPaused);
    try history.writer.write(.{ .context = null, .run = Step.repair });

    const accepted = (try pauser.request(pauser.context, arena, io, access, stop)).receipt.object;
    try std.testing.expectEqualStrings("Accepted", try json.field(accepted, "_tag"));
    var parked = try store.get("run-1");
    defer parked.deinit();
    try std.testing.expectEqual(.suspended, parked.row().snapshot.status);
    try std.testing.expect(parked.row().controlPaused);
    try std.testing.expectEqual(.quarantined, try store.claimAndOwn("run-1", parked.row().snapshot, claim.owner, 300, null));
    try std.testing.expectEqual(.suspended, try runtime.advance("run-1", compiled, claim));
    try std.testing.expectEqualStrings("AlreadyApplied", try json.field((try pauser.request(pauser.context, arena, io, access, stop)).receipt.object, "_tag"));

    const service: resuming.SqliteService = .{
        .history = history,
        .store = store,
        .pins = .{ .context = null, .current = Step.pin },
        .redactor = .structural,
    };
    const resumer = service.service();
    const wake: resuming.Input = .{ .id = "run-1", .key = "resume-fixture" };
    var background = access;
    background.sees_all_runs = true;
    background.principal.actor.kind = "monitor";
    try std.testing.expect((try resumer.request(resumer.context, arena, io, background, wake)).fail == .ClaimLost);
    try std.testing.expectEqualStrings("Accepted", try json.field((try resumer.request(resumer.context, arena, io, access, wake)).receipt.object, "_tag"));
    var runnable = try store.get("run-1");
    defer runnable.deinit();
    try std.testing.expectEqual(.pending, runnable.row().snapshot.status);
    try std.testing.expect(!runnable.row().controlPaused);

    const cancel_id = "another-paused-fixture";
    _ = try runtime.admitLaunched(cancel_id, compiled, .null, .{ .sequence = 89, .actor = principal.actor }, null);
    const second: pause.Input = .{ .run_id = cancel_id, .key = "separate-pause-key", .reason = null };
    try std.testing.expectEqualStrings("Accepted", try json.field((try pauser.request(pauser.context, arena, io, access, second)).receipt.object, "_tag"));
    try std.testing.expectEqual(.cancelled, try runtime.cancel(cancel_id, claim));
    var cancelled = try store.get(cancel_id);
    defer cancelled.deinit();
    try std.testing.expect(!cancelled.row().controlPaused and cancelled.row().waiting == null);
}
