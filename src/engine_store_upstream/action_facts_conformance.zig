const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const keys = @import("../keys.zig");
const journal = @import("../journal.zig");
const stored_journal = @import("../journal_upstream_store.zig");
const crypto = @import("../crypto.zig");
const wire = @import("../journal/action_fact_wire.zig");
const call = @import("../journal/call_fact.zig");
const step = @import("../journal/step_fact.zig");
const projection = @import("../journal/action_fact_projection.zig");
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const attempt = @import("action_attempt.zig");
const native = @import("action_facts.zig");
const migrations = @import("migrations.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const cache_replay = @import("step_cache_replay.zig");
const cache_publish = @import("step_cache_publish.zig");
const cache_schema = @import("step_cache_fold_sql.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const DbError = db.DatabaseError;
const Io = std.Io;
const Json = std.json.Value;
const testing = std.testing;
const allocator = std.testing.allocator;
const expect = testing.expect;
const equal = testing.expectEqual;
const strings = testing.expectEqualStrings;
const expectError = testing.expectError;

const owner: runs.OwnerId = .{ .host_id = "action-fact-fixture", .pid = 79, .nonce = "fixture-owner" };
const wrong: runs.OwnerId = .{ .host_id = owner.host_id, .pid = 80, .nonce = "replacement" };
const run = "action-facts-run";
const control_run = "control-facts-run";
const flow = "Action facts";
const step_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const call_id = "cell-call-v1:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const step_json =
    "{\"version\":1,\"step\":{\"stepId\":\"" ++ step_id ++ "\",\"executionId\":\"" ++ run ++
    "\",\"action\":\"agent/checkpoint\",\"attempt\":1,\"ask\":\"repair\",\"retry\":2,\"scope\":\"turn-4\"}," ++
    "\"generation\":0,\"frame\":-1,\"ordinal\":3,\"cell\":\"cell\",\"at\":123.25,\"eventType\":\"control.agent.cell-printed\"," ++
    "\"sourceSequence\":42,\"payload\":{\"text\":\"original\",\"at\":7,\"step\":\"discarded forged step\"}}";
const call_json =
    "{\"callId\":\"" ++ call_id ++ "\",\"identity\":{\"runId\":\"" ++ control_run ++
    "\",\"frame\":2,\"cell\":\"cell\",\"ordinal\":3,\"declaration\":\"d\",\"layers\":[\"base\",\"readers\"]}," ++
    "\"flowName\":\"example\",\"input\":{\"apiKey\":\"synthetic-call-key\",\"path\":\"notes.txt\"}," ++
    "\"descriptor\":{\"flowName\":\"inspect\",\"presentation\":\"read\",\"scope\":\"workspace\"}}";
const observer: db.WriteObserver = .{ .context = null, .event = observed };
const finished = "flows.engine.attempt-finished";

pub fn runSqlite(gpa: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var conn = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer conn.close() catch |err| std.log.err("action fact fixture SQLite close: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = conn.service(), .io = io, .allocator = gpa, .observer = observer };
    try verify(&writer);
}

pub fn runPostgres(gpa: Allocator, io: Io, library_path: []const u8, socket: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    var options: postgres.Options = .{ .socket_dir = socket, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&library, gpa, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(gpa, io, "CREATE SCHEMA action_facts_fixture", &.{}, null);
    }
    options.schema = "action_facts_fixture";
    var conn = try postgres.Connection.open(&library, gpa, io, .system, options);
    defer conn.close();
    var writer: db.DurableWriter = .{ .client = conn.service(), .io = io, .allocator = gpa, .observer = observer };
    try verify(&writer);
}

pub fn verify(writer: *db.DurableWriter) !void {
    var applied = try migrations.run(writer.allocator, writer, .{ .additional_sets = &.{cache_schema.migrations} });
    defer applied.deinit();
    const run_store: runs.Store = .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = wallTime },
        .consensus = .sql,
        .transitions = .{ .context = null, .record = ignoreTransition },
    };
    _ = try run_store.apply(run, .{ .create = "{\"version\":1,\"flowName\":\"" ++ flow ++ "\",\"payload\":{}}" });
    var row = try run_store.get(allocator, run);
    defer row.deinit();
    const claimed = try run_store.apply(run, .{ .claim_and_own = .{ .claim = .{ .expected = row.row.snapshot, .claimant = owner, .now_ms = 100 } } });
    try equal(.activated, claimed.claim_and_own);
    const publisher: native.Publisher = .{
        .store = .{ .writer = writer, .consensus = .sql },
        .services = .{ .clock = .{ .context = null, .now = journalTime }, .digest = .standard, .redactor = .structural },
    };
    const base: attempt.Store = .{
        .history = .{ .store = publisher.store, .services = publisher.services, .source = "fixture-action-fact" },
        .clock = run_store.clock,
        .consensus = .sql,
    };
    try invokeFact(base, publisher);
    try stepFact(base, publisher);
    try settleCall(base, publisher);
    try convergeLegacy(base, publisher);
    try checkCacheHooks(base, publisher);
}

fn invokeFact(base: attempt.Store, publisher: native.Publisher) !void {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const invocation = try address("invoked");
    var annotation = try wire.parse(scratch, call_json);
    var refused: RejectFact = .{ .phase = "invoked" };
    var binding: native.Binding = .{
        .publisher = publisher,
        .invocation = invocation,
        .owner = owner,
        .annotations = .{ .call = .{ .phase = .invoked, .call = annotation } },
    };
    binding.publisher.services.redactor = refused.service();
    var store = base;
    store.facts = binding.attemptFacts();
    try expectError(error.InvalidEvent, store.apply(allocator, invocation, .{ .begin = owner }));
    var missing = try base.apply(allocator, invocation, .observe);
    defer missing.deinit();
    try expect(missing.value == .missing);
    try expectError(error.FenceLost, store.apply(allocator, invocation, .{ .begin = wrong }));
    var page = try publisher.store.entries(allocator, .{ .run_id = run, .limit = 200 }, null);
    defer page.deinit();
    try expect(find(page.entries, call.event_type, 0) == null);
    try expect(find(page.entries, "flows.engine.attempt-started", 0) == null);

    binding.publisher = publisher;
    var started = try store.apply(allocator, invocation, .{ .begin = owner });
    defer started.deinit();
    try expect(started.value == .started);
    var completed = try store.apply(allocator, invocation, done("\"host result\""));
    defer completed.deinit();
    var replay = try store.apply(allocator, invocation, .{ .converge = owner });
    defer replay.deinit();
    try strings("\"host result\"", replay.value.observed.state.succeeded.?);

    var events = try publisher.store.entries(allocator, .{ .run_id = run, .limit = 200 }, null);
    defer events.deinit();
    const invoked = find(events.entries, call.event_type, 0) orelse return error.TestUnexpectedResult;
    try expect(find(events.entries, call.event_type, 1) == null);
    try strings("call-fact-v1:" ++ call_id ++ ":invoked", invoked.source_id);
    try equal(@as(u64, 0), invoked.source_seq);
    const fact = try call.Fact.decode(scratch, try wire.parse(scratch, invoked.payload_json));
    try expect(fact.phase == .invoked);
    try strings(control_run, fact.coordinates.identity.run_id);
    try strings("inspect", fact.phase.invoked.descriptor.?.object.get("flowName").?.string);
    try strings("[REDACTED]", fact.phase.invoked.input.object.get("apiKey").?.string);
    try expect(std.mem.indexOf(u8, invoked.payload_json, "synthetic-call-key") == null);

    try annotation.object.put(scratch, "input", wire.text("conflicting input"));
    binding.annotations.call.?.call = annotation;
    try expectError(error.IdempotencyConflict, store.apply(allocator, invocation, .{ .converge = owner }));
}

fn stepFact(base: attempt.Store, publisher: native.Publisher) !void {
    const invocation = try address("checkpoint");
    var binding: native.Binding = .{ .publisher = publisher, .invocation = invocation, .owner = owner, .annotations = .{ .step_checkpoint = true } };
    var store = base;
    store.facts = binding.attemptFacts();
    var started = try store.apply(allocator, invocation, .{ .begin = owner });
    defer started.deinit();
    try expectError(error.PersistedFactOutcomeMissing, store.apply(allocator, invocation, done(null)));
    try expectError(error.InvalidActionFact, store.apply(allocator, invocation, done("{}")));
    if (publisher.store.writer.client.dialect == .sqlite) {
        try changeOutcomeReadback(publisher.store.writer, true);
        try expectError(error.PersistedFactOutcomeMissing, store.apply(allocator, invocation, done(step_json)));
        try changeOutcomeReadback(publisher.store.writer, false);
    }

    var refused: RejectFact = .{ .step = true };
    binding.publisher.services.redactor = refused.service();
    try expectError(error.InvalidEvent, store.apply(allocator, invocation, done(step_json)));
    var running = try base.apply(allocator, invocation, .observe);
    defer running.deinit();
    try expect(running.value.observed.state == .running);
    var unchanged = try publisher.store.entries(allocator, .{ .run_id = run, .limit = 200 }, null);
    defer unchanged.deinit();
    try expect(find(unchanged.entries, step.event_type, 0) == null);

    binding.publisher = publisher;
    var saved = try store.apply(allocator, invocation, done(step_json));
    defer saved.deinit();
    try strings(step_json, saved.value.finished.state.succeeded.?);
    var replay = try store.apply(allocator, invocation, .{ .converge = owner });
    defer replay.deinit();
    try strings(step_json, replay.value.observed.state.succeeded.?);
    var events = try publisher.store.entries(allocator, .{ .run_id = run, .limit = 200 }, null);
    defer events.deinit();
    const step_event = find(events.entries, step.event_type, 0) orelse return error.TestUnexpectedResult;
    const finish = find(events.entries, finished, 1) orelse return error.TestUnexpectedResult;
    try expect(step_event.seq < finish.seq);
    try expect(find(events.entries, step.event_type, 1) == null);
    try strings("step-fact-v1:" ++ step_id ++ ":1:repair:2", step_event.source_id);
    try equal(@as(u64, 42), step_event.source_seq);
}

fn settleCall(base: attempt.Store, publisher: native.Publisher) !void {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const invocation = try address("settlement");
    var codec: Codec = .{};
    var binding: native.Binding = .{
        .publisher = publisher,
        .invocation = invocation,
        .owner = owner,
        .annotations = .{
            .call = .{ .phase = .settled, .call = try wire.parse(scratch, call_json) },
            .success_codec = .{ .context = &codec, .validate = Codec.validate },
        },
    };
    var store = base;
    store.facts = binding.attemptFacts();
    var started = try store.apply(allocator, invocation, .{ .begin = owner });
    defer started.deinit();
    try expectError(error.InvalidActionFact, store.apply(allocator, invocation, done("{\"outcome\":\"success\",\"value\":null,\"code\":\"timeout\",\"codecVersion\":1}")));
    try equal(@as(usize, 1), codec.calls);
    try expectError(error.InvalidActionFact, store.apply(allocator, invocation, done("{\"outcome\":\"failure\",\"value\":null}")));
    try equal(@as(usize, 2), codec.calls);
    const large = try scratch.alloc(u8, 65_538);
    for (0..32_769) |index| @memcpy(large[index * 2 ..][0..2], "é");
    const message = try scratch.alloc(u8, 65_536);
    @memset(message, 'x');
    const raw = try std.json.Stringify.valueAlloc(scratch, .{
        .codecVersion = 1,
        .outcome = "failure",
        .value = large,
        .code = "timeout",
        .message = message,
    }, .{});

    var refused: RejectFact = .{ .phase = "settled" };
    binding.publisher.services.redactor = refused.service();
    try expectError(error.InvalidEvent, store.apply(allocator, invocation, done(raw)));
    var running = try base.apply(allocator, invocation, .observe);
    defer running.deinit();
    try expect(running.value.observed.state == .running);
    var before = try publisher.store.entries(allocator, .{ .run_id = run, .limit = 200 }, null);
    defer before.deinit();
    try expect(find(before.entries, call.event_type, 1) == null);
    try expect(find(before.entries, finished, 2) == null);

    binding.publisher = publisher;
    var saved = try store.apply(allocator, invocation, done(raw));
    defer saved.deinit();
    try strings(raw, saved.value.finished.state.succeeded.?);
    var replay = try store.apply(allocator, invocation, .{ .converge = owner });
    defer replay.deinit();
    try strings(raw, replay.value.observed.state.succeeded.?);
    var events = try publisher.store.entries(allocator, .{ .run_id = run, .limit = 200 }, null);
    defer events.deinit();
    const settled_event = find(events.entries, call.event_type, 1) orelse return error.TestUnexpectedResult;
    const finish = find(events.entries, finished, 2) orelse return error.TestUnexpectedResult;
    try expect(finish.seq < settled_event.seq);
    try expect(find(events.entries, call.event_type, 2) == null);
    try strings("call-fact-v1:" ++ call_id ++ ":settled", settled_event.source_id);
    const fact = try call.Fact.decode(scratch, try wire.parse(scratch, settled_event.payload_json));
    try expect(fact.phase == .settled);
    try equal(.failure, fact.phase.settled.outcome);
    try strings("timeout", fact.phase.settled.code.?);
    try strings(message, fact.phase.settled.message.?.string);
    const marker = fact.phase.settled.value.object;
    try expect(marker.get("truncated").?.bool);
    try equal(@as(i64, 65_538), marker.get("bytes").?.integer);
    try strings("11142aeb9bc71fa556c97d48f2f3bcb11a40e8fc63c2967d3db3e5f742985e9a", marker.get("digest").?.string);
}

fn changeOutcomeReadback(writer: *db.DurableWriter, deny: bool) DbError!void {
    // This synthetic host fails only after storing a successful outcome.
    // The fact stage must see what the row retained, not the submitted bytes.
    const statement = if (deny)
        "CREATE TEMP TRIGGER action_fact_fixture_outcome AFTER UPDATE OF outcome_json ON flows_attempts " ++
            "WHEN NEW.run_id='" ++ run ++ "' AND NEW.state='succeeded' AND NEW.outcome_json IS NOT NULL " ++
            "BEGIN UPDATE flows_attempts SET outcome_json=NULL WHERE run_id=NEW.run_id AND step_key_digest=NEW.step_key_digest AND attempt=NEW.attempt; END"
    else
        "DROP TRIGGER action_fact_fixture_outcome";
    _ = try writer.client.execute(writer.allocator, writer.io, statement, &.{}, null);
}

fn convergeLegacy(base: attempt.Store, publisher: native.Publisher) !void {
    const invocation = try address("legacy-checkpoint");
    var began = try base.apply(allocator, invocation, .{ .begin = owner });
    defer began.deinit();
    const record = "{\"version\":1,\"step\":{\"stepId\":\"" ++ step_id ++ "\",\"executionId\":\"" ++ run ++
        "\",\"action\":\"checkpoint\",\"attempt\":1,\"ask\":0,\"retry\":2,\"scope\":\"history\"}," ++
        "\"generation\":4,\"frame\":-1,\"ordinal\":0,\"cell\":\"cell\",\"at\":51,\"eventType\":\"control.agent.cell-printed\"," ++
        "\"sourceSequence\":7,\"payload\":{}}";
    var old = try base.apply(allocator, invocation, done(record));
    defer old.deinit();
    var binding: native.Binding = .{ .publisher = publisher, .invocation = invocation, .owner = owner, .annotations = .{ .step_checkpoint = true } };
    var store = base;
    store.facts = binding.attemptFacts();
    var read = try store.apply(allocator, invocation, .{ .converge = owner });
    defer read.deinit();
    try strings(record, read.value.observed.state.succeeded.?);
    var events = try publisher.store.entries(allocator, .{ .run_id = run, .limit = 200 }, null);
    defer events.deinit();
    const entry = find(events.entries, step.event_type, 1) orelse return error.TestUnexpectedResult;
    try strings("step-fact-v1:" ++ step_id ++ ":1:0:2", entry.source_id);
    try equal(@as(u64, 7), entry.source_seq);
    try expect(std.mem.indexOf(u8, entry.payload_json, "\"generation\":4") != null);
    try expect(std.mem.indexOf(u8, entry.payload_json, "\"at\":51") != null);
}

fn checkCacheHooks(base: attempt.Store, publisher: native.Publisher) !void {
    const Cached = struct {
        const proof_json = "{\"tier\":\"sealed\",\"keyed\":true,\"readSetVerified\":true,\"boundary\":" ++
            "{\"hermeticReadsVerified\":true,\"wholeTreeWritesVerified\":true,\"diffIdentity\":\"fixture\",\"declaredOutputs\":{\"outputs\":[]}}}";
        const raw = "{\"version\":1,\"step\":{\"stepId\":\"" ++ step_id ++ "\",\"executionId\":\"" ++ run ++
            "\",\"action\":\"checkpoint\",\"attempt\":1,\"ask\":0,\"retry\":3,\"scope\":\"cached\"}," ++
            "\"generation\":0,\"frame\":0,\"ordinal\":0,\"cell\":\"cell\",\"at\":200,\"eventType\":\"control.agent.cell-printed\"," ++
            "\"sourceSequence\":43,\"payload\":{}}";
        const key: [64]u8 = @splat('9');
        const replay_call_id = "cell-call-v1:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        materialized: usize = 0,

        fn seed(context: ?*anyopaque, tx: *Tx) DbError!void {
            const digest: *const [64]u8 = @ptrCast(context orelse return error.InvalidStatement);
            const sql = if (tx.writer.client.dialect == .sqlite)
                "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,finished_at_ms,outcome_json,meta_json) VALUES(?1,?2,1,'succeeded',10,11,?3,?4)"
            else
                "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,finished_at_ms,outcome_json,meta_json) VALUES($1,$2,1,'succeeded',10,11,$3,$4)";
            _ = try tx.execute(sql, &.{ .{ .text = run }, .{ .text = digest }, .{ .text = raw }, .{ .text = proof_json } }, null);
        }

        fn prove(_: ?*anyopaque, _: Allocator, _: Io, candidate: cache_publish.Candidate) (Allocator.Error || Io.Cancelable)!bool {
            return std.mem.eql(u8, candidate.raw_meta_json, proof_json) and std.mem.eql(u8, candidate.raw_result_json, raw);
        }

        fn measure(_: ?*anyopaque, _: Allocator, _: Io, _: cache_replay.Descriptor) (Allocator.Error || Io.Cancelable)!?[]const cache_replay.Read {
            return &.{};
        }

        fn materialize(context: ?*anyopaque, _: Allocator, _: Io, _: cache_replay.Candidate) (Allocator.Error || Io.Cancelable)!cache_replay.Materialization {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.materialized += 1;
            return .restored;
        }
    };

    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const writer = publisher.store.writer;
    try writer.write(.{ .context = null, .run = archive.initialize });
    const publishing: cache_publish.Publisher = .{
        .journal_store = publisher.store,
        .journal_services = publisher.services,
        .clock = base.clock,
        .consensus = .sql,
    };
    const fence = try publishing.capture(.{ .flow = flow, .execution = run, .owner = owner });
    var origin = try address("action-fact-cache-origin");
    origin.cache_key = Cached.key;
    var digest = try crypto.Digest.standard.digest(&(try origin.key.encode()));
    try writer.write(.{ .context = &digest, .run = Cached.seed });
    const held = try publishing.publish(allocator, .{
        .fence = fence,
        .invocation = origin,
        .key_digest = &Cached.key,
        .source_id = "action-fact-cache-origin",
        .artifacts = .{ .context = null, .verify = Cached.prove },
    });
    try equal(.inserted, held.outcome);

    var consumer = try address("action-fact-cache-consumer");
    consumer.cache_key = Cached.key;
    var declaration = try wire.parse(scratch, call_json);
    try declaration.object.put(scratch, "callId", wire.text(Cached.replay_call_id));
    var binding: native.Binding = .{
        .publisher = publisher,
        .invocation = consumer,
        .owner = owner,
        .annotations = .{ .step_checkpoint = true, .call = .{ .phase = .invoked, .call = declaration } },
    };
    var fixture: Cached = .{};
    const store: cache_replay.Store = .{
        .publisher = publishing,
        .facts = binding.cacheFacts(),
        .host = .{ .context = &fixture, .measure = Cached.measure, .materialize = Cached.materialize },
    };
    const request: cache_replay.Request = .{
        .fence = fence,
        .invocation = consumer,
        .source_id = "action-fact-cache-consumer",
        .declaration = .{ .mode = .hard, .reads = &.{}, .writes = &.{} },
    };
    var refused: RejectFact = .{ .phase = "invoked" };
    binding.publisher.services.redactor = refused.service();
    try expectError(error.InvalidEvent, store.lookup(allocator, request));
    try equal(@as(usize, 0), fixture.materialized);

    refused = .{ .step = true };
    try expectError(error.InvalidEvent, store.lookup(allocator, request));
    try equal(@as(usize, 1), fixture.materialized);
    var missing = try base.apply(allocator, consumer, .observe);
    defer missing.deinit();
    try expect(missing.value == .missing);

    binding.publisher = publisher;
    var hit = (try store.lookup(allocator, request)).hit;
    defer hit.deinit();
    try equal(@as(usize, 2), fixture.materialized);
    var page = try publisher.store.entries(allocator, .{ .run_id = run, .limit = 200 }, null);
    defer page.deinit();
    const invoked = find(page.entries, call.event_type, 2) orelse return error.TestUnexpectedResult;
    const checkpoint = find(page.entries, step.event_type, 2) orelse return error.TestUnexpectedResult;
    const completion = find(page.entries, finished, 4) orelse return error.TestUnexpectedResult;
    try expect(invoked.seq < checkpoint.seq and checkpoint.seq < completion.seq);
    try equal(@as(u64, 43), checkpoint.source_seq);
    try strings("call-fact-v1:" ++ Cached.replay_call_id ++ ":invoked", invoked.source_id);
}

test "action facts detach guarded step and call projections from Control bridge inputs" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    var alive = true;
    defer if (alive) arena.deinit();
    const scratch = arena.allocator();
    const step_value = try wire.parse(scratch, step_json);
    const step_source = "step-fact-v1:" ++ step_id ++ ":1:repair:2";
    var envelope = try bridge(scratch, step.event_type, run, step_source, 42, 4, step_value);
    const normalized_step = (try projection.normalize(allocator, .{
        .kind = projection.bridge_event,
        .run_id = control_run,
        .sequence = 100,
        .payload = envelope,
    })).?;
    var projected_step = normalized_step;
    defer projected_step.deinit();
    // The final detached id can require a fresh arena allocation.
    const long_run: [8192]u8 = @splat('r');
    var projected_long = (try projection.normalize(allocator, .{
        .kind = projection.bridge_event,
        .run_id = &long_run,
        .payload = envelope,
    })).?;
    defer projected_long.deinit();
    try strings(&long_run, projected_long.value.run_id.?);
    for ([_]struct { []const u8, Json }{
        .{ "executionId", wire.text("another-execution") }, .{ "sourceSequence", wire.natural(43) },
        .{ "sourceId", wire.text("foreign") },              .{ "generation", wire.natural(-1) },
        .{ "sequence", .{ .float = 1.5 } },                 .{ "emittedAtMs", .{ .float = std.math.inf(f64) } },
    }) |bad| {
        var malformed: Json = .{ .object = try envelope.object.clone(scratch) };
        try malformed.object.put(scratch, bad[0], bad[1]);
        try expect(try projection.normalize(allocator, .{ .kind = projection.bridge_event, .run_id = control_run, .payload = malformed }) == null);
    }

    const data = try call.Call.decode(scratch, try wire.parse(scratch, call_json));
    const call_fact: call.Fact = .{ .coordinates = data.coordinates, .phase = .{ .invoked = data.data } };
    envelope = try bridge(scratch, call.event_type, run, "call-fact-v1:" ++ call_id ++ ":invoked", 0, 1, try call_fact.encode(scratch));
    try expect(try projection.normalize(allocator, .{ .kind = projection.bridge_event, .run_id = "foreign", .payload = envelope }) == null);
    var projected_call = (try projection.normalize(allocator, .{ .kind = projection.bridge_event, .run_id = control_run, .payload = envelope })).?;
    defer projected_call.deinit();
    arena.deinit();
    alive = false;

    try strings("control.agent.cell-printed", projected_step.value.kind);
    try equal(@as(?u53, 100), projected_step.value.sequence);
    const scoped = projected_step.value.payload.object.get("step").?.object;
    try strings("repair", scoped.get("ask").?.string);
    try equal(@as(i64, 0), scoped.get("generation").?.integer);
    try equal(@as(i64, -1), scoped.get("frame").?.integer);
    try equal(@as(f64, 123.25), projected_step.value.payload.object.get("at").?.float);
    try strings(projection.call_started, projected_call.value.kind);
    try strings(control_run, projected_call.value.run_id.?);
    try equal(@as(i64, 1), projected_call.value.payload.object.get("callFactVersion").?.integer);
    try equal(@as(f64, 77.5), projected_call.value.payload.object.get("at").?.float);
}

test "action facts distinguish invalid checkpoint coordinates from valid repair and controller failures" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const input = try wire.parse(scratch, step_json);
    const checkpoint = try step.Fact.decode(scratch, input);
    try expect(checkpoint.step.ask == .repair);
    try equal(@as(i64, -1), checkpoint.frame);
    for ([_]struct { []const u8, Json }{
        .{ "generation", wire.natural(-1) },                   .{ "frame", wire.natural(-2) },
        .{ "ordinal", wire.natural(-1) },                      .{ "at", .{ .float = -0.25 } },
        .{ "sourceSequence", wire.natural(9007199254740992) }, .{ "eventType", wire.text("control.run.completed") },
    }) |change| {
        var altered: Json = .{ .object = try input.object.clone(scratch) };
        try altered.object.put(scratch, change[0], change[1]);
        try expectError(error.InvalidActionFact, step.Fact.decode(scratch, altered));
    }
    for ([_]struct { []const u8, Json }{
        .{ "stepId", wire.text("bad") }, .{ "attempt", wire.natural(0) },
        .{ "retry", wire.natural(0) },   .{ "ask", wire.natural(-1) },
    }) |change| {
        var coordinates = try input.object.get("step").?.object.clone(scratch);
        try coordinates.put(scratch, change[0], change[1]);
        try expectError(error.InvalidActionFact, step.Step.decode(.{ .object = coordinates }));
    }

    const invalid = try wire.parse(scratch, "{\"outcome\":\"success\",\"value\":null,\"code\":null}");
    try expectError(error.InvalidActionFact, call.Result.decode(scratch, invalid));
    const valid = try wire.parse(scratch, "{\"outcome\":\"failure\",\"value\":null,\"code\":\"timeout\"}");
    const result = try call.Result.decode(scratch, valid);
    try equal(.failure, result.outcome);
    try strings("timeout", result.code.?);
}

fn bridge(scratch: Allocator, tag: []const u8, execution: []const u8, source: []const u8, sequence: i64, generation: i64, payload: Json) !Json {
    return wire.record(scratch, &.{
        .{ "version", wire.natural(1) },        .{ "eventType", wire.text(tag) },              .{ "executionId", wire.text(execution) },
        .{ "sourceId", wire.text(source) },     .{ "sourceSequence", wire.natural(sequence) }, .{ "generation", wire.natural(generation) },
        .{ "emittedAtMs", .{ .float = 77.5 } }, .{ "sequence", wire.natural(10) },             .{ "payload", payload },
    });
}

const RejectFact = struct {
    phase: ?[]const u8 = null,
    step: bool = false,

    fn service(reject: *RejectFact) journal.Redactor {
        return .{ .context = reject, .apply_fn = apply };
    }

    fn apply(context: ?*anyopaque, scratch: Allocator, value: Json, budget: usize) journal.JournalError!Json {
        const reject: *const RejectFact = @ptrCast(@alignCast(context.?));
        if (value == .object) {
            if (reject.step and value.object.contains("step") and value.object.contains("sourceSequence")) return error.InvalidEvent;
            if (reject.phase) |wanted| if (value.object.get("phase")) |phase| {
                if (phase == .string and std.mem.eql(u8, phase.string, wanted) and value.object.contains("callId")) return error.InvalidEvent;
            };
        }
        return journal.Redactor.structural.apply(scratch, value, budget);
    }
};

const Codec = struct {
    calls: usize = 0,

    fn validate(context: ?*anyopaque, _: Allocator, value: Json) (wire.Error || Io.Cancelable)!void {
        const codec: *Codec = @ptrCast(@alignCast(context.?));
        codec.calls += 1;
        const version = if (value == .object) value.object.get("codecVersion") orelse return error.InvalidActionFact else return error.InvalidActionFact;
        if (try wire.integer(version, 0) != 1) return error.InvalidActionFact;
    }
};

fn address(key: []const u8) !attempt.Invocation {
    return .{ .flow = flow, .run = run, .key = try keys.deriveKey(allocator, .standard, wire.text(key)), .number = 1, .tier = .sealed };
}

fn done(result: ?[]const u8) attempt.Command {
    return .{ .finish = .{ .owner = owner, .result = .{ .succeeded = result } } };
}

fn find(entries: []const journal.Entry, kind: []const u8, ordinal: usize) ?journal.Entry {
    var remaining = ordinal;
    for (entries) |entry| {
        if (!std.mem.eql(u8, kind, entry.event_type)) continue;
        if (remaining == 0) return entry;
        remaining -= 1;
    }
    return null;
}

fn journalTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return 100;
}

fn wallTime(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return 100;
}

fn ignoreTransition(_: ?*anyopaque, _: *Tx, _: []const u8, _: run_model.Fact, _: runs.OwnerId, _: ?i64) db.DatabaseError!void {}
fn observed(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
