//! Source-shaped cache replay on disposable SQLite and PostgreSQL.
const std = @import("std");
const db = @import("../database.zig");
const crypto = @import("../crypto.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const attempts = @import("action_attempt.zig");
const publish = @import("step_cache_publish.zig");
const replay = @import("step_cache_replay.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const actor: runs.OwnerId = .{ .host_id = "replay-fixture", .pid = 39, .nonce = "reader" };
const flow = "Replay fixture";
const state = "{\"version\":1,\"flowName\":\"Replay fixture\",\"payload\":{}}";
const read_digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const output_digest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const altered = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const raw = "{ \"result\": [2,null], \"source\": \"cached-value\" }";
const canonical_result = "{\"result\":[2,null],\"source\":\"cached-value\"}";
const meta =
    "{\"tier\":\"sealed\",\"keyed\":true,\"readSetVerified\":true,\"boundary\":{" ++
    "\"hermeticReadsVerified\":true,\"wholeTreeWritesVerified\":true,\"diffIdentity\":\"test-diff\"," ++
    "\"declaredOutputs\":{\"outputs\":[{\"path\":\"result.txt\",\"digest\":\"" ++ output_digest ++ "\"}]}}}";
const descriptor: replay.Descriptor = .{
    .mode = .hard,
    .reads = &.{.{ .path = "input.txt", .digest = read_digest }},
    .writes = &.{.{ .path = "result.txt" }},
};

pub fn verify(writer: *db.DurableWriter) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    var harness: Harness = .{ .writer = writer };
    try verifyAge(&harness);
    try verifyHost(&harness);
    try verifyFences(&harness);
}

fn verifyAge(harness: *Harness) !void {
    const allocator = harness.writer.allocator;
    const store = harness.store();
    const key: [64]u8 = @splat('1');
    try harness.seed("replay-origin", key);
    var request = try harness.request("replay-consumer", key);
    request.ttl_ms = 50;
    harness.now = 1050;
    var first = (try store.lookup(allocator, request)).hit;
    defer first.deinit();
    try testing.expectEqualStrings(canonical_result, first.result_json);
    try testing.expectEqualStrings("replay-origin", first.recorded_by.run_id);
    try testing.expectEqual(@as(u64, 0), first.recorded_by.event_seq);
    try expectReceipts(harness, request);

    harness.now = 4000;
    request.invocation.number = 2;
    var second = (try store.lookup(allocator, request)).hit;
    defer second.deinit();
    try testing.expectEqualStrings(first.result_json, second.result_json);
    try testing.expectEqual(@as(usize, 2), harness.materialized);

    request.ttl_ms = 51;
    try testing.expectError(error.IdempotencyConflict, store.lookup(allocator, request));
    request.ttl_ms = null;
    try testing.expectError(error.IdempotencyConflict, store.lookup(allocator, request));
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='replay-consumer' AND payload_json LIKE '%incompatible-age-history%'", 1);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id='replay-origin'", 1);

    const expiry_key: [64]u8 = @splat('2');
    try harness.seed("replay-expires-origin", expiry_key);
    request = try harness.request("replay-expires", expiry_key);
    request.ttl_ms = 50;
    const expired = try store.lookup(allocator, request);
    try testing.expect(expired == .miss and expired.miss == .expired);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id='replay-expires-origin'", 0);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='replay-expires' AND (payload_json LIKE '%\"verdict\":\"expired\"%' OR payload_json LIKE '%\"action\":\"expired\"%')", 2);
    request.ttl_ms = null;
    try testing.expectError(error.IdempotencyConflict, store.lookup(allocator, request));

    // Durable local completion still belongs to its attempt after cache eviction.
    const clean = try harness.request("replay-evicts", key);
    _ = try harness.publisher().retire(allocator, .{ .fence = clean.fence, .ref = .{ .key_digest = &key, .recorded_by = first.recorded_by }, .reason = .stale_read_set });
    const invocation = Harness.invocation("replay-consumer", key, 1);
    const attempt_store: attempts.Store = .{
        .history = .{ .store = harness.publisher().journal_store, .services = harness.publisher().journal_services, .source = "fixture-replay" },
        .clock = harness.publisher().clock,
        .consensus = .sql,
    };
    var previous = try attempt_store.apply(allocator, invocation, .observe);
    defer previous.deinit();
    try testing.expectEqualStrings(canonical_result, previous.value.observed.state.succeeded.?);
    try testing.expect(std.mem.indexOf(u8, previous.value.observed.metadata_json, "declaredOutputs") == null);
    try testing.expect(std.mem.indexOf(u8, previous.value.observed.metadata_json, "admittedBy") != null);
}

fn verifyHost(harness: *Harness) !void {
    const allocator = harness.writer.allocator;
    const store = harness.store();
    const key: [64]u8 = @splat('3');
    try harness.seed("replay-host-origin", key);
    var request = try harness.request("replay-host", key);

    harness.mode = .unmeasurable;
    const unmeasurable = try store.lookup(allocator, request);
    try testing.expect(unmeasurable == .miss and unmeasurable.miss == .unmeasurable);
    harness.mode = .host;
    const unavailable = try store.lookup(allocator, request);
    try testing.expect(unavailable == .miss and unavailable.miss == .host);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id='replay-host-origin'", 1);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='replay-host' AND payload_json LIKE '%\"reason\":\"host\"%'", 1);

    request.declaration.writes = &.{.{ .path = "outside.txt" }};
    request.ttl_ms = 1;
    const measured = harness.measured;
    const refused = try store.lookup(allocator, request);
    try testing.expect(refused == .miss and refused.miss == .refused and refused.miss.refused == .@"output-boundary-mismatch");
    try testing.expectEqual(measured, harness.measured);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='replay-host' AND payload_json LIKE '%\"action\":\"ttl\"%'", 0);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id='replay-host-origin'", 1);
    request.declaration = descriptor;
    request.ttl_ms = null;

    harness.mode = .mismatch;
    const stale = try store.lookup(allocator, request);
    try testing.expect(stale == .miss and stale.miss == .stale_read_set);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id='replay-host-origin'", 0);

    const bytes_key: [64]u8 = @splat('4');
    try harness.seed("replay-bytes-origin", bytes_key);
    request = try harness.request("replay-hydrates", bytes_key);
    harness.mode = .hydrate;
    const before = harness.materialized;
    var restored = (try store.lookup(allocator, request)).hit;
    defer restored.deinit();
    try testing.expectEqual(before + 2, harness.materialized);
    try testing.expectEqual(@as(usize, 1), harness.hydrated);

    request = try harness.request("replay-damaged", bytes_key);
    harness.mode = .corrupt;
    try testing.expectError(error.CacheCorruptionDetected, store.lookup(allocator, request));
    try expectCount(harness.writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id='replay-bytes-origin'", 0);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='replay-damaged' AND event_type='flows.engine.cache-corruption' AND payload_json LIKE '%\"verdict\":\"fail\"%'", 1);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='replay-damaged' AND payload_json LIKE '%\"reason\":\"corruption\"%'", 1);
    harness.mode = .restored;
}

fn verifyFences(harness: *Harness) !void {
    const allocator = harness.writer.allocator;
    var store = harness.store();
    const key: [64]u8 = @splat('5');
    try harness.seed("replay-fence-origin", key);
    var request = try harness.request("replay-fence-consumer", key);
    harness.mode = .rewind;
    try testing.expectError(error.GenerationChanged, store.lookup(allocator, request));
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='replay-fence-consumer'", 0);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='replay-fence-consumer' AND source_id LIKE '%:hit:%'", 0);

    harness.mode = .restored;
    request.fence = try harness.publisher().capture(request.fence.scope);
    store.facts.settled = failSettlement;
    try testing.expectError(error.DatabaseIo, store.lookup(allocator, request));
    try expectCount(harness.writer, "SELECT count(*) FROM flows_attempts WHERE run_id='replay-fence-consumer'", 0);
    try expectCount(harness.writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='replay-fence-consumer' AND source_id LIKE '%:hit:%'", 0);
    store.facts.settled = null;

    var rival = request;
    rival.fence.scope.owner.pid += 1;
    try testing.expectError(error.FenceLost, store.lookup(allocator, rival));
    var settled = (try store.lookup(allocator, request)).hit;
    defer settled.deinit();
    const present = try store.lookup(allocator, request);
    try testing.expect(present == .miss and present.miss == .attempt_present);
}

/// A peer can retire the recording while artifact work is outside the
/// writer. Final settlement observes the changed head before serving it.
pub fn verifyCompetition(primary: *db.DurableWriter, peer: *db.DurableWriter) !void {
    const allocator = primary.allocator;
    const io = primary.io;
    const key: [64]u8 = @splat('8');
    var harness: Harness = .{ .writer = primary };
    try harness.seed("replay-race-origin", key);
    const pending = try harness.request("replay-race-consumer", key);
    const retire = try harness.request("replay-race-retirer", key);
    var pause: Pause = .{};
    harness.pause = &pause;
    const store = harness.store();
    var turn = try io.concurrent(replay.Store.lookup, .{ store, allocator, pending });
    defer if (turn.any_future != null) {
        if (turn.cancel(io)) |outcome| {
            var unused = outcome;
            if (unused == .hit) unused.hit.deinit();
        } else |err| {
            if (err != error.Canceled) std.log.err("joining cache replay fixture: {s}", .{@errorName(err)});
        }
    };
    try pause.arrived.waitTimeout(io, Pause.deadline);
    var retiring = harness.publisher();
    retiring.journal_store.writer = peer;
    const evicted = try retiring.retire(allocator, .{
        .fence = retire.fence,
        .ref = .{ .key_digest = &key, .recorded_by = .{ .run_id = "replay-race-origin", .event_seq = 0 } },
        .reason = .stale_read_set,
    });
    try testing.expect(evicted.evicted);
    pause.release.set(io);
    const outcome = try turn.await(io);
    try testing.expect(outcome == .miss and outcome.miss == .changed_head);
    try expectCount(peer, "SELECT count(*) FROM flows_attempts WHERE run_id='replay-race-consumer'", 0);
    try expectCount(primary, "SELECT count(*) FROM flows_journal_events WHERE run_id='replay-race-consumer' AND source_id LIKE '%:hit:%'", 0);
}

const Pause = struct {
    arrived: Io.Event = .unset,
    release: Io.Event = .unset,
    const deadline: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } };
};

const Harness = struct {
    writer: *db.DurableWriter,
    now: i64 = 1050,
    measured: usize = 0,
    materialized: usize = 0,
    hydrated: usize = 0,
    pause: ?*Pause = null,
    mode: enum { restored, hydrate, host, corrupt, mismatch, unmeasurable, rewind } = .restored,

    fn publisher(harness: *Harness) publish.Publisher {
        return .{
            .journal_store = .{ .writer = harness.writer, .consensus = .sql },
            .journal_services = .{ .clock = .{ .context = harness, .now = stampJournal }, .redactor = .structural, .digest = .standard },
            .clock = .{ .context = harness, .now_ms = stampRun },
            .consensus = .sql,
        };
    }

    fn store(harness: *Harness) replay.Store {
        return .{ .publisher = harness.publisher(), .host = .{ .context = harness, .measure = measure, .materialize = materialize, .hydrate = hydrate } };
    }

    fn invocation(run: []const u8, key: [64]u8, number_value: u53) attempts.Invocation {
        return .{ .flow = flow, .run = run, .tier = .sealed, .number = number_value, .key = .{ .hash = @splat('6') }, .cache_key = key };
    }

    fn request(harness: *Harness, run: []const u8, key: [64]u8) !replay.Request {
        const instance: runs.Store = .{ .writer = harness.writer, .clock = harness.publisher().clock, .consensus = .sql, .transitions = .none };
        try testing.expectEqual(.created, try instance.apply(run, .{ .create = state }));
        var before = try instance.get(harness.writer.allocator, run);
        defer before.deinit();
        const claim = try instance.apply(run, .{ .claim_and_own = .{ .claim = .{ .expected = before.row.snapshot, .claimant = actor, .now_ms = harness.now } } });
        try testing.expect(claim.claim_and_own == .activated);
        return .{
            .fence = try harness.publisher().capture(.{ .flow = flow, .execution = run, .owner = actor }),
            .invocation = invocation(run, key, 1),
            .source_id = "fixture-replay",
            .declaration = descriptor,
        };
    }

    fn seed(harness: *Harness, run: []const u8, key: [64]u8) !void {
        const input = try harness.request(run, key);
        const digest = try crypto.Digest.standard.digest(&(try input.invocation.key.encode()));
        const writer = harness.writer;
        const insert = switch (writer.client.dialect) {
            .sqlite => "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,finished_at_ms,outcome_json,meta_json) VALUES(?1,?2,1,'succeeded',990,1000,?3,?4)",
            .postgres => "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,finished_at_ms,outcome_json,meta_json) VALUES($1,$2,1,'succeeded',990,1000,$3,$4)",
        };
        _ = try writer.client.execute(writer.allocator, writer.io, insert, &.{
            .{ .text = run }, .{ .text = &digest }, .{ .text = raw }, .{ .text = meta },
        }, null);
        const saved = try harness.publisher().publish(writer.allocator, .{
            .fence = input.fence,
            .invocation = input.invocation,
            .key_digest = &key,
            .source_id = "fixture-replay-origin",
            .artifacts = .{ .context = null, .verify = artifactProof },
        });
        try testing.expectEqual(.inserted, saved.outcome);
    }

    fn measure(context: ?*anyopaque, _: Allocator, _: Io, _: replay.Descriptor) (Allocator.Error || Io.Cancelable)!?[]const replay.Read {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return null));
        harness.measured += 1;
        return switch (harness.mode) {
            .unmeasurable => null,
            .mismatch => &.{.{ .path = "input.txt", .digest = altered }},
            else => &.{ .{ .path = "input.txt", .digest = read_digest }, .{ .path = "incidental.txt", .digest = altered } },
        };
    }

    fn materialize(context: ?*anyopaque, _: Allocator, io: Io, candidate: replay.Candidate) (Allocator.Error || Io.Cancelable)!replay.Materialization {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return .host));
        harness.materialized += 1;
        if (!candidate.approved.names("result.txt", output_digest.*)) return .host;
        if (harness.pause) |pause| {
            pause.arrived.set(io);
            pause.release.waitTimeout(io, Pause.deadline) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.Timeout => return .host,
            };
        }
        return switch (harness.mode) {
            .host => .host,
            .corrupt => .{ .corrupt = .{ .path = "result.txt", .recorded_digest = output_digest.*, .measured_digest = .{ .sha256 = altered.* } } },
            .hydrate => if (harness.hydrated == 0) .{ .missing_artifact = .{ .path = "result.txt", .digest = output_digest.* } } else .restored,
            .rewind => blk: {
                harness.writer.write(.{ .context = null, .run = rewind }) catch |err| switch (err) {
                    error.Canceled, error.OutOfMemory => |cause| return cause,
                    else => break :blk .host,
                };
                break :blk .restored;
            },
            else => .restored,
        };
    }

    fn hydrate(context: ?*anyopaque, _: Allocator, _: Io, _: replay.Candidate, missing: replay.Artifact) (Allocator.Error || Io.Cancelable)!bool {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return false));
        harness.hydrated += 1;
        return std.mem.eql(u8, &missing.digest, output_digest);
    }

    fn stampRun(context: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return error.InvalidRun));
        return harness.now;
    }

    fn stampJournal(context: ?*anyopaque, _: Io) journal.JournalError!u64 {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
        return @intCast(harness.now);
    }
};

fn artifactProof(_: ?*anyopaque, _: Allocator, _: Io, capture: publish.Candidate) (Allocator.Error || Io.Cancelable)!bool {
    return std.mem.eql(u8, capture.raw_result_json, raw) and std.mem.eql(u8, capture.raw_meta_json, meta);
}

fn rewind(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_journal_generations(run_id,generation,after_seq) VALUES('replay-fence-consumer',1,-1)", &.{}, null);
}

fn failSettlement(_: ?*anyopaque, _: *db.Transaction, _: Allocator, _: attempts.Invocation, _: []const u8) replay.Error!void {
    return error.DatabaseIo;
}

fn expectReceipts(harness: *Harness, request: replay.Request) !void {
    var page = try harness.publisher().journal_store.entries(harness.writer.allocator, .{ .run_id = request.fence.scope.execution, .limit = 10 }, null);
    defer page.deinit();
    try testing.expectEqual(@as(usize, 3), page.entries.len);
    const ttl = page.entries[0];
    const hit = page.entries[1];
    const done = page.entries[2];
    const address = "1111111111111111111111111111111111111111111111111111111111111111";
    try testing.expectEqualStrings("cache:" ++ address ++ ":ttl:replay-origin:0", ttl.source_id);
    try testing.expectEqualStrings("{\"action\":\"ttl\",\"keyDigest\":\"" ++ address ++ "\",\"recordedEventSeq\":0,\"recordedRunId\":\"replay-origin\",\"ttlMs\":50,\"verdict\":\"admitted\"}", ttl.payload_json);
    try testing.expectEqualStrings("cache:" ++ address ++ ":hit:replay-origin:0", hit.source_id);
    try testing.expectEqualStrings("{\"keyDigest\":\"" ++ address ++ "\",\"recordedEventSeq\":0,\"recordedRunId\":\"replay-origin\"}", hit.payload_json);
    try testing.expectEqualStrings("flows.engine.attempt-finished", done.event_type);
    try testing.expect(std.mem.indexOf(u8, done.payload_json, "cached-value") == null);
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
