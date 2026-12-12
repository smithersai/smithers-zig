//! Synthetic SQLite/PostgreSQL receipts for the pinned publication transaction.
const std = @import("std");
const db = @import("../database.zig");
const runs = @import("../run_store_upstream.zig");
const journal = @import("../journal.zig");
const keys = @import("../keys.zig");
const crypto = @import("../crypto.zig");
const fold = @import("step_cache_fold.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const action = @import("action_attempt.zig");
const native = @import("step_cache_publish.zig");

const testy = std.testing;
const Allocator = std.mem.Allocator;
const actor: runs.OwnerId = .{ .host_id = "cache-fixture", .pid = 17, .nonce = "incarnation" };
const peer: runs.OwnerId = .{ .host_id = "cache-fixture", .pid = 18, .nonce = "held-address" };
const stamp = 4_302;
const flow = "Cache publication";
const state = "{\"version\":1,\"flowName\":\"Cache publication\",\"payload\":{}}";
const result = "{ \"value\": true, \"test\": \"opaque-result\" }";
const alternative = "{\"value\":false}";
const meta = "{\"tier\":\"sealed\",\"keyed\":true,\"readSetVerified\":true,\"boundary\":{\"hermeticReadsVerified\":true,\"wholeTreeWritesVerified\":true}}";
const unverified_meta = "{\"tier\":\"sealed\",\"keyed\":true,\"boundary\":{\"hermeticReadsVerified\":true,\"wholeTreeWritesVerified\":true}}";
const cache_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const busy_key = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const rollback_key = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const rewound_key = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const collision_key = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const changed_key = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

pub fn verify(writer: *db.DurableWriter) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    const store = publisher(writer);
    const allocator = writer.allocator;
    var proof: Proof = .{ .writer = writer };
    const first = try prepare(store, &proof, "cache-publish-first", cache_key, result, meta);
    const win = try store.publish(allocator, first);
    try testy.expectEqualDeep(native.Published{ .outcome = .inserted, .recorded_event_seq = 0 }, win);
    try testy.expectEqualDeep(native.Published{ .outcome = .existing_same, .recorded_event_seq = 0 }, try store.publish(allocator, first));
    try testy.expectEqual(@as(usize, 2), proof.calls);
    try checkOracle(store, first.fence.scope.execution);
    try expectCount(writer, "SELECT count(*) FROM flows_step_cache WHERE key_digest LIKE 'aaa%'", 1);
    try expectCount(writer, "SELECT count(*) FROM flows_step_cache_recorded WHERE key_digest LIKE 'aaa%'", 1);
    var conflict = try prepare(store, &proof, "cache-publish-conflict", cache_key, alternative, meta);
    try testy.expectEqual(.conflict, (try store.publish(allocator, conflict)).outcome);
    try expectCount(writer, "SELECT count(*) FROM flows_step_cache_recorded WHERE key_digest LIKE 'aaa%'", 2);
    try expectCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='cache-publish-conflict'", 1);

    var retired: native.RetireRequest = .{
        .fence = conflict.fence,
        .ref = .{ .key_digest = cache_key, .recorded_by = .{ .run_id = first.fence.scope.execution, .event_seq = win.recorded_event_seq } },
        .reason = .{ .replay_failed = .host },
    };
    const transient = try store.retire(allocator, retired);
    try testy.expect(!transient.evicted);
    try expectCount(writer, "SELECT count(*) FROM flows_step_cache WHERE key_digest LIKE 'aaa%'", 1);
    retired.reason = .{ .replay_failed = .corruption };
    const corrupted = try store.retire(allocator, retired);
    try testy.expectEqualDeep(native.Retired{ .event_seq = transient.event_seq, .evicted = true }, corrupted);
    try expectCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='cache-publish-conflict'", 2);
    try expectCount(writer, "SELECT count(*) FROM flows_step_cache WHERE key_digest LIKE 'aaa%'", 0);
    try expectCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='cache-publish-conflict' AND payload_json LIKE '%\"reason\":\"host\"%'", 1);

    // Re-recorded losing row becomes the head under its original receipt.
    const promoted = try store.publish(allocator, conflict);
    try testy.expectEqualDeep(native.Published{ .outcome = .inserted, .recorded_event_seq = 0 }, promoted);
    const lagging = try store.retire(allocator, retired);
    try testy.expectEqualDeep(native.Retired{ .event_seq = transient.event_seq, .evicted = false }, lagging);
    try expectCount(writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id='cache-publish-conflict'", 1);
    try expectCount(writer, "SELECT count(*) FROM flows_step_cache_recorded WHERE key_digest LIKE 'aaa%'", 2);

    // The payload's producer slot is immutable even when new age measurements differ.
    retired = .{ .fence = conflict.fence, .ref = .{ .key_digest = cache_key, .recorded_by = .{ .run_id = conflict.fence.scope.execution, .event_seq = promoted.recorded_event_seq } }, .reason = .{ .expired = .{ .ttl_ms = 1, .age_ms = 8 } } };
    var rolled: Outer = .{ .store = store, .retire = retired };
    try testy.expectError(error.Canceled, writer.write(.{ .context = &rolled, .run = Outer.apply }));
    try expectCount(writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id='cache-publish-conflict'", 1);
    try expectCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='cache-publish-conflict' AND payload_json LIKE '%expired%'", 0);
    const expired = try store.retire(allocator, retired);
    try testy.expect(expired.evicted);
    retired.reason.expired.age_ms = 9;
    try testy.expectEqualDeep(native.Retired{ .event_seq = expired.event_seq, .evicted = false }, try store.retire(allocator, retired));
    try expectCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='cache-publish-conflict' AND payload_json LIKE '%\"ageMs\":8%'", 1);
    conflict.source_id = "synthetic-restart";
    try testy.expectEqual(.inserted, (try store.publish(allocator, conflict)).outcome);

    try verifyRefusals(store, &proof);
}

fn verifyRefusals(store: native.Publisher, proof: *Proof) !void {
    const writer = store.journal_store.writer;
    const allocator = writer.allocator;
    const busy = try prepare(store, proof, "cache-publish-busy", busy_key, result, meta);
    try writer.write(.{ .context = null, .run = occupy });
    try testy.expectError(error.CacheLeaseBusy, store.publish(allocator, busy));
    try expectCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='cache-publish-busy'", 0);
    var recovered = busy;
    recovered.recover = .{ .expected_owner = peer, .checked_at_ms = stamp, .kind = .@"same-host-pid-dead" };
    try testy.expectEqual(.inserted, (try store.publish(allocator, recovered)).outcome);
    try expectCount(writer, "SELECT count(*) FROM flows_consensus_leases WHERE run_id LIKE 'engine-cache:%'", 0);

    const rollback = try prepare(store, proof, "cache-publish-rollback", rollback_key, result, meta);
    var failing = store;
    failing.journal_services.redactor = .{ .context = null, .apply_fn = failAdmitted };
    try testy.expectError(error.InvalidEvent, failing.publish(allocator, rollback));
    try expectCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='cache-publish-rollback'", 0);
    try expectCount(writer, "SELECT count(*) FROM flows_step_cache_recorded WHERE recorded_run_id='cache-publish-rollback'", 0);
    try expectCount(writer, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id='cache-publish-rollback'", 0);
    try expectCount(writer, "SELECT count(*) FROM flows_consensus_leases WHERE run_id LIKE 'engine-cache:%'", 0);

    var wrong_owner = rollback;
    wrong_owner.fence.scope.owner = peer;
    try testy.expectError(error.FenceLost, store.publish(allocator, wrong_owner));
    proof.mode = .reject;
    try testy.expectError(error.PublicationRefused, store.publish(allocator, rollback));
    proof.mode = .check;
    const unverified = try prepare(store, proof, "cache-publish-unverified", rollback_key, result, unverified_meta);
    const calls = proof.calls;
    try testy.expectError(error.PublicationRefused, store.publish(allocator, unverified));
    try testy.expectEqual(calls, proof.calls);
    var wrong_address = rollback;
    wrong_address.key_digest = busy_key;
    try testy.expectError(error.PublicationRefused, store.publish(allocator, wrong_address));
    wrong_address.invocation.cache_key = null;
    try testy.expectError(error.PublicationRefused, store.publish(allocator, wrong_address));

    var rewound = try prepare(store, proof, "cache-publish-rewound", rewound_key, result, meta);
    proof.mode = .rewind;
    try testy.expectError(error.GenerationChanged, store.publish(allocator, rewound));
    try expectCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='cache-publish-rewound'", 0);
    try expectCount(writer, "SELECT count(*) FROM flows_step_cache_recorded WHERE recorded_run_id='cache-publish-rewound'", 0);
    try testy.expectError(error.GenerationChanged, store.retire(allocator, .{
        .fence = rewound.fence,
        .ref = .{ .key_digest = rewound_key, .recorded_by = .{ .run_id = rewound.fence.scope.execution, .event_seq = 0 } },
        .reason = .stale_read_set,
    }));
    proof.mode = .check;
    rewound.fence = try store.capture(rewound.fence.scope);
    try testy.expectEqual(@as(u53, 1), rewound.fence.generation);
    try testy.expectEqual(.inserted, (try store.publish(allocator, rewound)).outcome);

    const changed = try prepare(store, proof, "cache-publish-changed", changed_key, result, meta);
    proof.mode = .change_attempt;
    try testy.expectError(error.AttemptChanged, store.publish(allocator, changed));
    try expectCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='cache-publish-changed'", 0);
    proof.mode = .check;
    const collision = try prepare(store, proof, "cache-publish-collision", collision_key, result, meta);
    _ = try store.journal_store.append(allocator, .{
        .run_id = collision.fence.scope.execution,
        .source_id = "cache:" ++ collision_key ++ ":stale_read_set:cache-publish-collision:0",
        .source_seq = 0,
        .event_type = fold.event_type,
        .payload = .null,
    }, .{ .owned = actor }, store.journal_services);
    try testy.expectError(error.IdempotencyConflict, store.retire(allocator, .{
        .fence = collision.fence,
        .ref = .{ .key_digest = collision_key, .recorded_by = .{ .run_id = collision.fence.scope.execution, .event_seq = 0 } },
        .reason = .stale_read_set,
    }));
}

fn publisher(writer: *db.DurableWriter) native.Publisher {
    return .{
        .journal_store = .{ .writer = writer, .consensus = .sql },
        .journal_services = .{ .clock = .{ .context = null, .now = jtime }, .redactor = .structural, .digest = .standard },
        .clock = .{ .context = null, .now_ms = rtime },
        .consensus = .sql,
    };
}

fn prepare(store: native.Publisher, proof: *Proof, run: []const u8, key: []const u8, outcome: []const u8, evidence: []const u8) !native.RecordRequest {
    const writer = store.journal_store.writer;
    const run_store: runs.Store = .{ .writer = writer, .clock = store.clock, .consensus = .sql, .transitions = .none };
    try testy.expectEqual(.created, try run_store.apply(run, .{ .create = state }));
    var initial = try run_store.get(writer.allocator, run);
    defer initial.deinit();
    const owned = try run_store.apply(run, .{ .claim_and_own = .{ .claim = .{ .expected = initial.row.snapshot, .claimant = actor, .now_ms = stamp } } });
    try testy.expect(owned.claim_and_own == .activated);
    const local: keys.StoredKey = .{ .hash = @splat('7') };
    const digest = try crypto.Digest.standard.digest(&(try local.encode()));
    const invocation: action.Invocation = .{
        .run = run,
        .flow = flow,
        .number = 1,
        .tier = .sealed,
        .key = local,
        .cache_key = try crypto.parseDigest(key),
    };
    const insert = switch (writer.client.dialect) {
        .sqlite => "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,finished_at_ms,outcome_json,meta_json) VALUES(?1,?2,1,'succeeded',4000,4100,?3,?4)",
        .postgres => "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,finished_at_ms,outcome_json,meta_json) VALUES($1,$2,1,'succeeded',4000,4100,$3,$4)",
    };
    try testy.expectEqual(@as(u64, 1), try writer.client.execute(writer.allocator, writer.io, insert, &.{
        .{ .text = run }, .{ .text = &digest }, .{ .text = outcome }, .{ .text = evidence },
    }, null));
    return .{
        .fence = try store.capture(.{ .execution = run, .flow = flow, .owner = actor }),
        .invocation = invocation,
        .key_digest = key,
        .source_id = "fixture-publication",
        .artifacts = .{ .context = proof, .verify = Proof.verify },
    };
}

const Proof = struct {
    writer: *db.DurableWriter,
    mode: enum { check, reject, rewind, change_attempt } = .check,
    calls: usize = 0,

    fn verify(context: ?*anyopaque, _: Allocator, io: std.Io, candidate: native.Candidate) (Allocator.Error || std.Io.Cancelable)!bool {
        const proof: *Proof = @ptrCast(@alignCast(context orelse return false));
        proof.calls += 1;
        try io.checkCancel();
        if (candidate.finished_at_ms != 4100 or !std.mem.eql(u8, candidate.raw_meta_json, meta) or
            (!std.mem.eql(u8, candidate.raw_result_json, result) and !std.mem.eql(u8, candidate.raw_result_json, alternative))) return false;
        switch (proof.mode) {
            .check => return true,
            .reject => return false,
            .rewind => {
                if (candidate.generation != 0 or !std.mem.eql(u8, candidate.invocation.run, "cache-publish-rewound")) return false;
                return proof.change(rewind);
            },
            .change_attempt => return proof.change(changeAttempt),
        }
    }

    fn change(proof: *Proof, apply: *const fn (?*anyopaque, *db.Transaction) db.DatabaseError!void) std.Io.Cancelable!bool {
        proof.writer.write(.{ .context = null, .run = apply }) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return false,
        };
        return true;
    }
};

fn rewind(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_journal_generations(run_id,generation,after_seq) VALUES('cache-publish-rewound',1,-1)", &.{}, null);
}

fn changeAttempt(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("UPDATE flows_attempts SET outcome_json='false' WHERE run_id='cache-publish-changed'", &.{}, null);
}

fn occupy(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    const consensus = runs.Consensus.sql;
    const resource = "engine-cache:" ++ busy_key;
    const held = try consensus.vtable.claim(consensus.context, tx, resource, peer, stamp);
    if (held != .claimed or !try consensus.vtable.activate(consensus.context, tx, resource, peer, held.claimed, stamp)) return error.Schema;
}

const Outer = struct {
    store: native.Publisher,
    retire: native.RetireRequest,

    fn apply(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const op: *Outer = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const staged = op.store.retireInTransaction(tx, tx.writer.allocator, op.retire) catch return error.Schema;
        if (!staged.evicted) return error.Schema;
        return error.Canceled;
    }
};

fn failAdmitted(_: ?*anyopaque, allocator: Allocator, value: std.json.Value, budget: usize) journal.JournalError!std.json.Value {
    if (value == .object) if (value.object.get("action")) |field| {
        if (field == .string and std.mem.eql(u8, field.string, "admitted")) return error.ProjectionFailed;
    };
    return @import("../journal/redaction.zig").Redactor.structural.apply(allocator, value, budget);
}

fn rtime(_: ?*anyopaque, _: std.Io) runs.RunStoreError!i64 {
    return stamp;
}

fn jtime(_: ?*anyopaque, _: std.Io) journal.JournalError!u64 {
    return stamp;
}

fn checkOracle(store: native.Publisher, run: []const u8) !void {
    var page = try store.journal_store.entries(store.journal_store.writer.allocator, .{ .run_id = run, .limit = 8 }, null);
    defer page.deinit();
    try testy.expectEqual(@as(usize, 2), page.entries.len);
    const recorded, const admitted = .{ page.entries[0], page.entries[1] };
    try testy.expectEqualStrings(fold.event_type, recorded.event_type);
    try testy.expectEqualStrings("fixture-publication:cache:" ++ cache_key ++ ":recorded:key1_b033568b1e2ac34d3422d1b7876d0c1b53fd74872bf065ade84f686ae462543f", recorded.source_id);
    try testy.expectEqualStrings("cache:" ++ cache_key ++ ":admitted:cache-publish-first:0", admitted.source_id);
    try testy.expectEqualStrings("{\"action\":\"recorded\",\"keyDigest\":\"" ++ cache_key ++ "\"}", recorded.payload_json);
    try testy.expectEqualStrings("{\"action\":\"admitted\",\"keyDigest\":\"" ++ cache_key ++ "\",\"recordedEventSeq\":0,\"recordedRunId\":\"cache-publish-first\"}", admitted.payload_json);
    try testy.expectEqualStrings("{\"cacheKey\":\"" ++ cache_key ++ "\",\"lineageId\":\"smithers-journal-lineage/v1:[\\\"cache-publish-first\\\"]\"}", recorded.meta_json);
    try testy.expectEqualStrings("{\"lineageId\":\"smithers-journal-lineage/v1:[\\\"cache-publish-first\\\"]\"}", admitted.meta_json);
}

fn expectCount(writer: *db.DurableWriter, query: []const u8, expected: i64) !void {
    var found: ?i64 = null;
    try writer.query(query, &.{}, .{ .context = &found, .row = number });
    try testy.expectEqual(@as(?i64, expected), found);
}

fn number(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const destination: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (fields.len != 1 or fields[0].value != .integer or destination.* != null) return error.Schema;
    destination.* = fields[0].value.integer;
}

/// Pauses both candidates after their independent durable observations, then
/// lets the two connections race the same cache address.
pub fn verifyCompetition(primary: *db.DurableWriter, second: *db.DurableWriter) !void {
    const primary_store = publisher(primary);
    const other_store = publisher(second);
    const io = primary.io;
    const allocator = primary.allocator;
    const key = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccd";
    var proof: Proof = .{ .writer = primary };
    var left = try prepare(primary_store, &proof, "cache-race-left", key, result, meta);
    var right = try prepare(other_store, &proof, "cache-race-right", key, alternative, meta);
    var hold: std.Io.Event = .unset;
    var left_ready: Paused = .{ .release = &hold };
    var right_ready: Paused = .{ .release = &hold };
    left.artifacts = .{ .context = &left_ready, .verify = Paused.prove };
    right.artifacts = .{ .context = &right_ready, .verify = Paused.prove };
    var first = try io.concurrent(native.Publisher.publish, .{ primary_store, allocator, left });
    defer _ = first.cancel(io) catch |err| {
        if (err != error.Canceled) std.log.err("left publication fixture: {s}", .{@errorName(err)});
    };
    var last = try io.concurrent(native.Publisher.publish, .{ other_store, allocator, right });
    defer _ = last.cancel(io) catch |err| {
        if (err != error.Canceled) std.log.err("right publication fixture: {s}", .{@errorName(err)});
    };
    try left_ready.arrived.waitTimeout(io, deadline);
    try right_ready.arrived.waitTimeout(io, deadline);
    hold.set(io);
    const l = try first.await(io);
    const r = try last.await(io);
    try testy.expect((l.outcome == .inserted and r.outcome == .conflict) or (l.outcome == .conflict and r.outcome == .inserted));
    try expectCount(primary, "SELECT count(*) FROM flows_step_cache WHERE recorded_run_id LIKE 'cache-race-%'", 1);
    try expectCount(second, "SELECT count(*) FROM flows_step_cache_recorded WHERE recorded_run_id LIKE 'cache-race-%'", 2);
    try expectCount(second, "SELECT count(*) FROM flows_journal_events WHERE run_id LIKE 'cache-race-%' AND payload_json LIKE '%admitted%'", 1);
    try expectCount(primary, "SELECT count(*) FROM flows_consensus_leases WHERE run_id LIKE 'engine-cache:%'", 0);
}

const deadline: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } };

const Paused = struct {
    arrived: std.Io.Event = .unset,
    release: *std.Io.Event,

    fn prove(context: ?*anyopaque, _: Allocator, io: std.Io, _: native.Candidate) (Allocator.Error || std.Io.Cancelable)!bool {
        const paused: *Paused = @ptrCast(@alignCast(context orelse return false));
        paused.arrived.set(io);
        paused.release.waitTimeout(io, deadline) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout => return false,
        };
        return true;
    }
};
