//! Caller transactions and bounded compaction against actual migrated databases.
const std = @import("std");
const db = @import("../database.zig");
const dialect = @import("../database_dialect.zig");
const native = @import("../journal_upstream_store.zig");
const model = @import("../journal/model.zig");
const crypto = @import("../crypto.zig");

const Allocator = std.mem.Allocator;
const Error = db.DatabaseError;
const Tx = db.Transaction;
const testing = std.testing;
const run_id = "transactional-fixture";
const owner: model.OwnerId = .{ .host_id = "host", .pid = 42, .nonce = "lease" };
const stale: model.OwnerId = .{ .host_id = "host", .pid = 42, .nonce = "stale" };
const first: model.PreparedAppend = .{
    .run_id = run_id,
    .source_id = "producer",
    .source_seq = 0,
    .event_type = "started",
    .payload_json = "{\"fixture\":true}",
    .meta_json = "{}",
    .dedupe = .content,
    .emitted_at_ms = 10,
};
const original_state = "{ \"state\": [7], \"opaque\": \"synthetic\" }";
const replacement_state = "[ 8, {\"stage\":\"ready\"} ]";

pub fn run(allocator: Allocator, writer: *db.DurableWriter) !void {
    try writer.write(.{ .context = null, .run = setup });
    const store: native.Store = .{ .writer = writer, .consensus = .sql };
    var clock_state: u64 = 101;
    const clock: native.Clock = .{ .context = &clock_state, .now = now };
    var harness: Harness = .{ .store = store, .allocator = allocator, .clock = clock };
    try testing.expectError(error.Canceled, writer.write(.{ .context = &harness, .run = rollbackRoot }));
    try testing.expectEqual(@as(usize, 0), harness.published);
    try testing.expectEqual(@as(?model.Checkpoint, null), try store.latestCheckpoint(allocator, run_id));
    var rolled_back = try store.entries(allocator, .{ .run_id = run_id, .limit = 3 }, null);
    defer rolled_back.deinit();
    try testing.expectEqual(@as(usize, 0), rolled_back.entries.len);

    try writer.write(.{ .context = &harness, .run = commitRoot });
    try testing.expectEqual(@as(usize, 1), harness.published);
    var saved = (try store.latestCheckpoint(allocator, run_id)) orelse return error.MissingCheckpoint;
    defer saved.deinit();
    try testing.expectEqualStrings(original_state, saved.state_json);
    try testing.expectEqual(@as(u64, 0), saved.seq);
    try testing.expectEqual(@as(u64, 101), saved.created_at_ms);
    try testing.expectEqual(@as(?u64, null), saved.compacted_at_ms);
    var current = try store.entries(allocator, .{ .run_id = run_id, .limit = 3 }, null);
    defer current.deinit();
    try testing.expectEqual(@as(usize, 2), current.entries.len);
    try testing.expectEqualStrings("committed", current.entries[1].event_type);
    try testing.expectEqual(@as(u64, 1), current.entries[1].seq);

    var another = first;
    another.source_seq = null;
    for (2..20) |sequence| {
        const receipt = try store.appendPrepared(allocator, another, .{ .owned = owner }, .standard);
        try testing.expectEqualDeep(model.DurableReceipt{ .accepted = .{ .seq = sequence, .source_seq = sequence } }, receipt);
    }
    try testing.expectError(error.CheckpointInvalid, store.checkpoint(allocator, .{ .run_id = run_id, .seq = 20, .state_json = "{}" }, owner, clock, null));
    try testing.expectError(error.InvalidEvent, store.checkpoint(allocator, .{ .run_id = run_id, .seq = 19, .state_json = "{" }, owner, clock, null));
    try testing.expectError(error.FenceLost, store.checkpoint(allocator, .{ .run_id = run_id, .seq = 19, .state_json = "{}" }, stale, clock, null));
    var checkpoint = try store.checkpoint(allocator, .{ .run_id = run_id, .seq = 19, .state_json = original_state }, owner, clock, null);
    defer checkpoint.deinit();
    clock_state = 202;
    var replacement = try store.checkpoint(allocator, .{ .run_id = run_id, .seq = 19, .state_json = replacement_state }, owner, clock, null);
    defer replacement.deinit();
    try testing.expectEqualStrings(replacement_state, replacement.state_json);
    try testing.expectEqual(@as(u64, 202), replacement.created_at_ms);
    var tiny = store;
    tiny.max_checkpoint_bytes = 1;
    try testing.expectError(error.ReadFailed, tiny.latestCheckpoint(allocator, run_id));

    const compact_options: model.CompactOptions = .{ .run_id = run_id };
    var deps: native.CompactServices = .{ .clock = clock, .digest = .standard, .readers = .none, .max_events = 18 };
    try testing.expectError(error.SinkFailed, store.compact(allocator, compact_options, owner, deps, null));
    deps.max_events = 19;
    deps.readers = .{ .context = null, .check = readerBehind };
    var detail: model.ErrorDetail = .{};
    try testing.expectError(error.ReaderBehind, store.compact(allocator, compact_options, owner, deps, &detail));
    try testing.expectEqual(@as(?u64, 19), detail.checkpoint_seq);
    try testing.expectError(error.FenceLost, store.compact(allocator, compact_options, stale, deps, &detail));
    try testing.expectEqual(@as(?u64, null), detail.checkpoint_seq);

    var failing: DigestFault = .{};
    deps.readers = .none;
    deps.digest = .{ .context = &failing, .sha1_fn = crypto.Digest.standard.sha1_fn, .sha256_fn = DigestFault.fail };
    try testing.expectError(error.SinkFailed, store.compact(allocator, compact_options, owner, deps, &detail));
    try testing.expectEqual(@as(usize, 17), failing.calls);
    try count(writer, "SELECT count(*) FROM flows_journal_dedup WHERE run_id='transactional-fixture'", 0);
    try count(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='transactional-fixture'", 20);
    try count(writer, "SELECT count(*) FROM flows_journal_checkpoints WHERE run_id='transactional-fixture' AND compacted_at_ms IS NOT NULL", 0);

    clock_state = 303;
    deps.digest = .standard;
    try testing.expectError(error.Canceled, writer.writeWithOptions(.{ .context = &harness, .run = rollBackCompaction }, .{ .partition = run_id }));
    try count(writer, "SELECT count(*) FROM flows_journal_dedup WHERE run_id='transactional-fixture'", 0);
    try count(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='transactional-fixture'", 20);
    try count(writer, "SELECT count(*) FROM flows_journal_checkpoints WHERE run_id='transactional-fixture' AND compacted_at_ms IS NOT NULL", 0);
    try testing.expectEqualDeep(model.Compacted{ .checkpoint_seq = 19, .deleted = 19 }, try store.compact(allocator, compact_options, owner, deps, &detail));
    try count(writer, "SELECT count(*) FROM flows_journal_dedup WHERE run_id='transactional-fixture'", 19);
    try count(writer, "SELECT count(*) FROM flows_journal_checkpoints WHERE run_id='transactional-fixture'", 1);
    try count(writer, "SELECT count(*) FROM flows_journal_dedup WHERE run_id='transactional-fixture' AND seq=0 AND content_hash='9517b8e419f363c3bad1424bbae6eb1c40887628fcc84cdf83c6849731b729be'", 1);
    try testing.expectEqualDeep(model.DurableReceipt{ .duplicate = .{ .seq = 0, .source_seq = 0 } }, try store.appendPrepared(allocator, first, .{ .owned = owner }, .standard));
    try testing.expectError(error.Compacted, store.entries(allocator, .{ .run_id = run_id, .limit = 3 }, &detail));
    try testing.expectEqual(@as(?u64, 19), detail.checkpoint_seq);
    var resumed = try store.entries(allocator, .{ .run_id = run_id, .after = 18, .limit = 3 }, &detail);
    defer resumed.deinit();
    try testing.expectEqual(@as(usize, 1), resumed.entries.len);
    try testing.expectEqual(@as(u64, 19), resumed.entries[0].seq);
    var compacted = (try store.latestCheckpoint(allocator, run_id)) orelse return error.MissingCheckpoint;
    defer compacted.deinit();
    try testing.expectEqualStrings(replacement_state, compacted.state_json);
    try testing.expectEqual(@as(?u64, 303), compacted.compacted_at_ms);
    try testing.expectError(error.CheckpointInvalid, store.checkpoint(allocator, .{ .run_id = run_id, .seq = 19, .state_json = "{}" }, owner, clock, &detail));
    try testing.expectEqual(@as(?u64, 19), detail.checkpoint_seq);
    deps.max_events = 0;
    try testing.expectEqualDeep(model.Compacted{ .checkpoint_seq = 19, .deleted = 0 }, try store.compact(allocator, compact_options, owner, deps, &detail));
    try testing.expectEqualDeep(model.DurableReceipt{ .accepted = .{ .seq = 20, .source_seq = 20 } }, try store.appendPrepared(allocator, another, .{ .owned = owner }, .standard));
}

const Harness = struct {
    store: native.Store,
    allocator: Allocator,
    clock: native.Clock,
    published: usize = 0,

    fn saveFirst(state: *Harness, tx: *Tx) Error!void {
        const receipt = state.store.appendPreparedInTransaction(tx, state.allocator, first, .{ .owned = owner }, .standard) catch |err| return map(err);
        if (receipt != .accepted or receipt.accepted.seq != 0) return error.Schema;
        const duplicate = state.store.appendPreparedInTransaction(tx, state.allocator, first, .{ .owned = owner }, .standard) catch |err| return map(err);
        if (duplicate != .duplicate or duplicate.duplicate.seq != 0 or duplicate.duplicate.source_seq != 0) return error.Schema;
        var saved = state.store.checkpointInTransaction(tx, state.allocator, .{ .run_id = run_id, .seq = 0, .state_json = original_state }, owner, state.clock, null) catch |err| return map(err);
        defer saved.deinit();
        try tx.afterCommit(.{ .context = state, .run = publish });
    }

    fn publish(context: ?*anyopaque, _: std.Io) Error!void {
        const state = fromContext(context) orelse return error.InvalidStatement;
        state.published += 1;
    }
};

fn rollBackCompaction(context: ?*anyopaque, tx: *Tx) Error!void {
    const state = fromContext(context) orelse return error.InvalidStatement;
    const services: native.CompactServices = .{ .clock = state.clock, .digest = .standard, .readers = .none, .max_events = 19 };
    const compacted = state.store.compactInTransaction(tx, state.allocator, .{ .run_id = run_id }, owner, services, null) catch |err| return map(err);
    if (compacted.checkpoint_seq != 19 or compacted.deleted != 19) return error.InvalidTransaction;
    return error.Canceled;
}

fn rollbackRoot(context: ?*anyopaque, tx: *Tx) Error!void {
    const state = fromContext(context) orelse return error.InvalidStatement;
    try state.saveFirst(tx);
    return error.Canceled;
}

fn commitRoot(context: ?*anyopaque, tx: *Tx) Error!void {
    const state = fromContext(context) orelse return error.InvalidStatement;
    try state.saveFirst(tx);
    if (tx.savepoint(.{ .context = state, .run = rollbackInner })) |_| {
        return error.Schema;
    } else |err| if (err != error.Canceled) return err;
    var rejected = first;
    rejected.source_seq = 1;
    rejected.event_type = "rejected-fixture";
    if (state.store.appendPreparedInTransaction(tx, state.allocator, rejected, .{ .owned = owner }, .standard)) |_| {
        return error.Schema;
    } else |err| if (err != error.Constraint) return map(err);
    const input: model.Input = .{ .run_id = run_id, .source_id = "producer", .event_type = "committed", .payload = .null };
    const receipt = state.store.appendInTransaction(tx, state.allocator, input, .{ .owned = owner }, .{ .clock = state.clock, .redactor = .structural, .digest = .standard }) catch |err| return map(err);
    if (receipt != .accepted or receipt.accepted.seq != 1 or receipt.accepted.source_seq != 1) return error.Schema;
}

fn rollbackInner(context: ?*anyopaque, tx: *Tx) Error!void {
    const state = fromContext(context) orelse return error.InvalidStatement;
    var pending = first;
    pending.source_seq = 1;
    pending.event_type = "retry-fixture";
    _ = state.store.appendPreparedInTransaction(tx, state.allocator, pending, .{ .owned = owner }, .standard) catch |err| return map(err);
    var saved = state.store.checkpointInTransaction(tx, state.allocator, .{ .run_id = run_id, .seq = 1, .state_json = "{}" }, owner, state.clock, null) catch |err| return map(err);
    defer saved.deinit();
    try tx.afterCommit(.{ .context = state, .run = Harness.publish });
    return error.Canceled;
}

fn setup(_: ?*anyopaque, tx: *Tx) Error!void {
    _ = try tx.execute("INSERT INTO flows_consensus_leases (run_id,owner_host_id,owner_pid,owner_nonce) VALUES ('transactional-fixture','host',42,'lease')", &.{}, null);
    try dialect.trigger(tx, .{
        .name = "reject_fixture_append",
        .table = "flows_journal_events",
        .timing = .before,
        .event = .insert,
        .condition = dialect.TrustedSql.both("NEW.event_type = 'rejected-fixture'"),
        .action = .{ .reject = "rejected fixture append" },
    });
}

fn readerBehind(_: ?*anyopaque, _: std.Io, run_name: model.RunId, seq: model.Seq) Error!bool {
    if (!std.mem.eql(u8, run_name, run_id) or seq != 19) return error.Schema;
    return false;
}

const DigestFault = struct {
    calls: usize = 0,

    fn fail(context: ?*anyopaque, input: []const u8) crypto.DigestError![32]u8 {
        const self: *DigestFault = @ptrCast(@alignCast(context orelse return error.DigestFailed));
        self.calls += 1;
        if (self.calls == 17) return error.DigestFailed;
        return crypto.Digest.standard.hash(input);
    }
};

fn count(writer: *db.DurableWriter, sql: []const u8, expected: i64) !void {
    var actual: i64 = -1;
    try writer.query(sql, &.{}, .{ .context = &actual, .row = readCount });
    try testing.expectEqual(expected, actual);
}

fn readCount(context: ?*anyopaque, row: []const db.Field) Error!void {
    if (row.len != 1 or row[0].value != .integer) return error.Schema;
    const result: *i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    result.* = row[0].value.integer;
}

fn fromContext(context: ?*anyopaque) ?*Harness {
    return @ptrCast(@alignCast(context orelse return null));
}

fn now(context: ?*anyopaque, io: std.Io) model.JournalError!model.TimestampMs {
    try io.checkCancel();
    const timestamp: *const u64 = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
    return timestamp.*;
}

fn map(err: native.TransactionError) Error {
    return switch (err) {
        error.Canceled, error.OutOfMemory, error.Constraint, error.InvalidTransaction, error.RollbackFailed, error.Busy => |cause| cause,
        else => error.Schema,
    };
}
