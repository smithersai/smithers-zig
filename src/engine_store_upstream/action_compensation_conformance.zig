//! Original CompensableSnapshotRestart cases, driven against native SQL.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const native = @import("action_compensation.zig");
const attempt = @import("action_attempt.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const testing = std.testing;
const flow = "Compensable fixture";
const flow_state = "{\"version\":1,\"flowName\":\"Compensable fixture\",\"payload\":{}}";
const actor: runs.OwnerId = .{ .host_id = "fixture", .pid = 53, .nonce = "first-owner" };
const successor: runs.OwnerId = .{ .host_id = "fixture", .pid = 54, .nonce = "second-owner" };
const stamp = 9110;
const success = "{ \"completed\": true }";
const failure = "{\"reasons\":[{\"_tag\":\"Fail\",\"error\":\"synthetic failed action\"}]}";
const interrupted = "{\"reasons\":[{\"_tag\":\"Interrupt\",\"fiberId\":null}]}";

pub fn verify(writer: *db.DurableWriter) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    try retryAfterRestart(writer, "comp-null", .{ .json = "null" });
    try retryAfterRestart(writer, "comp-undefined", .undefined);
    try adoptAfterRestart(writer);
    try failedAnchorRollsBack(writer);
    try crossedRecoversWithoutHost(writer);
    try staleGenerationHasNoHostCalls(writer);
}

fn retryAfterRestart(writer: *db.DurableWriter, run: []const u8, handle: native.Handle) !void {
    var harness: Harness = .{ .writer = writer, .first_handle = handle, .result = .{ .failed = failure } };
    var request = try harness.start(run);
    var failed = try harness.drive(request);
    defer failed.deinit();
    try testing.expectEqualStrings(failure, failed.value.settled.failed);
    try harness.expectEvents(&.{ .capture_boundary, .capture_commit, .body, .diff });
    var attempt_one = try harness.read(request);
    defer attempt_one.deinit();
    try expectSaved(writer.allocator, attempt_one.value.observed.metadata_json, handle, "commit-first", "op-first");

    request.owner = try harness.transfer(request, successor);
    harness.reset();
    harness.result = .{ .succeeded = success };
    var replayed = try harness.drive(request);
    defer replayed.deinit();
    try testing.expectEqualStrings(failure, replayed.value.replayed.failed);
    try harness.expectEvents(&.{});
    request.invocation.number = 2;
    var second = try harness.drive(request);
    defer second.deinit();
    try testing.expectEqualStrings(success, second.value.settled.succeeded.?);
    try harness.expectEvents(&.{ .restore_boundary, .capture_boundary, .restore_commit, .capture_commit, .body, .diff });
    try expectHandle(handle, harness.restored_handle.?);
    try testing.expectEqualStrings("commit-first", harness.restored_commit.?);
    try expectHandle(harness.new_handle, harness.diff_handle.?);
    var attempt_two = try harness.read(request);
    defer attempt_two.deinit();
    try expectSaved(writer.allocator, attempt_two.value.observed.metadata_json, harness.new_handle, "commit-new", null);
    try testing.expectEqual(@as(i64, 2), try harness.count(run, "event_type='flows.engine.snapshot-identified'"));
}

fn adoptAfterRestart(writer: *db.DurableWriter) !void {
    const original = native.Handle{ .json = "{\"2\":\"two\",\"10\":\"ten\",\"paths\":[\"notes.txt\",2],\"file\":null}" };
    var harness: Harness = .{
        .writer = writer,
        .first_handle = original,
        .result = .{ .interrupted = .{ .disposition = .released, .cause_json = interrupted } },
    };
    var request = try harness.start("comp-orphan");
    var pending = try harness.drive(request);
    defer pending.deinit();
    try testing.expectEqual(.released, pending.value.preserved);
    try harness.expectEvents(&.{ .capture_boundary, .capture_commit, .body, .diff });
    var first = try harness.read(request);
    defer first.deinit();
    const initial = first.value.observed;
    try expectSaved(writer.allocator, initial.metadata_json, original, "commit-first", "op-first");
    request.owner = try harness.steal(request, successor);

    harness.reset();
    harness.quiescent = false;
    try testing.expectError(error.AttemptAdmissionRejected, harness.drive(request));
    try testing.expect(!harness.held);
    try testing.expect(harness.seen_owner.?.eql(actor));
    try harness.expectEvents(&.{});
    try testing.expectEqual(@as(i64, 1), try harness.count(request.invocation.run, "event_type='flows.engine.attempt-started'"));

    harness.quiescent = true;
    harness.expect_adoption = true;
    harness.result = .{ .failed = failure };
    var adopted = try harness.drive(request);
    defer adopted.deinit();
    try testing.expectEqualStrings(failure, adopted.value.settled.failed);
    try harness.expectEvents(&.{ .restore_boundary, .capture_boundary, .restore_commit, .body, .diff });
    try expectHandle(original, harness.restored_handle.?);
    try expectHandle(harness.new_handle, harness.diff_handle.?);
    try testing.expectEqualStrings("commit-first", harness.restored_commit.?);
    var retained = try harness.read(request);
    defer retained.deinit();
    try testing.expectEqual(initial.started_at_ms, retained.value.observed.started_at_ms);
    try expectSaved(writer.allocator, retained.value.observed.metadata_json, original, "commit-first", "op-first");

    harness.reset();
    harness.expect_adoption = false;
    request.invocation.number = 2;
    harness.result = .{ .succeeded = success };
    var retried = try harness.drive(request);
    defer retried.deinit();
    try harness.expectEvents(&.{ .restore_boundary, .capture_boundary, .restore_commit, .capture_commit, .body, .diff });
    try expectHandle(original, harness.restored_handle.?);
    try testing.expectEqual(@as(i64, 2), try harness.count(request.invocation.run, "event_type='flows.engine.attempt-started'"));
    try testing.expectEqual(@as(i64, 2), try harness.count(request.invocation.run, "event_type='flows.engine.snapshot-identified'"));
    try testing.expectEqual(@as(i64, 1), try harness.count(request.invocation.run, "event_type='flows.engine.snapshot-identified' AND payload_json LIKE '%\"operationId\":\"op-first\"%' AND payload_json NOT LIKE '%boundarySnapshot%'"));
    try testing.expectEqual(@as(i64, 3), try harness.count(request.invocation.run, "event_type='flows.time-travel.effect-boundary' AND payload_json LIKE '%\"changeId\":\"commit-first\"%' OR event_type='flows.time-travel.effect-boundary' AND payload_json LIKE '%\"status\":\"succeeded\"%'"));
}

fn failedAnchorRollsBack(writer: *db.DurableWriter) !void {
    var harness: Harness = .{ .writer = writer, .fail_anchor = true };
    const request = try harness.start("comp-anchor-rollback");
    try testing.expectError(error.InvalidEvent, harness.drive(request));
    try harness.expectEvents(&.{ .capture_boundary, .capture_commit, .diff });
    try testing.expect(!harness.held);
    var pending = try harness.read(request);
    defer pending.deinit();
    try testing.expect(std.mem.indexOf(u8, pending.value.observed.metadata_json, "snapshotId") == null);
    try testing.expectEqual(@as(i64, 0), try harness.count(request.invocation.run, "event_type='flows.engine.snapshot-identified'"));
    harness.reset();
    harness.fail_anchor = false;
    harness.expect_adoption = true;
    var recovered = try harness.drive(request);
    defer recovered.deinit();
    try testing.expectEqualStrings(success, recovered.value.settled.succeeded.?);
    try harness.expectEvents(&.{ .capture_boundary, .capture_commit, .body, .diff });
}

fn crossedRecoversWithoutHost(writer: *db.DurableWriter) !void {
    var harness: Harness = .{ .writer = writer, .fail_after_body = true };
    var request = try harness.start("comp-crossed");
    try testing.expectError(error.InvalidAttempt, harness.drive(request));
    try harness.expectEvents(&.{ .capture_boundary, .capture_commit, .body, .diff });
    try testing.expectEqual(@as(i64, 0), try harness.count(request.invocation.run, "event_type='flows.engine.attempt-finished'"));
    try testing.expectEqual(@as(i64, 1), try harness.count(request.invocation.run, "event_type='flows.time-travel.effect-boundary' AND payload_json LIKE '%\"status\":\"succeeded\"%'"));
    var running = try harness.read(request);
    defer running.deinit();
    try testing.expect(running.value.observed.state == .running);
    try testing.expect(std.mem.indexOf(u8, running.value.observed.metadata_json, "\"effectCrossing\":\"succeeded\"") != null);

    harness.bad_clock = false;
    request.owner = try harness.transfer(request, successor);
    harness.reset();
    harness.host_available = false;
    harness.quiescent = false;
    var sealed = try harness.drive(request);
    defer sealed.deinit();
    try testing.expectEqualStrings(success, sealed.value.replayed.succeeded.?);
    try harness.expectEvents(&.{});
    try testing.expectEqual(@as(i64, 1), try harness.count(request.invocation.run, "event_type='flows.engine.attempt-finished'"));
}

fn staleGenerationHasNoHostCalls(writer: *db.DurableWriter) !void {
    var harness: Harness = .{ .writer = writer };
    var request = try harness.start("comp-stale");
    var generation_stale = request;
    generation_stale.generation += 1;
    try testing.expectError(error.GenerationChanged, harness.drive(generation_stale));
    try harness.expectEvents(&.{});
    harness.host_available = false;
    try testing.expectError(error.SnapshotBoundaryRequired, harness.drive(request));
    harness.host_available = true;
    const stale = request;
    request.owner = try harness.transfer(request, successor);
    try testing.expectError(error.FenceLost, harness.drive(stale));
    try harness.expectEvents(&.{});
    try testing.expectEqual(@as(i64, 0), try harness.count(request.invocation.run, "event_type='flows.engine.attempt-started'"));

    harness.lose_during_capture = true;
    try testing.expectError(error.FenceLost, harness.drive(request));
    try harness.expectEvents(&.{ .capture_boundary, .diff });
    try testing.expect(!harness.held);
    try testing.expectEqual(@as(i64, 0), try harness.count(request.invocation.run, "event_type='flows.engine.snapshot-identified'"));
}

fn expectSaved(backing: Allocator, metadata: []const u8, handle: native.Handle, commit: []const u8, operation: ?[]const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(backing);
    defer arena.deinit();
    const allocator = arena.allocator();
    const wire = @import("action_compensation_wire.zig");
    const parsed = try attempt.cause.parseJson(allocator, metadata, true);
    defer parsed.deinit();
    const saved = try wire.decodeHandle(parsed.value.object.get("boundarySnapshot").?, allocator);
    try expectHandle(handle, saved);
    const snapshot = (try wire.decodeSnapshot(parsed.value)).?;
    try testing.expectEqualStrings(commit, snapshot.commit_id);
    if (operation) |op| try testing.expectEqualStrings(op, snapshot.operation_id.?) else try testing.expect(snapshot.operation_id == null);
}

fn expectHandle(expected: native.Handle, actual: native.Handle) !void {
    try testing.expect(std.meta.activeTag(expected) == std.meta.activeTag(actual));
    if (expected == .json) try testing.expectEqualStrings(expected.json, actual.json);
}

const Event = enum { restore_boundary, capture_boundary, restore_commit, capture_commit, body, diff };
const Harness = struct {
    writer: *db.DurableWriter,
    events: [16]Event = undefined,
    used: usize = 0,
    captures: usize = 0,
    commits: usize = 0,
    first_handle: native.Handle = .{ .json = "\"first-handle\"" },
    new_handle: native.Handle = .{ .json = "\"fresh-handle\"" },
    restored_handle: ?native.Handle = null,
    restored_commit: ?[]const u8 = null,
    diff_handle: ?native.Handle = null,
    handle_buffer: [256]u8 = undefined,
    commit_buffer: [256]u8 = undefined,
    held: bool = false,
    quiescent: bool = true,
    seen_owner: ?runs.OwnerId = null,
    host_available: bool = true,
    fail_anchor: bool = false,
    fail_after_body: bool = false,
    expect_adoption: bool = false,
    bad_clock: bool = false,
    lose_during_capture: bool = false,
    now: i64 = stamp,
    result: attempt.Settlement = .{ .succeeded = success },

    fn runStore(self: *Harness) runs.Store {
        return .{ .writer = self.writer, .clock = .{ .context = self, .now_ms = time }, .consensus = .sql, .transitions = .none };
    }

    fn nativeStore(self: *Harness) native.Store {
        return .{
            .attempts = .{ .consensus = .sql, .clock = self.runStore().clock, .history = .{
                .source = "compensation-fixture",
                .store = .{ .writer = self.writer, .consensus = .sql },
                .services = .{
                    .clock = .{ .context = null, .now = journalTime },
                    .digest = .standard,
                    .redactor = .{ .context = self, .apply_fn = redact },
                },
            } },
            .permit = .{ .context = self, .acquire = acquire, .release = release, .quiescent = checkQuiescence },
            .host = if (self.host_available) .{
                .context = self,
                .restore_boundary = restoreBoundary,
                .snapshot_boundary = snapshotBoundary,
                .restore_commit = restoreCommit,
                .snapshot_commit = snapshotCommit,
                .diff = diff,
            } else null,
        };
    }

    fn drive(self: *Harness, request: native.Request) !@import("waits.zig").Owned(native.Outcome) {
        return self.nativeStore().drive(self.writer.allocator, request, .{ .context = self, .run = body });
    }

    fn read(self: *Harness, request: native.Request) !@import("waits.zig").Owned(attempt.Outcome) {
        return self.nativeStore().attempts.apply(self.writer.allocator, request.invocation, .observe);
    }

    fn start(self: *Harness, run: []const u8) !native.Request {
        try testing.expectEqual(.created, try self.runStore().apply(run, .{ .create = flow_state }));
        try self.claim(run, actor);
        return .{
            .invocation = .{ .flow = flow, .run = run, .key = .{ .hash = @splat('e') }, .tier = .compensable, .number = 1 },
            .owner = actor,
            .generation = 0,
            .action_kind = "modify-fixture-note",
        };
    }

    fn claim(self: *Harness, run: []const u8, owner: runs.OwnerId) !void {
        var before = try self.runStore().get(self.writer.allocator, run);
        defer before.deinit();
        const claimed = try self.runStore().apply(run, .{ .claim_and_own = .{ .claim = .{ .expected = before.row.snapshot, .claimant = owner, .now_ms = stamp } } });
        try testing.expect(claimed.claim_and_own == .activated);
    }

    fn transfer(self: *Harness, request: native.Request, to: runs.OwnerId) !runs.OwnerId {
        const released = try self.runStore().apply(request.invocation.run, .{ .release = .{ .owner = request.owner, .to = .suspended } });
        try testing.expectEqual(.transitioned, released.release);
        try self.claim(request.invocation.run, to);
        return to;
    }

    fn steal(self: *Harness, request: native.Request, to: runs.OwnerId) !runs.OwnerId {
        const store = self.runStore();
        var running = try store.get(self.writer.allocator, request.invocation.run);
        defer running.deinit();
        try testing.expect(running.row.snapshot.owner.?.eql(request.owner));
        self.now += 31_000;
        const taken = try store.apply(request.invocation.run, .{ .claim_and_own = .{
            .claim = .{ .expected = running.row.snapshot, .claimant = to, .now_ms = self.now },
            .evidence = .{ .expected_owner = request.owner, .checked_at_ms = self.now, .kind = .@"same-host-pid-dead" },
        } });
        try testing.expectEqual(.activated, taken.claim_and_own);
        return to;
    }

    fn reset(self: *Harness) void {
        self.used = 0;
        self.restored_handle = null;
        self.restored_commit = null;
        self.diff_handle = null;
    }

    fn expectEvents(self: *Harness, expected: []const Event) !void {
        try testing.expectEqualSlices(Event, expected, self.events[0..self.used]);
    }

    fn record(self: *Harness, event: Event) void {
        self.events[self.used] = event;
        self.used += 1;
    }

    fn time(context: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
        const self = instance(context);
        return if (self.bad_clock) error.InvalidRun else self.now;
    }

    fn journalTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
        return stamp;
    }

    fn redact(context: ?*anyopaque, allocator: Allocator, value: Json, budget: usize) journal.JournalError!Json {
        if (instance(context).fail_anchor and value == .object and value.object.contains("snapshotId")) return error.InvalidEvent;
        return journal.Redactor.structural.apply(allocator, value, budget);
    }

    fn acquire(context: ?*anyopaque, _: Io, _: native.Request) native.Error!bool {
        const self = instance(context);
        if (self.held) return false;
        self.held = true;
        return true;
    }

    fn release(context: ?*anyopaque, _: Io, _: native.Request) void {
        instance(context).held = false;
    }

    fn checkQuiescence(context: ?*anyopaque, _: *db.Transaction, _: native.Request, old: runs.OwnerId) native.Error!bool {
        const self = instance(context);
        if (!self.held) return error.AttemptAdmissionRejected;
        self.seen_owner = if (old.eql(actor)) actor else if (old.eql(successor)) successor else return error.InvalidAttempt;
        return self.quiescent;
    }

    fn restoreBoundary(context: ?*anyopaque, _: Io, _: native.Request, handle: native.Handle) native.Error!void {
        const self = instance(context);
        if (!self.held) return error.SnapshotUnavailable;
        self.record(.restore_boundary);
        self.restored_handle = switch (handle) {
            .undefined => .undefined,
            .json => |raw| blk: {
                if (raw.len > self.handle_buffer.len) return error.InvalidAttempt;
                @memcpy(self.handle_buffer[0..raw.len], raw);
                break :blk .{ .json = self.handle_buffer[0..raw.len] };
            },
        };
    }

    fn snapshotBoundary(context: ?*anyopaque, _: Allocator, _: Io, request: native.Request) native.Error!native.Handle {
        const self = instance(context);
        if (!self.held) return error.SnapshotUnavailable;
        self.record(.capture_boundary);
        self.captures += 1;
        if (self.lose_during_capture) {
            const released = try self.runStore().apply(request.invocation.run, .{ .release = .{ .owner = request.owner, .to = .suspended } });
            if (released.release != .transitioned) return error.AttemptAdmissionRejected;
        }
        return if (self.captures == 1) self.first_handle else self.new_handle;
    }

    fn restoreCommit(context: ?*anyopaque, _: Io, _: native.Request, commit: []const u8) native.Error!void {
        const self = instance(context);
        if (!self.held or commit.len > self.commit_buffer.len) return error.SnapshotUnavailable;
        self.record(.restore_commit);
        @memcpy(self.commit_buffer[0..commit.len], commit);
        self.restored_commit = self.commit_buffer[0..commit.len];
    }

    fn snapshotCommit(context: ?*anyopaque, _: Allocator, _: Io, _: native.Request, description: []const u8) native.Error!native.Snapshot {
        const self = instance(context);
        if (!self.held or !std.mem.startsWith(u8, description, "smithers action ")) return error.SnapshotUnavailable;
        self.record(.capture_commit);
        self.commits += 1;
        return if (self.commits == 1) .{ .commit_id = "commit-first", .operation_id = "op-first" } else .{ .commit_id = "commit-new" };
    }

    fn diff(context: ?*anyopaque, _: Io, _: native.Request, handle: native.Handle) void {
        const self = instance(context);
        self.record(.diff);
        self.diff_handle = handle;
    }

    fn body(context: ?*anyopaque, _: Allocator, _: Io, request: native.Request, adopted: bool) native.Error!attempt.Settlement {
        const self = instance(context);
        if (!self.held or self.expect_adoption != adopted) return error.AttemptAdmissionRejected;
        self.record(.body);
        // SQLite will refuse this nested read if the host was invoked under
        // the owning transaction. This also checks that intended is durable.
        const observed = try self.count(request.invocation.run, "event_type='flows.time-travel.effect-boundary' AND payload_json LIKE '%\"status\":\"intended\"%'");
        if (observed != request.invocation.number) return error.DecodeFailed;
        if (self.fail_after_body) self.bad_clock = true;
        return self.result;
    }

    fn instance(context: ?*anyopaque) *Harness {
        return @ptrCast(@alignCast(context.?));
    }

    fn count(self: *Harness, run: []const u8, filter: []const u8) db.DatabaseError!i64 {
        const p = if (self.writer.client.dialect == .postgres) "$1" else "?1";
        const sql = try std.fmt.allocPrint(self.writer.allocator, "SELECT count(*) FROM flows_journal_events WHERE run_id={s} AND ({s})", .{ p, filter });
        defer self.writer.allocator.free(sql);
        var input: Count = .{ .sql = sql, .run = run };
        try self.writer.write(.{ .context = &input, .run = Count.query });
        return input.value orelse error.Schema;
    }
};

const Count = struct {
    sql: []const u8,
    run: []const u8,
    value: ?i64 = null,

    fn query(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const self: *Count = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        _ = try tx.execute(self.sql, &.{.{ .text = self.run }}, .{ .context = self, .row = row });
    }

    fn row(context: ?*anyopaque, values: []const db.Field) db.DatabaseError!void {
        const self: *Count = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (self.value != null or values.len != 1 or values[0].value != .integer) return error.Schema;
        self.value = values[0].value.integer;
    }
};
