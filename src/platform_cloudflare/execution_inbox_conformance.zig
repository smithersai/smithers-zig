//! Disposable SQLite and object-storage fixtures for typed execution input.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const crypto = @import("../crypto.zig");
const durable = @import("../engine_store.zig");
const journal_schema = @import("../journal/sqlite_schema.zig");
const execution = @import("execution_object.zig");
const transport = @import("execution_transport.zig");
const inbox = @import("execution_inbox.zig");
const native = @import("execution_inbox_sql.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const source = "0123456789abcdef0123456789abcdef".*;
const flow = "probe/Approval";
const run = "inbox-run";
const first_name = "WaitFor/release#1";
const next_name = "WaitFor/release#2";
const signal_name = "WaitFor/merge";
const Roles = enum { person, another, webhook, denied };
const person: Roles = .person;
const another: Roles = .another;
const webhook: Roles = .webhook;
const denied: Roles = .denied;
const observer: db.WriteObserver = .{ .context = null, .event = observe };

pub fn sqliteConformance(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &root_path);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/inbox.sqlite", .{root_path[0..len]}, 0);
    defer allocator.free(path);
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var a = try sqlite.Connection.open(&library, io, path, .{});
    defer a.close() catch |err| std.log.err("closing execution inbox writer fixture: {t}", .{err});
    var b = try sqlite.Connection.open(&library, io, path, .{});
    defer b.close() catch |err| std.log.err("closing second execution inbox fixture: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = a.service(), .allocator = allocator, .io = io, .observer = observer };
    var peer_writer: db.DurableWriter = .{ .client = b.service(), .allocator = allocator, .io = io, .observer = observer };
    try seed(&writer);

    var fixture: Fixture = .{};
    const file: durable.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var fault = WakeFault{ .base = file.service() };
    var object = fixture.object(allocator, io, fault.service());
    const journal: native.SqliteJournal = .{ .source = "fixture" };
    const store: native.SqliteInbox = .{
        .writer = &writer,
        .scope = .{ .source = source, .execution_id = run },
        .clock = object.clock,
        .digest = .standard,
        .journal = journal.service(),
    };
    var binding = fixture.binding(&object, store.service());
    try binding.signal(allocator, io, &webhook, signal_name);
    try std.testing.expect(!try binding.answer(allocator, io, &person, "release", .{ .bool = true }));
    try std.testing.expect(!(try object.inspect()).has_intent);
    try std.testing.expectEqual(@as(i64, 0), try scalar(&writer, "SELECT count(*) FROM flows_deferred_completions"));

    try binding.start(allocator, io, &person, .{ .flow = flow, .executionId = run, .payload = .null });
    fixture.ms = 200;
    try binding.signal(allocator, io, &webhook, signal_name);
    try std.testing.expectEqual(@as(?i64, 200), (try object.inspect()).alarm_at);
    try std.testing.expectEqual(@as(i64, 0), try scalar(&writer, "SELECT count(*) FROM flows_deferred_completions"));
    try std.testing.expectError(error.Forbidden, binding.signal(allocator, io, &webhook, first_name));
    try std.testing.expectError(error.Forbidden, binding.answer(allocator, io, &denied, "release", .{ .bool = true }));

    const token = try inbox.Address.encode(.{ .execution_id = run, .flow_name = flow, .deferred_name = first_name }, allocator);
    defer allocator.free(token);
    try update(&writer, "INSERT INTO flows_runs(run_id,status,waiting_reason,waiting_token,waiting_request) VALUES (?,'suspended','approval',?,?)", &.{
        .{ .text = run }, .{ .text = token }, .{ .text = "{\"task\":\"human\",\"name\":\"release\",\"kind\":\"confirm\",\"allowedPrincipals\":[\"repo/alice\"]}" },
    });
    var unknown = binding;
    unknown.inputs.?.registered_flows = &.{"retired/Approval"};
    try std.testing.expect(!try unknown.answer(allocator, io, &person, "release", .{ .bool = true }));
    try std.testing.expect(!try binding.answer(allocator, io, &person, "other", .{ .bool = true }));
    try std.testing.expect(!try binding.answer(allocator, io, &another, "release", .{ .bool = true }));
    const huge = try allocator.alloc(u8, inbox.max_answer_bytes + 1);
    defer allocator.free(huge);
    @memset(huge, 'x');
    try std.testing.expect(!try binding.answer(allocator, io, &person, "release", .{ .string = huge }));
    try std.testing.expectEqual(@as(?i64, 200), (try object.inspect()).alarm_at);
    try std.testing.expectEqual(@as(i64, 0), try scalar(&writer, "SELECT count(*) FROM flows_journal_events"));

    // Journal and completion are one transaction. A failed durable record
    // leaves the parked attempt and object alarm untouched.
    try update(&writer, "CREATE TRIGGER synthetic_fail BEFORE INSERT ON flows_journal_events BEGIN SELECT RAISE(ABORT,'fixture journal failure'); END", &.{});
    fixture.ms = 300;
    try std.testing.expectError(error.InputUnavailable, binding.answer(allocator, io, &person, "release", .{ .bool = true }));
    try std.testing.expectEqual(@as(i64, 0), try scalar(&writer, "SELECT count(*) FROM flows_deferred_completions"));
    try std.testing.expectEqual(@as(?i64, 200), (try object.inspect()).alarm_at);
    try update(&writer, "DROP TRIGGER synthetic_fail", &.{});

    // A typed JSON value is durable even if the human task will later refuse
    // its question-specific shape. A restarted handler's different answer to
    // the still-open token reuses the first stored exit.
    fault.armed = true;
    try std.testing.expectError(error.StoreUnavailable, binding.answer(allocator, io, &person, "release", .{ .string = "synthetic-first" }));
    try std.testing.expectEqual(@as(i64, 1), try scalar(&peer_writer, "SELECT count(*) FROM flows_deferred_completions WHERE exit_json='{\"_id\":\"Exit\",\"_tag\":\"Success\",\"value\":\"synthetic-first\"}'"));
    try std.testing.expectEqual(@as(i64, 1), try scalar(&peer_writer, "SELECT count(*) FROM flows_journal_events WHERE event_type='flows.engine.deferred-completed' AND source_seq=0 " ++
        "AND json_extract(payload_json,'$.deferredName')='WaitFor/release#1' AND json_extract(payload_json,'$.completedAtMs')=300 " ++
        "AND json_extract(payload_json,'$.exitDigest')=" ++ expected_exit_digest ++
        " AND instr(payload_json,'synthetic-first')=0 AND json_extract(meta_json,'$.lineageId')='smithers-journal-lineage/v1:[\"inbox-run\"]'"));
    try std.testing.expectEqual(@as(?i64, 200), (try object.inspect()).alarm_at);

    var reopened = fixture.object(allocator, io, file.service());
    var peer_store = store;
    peer_store.writer = &peer_writer;
    const restarted = fixture.binding(&reopened, peer_store.service());
    fixture.ms = 400;
    try std.testing.expect(try restarted.answer(allocator, io, &person, "release", .{ .bool = true }));
    try std.testing.expectEqual(@as(?i64, 400), (try reopened.inspect()).alarm_at);
    try std.testing.expectEqual(@as(i64, 1), try scalar(&writer, "SELECT count(*) FROM flows_journal_events"));
    try std.testing.expectEqual(@as(i64, 1), try scalar(&writer, "SELECT count(*) FROM flows_deferred_completions WHERE completed_at_ms=300"));

    const after = try inbox.Address.encode(.{ .execution_id = run, .flow_name = flow, .deferred_name = next_name }, allocator);
    defer allocator.free(after);
    var race: WaitRace = .{ .base = store.service(), .writer = &peer_writer, .token = after };
    binding = fixture.binding(&reopened, race.service());
    fixture.ms = 500;
    try std.testing.expect(!try binding.answer(allocator, io, &person, "release", .null));
    try std.testing.expectEqual(@as(i64, 1), try scalar(&writer, "SELECT count(*) FROM flows_deferred_completions"));
    try std.testing.expectEqual(@as(?i64, 400), (try reopened.inspect()).alarm_at);

    try racingAnswers(allocator, io, &fixture, &reopened, store.service(), peer_store.service());
    try update(&writer, "UPDATE flows_runs SET waiting_token=? WHERE run_id='inbox-run'", &.{.{ .text = token }});
    try waitingAcrossExclusiveCommit(allocator, io, store, b.service(), after);
    try std.testing.expectEqual(@as(i64, 1), try scalar(&writer, "SELECT count(*) FROM flows_deferred_completions WHERE deferred_name='WaitFor/release#2' AND completed_at_ms=500 AND json_extract(exit_json,'$.value') IN (1,2)"));

    // Signal persists before waking and remains idempotent after consumption.
    fixture.ms = 700;
    try restarted.signal(allocator, io, &webhook, signal_name);
    try update(&writer, "UPDATE flows_deferred_completions SET consumed_at_ms=700 WHERE deferred_name='WaitFor/merge'", &.{});
    fixture.ms = 800;
    try restarted.signal(allocator, io, &webhook, signal_name);
    try std.testing.expectEqual(@as(i64, 1), try scalar(&peer_writer, "SELECT count(*) FROM flows_deferred_completions WHERE deferred_name='WaitFor/merge' AND completed_at_ms=700 AND consumed_at_ms=700 AND exit_json='{\"_id\":\"Exit\",\"_tag\":\"Success\",\"value\":null}'"));
    try std.testing.expectEqual(@as(i64, 3), try scalar(&peer_writer, "SELECT count(*) FROM flows_journal_events"));
    try std.testing.expectEqual(@as(?i64, 800), (try reopened.inspect()).alarm_at);
    try std.testing.expectEqual(@as(usize, 0), fixture.drives);

    const api = store.service();
    try std.testing.expectError(error.InputScopeMismatch, api.put(api.context, allocator, io, .{
        .address = .{ .execution_id = "other", .flow_name = flow, .deferred_name = signal_name },
        .value = .signal,
    }));
    try update(&writer, "UPDATE flows_run_source SET source='fedcba9876543210fedcba9876543210' WHERE singleton=1", &.{});
    try std.testing.expectError(error.InputSourceChanged, restarted.signal(allocator, io, &webhook, signal_name));
}

const expected_exit_digest = "'bcedb59ed4f8d56b743a7d47dec1821aaff93fa7ad26ffd164c11a7f3cf16eef'";

const Fixture = struct {
    ms: i64 = 100,
    drives: usize = 0,

    fn object(fixture: *Fixture, allocator: Allocator, io: Io, storage: durable.Store) execution.ExecutionObject {
        return .{
            .allocator = allocator,
            .io = io,
            .store = storage,
            .digest = .standard,
            .key = "inbox-object",
            .clock = .{ .context = fixture, .now_ms = now },
            .runtime = .{ .context = fixture, .drive = drive },
            .router = .{ .context = null, .start = noStart, .wake = noWake },
        };
    }

    fn binding(_: *Fixture, target: *execution.ExecutionObject, store: inbox.Store) transport.Binding {
        return .{
            .object = target,
            .target = .{ .namespace = "EXECUTION", .execution_id = run },
            .authorization = .{ .context = null, .check = authorize },
            .inputs = .{ .store = store, .access = .{ .context = null, .authorize = named }, .registered_flows = &.{flow} },
        };
    }

    fn now(context: ?*anyopaque, _: Io) i64 {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return -1));
        return fixture.ms;
    }

    fn authorize(_: ?*anyopaque, _: Io, target: transport.Target, action: transport.Action, proof: transport.Proof) (Allocator.Error || Io.Cancelable || error{AuthorizationUnavailable})!transport.Decision {
        const role: *const Roles = @ptrCast(@alignCast(proof orelse return .unauthenticated));
        if (!std.mem.eql(u8, target.namespace, "EXECUTION") or !std.mem.eql(u8, target.execution_id, run)) return .denied;
        return switch (role.*) {
            .person => if (action == .start or action == .answer) .authorized else .denied,
            .another => if (action == .answer) .authorized else .denied,
            .webhook => if (action == .signal) .authorized else .denied,
            .denied => .denied,
        };
    }

    fn named(_: ?*anyopaque, allocator: Allocator, _: Io, action: inbox.AccessRequest) inbox.Error!inbox.AccessDecision {
        const role: *const Roles = @ptrCast(@alignCast(action.proof orelse return .denied));
        return switch (action.action) {
            .signal => if (role.* == .webhook and std.mem.eql(u8, action.name, signal_name)) .{ .allowed = null } else .denied,
            .answer => switch (role.*) {
                .person => .{ .allowed = try allocator.dupe(u8, "repo/alice") },
                .another => .{ .allowed = try allocator.dupe(u8, "Repo/Alice") },
                else => .denied,
            },
        };
    }

    fn drive(context: ?*anyopaque, _: Allocator, _: Io, _: execution.DriveRequest) execution.DriveError!execution.Drive {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.DriveFailed));
        fixture.drives += 1;
        return error.DriveFailed;
    }

    fn noStart(_: ?*anyopaque, _: Io, _: execution.Intent) execution.DriveError!void {
        return error.RouteFailed;
    }

    fn noWake(_: ?*anyopaque, _: Io, _: []const u8) execution.DriveError!void {
        return error.RouteFailed;
    }
};

const WakeFault = struct {
    base: durable.Store,
    armed: bool = false,

    fn service(fault: *WakeFault) durable.Store {
        return .{ .context = fault, .vtable = &.{ .load = load, .commit = commit } };
    }

    fn load(context: *const anyopaque, allocator: Allocator, io: Io, key: []const u8) durable.StoreError!?durable.Snapshot {
        const fault: *const WakeFault = @ptrCast(@alignCast(context));
        return fault.base.load(allocator, io, key);
    }

    fn commit(context: *const anyopaque, allocator: Allocator, io: Io, key: []const u8, revision: ?u64, bytes: []const u8) durable.StoreError!u64 {
        const fault: *WakeFault = @ptrCast(@alignCast(@constCast(context)));
        if (fault.armed) {
            fault.armed = false;
            return error.StoreUnavailable;
        }
        return fault.base.commit(allocator, io, key, revision, bytes);
    }
};

const WaitRace = struct {
    base: inbox.Store,
    writer: *db.DurableWriter,
    token: []const u8,

    fn service(race: *WaitRace) inbox.Store {
        return .{ .context = race, .waiting = waiting, .put = put };
    }

    fn waiting(context: ?*anyopaque, allocator: Allocator, io: Io, id: []const u8) inbox.Error!?[]u8 {
        const race: *WaitRace = @ptrCast(@alignCast(context orelse return error.InputUnavailable));
        return race.base.waiting(race.base.context, allocator, io, id);
    }

    fn put(context: ?*anyopaque, allocator: Allocator, io: Io, delivery: inbox.Delivery) inbox.Error!inbox.Status {
        const race: *WaitRace = @ptrCast(@alignCast(context orelse return error.InputUnavailable));
        update(race.writer, "UPDATE flows_runs SET waiting_token=? WHERE run_id='inbox-run'", &.{.{ .text = race.token }}) catch return error.InputUnavailable;
        return race.base.put(race.base.context, allocator, io, delivery);
    }
};

fn racingAnswers(allocator: Allocator, io: Io, fixture: *Fixture, object: *execution.ExecutionObject, a: inbox.Store, b: inbox.Store) !void {
    const first = fixture.binding(object, a);
    const second = fixture.binding(object, b);
    var left = try io.concurrent(transport.Binding.answer, .{ first, allocator, io, @as(transport.Proof, &person), "release", @as(std.json.Value, .{ .integer = 1 }) });
    defer if (left.any_future != null) {
        if (left.cancel(io)) |_| {} else |err| {
            if (err != error.Canceled) std.log.err("joining inbox answer fixture: {t}", .{err});
        }
    };
    try std.testing.expect(try second.answer(allocator, io, &person, "release", .{ .integer = 2 }));
    try std.testing.expect(try left.await(io));
}

/// Forces the rollback-journal read denial on an independent live connection.
fn waitingAcrossExclusiveCommit(allocator: Allocator, io: Io, store: native.SqliteInbox, peer: db.SqlClient, want: []const u8) !void {
    var probe: WaitingProbe = .{ .underlying = store.writer.client };
    var writer: db.DurableWriter = .{
        .client = probe.service(),
        .allocator = allocator,
        .io = io,
        .observer = observer,
        .retry = .{ .max_attempts = 1, .delay_ms = 25, .max_delay_ms = 100 },
    };
    var observed = store;
    observed.writer = &writer;
    const api = observed.service();
    _ = try peer.execute(allocator, io, "BEGIN EXCLUSIVE", &.{}, null);
    var held = true;
    defer if (held) peer.control(io, .rollback) catch |err| std.log.err("releasing inbox peer exclusion: {t}", .{err});
    _ = try peer.execute(allocator, io, "UPDATE flows_runs SET waiting_token=? WHERE run_id='inbox-run'", &.{.{ .text = want }}, null);
    try std.testing.expectError(error.InputUnavailable, readWaiting(api, allocator, io));

    writer.retry.max_attempts = 10;
    probe.busy = .unset;
    const wait: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(2) } };
    {
        var canceled = try io.concurrent(readWaiting, .{ api, allocator, io });
        defer joinWaiting(&canceled, allocator, io);
        try probe.busy.waitTimeout(io, wait);
        if (canceled.cancel(io)) |maybe| {
            if (maybe) |token| allocator.free(token);
            return error.TestUnexpectedResult;
        } else |err| try std.testing.expect(err == error.Canceled);
    }

    probe.busy = .unset;
    var request = try io.concurrent(readWaiting, .{ api, allocator, io });
    defer joinWaiting(&request, allocator, io);
    try probe.busy.waitTimeout(io, wait);
    try peer.control(io, .commit);
    held = false;
    const token = (try request.await(io)) orelse return error.TestUnexpectedResult;
    defer allocator.free(token);
    try std.testing.expectEqualStrings(want, token);
}

fn joinWaiting(request: *Io.Future(inbox.Error!?[]u8), allocator: Allocator, io: Io) void {
    if (request.any_future == null) return;
    if (request.cancel(io)) |maybe| {
        if (maybe) |token| allocator.free(token);
    } else |err| {
        if (err != error.Canceled) std.log.err("joining inbox wait observation: {t}", .{err});
    }
}

fn readWaiting(api: inbox.Store, allocator: Allocator, io: Io) inbox.Error!?[]u8 {
    return api.waiting(api.context, allocator, io, run);
}

const WaitingProbe = struct {
    underlying: db.SqlClient,
    busy: Io.Event = .unset,

    fn service(probe: *WaitingProbe) db.SqlClient {
        return .{ .context = probe, .dialect = .sqlite, .vtable = &.{ .control = control, .execute = execute } };
    }

    fn control(context: *anyopaque, io: Io, command: db.Command) db.DatabaseError!void {
        const probe: *WaitingProbe = @ptrCast(@alignCast(context));
        return probe.underlying.control(io, command);
    }

    fn execute(context: *anyopaque, allocator: Allocator, io: Io, sql: []const u8, args: []const db.Value, sink: ?db.RowSink) db.DatabaseError!u64 {
        const probe: *WaitingProbe = @ptrCast(@alignCast(context));
        return probe.underlying.execute(allocator, io, sql, args, sink) catch |err| {
            if (err == error.Busy and std.mem.indexOf(u8, sql, "f.waiting_token") != null) probe.busy.set(io);
            return err;
        };
    }
};

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

fn scalar(writer: *db.DurableWriter, sql: []const u8) !i64 {
    const Scalar = struct {
        count: ?i64 = null,
        fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const row: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            if (row.count != null or fields.len != 1 or fields[0].value != .integer) return error.InvalidStatement;
            row.count = fields[0].value.integer;
        }
    };
    var result: Scalar = .{};
    try writer.query(sql, &.{}, .{ .context = &result, .row = Scalar.read });
    return result.count orelse error.TestUnexpectedResult;
}

fn update(writer: *db.DurableWriter, sql: []const u8, args: []const db.Value) db.DatabaseError!void {
    const Statement = struct {
        sql: []const u8,
        args: []const db.Value,
        fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            const statement: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            _ = try tx.execute(statement.sql, statement.args, null);
        }
    };
    var statement: Statement = .{ .sql = sql, .args = args };
    return writer.write(.{ .context = &statement, .run = Statement.run });
}

fn seed(writer: *db.DurableWriter) !void {
    try writer.write(.{ .context = null, .run = journal_schema.initialize });
    for ([_][]const u8{
        "CREATE TABLE flows_run_source (singleton INTEGER PRIMARY KEY,source TEXT NOT NULL,revision INTEGER NOT NULL)",
        "INSERT INTO flows_run_source VALUES (1,'0123456789abcdef0123456789abcdef',0)",
        "CREATE TABLE flows_runs (run_id TEXT PRIMARY KEY,status TEXT NOT NULL,waiting_reason TEXT,waiting_token TEXT,waiting_request TEXT)",
        \\CREATE TABLE flows_deferred_completions (
        \\flow_name TEXT NOT NULL,execution_id TEXT NOT NULL,deferred_name TEXT NOT NULL,
        \\exit_json TEXT NOT NULL CHECK(json_valid(exit_json)),metadata_json TEXT,completed_at_ms INTEGER NOT NULL,consumed_at_ms INTEGER,
        \\PRIMARY KEY(flow_name,execution_id,deferred_name),FOREIGN KEY(execution_id) REFERENCES flows_runs(run_id))
        ,
    }) |sql| try update(writer, sql, &.{});
}
