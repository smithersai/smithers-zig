const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const migrations = @import("migrations.zig");
const deferred = @import("../durable_deferred.zig");
const crypto = @import("../crypto.zig");
const journal = @import("../journal.zig");
const native_journal = @import("../journal_upstream_store.zig");
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const provenance = @import("provenance.zig");
const native = @import("execution_facts.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Tx = db.Transaction;
const DbError = db.DatabaseError;
const Json = std.json.Value;
const allocator = std.testing.allocator;
const expect = std.testing.expect;
const equal = std.testing.expectEqual;
const strings = std.testing.expectEqualStrings;
const expectError = std.testing.expectError;

const observer: db.WriteObserver = .{ .context = null, .event = observeWrite };
const root = "facts-root";
const first = "facts-round-one";
const second = "facts-round-two";
const prior = "facts-round-prior";
const linked = "facts-linked";
const alpha = "facts-alpha";
const zeta = "facts-Zeta";
const invalid = "facts-invalid";
const simple = "{\"flowName\":\"Fixture\"}";
const opaque_token = "synthetic-opaque-wait-address";
const request = "{\"prompt\":\"Approve the synthetic question?\",\"apiKey\":\"fixture-inert-value\",\"nested\":[{\"note\":\"Bearer syntheticcredential123\"}]}";
const point = "révision 🚀#1";

pub fn runSqlite(gpa: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("execution facts fixture SQLite close: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = gpa, .observer = observer };
    try verify(&writer);
}

pub fn runPostgres(gpa: Allocator, io: Io, library_path: []const u8, socket: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    var options: postgres.Options = .{ .socket_dir = socket, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&library, gpa, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(gpa, io, "CREATE SCHEMA execution_facts_fixture", &.{}, null);
    }
    options.schema = "execution_facts_fixture";
    var connection = try postgres.Connection.open(&library, gpa, io, .system, options);
    defer connection.close();
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = gpa, .observer = observer };
    try verify(&writer);
}

pub fn verify(writer: *db.DurableWriter) !void {
    var migrated = try migrations.run(writer.allocator, writer, .{});
    defer migrated.deinit();
    const store: runs.Store = .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = wallTime },
        .consensus = .sql,
        .transitions = .{ .context = null, .record = ignoreTransition },
    };
    var projector: native.Projector = .{
        .waiting = .{ .writer = writer },
        .edges = .{ .writer = writer },
        .digest = .standard,
        .redactor = .structural,
        .parent_order = .{ .context = null, .compare = asciiFolded },
    };
    const native_token = try (deferred.Address{ .flow_name = "Fixture", .execution_id = first, .deferred_name = "WaitFor/" ++ point }).encode(allocator);
    defer allocator.free(native_token);
    // Force an old padded token with a line break accepted by Effect's
    // observation decoder. The digest must cover the actual archived bytes.
    const padding = (4 - native_token.len % 4) % 4;
    const old_token = try std.mem.concat(allocator, u8, &.{ native_token[0..3], "\r\n", native_token[3..], "=="[0..padding] });
    defer allocator.free(old_token);
    var seed: Seed = .{ .token = old_token };
    try writer.write(.{ .context = &seed, .run = Seed.insert });

    var events: provenance.Provenance = .{
        .journal_store = .{ .writer = writer, .consensus = .sql },
        .services = .{ .clock = .{ .context = null, .now = journalTime }, .redactor = .structural, .digest = .standard },
        .source_id = "execution-facts-fixture",
        .facts = projector.binding(),
    };
    try checkObservations(store, projector, old_token);

    var capture = Capture.init(store, projector, invalid);
    defer capture.deinit();
    try writer.write(.{ .context = &capture, .run = Capture.read });
    const omitted = capture.fact.?.object;
    try equal(@as(i64, 1), omitted.get("version").?.integer);
    try strings("invalid-observation", omitted.get("unavailable").?.string);
    try expect(omitted.get("observation") == null);

    var broken: RefuseSecond = .{};
    events.services.clock = .{ .context = &broken, .now = RefuseSecond.time };
    var cancellations: native.Cancellation = .{ .runs = store, .events = events };
    try expectError(error.InvalidEvent, cancellations.requestCancelLineage(allocator, first, 81));
    try equal(@as(usize, 2), broken.calls);
    try assertCancelTime(store, first, null);
    try assertCancelTime(store, second, null);
    try assertCancelTime(store, root, null);
    try assertCancelTime(store, prior, 55);
    try assertEmpty(events.journal_store, first);
    try assertEmpty(events.journal_store, second);

    events.services.clock = .{ .context = null, .now = journalTime };
    cancellations.events = events;
    try equal(native.RequestCancelOutcome{ .requested = 82 }, try cancellations.requestCancelLineage(allocator, root, 82));
    try equal(native.RequestCancelOutcome{ .already_requested = 55 }, try cancellations.requestCancelLineage(allocator, first, 83));
    try equal(native.RequestCancelOutcome{ .already_requested = 82 }, try cancellations.requestCancel(allocator, first, 83));
    try equal(native.RequestCancelOutcome{ .terminal = .completed }, try cancellations.requestCancel(allocator, root, 84));
    try equal(native.RequestCancelOutcome.not_found, try cancellations.requestCancel(allocator, "facts-absent", 85));
    try equal(native.RequestCancelOutcome.not_found, try cancellations.requestCancelLineage(allocator, "facts-absent", 86));
    try assertCancelTime(store, first, 82);
    try assertCancelTime(store, second, 82);
    try assertCancelTime(store, root, null);
    try assertCancelTime(store, prior, 55);
    try assertEmpty(events.journal_store, root);
    try assertEmpty(events.journal_store, prior);
    try assertEmpty(events.journal_store, "facts-absent");
    try assertCancelFact(events.journal_store, first, old_token, 82);
    try assertCancelFact(events.journal_store, second, opaque_token, 82);

    // A bad semantic schema is carried as a coverage marker. This low-level
    // row may still settle or accept cancellation.
    try equal(native.RequestCancelOutcome{ .requested = 90 }, try cancellations.requestCancel(allocator, invalid, 90));
    var unavailable = try events.journal_store.entries(allocator, .{ .run_id = invalid, .limit = 8 }, null);
    defer unavailable.deinit();
    try equal(@as(usize, 1), unavailable.entries.len);
    try expect(std.mem.indexOf(u8, unavailable.entries[0].payload_json, "invalid-observation") != null);

    try expectError(error.Constraint, writer.write(.{ .context = &cancellations, .run = rollbackNested }));
    try assertCancelTime(store, linked, null);
    try assertEmpty(events.journal_store, linked);
    try equal(native.RequestCancelOutcome{ .requested = 100 }, try cancellations.requestCancel(allocator, linked, 100));
    try assertCancelFact(events.journal_store, linked, null, 100);
}

fn checkObservations(store: runs.Store, projector: native.Projector, legacy_token: []const u8) !void {
    var address = Capture.init(store, projector, first);
    defer address.deinit();
    try store.writer.write(.{ .context = &address, .run = Capture.read });
    const value = address.observation.?.value;
    try strings(first, value.execution_id);
    try strings("Fixture", value.flow_name);
    try equal(.suspended, value.status);
    try equal(@as(i64, 20), value.created_at_ms);
    try equal(@as(?i64, 21), value.started_at_ms);
    try equal(@as(?i64, null), value.finished_at_ms);
    try strings(root, value.parent_run_id.?); // Trampoline precedes the linked edge.
    try strings(root, value.lineage_id);
    try equal(@as(i64, 1), value.round_ordinal);
    try equal(.detach, value.parent_policy);
    const waiting = value.waiting.?;
    try strings("approval", waiting.reason);
    try equal(@as(?i64, 800), waiting.wake_at_ms);
    try strings(point, waiting.point.?);
    try strings(&(try crypto.Digest.standard.digest(legacy_token)), &waiting.token_digest.?);
    try strings("Approve the synthetic question?", waiting.request.object.get("prompt").?.string);
    try strings("[REDACTED]", waiting.request.object.get("apiKey").?.string);
    try strings("[REDACTED]", waiting.request.object.get("nested").?.array.items[0].object.get("note").?.string);
    const fact = address.fact.?.object;
    try strings("created", fact.get("baseline").?.string);
    try equal(@as(i64, 1), fact.get("observation").?.object.get("treeVersion").?.integer);

    var inherited = Capture.init(store, projector, linked);
    defer inherited.deinit();
    try store.writer.write(.{ .context = &inherited, .run = Capture.read });
    const saved = inherited.observation.?.value;
    try strings(alpha, saved.parent_run_id.?); // Injected JS-compatible tie order for these labels.
    try strings(linked, saved.lineage_id);
    try equal(@as(i64, 0), saved.round_ordinal);
    try equal(.cancel, saved.parent_policy);
    try expect(saved.waiting == null);

    var plugin_wait = Capture.init(store, projector, second);
    defer plugin_wait.deinit();
    try store.writer.write(.{ .context = &plugin_wait, .run = Capture.read });
    const other = plugin_wait.observation.?.value.waiting.?;
    try expect(other.point == null);
    try expect(other.request == .null);
    try strings(&(try crypto.Digest.standard.digest(opaque_token)), &other.token_digest.?);
}

const Capture = struct {
    runs_store: runs.Store,
    projector: native.Projector,
    run_id: []const u8,
    observation: ?native.OwnedObservation = null,
    arena: std.heap.ArenaAllocator = .init(allocator),
    fact: ?Json = null,

    fn init(store: runs.Store, projector: native.Projector, id: []const u8) Capture {
        return .{ .runs_store = store, .projector = projector, .run_id = id };
    }

    fn deinit(capture: *Capture) void {
        if (capture.observation) |*observed| observed.deinit();
        capture.arena.deinit();
    }

    fn read(context: ?*anyopaque, tx: *Tx) DbError!void {
        const capture: *Capture = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        var row = capture.runs_store.getInTransaction(tx, allocator, capture.run_id) catch |err| return dbError(err);
        defer row.deinit();
        if (capture.observation) |*old| old.deinit();
        capture.observation = null;
        _ = capture.arena.reset(.retain_capacity);
        capture.observation = capture.projector.observe(allocator, tx, row.row) catch |err| switch (err) {
            error.InvalidObservation => null,
            else => return dbError(err),
        };
        capture.fact = capture.projector.fact(capture.arena.allocator(), tx, row.row, .created) catch |err| return dbError(err);
    }
};

const Seed = struct {
    token: []const u8,

    fn insert(context: ?*anyopaque, tx: *Tx) DbError!void {
        const seed: *const Seed = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        for ([_][]const u8{
            "INSERT INTO flows_runs (run_id,status,created_at_ms,finished_at_ms,state_json) VALUES ('" ++ root ++ "','completed',10,11,'" ++ simple ++ "')",
            "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES ('" ++ alpha ++ "','pending',12,'" ++ simple ++ "'),('" ++ zeta ++ "','pending',12,'" ++ simple ++ "'),('" ++ linked ++ "','pending',12,'" ++ simple ++ "')",
            "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES ('" ++ invalid ++ "','pending',12,'{\"onParentExit\":\"invalid\"}')",
            "INSERT INTO flows_runs (run_id,status,created_at_ms,started_at_ms,parent_run_id,lineage_id,round_ordinal,state_json) " ++
                "VALUES ('" ++ first ++ "','suspended',20,21,'" ++ root ++ "','" ++ root ++ "',1,'{\"flowName\":\"Fixture\",\"onParentExit\":\"detach\"}')," ++
                "('" ++ second ++ "','suspended',30,31,'" ++ first ++ "','" ++ root ++ "',2,'" ++ simple ++ "')," ++
                "('" ++ prior ++ "','pending',40,NULL,'" ++ second ++ "','" ++ root ++ "',3,'" ++ simple ++ "')",
            "UPDATE flows_runs SET cancel_requested_at_ms=55 WHERE run_id='" ++ prior ++ "'",
            "INSERT INTO flows_run_parents (child_id,parent_id,seq) VALUES ('" ++ linked ++ "','" ++ zeta ++ "',1),('" ++ linked ++ "','" ++ alpha ++ "',1),('" ++ first ++ "','" ++ zeta ++ "',2)",
        }) |statement| _ = try tx.execute(statement, &.{}, null);
        _ = try tx.execute(if (tx.writer.client.dialect == .sqlite)
            "UPDATE flows_runs SET waiting_reason='approval',waiting_wake_at_ms=800,waiting_token=?1,waiting_request=?2 WHERE run_id='" ++ first ++ "'"
        else
            "UPDATE flows_runs SET waiting_reason='approval',waiting_wake_at_ms=800,waiting_token=$1,waiting_request=$2 WHERE run_id='" ++ first ++ "'", &.{
            .{ .text = seed.token },
            .{ .text = request },
        }, null);
        _ = try tx.execute("UPDATE flows_runs SET waiting_reason='plugin/review',waiting_token='" ++ opaque_token ++ "' WHERE run_id='" ++ second ++ "'", &.{}, null);
    }
};

fn rollbackNested(context: ?*anyopaque, tx: *Tx) DbError!void {
    const service: *const native.Cancellation = @ptrCast(@alignCast(context.?));
    const outcome = service.requestCancelInTransaction(tx, allocator, linked, 97) catch |err| return dbError(err);
    if (outcome != .requested) return error.InvalidStatement;
    return error.Constraint;
}

fn assertCancelTime(store: runs.Store, id: []const u8, expected: ?i64) !void {
    var read = try store.get(allocator, id);
    defer read.deinit();
    try equal(expected, read.row.cancel_requested_at_ms);
}

fn assertEmpty(store: native_journal.Store, id: []const u8) !void {
    var page = try store.entries(allocator, .{ .run_id = id, .limit = 8 }, null);
    defer page.deinit();
    try equal(@as(usize, 0), page.entries.len);
}

fn assertCancelFact(store: native_journal.Store, id: []const u8, token: ?[]const u8, at: i64) !void {
    var page = try store.entries(allocator, .{ .run_id = id, .limit = 8 }, null);
    defer page.deinit();
    try equal(@as(usize, 1), page.entries.len);
    const entry = page.entries[0];
    try strings(provenance.run_decision, entry.event_type);
    try strings("execution-facts-fixture", entry.source_id);
    try expect(std.mem.indexOf(u8, entry.payload_json, "fixture-inert-value") == null);
    try expect(std.mem.indexOf(u8, entry.payload_json, "syntheticcredential123") == null);
    const parsed = try std.json.parseFromSlice(Json, allocator, entry.payload_json, .{});
    defer parsed.deinit();
    const payload = parsed.value.object;
    try strings("cancel-requested", payload.get("decision").?.string);
    const fact = payload.get("executionFact").?.object;
    try strings("legacy", fact.get("baseline").?.string);
    const observed = fact.get("observation").?.object;
    try strings(id, observed.get("executionId").?.string);
    try equal(at, observed.get("cancelRequestedAtMs").?.integer);
    try expect(observed.get("owner") == null and observed.get("claim") == null);
    if (token) |raw| {
        try expect(std.mem.indexOf(u8, entry.payload_json, raw) == null);
        const waiting = observed.get("waiting").?.object;
        try strings(&(try crypto.Digest.standard.digest(raw)), waiting.get("tokenDigest").?.string);
    }
}

const RefuseSecond = struct {
    calls: usize = 0,

    fn time(context: ?*anyopaque, _: Io) journal.JournalError!u64 {
        const clock: *RefuseSecond = @ptrCast(@alignCast(context.?));
        clock.calls += 1;
        return if (clock.calls == 2) error.InvalidEvent else 70;
    }
};

fn asciiFolded(_: ?*anyopaque, left: []const u8, right: []const u8) std.math.Order {
    return std.ascii.orderIgnoreCase(left, right);
}

fn wallTime(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return 100;
}

fn journalTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return 100;
}

fn ignoreTransition(_: ?*anyopaque, _: *Tx, _: []const u8, _: run_model.Fact, _: runs.OwnerId, _: ?i64) DbError!void {}
fn observeWrite(_: ?*anyopaque, _: db.WriteObserver.Event, _: DbError) void {}

fn dbError(err: anyerror) DbError {
    inline for (@typeInfo(DbError).error_set.error_names.?) |name| {
        const member = @field(DbError, name);
        if (err == member) return member;
    }
    return error.InvalidStatement;
}
