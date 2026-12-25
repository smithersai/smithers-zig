//! Pinned linked-child admission on isolated SQLite and PostgreSQL.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const runs = @import("../run_store_upstream.zig");
const native = @import("../engine_store_upstream.zig");
const native_journal = @import("../journal_upstream_store.zig");
const events = @import("provenance.zig");
const journal = @import("../journal.zig");
const approval = @import("approval_conformance.zig");
const human_attempt = @import("human_attempt_conformance.zig");
const sealed_rejection = @import("sealed_rejection_conformance.zig");
const human_turn = @import("human_turn_conformance.zig");
const action_attempt = @import("action_attempt_conformance.zig");
const action_boundary = @import("action_boundary_conformance.zig");
const step_boundary_native = @import("step_boundary_native_conformance.zig");
const step_boundary_replay = @import("step_boundary_native_replay_conformance.zig");
const step_boundary_receipt = @import("step_boundary_tree_receipt_conformance.zig");
const step_boundary_copy_back = @import("step_boundary_copy_back_conformance.zig");
const step_boundary_copy_back_escrow = @import("step_boundary_copy_back_escrow_conformance.zig");
const plan_codemode_recovery = @import("plan_codemode_recovery_conformance.zig");
const step_boundary_mediation = @import("step_boundary_mediation_conformance.zig");
const action_compensation = @import("action_compensation_conformance.zig");
const step_cache_fold = @import("step_cache_fold_conformance.zig");
const step_cache_publish = @import("step_cache_publish_conformance.zig");
const step_cache_replay = @import("step_cache_replay_conformance.zig");
const plan_inputs = @import("plan_inputs_conformance.zig");
const plan_merge_store = @import("plan_merge_store_conformance.zig");
const plan_scheduler = @import("plan_scheduler_journal_conformance.zig");
const plan_selection = @import("plan_selection_store_conformance.zig");
const plan_selection_debt = @import("plan_selection_debt_sql_conformance.zig");
const plan_result = @import("plan_result_executor_conformance.zig");
const plan_boundary = @import("plan_boundary_executor_conformance.zig");
const plan_compensation = @import("plan_compensation_executor_conformance.zig");
const waiting_state = @import("waiting_state_conformance.zig");
const migrations = @import("../migrations.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = db.DatabaseError;
const Tx = db.Transaction;
const testing = std.testing;
const actor: runs.OwnerId = .{ .host_id = "fixture-host", .pid = 3, .nonce = "fixture-owner" };
const clock_ms: i64 = 500;
const run_state = "{\"version\":1,\"flowName\":\"Root\",\"payload\":{}}";
const observer: db.WriteObserver = .{ .context = null, .event = observe };

pub fn run(allocator: Allocator, io: Io, sqlite_path: []const u8, postgres_path: []const u8, socket_dir: []const u8, port: u16) !void {
    try runSqlite(allocator, io, sqlite_path);
    try runPostgres(allocator, io, postgres_path, socket_dir, port);
}

pub fn runSqlite(allocator: Allocator, io: Io, library: []const u8) !void {
    var dynamic = try sqlite.Library.open(library);
    defer dynamic.close();
    var memory = try sqlite.Connection.open(&dynamic, io, ":memory:", .{});
    defer memory.close() catch |err| std.log.err("engine fixture SQLite close: {s}", .{@errorName(err)});
    var writer: db.DurableWriter = .{ .client = memory.service(), .allocator = allocator, .io = io, .observer = observer };
    _ = try writer.client.execute(allocator, io, "PRAGMA foreign_keys=ON", &.{}, null);
    try contract(allocator, &writer);
    try step_cache_publish.verify(&writer);
    try step_cache_replay.verify(&writer);
    try plan_result.verifyCache(&writer);
    try action_boundary.verify(&writer);
    try action_compensation.verify(&writer);
    try plan_boundary.verify(&writer);
    try plan_compensation.verify(&writer);
    try waiting_state.verify(&writer);
    try native.migrations.testing.runSqlite(allocator, io, &dynamic);
    if (@import("builtin").is_test) {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        try step_boundary_native.verify(&writer, tmp.dir);
        try step_boundary_replay.verify(&writer, tmp.dir);
        try step_boundary_receipt.verify(&writer, tmp.dir);
        try step_boundary_copy_back.verify(&writer, tmp.dir);
        try step_boundary_copy_back_escrow.verify(&writer, tmp.dir);
        try plan_codemode_recovery.verify(&writer, tmp.dir);
        try step_boundary_mediation.verify(&writer, tmp.dir);
        try native.step_boundary_codemode.verify(&writer, tmp.dir, null);
        try native.plan_codemode_executor.verify(&writer, tmp.dir, null);
        const path = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}/approval-race.db", .{ testing.TmpDir.parent_dir_path, tmp.sub_path }, 0);
        defer allocator.free(path);
        try approval.runSqliteContention(allocator, io, &dynamic, path);
        const reopened_path = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}/turn-reopen.db", .{ testing.TmpDir.parent_dir_path, tmp.sub_path }, 0);
        defer allocator.free(reopened_path);
        try human_turn.verifySqliteFile(allocator, io, &dynamic, reopened_path);
        const attempt_path = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}/action-attempt.db", .{ testing.TmpDir.parent_dir_path, tmp.sub_path }, 0);
        defer allocator.free(attempt_path);
        try action_attempt.verifySqliteFile(allocator, io, &dynamic, attempt_path);
        const cache_path = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}/step-cache-fold.db", .{ testing.TmpDir.parent_dir_path, tmp.sub_path }, 0);
        defer allocator.free(cache_path);
        try step_cache_fold.verifySqliteRestart(allocator, io, &dynamic, cache_path);
        const escrow_path = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}/escrow-restart.db", .{ testing.TmpDir.parent_dir_path, tmp.sub_path }, 0);
        defer allocator.free(escrow_path);
        try step_boundary_copy_back_escrow.verifySqliteFile(allocator, io, &dynamic, escrow_path, tmp.dir);
        const migration_path = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}/engine-migration.db", .{ testing.TmpDir.parent_dir_path, tmp.sub_path }, 0);
        defer allocator.free(migration_path);
        try native.migrations.testing.runSqliteFile(allocator, io, &dynamic, migration_path);
    }
}

pub fn runPostgres(allocator: Allocator, io: Io, library: []const u8, socket_dir: []const u8, port: u16) !void {
    var dynamic = try postgres.Library.open(library);
    defer dynamic.close();
    var options: postgres.Options = .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&dynamic, allocator, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(allocator, io, "CREATE SCHEMA engine_parent_fixture", &.{}, null);
    }
    options.schema = "engine_parent_fixture";
    var connection = try postgres.Connection.open(&dynamic, allocator, io, .system, options);
    defer connection.close();
    var writer: db.DurableWriter = .{ .client = connection.service(), .allocator = allocator, .io = io, .observer = observer };
    try contract(allocator, &writer);
    options.writer_lock_timeout_ms = 10_000;
    var peer = try postgres.Connection.open(&dynamic, allocator, io, .system, options);
    defer peer.close();
    options.read_only = true;
    var inspector = try postgres.Connection.open(&dynamic, allocator, io, .system, options);
    defer inspector.close();
    var other: db.DurableWriter = .{ .client = peer.service(), .allocator = allocator, .io = io, .observer = observer };
    try compete(allocator, &writer, &other, inspector.service(), .duplicate);
    try compete(allocator, &writer, &other, inspector.service(), .opposite);
    try competeDeferred(allocator, &writer, &other, inspector.service());
    try plan_selection.verifyCompetition(&writer, &other);
    try approval.runPostgresContention(&writer, &other, inspector.service());
    try human_turn.verifyReopen(&writer, &other);
    var reader: db.DurableWriter = .{ .client = inspector.service(), .allocator = allocator, .io = io, .observer = observer };
    try action_attempt.verifyReader(&reader);
    try step_cache_fold.verifyPostgresConcurrency(&writer, other.client, inspector.service());
    // Publisher refusal coverage commits a rewind marker. Run the clean
    // history fold fixture first so it reaches the controlled page boundary.
    try step_cache_publish.verify(&writer);
    try step_cache_publish.verifyCompetition(&writer, &other);
    try step_cache_replay.verify(&writer);
    try step_cache_replay.verifyCompetition(&writer, &other);
    try plan_result.verifyCache(&writer);
    try action_boundary.verify(&writer);
    try action_boundary.verifyReopen(&writer, &other);
    try action_compensation.verify(&writer);
    try plan_boundary.verify(&writer);
    try plan_compensation.verify(&writer);
    try waiting_state.verify(&writer);
    try waiting_state.verifyCompetition(&writer, &other);
    if (@import("builtin").is_test) {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        try step_boundary_native.verify(&writer, tmp.dir);
        try step_boundary_replay.verify(&writer, tmp.dir);
        try step_boundary_receipt.verify(&writer, tmp.dir);
        try step_boundary_copy_back.verify(&writer, tmp.dir);
        try step_boundary_copy_back_escrow.verify(&writer, tmp.dir);
        try plan_codemode_recovery.verify(&writer, tmp.dir);
        try step_boundary_mediation.verify(&writer, tmp.dir);
        try native.step_boundary_codemode.verify(&writer, tmp.dir, null);
        try native.plan_codemode_executor.verify(&writer, tmp.dir, null);
    }
    options.read_only = false;
    try native.migrations.testing.runPostgres(allocator, io, &dynamic, options);
}

pub fn runSandboxSqlite(allocator: Allocator, io: Io, library: []const u8, private: Io.Dir, sandbox: *const @import("../codemode/linux.zig").Sandbox) !void {
    var dynamic = try sqlite.Library.open(library);
    defer dynamic.close();
    var memory = try sqlite.Connection.open(&dynamic, io, ":memory:", .{});
    defer memory.close() catch |err| std.log.err("sandbox fixture SQLite close: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = memory.service(), .allocator = allocator, .io = io, .observer = observer };
    _ = try writer.client.execute(allocator, io, "PRAGMA foreign_keys=ON", &.{}, null);
    var migrated = try native.migrations.run(allocator, &writer, .{ .additional_sets = &.{native.step_cache_fold.migrations} });
    defer migrated.deinit();
    try native.step_boundary_codemode.verify(&writer, private, sandbox);
    try native.plan_codemode_executor.verify(&writer, private, sandbox);
}

fn contract(allocator: Allocator, writer: *db.DurableWriter) !void {
    var migrated = try native.migrations.run(allocator, writer, .{ .additional_sets = &.{native.step_cache_fold.migrations} });
    defer migrated.deinit();
    try testing.expectEqual(@as(usize, 24), migrated.entries.len);
    const core = try std.mem.concat(allocator, migrations.Entry, &.{ migrated.entries[0..11], migrated.entries[13..] });
    defer allocator.free(core);
    try native.migrations.testing.checkFresh(writer, core);
    try native.waits.testing.run(writer);
    try approval.run(writer);
    try human_attempt.run(writer);
    try sealed_rejection.verify(writer);
    try human_turn.verify(writer);
    try action_attempt.verify(writer);
    try step_cache_fold.verify(writer);
    try plan_inputs.verify(writer);
    try plan_scheduler.verify(writer);
    try plan_scheduler.verifyDeviations(writer);
    try plan_scheduler.verifySelection(writer);
    try plan_selection.verify(writer);
    try plan_selection_debt.verify(writer);
    try @import("../plan_store.zig").testing.verify(writer);
    try plan_merge_store.verify(writer);
    try native.plan_merge_commit.testing.verify(writer);
    try plan_result.verify(writer);
    var failure = false;
    const engine: native.Engine = .{
        .edges = .{ .writer = writer },
        .runs = .{ .writer = writer, .clock = .{ .context = null, .now_ms = now }, .consensus = .sql, .transitions = .{ .context = null, .record = observeLease } },
        .provenance = .{
            .journal_store = .{ .writer = writer, .consensus = .sql },
            .source_id = "fixture-driver",
            .services = .{ .clock = .{ .context = null, .now = journalTime }, .redactor = .structural, .digest = .standard },
            .facts = .{ .context = &failure, .project = fact },
        },
    };
    try testing.expectEqual(.created, try engine.runs.apply("root", .{ .create = run_state }));
    try testing.expectEqual(.created, try engine.runs.apply("diamond", .{ .create = run_state }));
    try testing.expectEqual(.created, try engine.runs.apply("fork", .{ .create_with_options = .{ .state_json = run_state, .options = .{ .parent_run_id = "root" } } }));
    try testing.expectEqual(@as(usize, 0), try edgeCount(allocator, engine.edges, "fork", .parents));
    try expectEffective(writer, "fork", "root");

    const admission = linked("child", "root", "{\"version\":1,\"flowName\":\"Child\",\"parentExecutionId\":\"root\",\"payload\":{\"password\":\"mask-fixture\"}}");
    const first = try engine.registerLinkedChild(allocator, admission, null);
    try testing.expect(first.created and first.edge == .recorded);
    try testing.expectEqual(@as(i64, 1), first.edge.recorded.seq);
    try expectEffective(writer, "child", "root");
    var child = try engine.runs.get(allocator, "child");
    defer child.deinit();
    try testing.expect(child.row.parent_run_id == null);
    try testing.expectEqualStrings("child", child.row.lineage_id.?);
    try testing.expectEqual(@as(?i64, 0), child.row.round_ordinal);
    const repeated = try engine.registerLinkedChild(allocator, admission, null);
    try testing.expect(!repeated.created and repeated.edge == .existing);
    try testing.expectEqualDeep(first.edge.recorded, repeated.edge.existing);

    var entries = try engine.provenance.journal_store.entries(allocator, .{ .run_id = "child", .limit = 16 }, null);
    defer entries.deinit();
    try testing.expectEqual(@as(usize, 2), entries.entries.len);
    try expectDecision(allocator, entries.entries[0], "created", "root", "created");
    try expectDecision(allocator, entries.entries[1], "parent-recorded", "root", "legacy");
    try testing.expect(std.mem.indexOf(u8, entries.entries[0].payload_json, "mask-fixture") == null);
    var parent_entries = try engine.provenance.journal_store.entries(allocator, .{ .run_id = "root", .limit = 16 }, null);
    defer parent_entries.deinit();
    try testing.expectEqual(@as(usize, 1), parent_entries.entries.len);
    const spawn = parent_entries.entries[0];
    try testing.expectEqualStrings(events.effect_boundary, spawn.event_type);
    try testing.expectEqualStrings("fixture-driver:effect:root:spawn:child:succeeded", spawn.source_id);
    try testing.expectEqual(@as(journal.SourceSeq, 0), spawn.source_seq);
    const payload = try std.json.parseFromSlice(std.json.Value, allocator, spawn.payload_json, .{});
    defer payload.deinit();
    const effect = payload.value.object.get("effect").?.object;
    try testing.expectEqualStrings("root:spawn:child", effect.get("id").?.string);
    try testing.expectEqualStrings("smithers-journal-lineage/v1:[\"root\"]", effect.get("lineageId").?.string);
    try testing.expectEqualStrings(events.spawn_kind, effect.get("kind").?.string);
    try testing.expect(!effect.get("output").?.object.get("attached").?.bool);

    var conflicting = admission;
    conflicting.parent_id = "diamond";
    conflicting.child.create_or_join.create.state_json = run_state;
    try testing.expectError(error.ExecutionIdentityConflict, engine.registerLinkedChild(allocator, conflicting, null));
    try testing.expectEqual(@as(usize, 0), try edgeCount(allocator, engine.edges, "diamond", .children));
    const second = try engine.registerLinkedChild(allocator, .{ .child_id = "child", .parent_id = "diamond", .child = .existing }, null);
    try testing.expect(second.edge == .recorded and !second.created);
    var current = try engine.runs.get(allocator, "child");
    defer current.deinit();
    try testing.expect(current.row.position.revision > child.row.position.revision);
    try expectEffective(writer, "child", "root");
    var parents = try engine.edges.runParents(allocator, "child");
    defer parents.deinit();
    try testing.expectEqualStrings("root", parents.edges[0].parent_id);
    try testing.expectEqualStrings("diamond", parents.edges[1].parent_id);

    const grandchild = linked("grand", "child", "{\"version\":1,\"flowName\":\"Leaf\",\"parentExecutionId\":\"child\",\"payload\":null}");
    _ = try engine.registerLinkedChild(allocator, grandchild, null);
    var cycle: ?native.OwnedPath = null;
    defer if (cycle) |*cycle_path| cycle_path.deinit();
    try testing.expectError(error.RunParentCycleError, engine.registerLinkedChild(allocator, .{ .child_id = "root", .parent_id = "grand", .child = .existing }, &cycle));
    try testing.expectEqual(@as(usize, 3), cycle.?.ids.len);
    for ([_][]const u8{ "root", "child", "grand" }, cycle.?.ids) |id, actual| try testing.expectEqualStrings(id, actual);
    try testing.expectEqual(@as(usize, 0), try edgeCount(allocator, engine.edges, "root", .parents));
    try testing.expectError(error.RunParentCycleError, engine.edges.recordRunParent(allocator, "self", "self", null));
    try testing.expectError(error.NotFoundRow, engine.registerLinkedChild(allocator, .{ .child_id = "missing", .parent_id = "root", .child = .existing }, null));
    try testing.expectEqual(@as(usize, 1), try edgeCount(allocator, engine.edges, "root", .children));
    var small = engine.edges;
    small.limits.max_vertices = 1;
    try testing.expectError(error.AncestryLimitExceeded, small.recordRunParent(allocator, "root", "grand", null));

    try testing.expectEqual(.created, try engine.runs.apply("root-later", .{ .create_with_options = .{
        .state_json = run_state,
        .options = .{ .parent_run_id = "root", .lineage_id = "root", .round_ordinal = 1 },
    } }));
    _ = try engine.registerLinkedChild(allocator, .{ .child_id = "grand", .parent_id = "root-later", .child = .existing }, null);
    var scope: FixtureScope = .{ .engine = engine, .allocator = allocator };
    try writer.write(.{ .context = &scope, .run = FixtureScope.descendants });
    try testing.expect(scope.saw_descendants);

    try cancellation(allocator, engine);
    failure = true;
    try testing.expectError(error.DatabaseIo, engine.registerLinkedChild(allocator, linked("refused", "root", "{\"version\":1,\"flowName\":\"Refused\",\"parentExecutionId\":\"root\",\"payload\":null}"), null));
    failure = false;
    try testing.expectError(error.NotFoundRow, engine.runs.get(allocator, "refused"));
    try testing.expectEqual(@as(usize, 0), try edgeCount(allocator, engine.edges, "refused", .parents));
    try testing.expectEqual(@as(usize, 0), try journalCount(allocator, engine.provenance.journal_store, "refused"));
    try testing.expectEqual(@as(usize, 1), try journalCount(allocator, engine.provenance.journal_store, "root"));
    try testing.expectError(error.Canceled, writer.write(.{ .context = &scope, .run = FixtureScope.rollback }));
    try testing.expect(scope.saw_tentative);
    try testing.expectError(error.NotFoundRow, engine.runs.get(allocator, "tentative"));
    try testing.expectEqual(@as(usize, 0), try edgeCount(allocator, engine.edges, "tentative", .parents));
    try testing.expectEqual(@as(usize, 0), try journalCount(allocator, engine.provenance.journal_store, "tentative"));
    try testing.expectEqual(@as(usize, 1), try journalCount(allocator, engine.provenance.journal_store, "root"));

    try engine.edges.removeRunParentsForRun("root");
    try expectEffective(writer, "child", "diamond");
    try expectEffective(writer, "fork", "root");
    try writer.write(.{ .context = null, .run = deleteDiamond });
    try expectEffective(writer, "child", null);
}

const FixtureScope = struct {
    engine: native.Engine,
    allocator: Allocator,
    saw_descendants: bool = false,
    saw_tentative: bool = false,

    fn descendants(context: ?*anyopaque, tx: *Tx) Error!void {
        const fixture: *FixtureScope = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        var result = fixture.engine.descendantsInTransaction(tx, fixture.allocator, "root") catch return error.InvalidTransaction;
        defer result.deinit();
        if (result.ids.len != 3) return error.Schema;
        for ([_][]const u8{ "root-later", "child", "grand" }, result.ids) |want, actual| {
            if (!std.mem.eql(u8, want, actual)) return error.Schema;
        }
        fixture.saw_descendants = true;
    }

    fn rollback(context: ?*anyopaque, tx: *Tx) Error!void {
        const fixture: *FixtureScope = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const input = linked("tentative", "root", "{\"version\":1,\"flowName\":\"Tentative\",\"parentExecutionId\":\"root\",\"payload\":null}");
        const result = fixture.engine.registerLinkedChildInTransaction(tx, fixture.allocator, input, null) catch return error.InvalidTransaction;
        var edges = fixture.engine.edges.runParentsInTransaction(tx, fixture.allocator, input.child_id) catch return error.InvalidTransaction;
        defer edges.deinit();
        if (!result.created or result.edge != .recorded or edges.edges.len != 1) return error.InvalidTransaction;
        fixture.saw_tentative = true;
        return error.Canceled;
    }
};

fn cancellation(allocator: Allocator, engine: native.Engine) !void {
    try testing.expectEqual(.created, try engine.runs.apply("cancel-parent", .{ .create = run_state }));
    const intent = try engine.runs.apply("cancel-parent", .{ .request_cancel = 80 });
    try testing.expect(intent.request_cancel == .requested);
    const detached = linked("detached", "cancel-parent", "{\"version\":1,\"flowName\":\"Leaf\",\"parentExecutionId\":\"cancel-parent\",\"onParentExit\":\"detach\",\"payload\":null}");
    const saved = try engine.registerLinkedChild(allocator, detached, null);
    try testing.expectEqual(@as(?i64, 80), saved.inherited_cancellation_at_ms);
    var read = try engine.runs.get(allocator, "detached");
    defer read.deinit();
    try testing.expectEqual(@as(?i64, 80), read.row.cancel_requested_at_ms);
    try testing.expectEqual(@as(usize, 3), try journalCount(allocator, engine.provenance.journal_store, "detached"));
    try testing.expectEqual(.created, try engine.runs.apply("completed-parent", .{ .create = run_state }));
    const claimed = try engine.runs.apply("completed-parent", .{ .claim_and_own = .{ .claim = .{ .expected = .{}, .claimant = actor, .now_ms = clock_ms } } });
    try testing.expect(claimed.claim_and_own == .activated);
    const released = try engine.runs.apply("completed-parent", .{ .release = .{ .owner = actor, .to = .completed } });
    try testing.expect(released.release == .transitioned);
    const attached = linked("late-attached", "completed-parent", "{\"version\":1,\"flowName\":\"Leaf\",\"parentExecutionId\":\"completed-parent\",\"payload\":null}");
    try testing.expectEqual(@as(?i64, clock_ms), (try engine.registerLinkedChild(allocator, attached, null)).inherited_cancellation_at_ms);
    const detached_late = linked("late-detached", "completed-parent", "{\"version\":1,\"flowName\":\"Leaf\",\"parentExecutionId\":\"completed-parent\",\"payload\":null,\"onParentExit\":\"detach\"}");
    try testing.expect((try engine.registerLinkedChild(allocator, detached_late, null)).inherited_cancellation_at_ms == null);
}

fn deleteDiamond(_: ?*anyopaque, tx: *Tx) Error!void {
    _ = try tx.execute("DELETE FROM flows_runs WHERE run_id='diamond'", &.{}, null);
}

fn expectEffective(writer: *db.DurableWriter, id: []const u8, expected: ?[]const u8) !void {
    const sql = if (writer.client.dialect == .postgres) "SELECT execution_parent_id FROM flows_runs WHERE run_id=$1" else "SELECT execution_parent_id FROM flows_runs WHERE run_id=?1";
    const Reading = struct {
        expected: ?[]const u8,
        found: bool = false,

        fn capture(context: ?*anyopaque, row: []const db.Field) Error!void {
            const reading: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            if (reading.found or row.len != 1) return error.Schema;
            if (reading.expected) |parent| {
                if (row[0].value != .text or !std.mem.eql(u8, parent, row[0].value.text)) return error.Schema;
            } else if (row[0].value != .null) return error.Schema;
            reading.found = true;
        }
    };
    var reading: Reading = .{ .expected = expected };
    try writer.query(sql, &.{.{ .text = id }}, .{ .context = &reading, .row = Reading.capture });
    try testing.expect(reading.found);
}

fn expectDecision(allocator: Allocator, entry: journal.Entry, decision: []const u8, parent: []const u8, baseline: []const u8) !void {
    try testing.expectEqualStrings(events.run_decision, entry.event_type);
    const payload = try std.json.parseFromSlice(std.json.Value, allocator, entry.payload_json, .{});
    defer payload.deinit();
    const fields = payload.value.object;
    try testing.expectEqualStrings(decision, fields.get("decision").?.string);
    try testing.expectEqualStrings(parent, fields.get("parentExecutionId").?.string);
    try testing.expectEqualStrings(baseline, fields.get("executionFact").?.object.get("baseline").?.string);
}

fn linked(child: []const u8, parent: []const u8, json: []const u8) native.Admission {
    return .{ .child_id = child, .parent_id = parent, .child = .{ .create_or_join = .{
        .create = .{ .state_json = json, .options = .{ .lineage_id = child, .round_ordinal = 0 } },
        .join = .{ .context = null, .verify = verifyExactFixture },
    } } };
}

fn verifyExactFixture(_: ?*anyopaque, _: *Tx, _: Allocator, current: runs.Row, request: runs.CreateRequest) error{ExecutionIdentityConflict}!void {
    if (!std.mem.eql(u8, current.state_json, request.state_json)) return error.ExecutionIdentityConflict;
}

fn fact(context: ?*anyopaque, _: *Tx, scratch: Allocator, row: runs.Row, baseline: native.Baseline) Error!std.json.Value {
    const failure: *const bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (failure.* and baseline == .legacy) return error.DatabaseIo;
    return events.object(scratch, &.{
        .{ "version", .{ .integer = 1 } },
        .{ "baseline", .{ .string = @tagName(baseline) } },
        .{ "observation", try events.object(scratch, &.{
            .{ "executionId", .{ .string = row.run_id } },
            .{ "status", .{ .string = @tagName(row.snapshot.status) } },
            .{ "cancelRequestedAtMs", if (row.cancel_requested_at_ms) |ms| .{ .integer = ms } else .null },
        }) },
    });
}

fn edgeCount(allocator: Allocator, store: native.Store, id: []const u8, direction: enum { parents, children }) !usize {
    var result = if (direction == .parents) try store.runParents(allocator, id) else try store.runChildren(allocator, id);
    defer result.deinit();
    return result.edges.len;
}

fn journalCount(allocator: Allocator, store: native_journal.Store, id: []const u8) !usize {
    var result = try store.entries(allocator, .{ .run_id = id, .limit = 16 }, null);
    defer result.deinit();
    return result.entries.len;
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: Error) void {}
fn observeLease(_: ?*anyopaque, _: *Tx, _: []const u8, _: @import("../run_store_upstream/model.zig").Fact, _: runs.OwnerId, _: ?i64) Error!void {}

fn now(_: ?*anyopaque, io: Io) runs.RunStoreError!i64 {
    try io.checkCancel();
    return clock_ms;
}

fn journalTime(_: ?*anyopaque, io: Io) journal.JournalError!u64 {
    try io.checkCancel();
    return clock_ms;
}

fn compete(allocator: Allocator, primary: *db.DurableWriter, peer: *db.DurableWriter, inspector: db.SqlClient, scenario: enum { duplicate, opposite }) !void {
    const io = primary.io;
    const first: native.Store = .{ .writer = primary };
    const second: native.Store = .{ .writer = peer };
    var hold: Held = .{
        .store = first,
        .allocator = allocator,
        .child = if (scenario == .duplicate) "race-child" else "race-forward",
        .parent = if (scenario == .duplicate) "race-parent" else "race-reverse",
    };
    var staged = try io.concurrent(Held.record, .{&hold});
    defer _ = staged.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("first competing edge: {s}", .{@errorName(err)}),
    };
    try hold.inserted.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(3) } });
    const second_child = if (scenario == .duplicate) hold.child else hold.parent;
    const second_parent = if (scenario == .duplicate) hold.parent else hold.child;
    var pending = try io.concurrent(native.Store.recordRunParent, .{ second, allocator, second_child, second_parent, @as(?*?native.OwnedPath, null) });
    defer _ = pending.cancel(io) catch |err| switch (err) {
        error.Canceled, error.RunParentCycleError => {},
        else => std.log.err("second competing edge: {s}", .{@errorName(err)}),
    };
    try expectBlocked(allocator, io, inspector, hold.pid.?);
    hold.release.set(io);
    try staged.await(io);
    if (scenario == .duplicate) {
        const duplicate = try pending.await(io);
        try testing.expectEqualDeep(hold.outcome.?.recorded, duplicate.existing);
        try testing.expectEqual(@as(usize, 1), try edgeCount(allocator, first, hold.child, .parents));
        return;
    }
    try testing.expectError(error.RunParentCycleError, pending.await(io));
    try testing.expectEqual(@as(usize, 0), try edgeCount(allocator, second, second_child, .parents));
}

fn competeDeferred(allocator: Allocator, primary: *db.DurableWriter, peer: *db.DurableWriter, inspector: db.SqlClient) !void {
    const io = primary.io;
    const first: native.waits.Store = .{ .writer = primary, .digest = .standard, .clock = .real };
    const second: native.waits.Store = .{ .writer = peer, .digest = .standard, .clock = .real };
    var hold: HeldCompletion = .{ .store = first, .allocator = allocator };
    var staged = try io.concurrent(HeldCompletion.record, .{&hold});
    defer _ = staged.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("winning deferred fixture: {s}", .{@errorName(err)}),
    };
    try hold.inserted.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(3) } });
    const request: native.waits.Command = .{ .complete_deferred = .{
        .address = HeldCompletion.address,
        .exit_json = "false",
        .completed_at_ms = 502,
    } };
    var pending = try io.concurrent(native.waits.Store.apply, .{ second, allocator, request });
    var pending_settled = false;
    defer if (!pending_settled) {
        if (pending.cancel(io)) |outcome| {
            var owned = outcome;
            owned.deinit();
        } else |err| switch (err) {
            error.Canceled => {},
            else => std.log.err("competing deferred fixture: {s}", .{@errorName(err)}),
        }
    };
    try expectBlocked(allocator, io, inspector, hold.pid.?);
    hold.release.set(io);
    try staged.await(io);
    const result = pending.await(io);
    pending_settled = true;
    var replay = try result;
    defer replay.deinit();
    const existing = replay.value.complete_deferred.existing;
    try testing.expectEqualStrings("true", existing.row.exit_json);
    try testing.expectEqual(@as(i64, 501), existing.row.completed_at_ms);
}

const HeldCompletion = struct {
    store: native.waits.Store,
    allocator: Allocator,
    inserted: Io.Event = .unset,
    release: Io.Event = .unset,
    pid: ?i64 = null,

    const address: native.waits.DeferredAddress = .{ .execution_id = "root", .flow_name = "Root", .deferred_name = "race" };

    fn record(writing: *HeldCompletion) Error!void {
        return writing.store.writer.write(.{ .context = writing, .run = hold });
    }

    fn hold(context: ?*anyopaque, tx: *Tx) Error!void {
        const writing: *HeldCompletion = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const store = writing.store.inTransaction(tx) catch return error.InvalidTransaction;
        var outcome = store.apply(writing.allocator, .{ .complete_deferred = .{ .address = address, .exit_json = "true", .completed_at_ms = 501 } }) catch return error.InvalidTransaction;
        defer outcome.deinit();
        if (outcome.value.complete_deferred != .completed) return error.InvalidTransaction;
        _ = try tx.execute("SELECT pg_catalog.pg_backend_pid()", &.{}, .{ .context = &writing.pid, .row = oneInteger });
        if (writing.pid == null) return error.Schema;
        writing.inserted.set(tx.writer.io);
        try writing.release.wait(tx.writer.io);
    }
};

fn expectBlocked(allocator: Allocator, io: Io, inspector: db.SqlClient, pid: i64) !void {
    const deadline = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(3) });
    const query = "SELECT count(*) FROM pg_catalog.pg_locks waiting JOIN pg_catalog.pg_locks blocker" ++
        " ON waiting.locktype=blocker.locktype AND waiting.classid=blocker.classid AND waiting.objid=blocker.objid" ++
        " AND waiting.objsubid=blocker.objsubid AND waiting.database=blocker.database" ++
        " WHERE waiting.locktype='advisory' AND NOT waiting.granted AND blocker.granted AND blocker.pid=$1";
    while (true) {
        var waiting: ?i64 = null;
        _ = try inspector.execute(allocator, io, query, &.{.{ .integer = pid }}, .{ .context = &waiting, .row = oneInteger });
        if (waiting == 1) return;
        if (deadline.untilNow(io).raw.nanoseconds >= 0) return error.CompetingWriterDidNotWait;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
}

const Held = struct {
    store: native.Store,
    allocator: Allocator,
    child: []const u8,
    parent: []const u8,
    inserted: Io.Event = .unset,
    release: Io.Event = .unset,
    pid: ?i64 = null,
    outcome: ?native.RecordRunParentOutcome = null,

    fn record(writing: *Held) Error!void {
        return writing.store.writer.write(.{ .context = writing, .run = hold });
    }

    fn hold(context: ?*anyopaque, tx: *Tx) Error!void {
        const writing: *Held = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        writing.outcome = writing.store.recordRunParentInTransaction(tx, writing.allocator, writing.child, writing.parent, null) catch return error.InvalidTransaction;
        if (writing.outcome.? != .recorded) return error.InvalidTransaction;
        _ = try tx.execute("SELECT pg_catalog.pg_backend_pid()", &.{}, .{ .context = &writing.pid, .row = oneInteger });
        if (writing.pid == null) return error.Schema;
        writing.inserted.set(tx.writer.io);
        try writing.release.wait(tx.writer.io);
    }
};

fn oneInteger(context: ?*anyopaque, fields: []const db.Field) Error!void {
    const value: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (fields.len != 1 or fields[0].value != .integer or value.* != null) return error.Schema;
    value.* = fields[0].value.integer;
}
