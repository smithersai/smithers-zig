//! Verifies the same persisted plan contract on the physical SQL adapters.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const migrations = @import("../migrations.zig");
const plan = @import("../plan.zig");
const failures = @import("failure.zig");
const fixtures = @import("fixtures.zig");
const model = @import("model.zig");
const schema = @import("migrations.zig");
const sql = @import("sql.zig");
const testing = std.testing;
const Allocator = std.mem.Allocator;

pub fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    var first_pass = try migrations.run(allocator, writer, &.{schema.set});
    defer first_pass.deinit();
    const expected = [_]migrations.Entry{
        .{ .id = 4001, .name = "plan_initial" },
        .{ .id = 4002, .name = "plan_append_only_hardening" },
        .{ .id = 4003, .name = "plan_forward_only_identity" },
        .{ .id = 4004, .name = "plan_remove_redundant_index" },
    };
    try testing.expectEqual(expected.len, first_pass.entries.len);
    for (expected, first_pass.entries) |want, actual| {
        try testing.expectEqual(want.id, actual.id);
        try testing.expectEqualStrings(want.name, actual.name);
    }
    var replayed = try migrations.run(allocator, writer, &.{schema.set});
    defer replayed.deinit();
    try testing.expectEqual(@as(usize, 0), replayed.entries.len);

    var slot: failures.Diagnostics = .{};
    const store: sql.Store = .{ .writer = writer, .digest = .standard, .diagnostics = &slot };
    var base = try plan.compile(allocator, .standard, .{
        .plan_id = "native-plan-store",
        .flow = "review",
        .nodes = &.{.{ .id = "source", .material = .{ .body = .{ .string = "first" } } }},
    });
    defer base.deinit();
    var next = try plan.append(base, allocator, .standard, &.{.{
        .id = "dynamic",
        .material = .{ .body = .null, .inputs = &.{.{ .ref = .{ .from = "source" } }} },
    }});
    defer next.deinit();
    var divergent = try plan.compile(allocator, .standard, .{
        .plan_id = base.plan_id,
        .flow = base.flow,
        .nodes = &.{.{ .id = "source", .material = .{ .body = .{ .string = "changed" } } }},
    });
    defer divergent.deinit();
    try testing.expect((try store.get(allocator, base.plan_id)) == null);
    const skipped = "plan native-plan-store was never recorded, or generation 1 was skipped or moved under the append";
    try testing.expectError(error.Constraint, store.append(allocator, next));
    try expectMessage(slot, skipped, null);
    try testing.expectError(error.Constraint, store.append(allocator, base));
    try testing.expectError(error.InvalidPlan, store.record(allocator, next, 0));
    try testing.expectError(error.Constraint, store.record(allocator, base, 1 << 53));
    const service = store.service();
    try testing.expectEqual(.recorded, try service.record(allocator, writer.io, base, 100));
    try testing.expectError(error.Constraint, store.append(allocator, base));
    try expectMessage(slot, "plan native-plan-store was never recorded, or generation 0 was skipped or moved under the append", null);

    const Rollback = struct {
        store: sql.Store,
        plan: plan.Plan,
        saw_gen: bool = false,

        fn apply(ctx: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            const state: *@This() = @ptrCast(@alignCast(ctx orelse return error.InvalidStatement));
            const alloc = tx.writer.allocator;
            state.store.appendInTransaction(alloc, tx, state.plan) catch |err| return report(err);
            var found = (state.store.getInTransaction(alloc, tx, state.plan.plan_id) catch |err| return report(err)) orelse return error.Schema;
            defer found.deinit();
            state.saw_gen = found.generation == 1 and found.nodes.len == 2;
            return error.Constraint;
        }

        fn report(err: model.PlanStoreError) db.DatabaseError {
            std.log.err("plan transaction fixture: {t}", .{err});
            return error.Schema;
        }
    };
    var staged: Rollback = .{ .store = store, .plan = next };
    try testing.expectError(error.Constraint, writer.write(.{ .context = &staged, .run = Rollback.apply }));
    try testing.expect(staged.saw_gen);
    var current = (try store.get(allocator, base.plan_id)) orelse return error.TestUnexpectedResult;
    defer current.deinit();
    try testing.expectEqual(base.digest, current.digest);
    try testing.expectEqual(@as(usize, 1), current.nodes.len);

    var conflicting_prefix = try plan.append(divergent, allocator, .standard, &.{.{
        .id = "other",
        .material = .{ .body = .null },
    }});
    defer conflicting_prefix.deinit();
    try testing.expectError(error.Constraint, store.append(allocator, conflicting_prefix));
    try store.append(allocator, next);
    try testing.expectError(error.Constraint, store.append(allocator, next));
    try expectMessage(slot, skipped, null);
    var sibling = try plan.append(base, allocator, .standard, &.{.{ .id = "sibling", .material = .{ .body = .null } }});
    defer sibling.deinit();
    var strayed = try plan.append(sibling, allocator, .standard, &.{.{ .id = "after", .material = .{ .body = .null } }});
    defer strayed.deinit();
    try testing.expectError(error.Constraint, store.append(allocator, strayed));
    try expectMessage(slot, "plan native-plan-store recorded plan's nodes diverge from the plan this append was grown from", null);
    try testing.expectEqual(.existing_same, try store.record(allocator, base, 200));
    const conflict = try store.record(allocator, divergent, 200);
    try testing.expectEqual(next.digest, conflict.conflict.digest);

    _ = try exec(writer, "INSERT INTO flows_plan_edges VALUES ('native-plan-store','invented','dynamic')");
    var grown = (try service.get(allocator, writer.io, base.plan_id)) orelse return error.TestUnexpectedResult;
    defer grown.deinit();
    try testing.expectEqual(next.digest, grown.digest);
    try testing.expectEqual(@as(usize, 1), grown.nodes[1].depends_on.len);
    try testing.expectEqualStrings("source", grown.nodes[1].depends_on[0]);
    try testing.expectError(error.Constraint, exec(writer, "UPDATE flows_plans SET plan_id='moved',generation=2 WHERE plan_id='native-plan-store'"));
    try testing.expectError(error.Constraint, exec(writer, "DELETE FROM flows_plans WHERE plan_id='native-plan-store'"));
    try testing.expectError(error.Constraint, exec(writer, "UPDATE flows_plan_nodes SET node_json='{}' WHERE plan_id='native-plan-store'"));
    try testing.expectError(error.Constraint, exec(writer, "DELETE FROM flows_plan_edges WHERE plan_id='native-plan-store'"));

    // A constraint failure after the head advances must roll back that advance
    // and every earlier node written in the same generation.
    var newest = try plan.append(next, allocator, .standard, &.{
        .{ .id = "a", .material = .{ .body = .null } },
        .{ .id = "z", .material = .{ .body = .null } },
    });
    defer newest.deinit();
    _ = try exec(writer, "INSERT INTO flows_plan_edges VALUES ('native-plan-store','z','a')");
    _ = try exec(writer, "INSERT INTO flows_plan_nodes VALUES ('native-plan-store','z',2,901,'step','placeholder','{}')");
    try testing.expectError(error.Constraint, store.append(allocator, newest));
    try expectMessage(slot, "plan persistence failed", error.Constraint);
    var count: Total = .{};
    try writer.query("SELECT COUNT(*) FROM flows_plans WHERE plan_id='native-plan-store' AND generation=1 " ++
        "AND NOT EXISTS (SELECT 1 FROM flows_plan_nodes WHERE plan_id='native-plan-store' AND node_id='a')", &.{}, .{ .context = &count, .row = Total.row });
    try testing.expectEqual(@as(i64, 1), count.value);
    const undecodable = "could not decode flows_plan_nodes row";
    try testing.expectError(error.DecodeFailed, store.get(allocator, base.plan_id));
    try expectMessage(slot, undecodable, null);
    try testing.expectError(error.DecodeFailed, store.record(allocator, base, 300));
    try expectMessage(slot, undecodable, null);
    try testing.expectError(error.DecodeFailed, store.append(allocator, next));
    try expectMessage(slot, undecodable, null);

    var empty = try plan.compile(allocator, .standard, .{ .plan_id = "native-plan-empty", .flow = "review", .nodes = &.{} });
    defer empty.deinit();
    try testing.expectEqual(.recorded, try store.record(allocator, empty, 0));
    var empty_found = (try store.get(allocator, empty.plan_id)) orelse return error.TestUnexpectedResult;
    defer empty_found.deinit();
    try testing.expectEqual(@as(usize, 0), empty_found.nodes.len);
    try pinnedRows(allocator, writer, store);
}

/// Reads and grows rows written by the pinned store, then reads the altered
/// rows it accepts and refuses.
fn pinnedRows(allocator: Allocator, writer: *db.DurableWriter, store: sql.Store) !void {
    try insertPlan(writer, fixtures.plan_id, fixtures.base_digest, fixtures.digest, fixtures.generation);
    for (fixtures.rows, 0..) |row, ordinal| try insertNode(writer, fixtures.plan_id, row, @intCast(ordinal), row.json);
    var found = (try store.get(allocator, fixtures.plan_id)) orelse return error.TestUnexpectedResult;
    defer found.deinit();
    try testing.expectEqualStrings(fixtures.digest, &found.digest.text());
    var grown = try plan.append(found, allocator, .standard, &.{.{ .id = "native", .material = .{ .body = .null } }});
    defer grown.deinit();
    try store.append(allocator, grown);
    var after = (try store.get(allocator, fixtures.plan_id)) orelse return error.TestUnexpectedResult;
    defer after.deinit();
    try testing.expectEqual(grown.digest, after.digest);

    for (fixtures.variants, 0..) |variant, index| {
        var buffer: [32]u8 = undefined;
        const id = try std.fmt.bufPrint(&buffer, "pinned-variant-{d}", .{index});
        var intact = try plan.compile(allocator, .standard, .{ .plan_id = id, .flow = fixtures.flow, .nodes = &.{
            .{ .id = fixtures.single.id, .material = .{ .body = .{ .string = "x" } } },
        } });
        defer intact.deinit();
        const digest = intact.digest.text();
        try insertPlan(writer, id, &digest, &digest, 0);
        try insertNode(writer, id, fixtures.single, 0, variant.json);
        const result = store.get(allocator, id);
        if (variant.message) |message| {
            try testing.expectError(error.DecodeFailed, result);
            const text = try std.fmt.allocPrint(allocator, "{f}", .{store.diagnostics.?.failure.?.message});
            defer allocator.free(text);
            try testing.expectEqualStrings(message, text);
        } else {
            var value = (try result) orelse return error.TestUnexpectedResult;
            defer value.deinit();
            try testing.expectEqual(intact.digest, value.digest);
        }
    }
}

fn insertPlan(writer: *db.DurableWriter, id: []const u8, base_digest: []const u8, digest: []const u8, generation: i64) !void {
    const statement = "INSERT INTO flows_plans VALUES (?1,?2,?3,?4,?5,1)";
    _ = try writer.client.execute(writer.allocator, writer.io, db.bindSql(statement, writer.client.dialect), &.{
        .{ .text = id }, .{ .text = fixtures.flow }, .{ .text = base_digest }, .{ .text = digest }, .{ .integer = generation },
    }, null);
}

fn insertNode(writer: *db.DurableWriter, id: []const u8, row: fixtures.Row, ordinal: i64, json: []const u8) !void {
    const statement = "INSERT INTO flows_plan_nodes VALUES (?1,?2,?3,?4,?5,?6,?7)";
    _ = try writer.client.execute(writer.allocator, writer.io, db.bindSql(statement, writer.client.dialect), &.{
        .{ .text = id },       .{ .text = row.id },  .{ .integer = row.generation }, .{ .integer = ordinal },
        .{ .text = row.kind }, .{ .text = row.key }, .{ .text = json },
    }, null);
}

fn expectMessage(slot: failures.Diagnostics, comptime message: []const u8, cause: ?anyerror) !void {
    const failure = slot.failure orelse return error.TestUnexpectedResult;
    try testing.expectFmt(message, "{f}", .{failure.message});
    try testing.expectEqual(cause, failure.cause);
}

/// Two connections to one file, the boundary that SQLite's locks arbitrate.
pub fn sqliteConformance(allocator: Allocator, io: std.Io, library_path: []const u8) !void {
    var directory = testing.tmpDir(.{});
    defer directory.cleanup();
    var absolute: [std.fs.max_path_bytes]u8 = undefined;
    const path_len = try directory.dir.realPath(io, &absolute);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/plans.sqlite", .{absolute[0..path_len]}, 0);
    defer allocator.free(path);
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var left: Session = undefined;
    try left.open(allocator, io, &library, path);
    defer left.close();
    var right: Session = undefined;
    try right.open(allocator, io, &library, path);
    defer right.close();
    try verify(&left.writer);
    try raceRecords(allocator, io, &left, &right);
    try raceAppends(allocator, io, &left, &right);
    try contendedWrite(allocator, &left, &right);
    try exhaustedMemory(allocator, &left);
}

const Session = struct {
    connection: sqlite.Connection,
    writer: db.DurableWriter,
    slot: failures.Diagnostics,

    fn open(session: *Session, allocator: Allocator, io: std.Io, library: *const sqlite.Library, path: [:0]const u8) !void {
        session.connection = try .open(library, io, path, .{ .busy_timeout_ms = 250 });
        session.writer = .{
            .client = session.connection.service(),
            .allocator = allocator,
            .io = io,
            .observer = .{ .context = null, .event = observe },
            .retry = .{ .max_attempts = 8, .delay_ms = 1, .max_delay_ms = 10 },
        };
        session.slot = .{};
    }

    fn close(session: *Session) void {
        session.connection.close() catch |err| std.log.err("closing synthetic plan connection: {t}", .{err});
    }

    fn store(session: *Session) sql.Store {
        return .{ .writer = &session.writer, .digest = .standard, .diagnostics = &session.slot };
    }

    fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
};

const Outcome = model.PlanStoreError!model.RecordResult;

fn recordTask(result: *Outcome, store: sql.Store, allocator: Allocator, value: plan.Plan) void {
    result.* = store.record(allocator, value, 1);
}

fn appendTask(result: *model.PlanStoreError!void, store: sql.Store, allocator: Allocator, value: plan.Plan) void {
    result.* = store.append(allocator, value);
}

fn raceRecords(allocator: Allocator, io: std.Io, left: *Session, right: *Session) !void {
    for (0..8) |round| {
        var buffer: [32]u8 = undefined;
        const id = try std.fmt.bufPrint(&buffer, "record-race-{d}", .{round});
        var mine = try plan.compile(allocator, .standard, .{ .plan_id = id, .flow = "race", .nodes = &.{
            .{ .id = "root", .material = .{ .body = .null } },
        } });
        defer mine.deinit();
        var usurper = try plan.compile(allocator, .standard, .{ .plan_id = id, .flow = "race", .nodes = &.{
            .{ .id = "usurper", .material = .{ .body = .null } },
        } });
        defer usurper.deinit();
        const same = round % 2 == 0;
        var ours: Outcome = undefined;
        var theirs: Outcome = undefined;
        var group: std.Io.Group = .init;
        defer group.cancel(io);
        try group.concurrent(io, recordTask, .{ &ours, left.store(), allocator, mine });
        try group.concurrent(io, recordTask, .{ &theirs, right.store(), allocator, if (same) mine else usurper });
        try group.await(io);
        const first = try ours == .recorded;
        const loser = if (first) try theirs else try ours;
        try testing.expect(first or try theirs == .recorded);
        const winner = if (first or same) mine else usurper;
        if (same) try testing.expectEqual(.existing_same, loser) else try testing.expectEqual(winner.digest, loser.conflict.digest);
        var stored = (try left.store().get(allocator, id)) orelse return error.TestUnexpectedResult;
        defer stored.deinit();
        try testing.expectEqual(winner.digest, stored.digest);
    }
}

fn raceAppends(allocator: Allocator, io: std.Io, left: *Session, right: *Session) !void {
    for (0..8) |round| {
        var buffer: [32]u8 = undefined;
        const id = try std.fmt.bufPrint(&buffer, "append-race-{d}", .{round});
        var base = try plan.compile(allocator, .standard, .{ .plan_id = id, .flow = "race", .nodes = &.{
            .{ .id = "root", .material = .{ .body = .null } },
        } });
        defer base.deinit();
        const root: plan.KeyMaterial = .{ .body = .null, .inputs = &.{.{ .pending = "root" }} };
        var one = try plan.append(base, allocator, .standard, &.{.{ .id = "one", .material = root }});
        defer one.deinit();
        var two = try plan.append(base, allocator, .standard, &.{.{ .id = "two", .material = root }});
        defer two.deinit();
        try testing.expectEqual(.recorded, try left.store().record(allocator, base, 1));
        var ours: model.PlanStoreError!void = undefined;
        var theirs: model.PlanStoreError!void = undefined;
        var group: std.Io.Group = .init;
        defer group.cancel(io);
        try group.concurrent(io, appendTask, .{ &ours, left.store(), allocator, one });
        try group.concurrent(io, appendTask, .{ &theirs, right.store(), allocator, two });
        // A reader sees one whole generation, whichever writer lands.
        for (0..4) |_| {
            var seen = (try reading(allocator, left, id)) orelse return error.TestUnexpectedResult;
            defer seen.deinit();
            try testing.expect(std.meta.eql(seen.digest, base.digest) or std.meta.eql(seen.digest, one.digest) or std.meta.eql(seen.digest, two.digest));
        }
        try group.await(io);
        const landed = if (ours) |_| true else |_| false;
        try testing.expectError(error.Constraint, if (landed) theirs else ours);
        if (!landed) try theirs;
        const failure = (if (landed) right else left).slot.failure orelse return error.TestUnexpectedResult;
        try testing.expect(failure.message == .append_moved);
        const winner = if (landed) one else two;
        var stored = (try right.store().get(allocator, id)) orelse return error.TestUnexpectedResult;
        defer stored.deinit();
        try testing.expectEqual(winner.digest, stored.digest);
        var rows: Total = .{};
        try left.writer.query("SELECT (SELECT COUNT(*) FROM flows_plan_nodes WHERE plan_id=?1)*10+(SELECT COUNT(*) FROM flows_plan_edges WHERE plan_id=?1)", &.{.{ .text = id }}, .{ .context = &rows, .row = Total.row });
        try testing.expectEqual(@as(i64, 21), rows.value);
    }
}

/// Reads beside the racing writer without touching its diagnostics.
fn reading(allocator: Allocator, session: *Session, id: []const u8) !?plan.Plan {
    var store = session.store();
    store.diagnostics = null;
    return store.get(allocator, id);
}

/// A write on one connection while the other holds the file's write lock.
fn contendedWrite(allocator: Allocator, holder: *Session, blocked: *Session) !void {
    const Hold = struct {
        store: sql.Store,
        slot: *failures.Diagnostics,
        plan: plan.Plan,

        fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            const hold: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            if (hold.store.record(tx.writer.allocator, hold.plan, 1)) |_| return error.Schema else |err| {
                if (err != error.PersistenceFailed) return error.Schema;
            }
            const failure = hold.slot.failure orelse return error.Schema;
            if (failure.message != .persistence or failure.cause == null or failure.cause.? != error.Busy) return error.Schema;
        }
    };
    var value = try plan.compile(allocator, .standard, .{ .plan_id = "contended", .flow = "race", .nodes = &.{} });
    defer value.deinit();
    const retry = blocked.writer.retry;
    defer blocked.writer.retry = retry;
    blocked.writer.retry.max_attempts = 1;
    var hold: Hold = .{ .store = blocked.store(), .slot = &blocked.slot, .plan = value };
    try holder.writer.write(.{ .context = &hold, .run = Hold.run });
    try testing.expectEqual(.recorded, try blocked.store().record(allocator, value, 1));
}

/// A write that runs out of memory leaves no row and no report behind.
fn exhaustedMemory(allocator: Allocator, session: *Session) !void {
    var base = try plan.compile(allocator, .standard, .{ .plan_id = "exhausted", .flow = "race", .nodes = &.{
        .{ .id = "root", .material = .{ .body = .null } },
    } });
    defer base.deinit();
    var grown = try plan.append(base, allocator, .standard, &.{.{ .id = "late", .material = .{ .body = .null } }});
    defer grown.deinit();
    var failures_seen: usize = 0;
    while (true) : (failures_seen += 1) {
        var failing: testing.FailingAllocator = .init(allocator, .{ .fail_index = failures_seen });
        const result = session.store().record(failing.allocator(), base, 1) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expect(session.slot.failure == null);
            try testing.expect((try session.store().get(allocator, base.plan_id)) == null);
            continue;
        };
        try testing.expectEqual(.recorded, result);
        break;
    }
    try testing.expect(failures_seen > 0);
    failures_seen = 0;
    while (true) : (failures_seen += 1) {
        var failing: testing.FailingAllocator = .init(allocator, .{ .fail_index = failures_seen });
        session.store().append(failing.allocator(), grown) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            var stored = (try session.store().get(allocator, base.plan_id)) orelse return error.TestUnexpectedResult;
            defer stored.deinit();
            try testing.expectEqual(base.digest, stored.digest);
            continue;
        };
        break;
    }
    try testing.expect(failures_seen > 0);
}

const Total = struct {
    value: i64 = -1,

    fn row(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const total: *Total = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 1 or fields[0].value != .integer) return error.Schema;
        total.value = fields[0].value.integer;
    }
};

fn exec(writer: *db.DurableWriter, statement: []const u8) db.DatabaseError!u64 {
    return writer.client.execute(writer.allocator, writer.io, statement, &.{}, null);
}
