//! Source-backed run creation and lineage read fixtures on both engines.
const std = @import("std");
const db = @import("../database.zig");
const native = @import("../run_store_upstream.zig");
const testing = std.testing;

const root = "lineage-oracle-root";
const middle = "lineage-oracle-middle";
const last = "lineage-oracle-last";
const fork = "lineage-oracle-fork";
const state = "{ \"fixture\": 1 }";

pub fn run(allocator: std.mem.Allocator, store: native.Store) !void {
    try testing.expectEqual(.created, try store.apply(root, .{ .create = "{}" }));
    try testing.expectEqual(.created, try store.apply(fork, .{ .create_with_options = .{
        .state_json = "{}",
        .options = .{ .parent_run_id = root },
    } }));
    try testing.expectError(error.Constraint, store.apply("fork-missing-parent", .{ .create_with_options = .{
        .state_json = "{}",
        .options = .{ .parent_run_id = "absent-parent" },
    } }));
    try testing.expectError(error.InvalidRun, store.apply("unpaired", .{ .create_with_options = .{
        .state_json = "{}",
        .options = .{ .lineage_id = root },
    } }));
    try testing.expectError(error.InvalidRun, store.apply("out-of-lineage", round(root, fork, 1)));
    try testing.expectError(error.InvalidRun, store.apply("no-lineage", round("absent-root", root, 1)));
    try testing.expectError(error.InvalidRun, store.apply("duplicate-zero", round(root, root, 0)));
    try testing.expectEqual(.created, try store.apply(middle, round(root, root, 3)));
    try testing.expectError(error.Constraint, store.apply(middle, round(root, root, 3)));
    try testing.expectError(error.InvalidRun, store.apply("lower", round(root, root, 1)));
    try testing.expectError(error.InvalidRun, store.apply("same-ordinal", round(root, root, 3)));
    try testing.expectError(error.InvalidRun, store.apply("unrelated-root", round(middle, middle, 4)));
    try testing.expectEqual(.created, try store.apply(last, round(root, middle, 4)));

    var rows = try store.lineage(allocator, middle, .{});
    defer rows.deinit();
    try testing.expectEqual(@as(usize, 3), rows.rows.len);
    try testing.expectEqualStrings(root, rows.rows[0].run_id);
    try testing.expect(rows.rows[0].lineage_id == null and rows.rows[0].round_ordinal == null);
    try testing.expectEqualStrings(middle, rows.rows[1].run_id);
    try testing.expectEqualStrings(root, rows.rows[1].parent_run_id.?);
    try testing.expectEqualStrings(root, rows.rows[1].lineage_id.?);
    try testing.expectEqualStrings(state, rows.rows[1].state_json.?);
    try testing.expectEqual(@as(?i64, 3), rows.rows[1].round_ordinal);
    try testing.expectEqualStrings(last, rows.rows[2].run_id);
    try testing.expectEqualStrings(middle, rows.rows[2].parent_run_id.?);
    try testing.expectEqual(@as(?i64, 4), rows.rows[2].round_ordinal);
    try testing.expect(rows.rows[1].position.revision < rows.rows[2].position.revision);
    try testing.expectEqual(rows.rows[0].position.high_water, rows.rows[2].position.high_water);

    var latest = try store.latestRound(allocator, root);
    defer latest.deinit();
    try testing.expectEqualStrings(last, latest.row.run_id);
    var fork_rows = try store.lineage(allocator, fork, .{ .include_state = false });
    defer fork_rows.deinit();
    try testing.expectEqual(@as(usize, 1), fork_rows.rows.len);
    try testing.expectEqualStrings(fork, fork_rows.rows[0].run_id);
    try testing.expectEqualStrings(root, fork_rows.rows[0].parent_run_id.?);
    var empty = try store.lineage(allocator, "out-of-lineage", .{});
    defer empty.deinit();
    try testing.expectEqual(@as(usize, 0), empty.rows.len);
    try testing.expectError(error.NotFoundRow, store.latestRound(allocator, "out-of-lineage"));

    try testing.expectEqualDeep(native.Outcome{ .request_cancel_lineage = .{ .requested = 81 } }, try store.apply(last, .{ .request_cancel_lineage = 81 }));
    var metadata = try store.lineage(allocator, root, .{ .include_state = false });
    defer metadata.deinit();
    for (metadata.rows) |item| {
        try testing.expectEqual(@as(?i64, 81), item.cancel_requested_at_ms);
        try testing.expect(item.state_json == null);
    }
    var fork_row = try store.get(allocator, fork);
    defer fork_row.deinit();
    try testing.expect(fork_row.row.cancel_requested_at_ms == null);

    var limited = store;
    limited.max_lineage_state_bytes = 3;
    try testing.expectError(error.DecodeFailed, limited.lineage(allocator, root, .{}));
    limited.max_lineage_rows = 2;
    try testing.expectError(error.DecodeFailed, limited.lineage(allocator, root, .{ .include_state = false }));
    try store.writer.write(.{ .context = null, .run = corruptState });
    try testing.expectError(error.DecodeFailed, store.lineage(allocator, root, .{}));
    var no_state = try store.lineage(allocator, root, .{ .include_state = false });
    defer no_state.deinit();
    try testing.expectEqual(@as(usize, 3), no_state.rows.len);

    try inheritedLimits(store);
    var scope: Scope = .{ .store = store, .allocator = allocator };
    try testing.expectError(error.Canceled, store.writer.write(.{ .context = &scope, .run = Scope.rollback }));
    try testing.expect(scope.saw_tentative);
    var after = try store.latestRound(allocator, middle);
    defer after.deinit();
    try testing.expectEqualStrings(last, after.row.run_id);
    try testing.expectEqual(metadata.rows[2].position.revision, after.row.position.revision);
    try testing.expectError(error.NotFoundRow, store.get(allocator, "lineage-tentative"));
}

fn inheritedLimits(store: native.Store) !void {
    const origin = "bounded-lineage";
    try testing.expectEqual(.created, try store.apply(origin, .{ .create_with_options = .{
        .state_json = "{\"version\":1,\"flowName\":\"First\",\"payload\":{},\"maxRounds\":2}",
        .options = .{ .lineage_id = origin, .round_ordinal = 0 },
    } }));
    var next = round(origin, origin, 1).create_with_options;
    next.inherit_round_limit = true;
    next.state_json = "{\"version\":1,\"flowName\":\"Other\",\"payload\":{},\"maxRounds\":3}";
    try testing.expectError(error.InvalidRun, store.apply("changed-budget", .{ .create_with_options = next }));
    next.state_json = "{\"version\":1,\"flowName\":\"Other\",\"payload\":{}}";
    try testing.expectError(error.InvalidRun, store.apply("missing-budget", .{ .create_with_options = next }));
    next.state_json = "{\"version\":1,\"flowName\":\"Other\",\"payload\":{},\"maxRounds\":2.0}";
    try testing.expectEqual(.created, try store.apply("bounded-second", .{ .create_with_options = next }));
    next.options.parent_run_id = "bounded-second";
    next.options.round_ordinal = 2;
    try testing.expectError(error.InvalidRun, store.apply("exhausted-budget", .{ .create_with_options = next }));

    const old = "unbounded-lineage";
    try testing.expectEqual(.created, try store.apply(old, .{ .create = "{\"version\":1,\"flowName\":\"Old\",\"payload\":null}" }));
    next = round(old, old, 9).create_with_options;
    next.inherit_round_limit = true;
    next.state_json = "{\"version\":1,\"flowName\":\"Other\",\"payload\":null}";
    try testing.expectEqual(.created, try store.apply("unbounded-ninth", .{ .create_with_options = next }));
}

fn round(root_id: []const u8, parent: []const u8, ordinal: i64) native.Command {
    return .{ .create_with_options = .{
        .state_json = state,
        .options = .{ .lineage_id = root_id, .parent_run_id = parent, .round_ordinal = ordinal },
    } };
}

fn corruptState(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    var invalid: [262]u8 = undefined;
    @memset(invalid[0..131], '[');
    @memset(invalid[131..], ']');
    const sql = if (tx.writer.client.dialect == .postgres)
        "UPDATE flows_runs SET state_json=$1 WHERE run_id=$2"
    else
        "UPDATE flows_runs SET state_json=?1 WHERE run_id=?2";
    _ = try tx.execute(sql, &.{ .{ .text = &invalid }, .{ .text = middle } }, null);
}

const Scope = struct {
    store: native.Store,
    allocator: std.mem.Allocator,
    saw_tentative: bool = false,

    fn rollback(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const scope: *Scope = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const output = scope.store.applyInTransaction(tx, "lineage-tentative", round(root, last, 5)) catch return error.InvalidTransaction;
        if (output != .created) return error.InvalidTransaction;
        var pending = scope.store.lineageInTransaction(tx, scope.allocator, root, .{ .include_state = false }) catch return error.Schema;
        defer pending.deinit();
        if (pending.rows.len != 4) return error.InvalidTransaction;
        var latest = scope.store.latestRoundInTransaction(tx, scope.allocator, middle) catch return error.Schema;
        defer latest.deinit();
        if (!std.mem.eql(u8, latest.row.run_id, "lineage-tentative") or latest.row.position.revision <= pending.rows[2].position.revision) {
            return error.InvalidTransaction;
        }
        scope.saw_tentative = true;
        return error.Canceled;
    }
};

/// Pauses a real writer after inserting the high round. A second connection
/// must wait before admission, then reject the lower ordinal after commit.
pub fn competing(allocator: std.mem.Allocator, io: std.Io, primary: db.SqlClient, secondary: db.SqlClient, inspector: db.SqlClient) !void {
    const observer: db.WriteObserver = .{ .context = null, .event = ignoredWriteEvent };
    var one: db.DurableWriter = .{ .client = primary, .io = io, .allocator = allocator, .observer = observer };
    var two: db.DurableWriter = .{ .client = secondary, .io = io, .allocator = allocator, .observer = observer };
    const first: native.Store = .{ .writer = &one, .clock = .real, .consensus = .sql, .transitions = .{ .context = null, .record = unexpectedFact } };
    var second = first;
    second.writer = &two;
    try testing.expectEqual(.created, try first.apply("competing-root", .{ .create = "{}" }));
    var hold: Held = .{ .store = first };
    var high = try io.concurrent(Held.create, .{&hold});
    defer _ = high.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("lineage fixture high round: {s}", .{@errorName(err)}),
    };
    try hold.inserted.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(3) } });
    var low = try io.concurrent(createLow, .{second});
    defer _ = low.cancel(io) catch |err| switch (err) {
        error.Canceled, error.InvalidRun => {},
        else => std.log.err("lineage fixture low round: {s}", .{@errorName(err)}),
    };
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(3) });
    const query = "SELECT count(*) FROM pg_catalog.pg_locks waiting JOIN pg_catalog.pg_locks blocker" ++
        " ON waiting.locktype=blocker.locktype AND waiting.classid=blocker.classid AND waiting.objid=blocker.objid" ++
        " AND waiting.objsubid=blocker.objsubid AND waiting.database=blocker.database" ++
        " WHERE waiting.locktype='advisory' AND NOT waiting.granted AND blocker.granted AND blocker.pid=$1";
    while (true) {
        var blocked: ?i64 = null;
        _ = try inspector.execute(allocator, io, query, &.{.{ .integer = hold.pid.? }}, .{ .context = &blocked, .row = oneInteger });
        if (blocked == 1) break;
        if (deadline.untilNow(io).raw.nanoseconds >= 0) return error.CompetingWriterDidNotWait;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    hold.release.set(io);
    try high.await(io);
    try testing.expectError(error.InvalidRun, low.await(io));
    var read = try second.lineage(allocator, "competing-root", .{ .include_state = false });
    defer read.deinit();
    try testing.expectEqual(@as(usize, 2), read.rows.len);
    try testing.expectEqualStrings("competing-high", read.rows[1].run_id);
}

const Held = struct {
    store: native.Store,
    inserted: std.Io.Event = .unset,
    release: std.Io.Event = .unset,
    pid: ?i64 = null,

    fn create(held: *Held) db.DatabaseError!void {
        return held.store.writer.write(.{ .context = held, .run = hold });
    }

    fn hold(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const held: *Held = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const result = held.store.applyInTransaction(tx, "competing-high", round("competing-root", "competing-root", 3)) catch return error.InvalidTransaction;
        if (result != .created) return error.InvalidTransaction;
        _ = try tx.execute("SELECT pg_catalog.pg_backend_pid()", &.{}, .{ .context = &held.pid, .row = oneInteger });
        if (held.pid == null) return error.Schema;
        held.inserted.set(tx.writer.io);
        try held.release.wait(tx.writer.io);
    }
};

fn createLow(store: native.Store) native.RunStoreError!native.Outcome {
    return store.apply("competing-low", round("competing-root", "competing-root", 1));
}

fn oneInteger(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const value: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (fields.len != 1 or fields[0].value != .integer or value.* != null) return error.Schema;
    value.* = fields[0].value.integer;
}

fn ignoredWriteEvent(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

fn unexpectedFact(_: ?*anyopaque, _: *db.Transaction, _: []const u8, _: @import("model.zig").Fact, _: native.OwnerId, _: ?i64) db.DatabaseError!void {
    return error.InvalidTransaction;
}
