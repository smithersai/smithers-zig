const std = @import("std");
const db = @import("../database.zig");
const native = @import("waiting_state.zig");
const sql = @import("waiting_state_sql.zig");

const allocator = std.testing.allocator;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;

const primary = "waiting-native-owned";
const unowned = "waiting-native-unowned";
const missing = "waiting-native-missing";
const Identity = @import("../run_store_upstream/model.zig").OwnerId;
const owner: Identity = .{ .host_id = "waiting-fixture", .pid = 23, .nonce = "waiting-nonce" };
const state = "{\"version\":1,\"flowName\":\"WaitFixture\",\"payload\":null}";
const detached_state = "{\"version\":1,\"flowName\":\"WaitFixture\",\"payload\":null,\"onParentExit\":\"detach\"}";
const exact_request = "  { \"answer\": \"old\",\n \"question\": \"¿Listo?\", \"answer\": \"new\" } \t";

pub fn verify(writer: *db.DurableWriter) !void {
    try mutationLifecycle(writer);
    try treeOrdering(writer);
    if (writer.client.dialect == .sqlite) {
        try legacyRequest(writer);
        try treeIndexUse(writer);
    }
}

pub fn verifyCompetition(writer: *db.DurableWriter, peer: *db.DurableWriter) !void {
    const store: native.Store = .{ .writer = writer };
    const other: native.Store = .{ .writer = peer };
    var parked = try store.park(allocator, primary, .{ .reason = "event", .token = "event-token" }, owner);
    defer parked.deinit();
    try expect(parked.value == .parked);
    const revision = try revisionAt(writer);
    var pending = try writer.io.concurrent(native.Store.wake, .{ store, allocator, @as([]const u8, primary) });
    // Reclaim any owned outcome even if the peer operation returns first with
    // an error.
    var second = other.wake(allocator, primary);
    defer if (second) |*outcome| outcome.deinit() else |_| {};
    var first = pending.await(writer.io);
    defer if (first) |*outcome| outcome.deinit() else |_| {};
    const left = (try first).value;
    const right = (try second).value;
    const row = if (left == .woken) won: {
        try expect(right == .not_waiting);
        break :won left.woken;
    } else won: {
        try expect(left == .not_waiting);
        try expect(right == .woken);
        break :won right.woken;
    };
    try expectEqualStrings("event-token", row.token.?);
    try expectEqual(revision + 1, try revisionAt(writer));
}

fn mutationLifecycle(writer: *db.DurableWriter) !void {
    try writer.write(.{ .context = null, .run = seedParkRuns });
    const store: native.Store = .{ .writer = writer };
    const revision = try revisionAt(writer);
    {
        var absent = try store.waiting(allocator, missing);
        defer absent.deinit();
        try expect(absent.value == null);
        var not_found = try store.wake(allocator, missing);
        defer not_found.deinit();
        try expect(not_found.value == .not_found);
        var not_waiting = try store.wake(allocator, primary);
        defer not_waiting.deinit();
        try expect(not_waiting.value == .not_waiting);
    }
    for ([_][]const u8{ missing, unowned }) |id| {
        var refused = try store.park(allocator, id, .{ .reason = "event" }, owner);
        defer refused.deinit();
        try expect(refused.value == .not_found);
    }
    for ([_]Identity{
        .{ .host_id = "another-host", .pid = owner.pid, .nonce = owner.nonce },
        .{ .host_id = owner.host_id, .pid = owner.pid + 1, .nonce = owner.nonce },
        .{ .host_id = owner.host_id, .pid = owner.pid, .nonce = "another-nonce" },
    }) |identity| {
        var refused = try store.park(allocator, primary, .{ .reason = "event" }, identity);
        defer refused.deinit();
        try expect(refused.value == .not_found);
    }
    try expectEqual(revision, try revisionAt(writer));
    try std.testing.expectError(error.InvalidWaiting, store.park(allocator, primary, .{ .reason = "" }, owner));
    try std.testing.expectError(error.InvalidWaiting, store.park(allocator, primary, .{ .reason = "timer", .wake_at_ms = -1 }, owner));

    var parked = try store.park(allocator, primary, .{
        .reason = "approval",
        .wake_at_ms = 121,
        .token = "approval-token",
        .request_json = exact_request,
    }, owner);
    defer parked.deinit();
    try expect(parked.value == .parked);
    try expectEqualStrings(primary, parked.value.parked.run_id);
    try expectEqualStrings("approval", parked.value.parked.reason);
    try expectEqual(@as(?i64, 121), parked.value.parked.wake_at_ms);
    try expectEqualStrings("approval-token", parked.value.parked.token.?);
    try expectEqualStrings("new", parked.value.parked.request.?.object.get("answer").?.string);
    try expectEqualStrings("¿Listo?", parked.value.parked.request.?.object.get("question").?.string);
    try writer.query(
        "SELECT waiting_request FROM flows_runs WHERE run_id='" ++ primary ++ "'",
        &.{},
        .{ .context = null, .row = exactText },
    );
    try expectEqual(revision + 1, try revisionAt(writer));
    try std.testing.expectError(error.Constraint, store.park(allocator, primary, .{ .reason = "approval", .request_json = "{torn" }, owner));
    try std.testing.expectError(error.Constraint, writer.write(.{ .context = null, .run = rollbackWait }));
    try expectEqual(revision + 1, try revisionAt(writer));

    // A new park replaces omitted fields. A decoded JSON null still declares
    // its own request, independently of SQL NULL.
    var replaced = try store.park(allocator, primary, .{ .reason = "plugin/review", .request_json = "null" }, owner);
    defer replaced.deinit();
    try expect(replaced.value.parked.wake_at_ms == null);
    try expect(replaced.value.parked.token == null);
    try expect(replaced.value.parked.request != null and replaced.value.parked.request.? == .null);
    var read = try store.waiting(allocator, primary);
    defer read.deinit();
    try expectEqualStrings("plugin/review", read.value.?.reason);
    try expect(read.value.?.request != null and read.value.?.request.? == .null);

    var woken = try store.wake(allocator, primary);
    defer woken.deinit();
    try expect(woken.value == .woken);
    try expectEqualStrings("plugin/review", woken.value.woken.reason);
    try expect(woken.value.woken.request != null and woken.value.woken.request.? == .null);
    var repeated = try store.wake(allocator, primary);
    defer repeated.deinit();
    try expect(repeated.value == .not_waiting);
    try expectEqual(revision + 3, try revisionAt(writer));
    try writer.query(
        "SELECT count(*) FROM flows_runs WHERE run_id='" ++ primary ++ "' AND status='running' " ++
            "AND owner_host_id='waiting-fixture' AND owner_pid=23 AND owner_nonce='waiting-nonce' " ++
            "AND cancel_requested_at_ms=104 AND waiting_reason IS NULL AND waiting_wake_at_ms IS NULL " ++
            "AND waiting_token IS NULL AND waiting_request IS NULL",
        &.{},
        .{ .context = null, .row = one },
    );
    // Returned bytes survive replacement and waking.
    try expectEqualStrings("approval-token", parked.value.parked.token.?);
    try expectEqualStrings("new", parked.value.parked.request.?.object.get("answer").?.string);
}

fn seedParkRuns(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute(
        "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json,owner_host_id,owner_pid,owner_nonce,heartbeat_at_ms,cancel_requested_at_ms) " ++
            "VALUES ('" ++ primary ++ "','running',100,'" ++ state ++ "','waiting-fixture',23,'waiting-nonce',102,104)",
        &.{},
        null,
    );
    try insertNode(tx, .{ .id = unowned });
}

fn rollbackWait(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    const store = (native.Store{ .writer = tx.writer }).inTransaction(tx) catch return error.InvalidTransaction;
    var parked = store.park(allocator, primary, .{ .reason = "event" }, owner) catch return error.InvalidTransaction;
    defer parked.deinit();
    if (parked.value != .parked) return error.InvalidTransaction;
    var tree = store.waitingTree(allocator, primary, .{}) catch return error.InvalidTransaction;
    defer tree.deinit();
    if (tree.value.rows.len != 1 or !std.mem.eql(u8, tree.value.rows[0].reason, "event")) return error.InvalidTransaction;
    var woken = store.wake(allocator, primary) catch return error.InvalidTransaction;
    defer woken.deinit();
    if (woken.value != .woken) return error.InvalidTransaction;
    var missing_wait = store.waiting(allocator, primary) catch return error.InvalidTransaction;
    defer missing_wait.deinit();
    if (missing_wait.value != null) return error.InvalidTransaction;
    return error.Constraint;
}

fn revisionAt(writer: *db.DurableWriter) !i64 {
    var revision: i64 = -1;
    try writer.query("SELECT revision FROM flows_run_source WHERE singleton=1", &.{}, .{
        .context = &revision,
        .row = scalar,
    });
    try expect(revision >= 0);
    return revision;
}

fn scalar(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const out: *i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (fields.len != 1 or fields[0].value != .integer) return error.InvalidStatement;
    out.* = fields[0].value.integer;
}

fn one(_: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    if (fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.InvalidStatement;
}

fn exactText(_: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    if (fields.len != 1 or fields[0].value != .text or !std.mem.eql(u8, exact_request, fields[0].value.text)) return error.InvalidStatement;
}

fn treeOrdering(writer: *db.DurableWriter) !void {
    try writer.write(.{ .context = null, .run = seedTree });
    const store: native.Store = .{ .writer = writer };
    var tree = try store.waitingTree(allocator, "waiting-tree-root", .{});
    defer tree.deinit();
    try expectTree(tree.value, &.{ "waiting-tree-root", "waiting-tree-a", "waiting-tree-b", "waiting-tree-shared", "waiting-tree-terminal-descendant" });
    var inclusive = try store.waitingTree(allocator, "waiting-tree-root", .{ .detached = .include });
    defer inclusive.deinit();
    try expectTree(inclusive.value, &.{
        "waiting-tree-root",           "waiting-tree-detached",   "waiting-tree-a",                   "waiting-tree-b", "waiting-tree-shared",
        "waiting-tree-detached-child", "waiting-tree-trampoline", "waiting-tree-terminal-descendant",
    });
    var detached = try store.waitingTree(allocator, "waiting-tree-detached", .{});
    defer detached.deinit();
    try expectTree(detached.value, &.{ "waiting-tree-detached", "waiting-tree-detached-child", "waiting-tree-trampoline" });
    var stale = try store.waiting(allocator, "waiting-tree-terminal");
    defer stale.deinit();
    try expectEqualStrings("event", stale.value.?.reason);
    var empty = try store.waitingTree(allocator, missing, .{});
    defer empty.deinit();
    try expectTree(empty.value, &.{});

    var bounded = try store.waitingTree(allocator, "waiting-depth-0", .{});
    defer bounded.deinit();
    try expectTree(bounded.value, &.{"waiting-depth-64"});
    var shifted = try store.waitingTree(allocator, "waiting-depth-1", .{});
    defer shifted.deinit();
    try expectTree(shifted.value, &.{ "waiting-depth-64", "waiting-depth-65" });
}

fn expectTree(tree: native.Tree, ids: []const []const u8) !void {
    try expectEqual(@as(usize, 0), tree.skipped);
    try expectEqual(ids.len, tree.rows.len);
    for (tree.rows, ids) |row, id| try expectEqualStrings(id, row.run_id);
}

const Node = struct {
    id: []const u8,
    parent: ?[]const u8 = null,
    status: []const u8 = "suspended",
    reason: ?[]const u8 = null,
    time: i64 = 0,
    detached: bool = false,
};

fn insertNode(tx: *db.Transaction, node: Node) db.DatabaseError!void {
    _ = try tx.execute(
        if (tx.writer.client.dialect == .sqlite)
            "INSERT INTO flows_runs (run_id,parent_run_id,status,waiting_reason,created_at_ms,state_json) VALUES (?1,?2,?3,?4,?5,?6)"
        else
            "INSERT INTO flows_runs (run_id,parent_run_id,status,waiting_reason,created_at_ms,state_json) VALUES ($1,$2,$3,$4,$5,$6)",
        &.{
            .{ .text = node.id },
            if (node.parent) |id| .{ .text = id } else .null,
            .{ .text = node.status },
            if (node.reason) |reason| .{ .text = reason } else .null,
            .{ .integer = node.time },
            .{ .text = if (node.detached) detached_state else state },
        },
        null,
    );
}

fn edge(tx: *db.Transaction, child_id: []const u8, parent_id: []const u8) db.DatabaseError!void {
    _ = try tx.execute(
        if (tx.writer.client.dialect == .sqlite)
            "INSERT INTO flows_run_parents (child_id,parent_id,seq) SELECT ?1,?2,COALESCE(MAX(seq),0)+1 FROM flows_run_parents"
        else
            "INSERT INTO flows_run_parents (child_id,parent_id,seq) SELECT $1,$2,COALESCE(MAX(seq),0)+1 FROM flows_run_parents",
        &.{ .{ .text = child_id }, .{ .text = parent_id } },
        null,
    );
}

fn seedTree(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    const root = "waiting-tree-root";
    const terminal = "waiting-tree-terminal";
    const detached = "waiting-tree-detached";
    for ([_]Node{
        .{ .id = root, .reason = "event" },
        .{ .id = "waiting-tree-unrelated", .reason = "timer" },
        .{ .id = "waiting-tree-b", .reason = "event", .time = 20 },
        .{ .id = "waiting-tree-a", .reason = "event", .time = 20 },
        .{ .id = terminal, .reason = "event", .status = "completed" },
        .{ .id = "waiting-tree-terminal-descendant", .reason = "event", .time = 50 },
        .{ .id = "waiting-tree-shared", .reason = "event", .time = 30 },
        .{ .id = detached, .reason = "event", .time = 10, .detached = true },
        .{ .id = "waiting-tree-detached-child", .reason = "event", .time = 15 },
        .{ .id = "waiting-tree-trampoline", .parent = detached, .reason = "event", .time = 16, .detached = true },
    }) |node| try insertNode(tx, node);
    for ([_][]const u8{ "waiting-tree-b", "waiting-tree-a", terminal, "waiting-tree-shared", detached }) |child|
        try edge(tx, child, root);
    try edge(tx, "waiting-tree-shared", "waiting-tree-a");
    try edge(tx, "waiting-tree-terminal-descendant", terminal);
    // Seed a legacy corruption directly, bypassing the normal edge-cycle guard.
    try edge(tx, root, "waiting-tree-terminal-descendant");
    try edge(tx, "waiting-tree-detached-child", detached);

    for (0..66) |index| {
        var id_buffer: [32]u8 = undefined;
        var parent_buffer: [32]u8 = undefined;
        const id = std.fmt.bufPrint(&id_buffer, "waiting-depth-{d}", .{index}) catch return error.InvalidStatement;
        const parent = if (index == 0) null else std.fmt.bufPrint(&parent_buffer, "waiting-depth-{d}", .{index - 1}) catch return error.InvalidStatement;
        try insertNode(tx, .{ .id = id, .parent = parent, .reason = if (index >= 64) "timer" else null });
    }
}

fn legacyRequest(writer: *db.DurableWriter) !void {
    try writer.write(.{ .context = null, .run = seedLegacy });
    const store: native.Store = .{ .writer = writer };
    var point = try store.waiting(allocator, "waiting-legacy-raw");
    defer point.deinit();
    try expect(point.value != null and point.value.?.request == null);
    var tree = try store.waitingTree(allocator, "waiting-legacy-raw", .{});
    defer tree.deinit();
    try expectEqual(@as(usize, 1), tree.value.skipped);
    try expectEqual(@as(usize, 1), tree.value.rows.len);
    try expect(tree.value.rows[0].request == null);
    try std.testing.expectError(error.DecodeFailed, store.waiting(allocator, "waiting-legacy-shape"));
}

fn seedLegacy(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    try insertNode(tx, .{ .id = "waiting-legacy-raw", .reason = "approval" });
    try insertNode(tx, .{ .id = "waiting-legacy-shape", .parent = "waiting-legacy-raw", .reason = "approval" });
    _ = try tx.execute("PRAGMA ignore_check_constraints=ON", &.{}, null);
    const corrupted = seedInvalidRows(tx);
    _ = try tx.execute("PRAGMA ignore_check_constraints=OFF", &.{}, null);
    try corrupted;
}

fn seedInvalidRows(tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("UPDATE flows_runs SET waiting_request='{torn' WHERE run_id='waiting-legacy-raw'", &.{}, null);
    _ = try tx.execute("UPDATE flows_runs SET waiting_reason='' WHERE run_id='waiting-legacy-shape'", &.{}, null);
}

fn treeIndexUse(writer: *db.DurableWriter) !void {
    const Indexes = struct {
        spawn: bool = false,
        trampoline: bool = false,

        fn record(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const indexes: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            if (fields.len != 4 or fields[3].value != .text) return error.InvalidStatement;
            const detail = fields[3].value.text;
            if (std.mem.startsWith(u8, detail, "SEARCH flows_run_parents ") and std.mem.indexOf(u8, detail, "(parent_id=?)") != null) indexes.spawn = true;
            if (std.mem.startsWith(u8, detail, "SEARCH flows_runs ") and std.mem.indexOf(u8, detail, "(parent_run_id=?)") != null) indexes.trampoline = true;
        }
    };
    var indexes: Indexes = .{};
    const statement = comptime "EXPLAIN QUERY PLAN " ++ sql.statements(.sqlite).tree;
    try writer.query(statement, &.{
        .{ .text = "waiting-tree-root" },
        .{ .integer = native.waiting_tree_max_depth },
        .{ .integer = 0 },
    }, .{ .context = &indexes, .row = Indexes.record });
    try expect(indexes.spawn and indexes.trampoline);
}
