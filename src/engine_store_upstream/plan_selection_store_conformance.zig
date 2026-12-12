//! Physical selection persistence checks shared by native SQL fixtures.
const std = @import("std");
const db = @import("../database.zig");
const native = @import("plan_selection_store.zig");

const testing = std.testing;
const scope = "native-selection-fixture/**";
const name = "lint-fixture";
const bad_scope = "native-selection-corrupt/**";

pub fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    var clock: i64 = 1234;
    const store: native.Store = .{ .writer = writer, .clock = .{ .context = &clock, .now_ms = now } };
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const evidence = try arena.alloc([]const u8, 130);
    for (evidence, 0..) |*item, index| item.* = try std.fmt.allocPrint(arena, "past-{d}", .{index});
    const edge: native.Edge = .{
        .scope = scope,
        .affects = name,
        .confidence = 0.5,
        .validFromMs = 22,
        .evidence = evidence,
    };
    var other = edge;
    other.affects = "also-fixture";
    other.evidence = &.{};
    try store.upsert(allocator, &.{ edge, other });
    var pinned = try store.snapshot(allocator);
    defer pinned.deinit();
    try testing.expectEqual(@as(u53, 1234), pinned.value.pinnedAtMs);
    const first = indexOf(pinned.value.edges, scope, other.affects) orelse return error.TestUnexpectedResult;
    const second = indexOf(pinned.value.edges, scope, name) orelse return error.TestUnexpectedResult;
    try testing.expect(first < second);
    try testing.expectEqual(@as(usize, 130), pinned.value.edges[second].evidence.len);

    const hit: native.Training = .{ .scope = scope, .affects = name, .outcome = .hit };
    var miss = hit;
    miss.outcome = .miss;
    try store.train(allocator, &.{ hit, miss, .{ .scope = "unknown-selection-scope", .affects = name, .outcome = .miss } });
    var latest = try store.list(allocator);
    defer latest.deinit();
    try testing.expectEqual(pinned.value.edges.len, latest.value.len);
    const trained = latest.value[indexOf(latest.value, scope, name) orelse return error.TestUnexpectedResult];
    try testing.expectApproxEqAbs(@as(f64, 0.2625), trained.confidence, 0.000000000001);
    try testing.expectEqual(edge.validFromMs, trained.validFromMs);
    try testing.expectEqual(@as(usize, 128), trained.evidence.len);
    try testing.expectEqualStrings("past-4", trained.evidence[0]);
    try testing.expectEqualStrings("{\"scope\":\"native-selection-fixture/**\",\"affects\":\"lint-fixture\",\"outcome\":\"hit\"}", trained.evidence[126]);
    try testing.expectEqualStrings("{\"scope\":\"native-selection-fixture/**\",\"affects\":\"lint-fixture\",\"outcome\":\"miss\"}", trained.evidence[127]);
    try testing.expectEqual(@as(f64, 0.5), pinned.value.edges[second].confidence);
    try testing.expectEqualStrings("past-0", pinned.value.edges[second].evidence[0]);

    var invalid = edge;
    invalid.scope = "**a**a**a**a**a**a**a**a*";
    try testing.expectError(error.InvalidInput, store.upsert(allocator, &.{ edge, invalid }));
    try testing.expectError(error.InvalidInput, store.train(allocator, &.{ miss, .{ .scope = "", .affects = name, .outcome = .hit } }));

    var corrupt: []const u8 = "INSERT INTO flows_selection_suspected_edges (scope,affects,confidence,valid_from_ms,evidence_json) " ++
        "VALUES ('" ++ bad_scope ++ "','" ++ name ++ "',0.25,0,'{}')";
    try writer.write(.{ .context = @ptrCast(&corrupt), .run = execute });
    try testing.expectError(error.DecodeFailed, store.list(allocator));
    try testing.expectError(error.DecodeFailed, store.train(allocator, &.{ hit, .{ .scope = bad_scope, .affects = name, .outcome = .miss } }));
    var remove: []const u8 = "DELETE FROM flows_selection_suspected_edges WHERE scope='" ++ bad_scope ++ "' AND affects='" ++ name ++ "'";
    try writer.write(.{ .context = @ptrCast(&remove), .run = execute });
    var after_rollback = try store.list(allocator);
    defer after_rollback.deinit();
    const saved = after_rollback.value[indexOf(after_rollback.value, scope, name) orelse return error.TestUnexpectedResult];
    try testing.expectEqualDeep(trained, saved);

    var nested: Enclosing = .{ .store = store };
    try testing.expectError(error.Constraint, writer.write(.{ .context = &nested, .run = Enclosing.apply }));
    try testing.expect(nested.observed);
    var after_nested = try store.list(allocator);
    defer after_nested.deinit();
    try testing.expectEqual(null, indexOf(after_nested.value, Enclosing.edge.scope, Enclosing.edge.affects));
}

const Enclosing = struct {
    store: native.Store,
    observed: bool = false,

    const edge: native.Edge = .{
        .scope = "native-selection-nested/**",
        .affects = "rollback",
        .confidence = 0.5,
        .validFromMs = 0,
        .evidence = &.{},
    };

    fn apply(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const fixture: *Enclosing = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const store = fixture.store.inTransaction(tx) catch return error.InvalidStatement;
        const allocator = tx.writer.allocator;
        store.upsert(allocator, &.{edge}) catch return error.InvalidStatement;
        store.train(allocator, &.{.{ .scope = edge.scope, .affects = edge.affects, .outcome = .miss }}) catch return error.InvalidStatement;
        var value = store.snapshot(allocator) catch return error.InvalidStatement;
        defer value.deinit();
        const found = indexOf(value.value.edges, edge.scope, edge.affects) orelse return error.InvalidStatement;
        fixture.observed = value.value.edges[found].confidence == 0.25;
        return error.Constraint;
    }
};

pub fn verifyCompetition(left: *db.DurableWriter, right: *db.DurableWriter) !void {
    const Crew = struct {
        const Operation = struct { store: native.Store, training: native.Training };

        fn train(operation: Operation, allocator: std.mem.Allocator) native.Error!void {
            return operation.store.train(allocator, &.{operation.training});
        }
    };
    const allocator = left.allocator;
    const io = left.io;
    var clock: i64 = 999;
    const first: native.Store = .{ .writer = left, .clock = .{ .context = &clock, .now_ms = now } };
    const second: native.Store = .{ .writer = right, .clock = first.clock };
    const target: native.Edge = .{
        .scope = "native-selection-competing/**",
        .affects = "train",
        .confidence = 0.5,
        .validFromMs = 1,
        .evidence = &.{},
    };
    try first.upsert(allocator, &.{target});
    const hit: Crew.Operation = .{ .store = first, .training = .{ .scope = target.scope, .affects = target.affects, .outcome = .hit } };
    const miss: Crew.Operation = .{ .store = second, .training = .{ .scope = target.scope, .affects = target.affects, .outcome = .miss } };
    var job = try io.concurrent(Crew.train, .{ hit, allocator });
    const other = Crew.train(miss, allocator);
    try job.await(io);
    try other;
    var actual = try first.list(allocator);
    defer actual.deinit();
    const merged = actual.value[indexOf(actual.value, target.scope, target.affects) orelse return error.TestUnexpectedResult];
    try testing.expectEqual(@as(usize, 2), merged.evidence.len);
    const hit_first = std.mem.endsWith(u8, merged.evidence[0], "\"hit\"}");
    const expected: f64 = if (hit_first) 0.2625 else 0.2875;
    try testing.expectApproxEqAbs(expected, merged.confidence, 0.000000000001);
}

fn execute(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    const sql: *const []const u8 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    _ = try tx.execute(sql.*, &.{}, null);
}

fn indexOf(edges: []const native.Edge, pattern: []const u8, affects: []const u8) ?usize {
    for (edges, 0..) |edge, index| {
        if (std.mem.eql(u8, edge.scope, pattern) and std.mem.eql(u8, edge.affects, affects)) return index;
    }
    return null;
}

fn now(context: ?*anyopaque, _: std.Io) std.Io.Cancelable!i64 {
    const value: *const i64 = @ptrCast(@alignCast(context.?));
    return value.*;
}
