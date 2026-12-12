//! Verifies the same persisted plan contract on the physical SQL adapters.
const std = @import("std");
const db = @import("../database.zig");
const migrations = @import("../migrations.zig");
const plan = @import("../plan.zig");
const schema = @import("migrations.zig");
const sql = @import("sql.zig");
const testing = std.testing;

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

    const store: sql.Store = .{ .writer = writer, .digest = .standard };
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
    try testing.expectError(error.Constraint, store.append(allocator, next));
    try testing.expectError(error.InvalidPlan, store.record(allocator, next, 0));
    try testing.expectError(error.Constraint, store.record(allocator, base, 1 << 53));
    const service = store.service();
    try testing.expectEqual(.recorded, try service.record(allocator, writer.io, base, 100));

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

        fn report(err: @import("model.zig").PlanStoreError) db.DatabaseError {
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
    const Count = struct {
        total: i64 = -1,

        fn row(ctx: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const count: *@This() = @ptrCast(@alignCast(ctx orelse return error.InvalidStatement));
            if (fields.len != 1 or fields[0].value != .integer) return error.Schema;
            count.total = fields[0].value.integer;
        }
    };
    var count: Count = .{};
    try writer.query("SELECT COUNT(*) FROM flows_plans WHERE plan_id='native-plan-store' AND generation=1 " ++
        "AND NOT EXISTS (SELECT 1 FROM flows_plan_nodes WHERE plan_id='native-plan-store' AND node_id='a')", &.{}, .{ .context = &count, .row = Count.row });
    try testing.expectEqual(@as(i64, 1), count.total);
    try testing.expectError(error.DecodeFailed, store.get(allocator, base.plan_id));
    try testing.expectError(error.DecodeFailed, store.record(allocator, base, 300));
    try testing.expectError(error.DecodeFailed, store.append(allocator, next));

    var empty = try plan.compile(allocator, .standard, .{ .plan_id = "native-plan-empty", .flow = "review", .nodes = &.{} });
    defer empty.deinit();
    try testing.expectEqual(.recorded, try store.record(allocator, empty, 0));
    var empty_found = (try store.get(allocator, empty.plan_id)) orelse return error.TestUnexpectedResult;
    defer empty_found.deinit();
    try testing.expectEqual(@as(usize, 0), empty_found.nodes.len);
}

fn exec(writer: *db.DurableWriter, statement: []const u8) db.DatabaseError!u64 {
    return writer.client.execute(writer.allocator, writer.io, statement, &.{}, null);
}
