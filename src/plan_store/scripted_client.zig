//! A SQL client that serves one stored plan and refuses a set number of
//! statements, so the module tests can fail a write at a chosen point.
const std = @import("std");
const db = @import("../database.zig");
const fixtures = @import("fixtures.zig");

pub const ScriptedClient = struct {
    plan_id: []const u8 = fixtures.single_plan_id,
    base_digest: []const u8 = fixtures.single_digest,
    digest: []const u8 = fixtures.single_digest,
    generation: i64 = 0,
    nodes: []const []const u8 = &.{},
    /// Statements that report a transient conflict, once `passing` have run.
    conflicts: usize = 0,
    passing: usize = 0,
    /// Rows that an UPDATE and a plan INSERT claim to change.
    changes: u64 = 1,
    begun: usize = 0,
    updates: usize = 0,
    inserts: usize = 0,
    reads: usize = 0,

    pub fn writer(scripted: *ScriptedClient, max_attempts: u32) db.DurableWriter {
        return .{
            .client = .{ .context = scripted, .vtable = &.{ .control = control, .execute = execute }, .dialect = .sqlite },
            .allocator = std.testing.allocator,
            .io = std.testing.io,
            .observer = .{ .context = null, .event = observe },
            .retry = .{ .max_attempts = max_attempts, .delay_ms = 1, .max_delay_ms = 1 },
        };
    }

    fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

    fn control(context: *anyopaque, _: std.Io, command: db.Command) db.DatabaseError!void {
        const scripted: *ScriptedClient = @ptrCast(@alignCast(context));
        if (command == .begin) scripted.begun += 1;
    }

    fn execute(context: *anyopaque, _: std.mem.Allocator, _: std.Io, sql: []const u8, _: []const db.Value, sink: ?db.RowSink) db.DatabaseError!u64 {
        const scripted: *ScriptedClient = @ptrCast(@alignCast(context));
        if (scripted.passing > 0) {
            scripted.passing -= 1;
        } else if (scripted.conflicts > 0) {
            scripted.conflicts -= 1;
            return error.Busy;
        }
        const rows = sink orelse {
            const update = std.mem.startsWith(u8, sql, "UPDATE");
            if (update) scripted.updates += 1 else scripted.inserts += 1;
            return if (update or std.mem.startsWith(u8, sql, "INSERT INTO flows_plans")) scripted.changes else 1;
        };
        scripted.reads += 1;
        for (scripted.nodes) |json| try rows.row(rows.context, &.{
            .{ .name = "plan_id", .value = .{ .text = scripted.plan_id } },
            .{ .name = "flow", .value = .{ .text = fixtures.flow } },
            .{ .name = "base_digest", .value = .{ .text = scripted.base_digest } },
            .{ .name = "digest", .value = .{ .text = scripted.digest } },
            .{ .name = "generation", .value = .{ .integer = scripted.generation } },
            .{ .name = "node_json", .value = .{ .text = json } },
        });
        return 0;
    }
};
