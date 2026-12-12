//! Physical SQL checks of the scheduler's normal recorder attachment.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const dispatch = @import("../engine_plan_dispatch.zig");
const plan = @import("../plan.zig");
const scheduler = @import("plan_scheduler.zig");
const native = @import("plan_scheduler_journal.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const owner: runs.OwnerId = .{ .host_id = "scheduler-fixture-host", .pid = 11, .nonce = "scheduler-fixture-owner" };
const execution = "scheduler-journal-fixture";

pub fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const io = writer.io;
    const store: runs.Store = .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = now },
        .consensus = .sql,
        .transitions = .{ .context = null, .record = ignore },
    };
    try std.testing.expectEqual(.created, try store.apply(execution, .{ .create = "{\"version\":1,\"flowName\":\"SchedulerFixture\",\"payload\":null}" }));
    var initial = try store.get(allocator, execution);
    defer initial.deinit();
    const claim = try store.apply(execution, .{ .claim_and_own = .{ .claim = .{ .expected = initial.row.snapshot, .claimant = owner, .now_ms = 910 } } });
    try std.testing.expect(claim.claim_and_own == .activated);

    const body = try std.json.parseFromSlice(std.json.Value, allocator, "{\"action\":\"read-fixture\"}", .{});
    defer body.deinit();
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "durable-plan",
        .flow = "SchedulerFixture",
        .nodes = &.{.{ .id = "read", .material = .{ .body = body.value } }},
    });
    defer compiled.deinit();
    const receipts: native.Journal = .{
        .journal_store = .{ .writer = writer, .consensus = .sql },
        .services = .{ .clock = .{ .context = null, .now = clock }, .redactor = .structural, .digest = .standard },
        .lineage_id = "fixture-lineage",
    };
    var calls: usize = 0;
    const services: scheduler.Services = .{
        .digest = .standard,
        .boundary = .{ .measure = .{ .context = null, .measure = measure }, .environment = .{ .declared = true } },
        .executor = .{ .context = &calls, .run = invoke },
        .recorder = receipts.recorder(),
    };
    var options: scheduler.Options = .{ .run_id = execution, .source_id = "fixture-coordinator", .owner = owner, .steps = 1 };
    var built = try scheduler.run(allocator, io, compiled, options, services);
    defer built.deinit();
    try std.testing.expectEqual(.built, built.settlements[0].outcome);
    var clean = try scheduler.run(allocator, io, compiled, options, services);
    defer clean.deinit();
    try std.testing.expectEqual(.clean, clean.settlements[0].outcome);
    var entries = try receipts.journal_store.entries(allocator, .{ .run_id = execution, .limit = 8 }, null);
    defer entries.deinit();
    try std.testing.expectEqual(@as(usize, 2), entries.entries.len);
    try std.testing.expectEqualStrings("flows.engine.node-scheduled", entries.entries[0].event_type);
    try std.testing.expectEqualStrings("fixture-coordinator/node/read/1", entries.entries[0].source_id);
    try std.testing.expectEqualStrings("flows.engine.node-settled", entries.entries[1].event_type);
    try std.testing.expectEqualStrings("fixture-coordinator/node/read/settled", entries.entries[1].source_id);
    try std.testing.expectEqualStrings("{\"lineageId\":\"fixture-lineage\"}", entries.entries[1].meta_json);
    const settled = try std.json.parseFromSlice(std.json.Value, allocator, entries.entries[1].payload_json, .{});
    defer settled.deinit();
    try std.testing.expectEqualStrings("built", settled.value.object.get("outcome").?.string);
    try std.testing.expectEqualStrings("read-fixture", settled.value.object.get("action").?.string);
    try std.testing.expectEqualStrings(&built.settlements[0].dispatch_key.?.text(), settled.value.object.get("dispatchKey").?.string);
    try std.testing.expect(std.mem.indexOf(u8, entries.entries[1].payload_json, "private-fixture") == null);
    options.owner.nonce = "retired-owner";
    try std.testing.expectError(error.Canceled, scheduler.run(allocator, io, compiled, options, services));
    try std.testing.expectEqual(@as(usize, 2), calls);
}

fn measure(_: ?*anyopaque, _: Allocator, _: Io, _: dispatch.BoundaryRequest) dispatch.SchedulerError![]const plan.dispatch_identity.Hermetic.Read {
    return &.{};
}

fn invoke(context: ?*anyopaque, _: Allocator, _: Io, request: scheduler.Invocation) scheduler.Error!scheduler.Outcome {
    const calls: *usize = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
    if (!request.run.owner.eql(owner)) return error.DispatchFailed;
    calls.* += 1;
    const result: std.json.Value = .{ .string = "private-fixture" };
    return if (calls.* == 1) .{ .built = result } else .{ .clean = result };
}

fn ignore(_: ?*anyopaque, _: *db.Transaction, _: []const u8, _: @import("../run_store_upstream/model.zig").Fact, _: runs.OwnerId, _: ?i64) db.DatabaseError!void {}

fn clock(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return 911;
}

fn now(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return 910;
}
