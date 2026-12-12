//! Committed debt and full-run reconciliation over physical SQL journals.
const std = @import("std");
const db = @import("../database.zig");
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const store = @import("../journal_upstream_store.zig");
const model = @import("../journal/model.zig");
const dispatch = @import("../engine_plan_dispatch.zig");
const plan = @import("../plan.zig");
const debt = @import("plan_selection_debt.zig");
const selection = @import("plan_selection.zig");
const scheduler = @import("plan_scheduler.zig");
const recording = @import("plan_scheduler_journal.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const origin = "selection-debt-origin-fixture";
const skipped = "selection-debt-skip-fixture";
const failed = "selection-debt-fail-fixture";
const full = "selection-debt-full-fixture";
const owner: runs.OwnerId = .{ .host_id = "debt-fixture-host", .pid = 22, .nonce = "debt-fixture-owner" };
const write_services: store.AppendServices = .{ .clock = .{ .context = null, .now = journalTime }, .redactor = .structural, .digest = .standard };
const edge: selection.Edge = .{
    .scope = "docs/**",
    .affects = "lint",
    .confidence = 0.04,
    .validFromMs = 100,
    .evidence = &.{"seeded-belief"},
};

pub fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const io = writer.io;
    const activation: runs.Store = .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = wallTime },
        .consensus = .sql,
        .transitions = .{ .context = null, .record = ignore },
    };
    for ([_][]const u8{ origin, skipped, failed, full }) |id| try create(activation, id);
    var history: store.Store = .{ .writer = writer, .consensus = .sql };
    const reader = debt.Reader.committed(&history);
    try writer.write(.{ .context = &history, .run = seedPage });
    _ = try history.append(allocator, .{
        .run_id = origin,
        .source_id = "legacy-selection-shape",
        .source_seq = 0,
        .event_type = "flows.engine.selection-deferred",
        .payload = .null,
    }, .{ .owned = owner }, write_services);

    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "selection-debt-native-plan",
        .flow = "DebtFixture",
        .nodes = &.{
            .{ .id = "producer", .material = .{ .body = .{ .string = "prepared" } } },
            .{ .id = "lint", .material = .{ .body = .{ .string = "checked" }, .inputs = &.{.{ .pending = "producer" }} } },
        },
    });
    defer compiled.deinit();
    const native: recording.Journal = .{ .journal_store = history, .services = write_services };
    var observed: Harness = .{};
    const services: scheduler.Services = .{
        .digest = .standard,
        .boundary = .{ .measure = .{ .context = null, .measure = measure }, .environment = .{ .declared = true } },
        .executor = .{ .context = &observed, .run = Harness.execute },
        .recorder = native.recorder(),
        .selector = .{ .context = &observed, .select = Harness.select },
    };
    const options: scheduler.Options = .{
        .run_id = origin,
        .source_id = "scheduler/selection-debt",
        .owner = owner,
        .steps = 1,
        .selection = .{
            .changed = &.{"docs/record.md"},
            .beliefs = .{ .pinnedAtMs = 120, .edges = &.{edge} },
            .policy = .{ .defer_below = 0.1 },
        },
    };
    var first = try scheduler.run(allocator, io, compiled, options, services);
    defer first.deinit();
    try testing.expectEqual(@as(usize, 1), observed.consultations);
    try testing.expectEqual(@as(usize, 1), observed.executions);
    try testing.expectEqual(.deferred, first.settlements[1].outcome);

    const key = compiled.nodes[1].key.text();
    var owing = try debt.debt(allocator, io, reader, origin, .{});
    defer owing.deinit();
    try testing.expectEqual(@as(usize, 1), owing.entries.len);
    try testing.expectEqualStrings("lint", owing.entries[0].node_id);
    try testing.expectEqualStrings(&key, owing.entries[0].plan_key);
    try testing.expectEqualDeep(edge, owing.entries[0].edge);
    try testing.expect(owing.entries[0].seq >= debt.page_size);

    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    try settle(history, arena, skipped, &key, "skipped");
    try settle(history, arena, failed, &key, "failed");
    const extra = try json(arena, .{
        .planId = "unrelated",
        .nodeId = "new debt",
        .planKey = "historic-unrelated-key",
        .edge = edge,
        .likelihood = 0.02,
    });
    _ = try history.append(allocator, .{
        .run_id = failed,
        .source_id = "foreign-debt",
        .source_seq = 0,
        .event_type = "flows.engine.selection-deferred",
        .payload = extra,
    }, .{ .owned = owner }, write_services);
    var partial = try debt.debt(allocator, io, reader, origin, .{ .repaid_by = &.{skipped} });
    defer partial.deinit();
    try testing.expectEqualDeep(owing.entries, partial.entries);
    var paid = try debt.debt(allocator, io, reader, origin, .{ .repaid_by = &.{failed} });
    defer paid.deinit();
    try testing.expectEqual(@as(usize, 0), paid.entries.len);

    var before = try history.entries(allocator, .{ .run_id = origin, .limit = 1024 }, null);
    defer before.deinit();
    var repaying = options;
    repaying.run_id = full;
    var recertified = try debt.recertify(allocator, io, reader, .scheduler(&services), .{
        .compiled = compiled,
        .deferring_run_id = origin,
        .options = repaying,
    });
    defer recertified.deinit();
    try testing.expectEqualStrings(full, recertified.run_id);
    try testing.expectEqual(@as(usize, 1), observed.consultations);
    try testing.expectEqual(@as(usize, 3), observed.executions);
    try testing.expectEqual(.clean, recertified.report.settlements[0].outcome);
    try testing.expectEqual(.built, recertified.report.settlements[1].outcome);
    try testing.expectEqual(@as(usize, 0), recertified.remaining.entries.len);
    var override = try history.entries(allocator, .{ .run_id = full, .limit = 1 }, null);
    defer override.deinit();
    try testing.expectEqualStrings("flows.engine.selection-overridden", override.entries[0].event_type);

    var after = try history.entries(allocator, .{ .run_id = origin, .limit = 1024 }, null);
    defer after.deinit();
    try testing.expectEqualDeep(before.entries, after.entries);
    var still_owing = try debt.debt(allocator, io, reader, origin, .{});
    defer still_owing.deinit();
    try testing.expectEqualDeep(owing.entries, still_owing.entries);
}

const Harness = struct {
    consultations: usize = 0,
    executions: usize = 0,

    fn select(context: ?*anyopaque, arena: Allocator, io: Io, input: selection.Input) selection.Error![]const selection.Selected {
        const self: *Harness = @ptrCast(@alignCast(context orelse return error.InvalidSelection));
        self.consultations += 1;
        const heuristic: selection.Selector = .heuristic(null);
        return heuristic.select(heuristic.context, arena, io, input);
    }

    fn execute(context: ?*anyopaque, _: Allocator, _: Io, request: scheduler.Invocation) scheduler.Error!scheduler.Outcome {
        const self: *Harness = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
        self.executions += 1;
        if (std.mem.eql(u8, request.run.run_id, full) and std.mem.eql(u8, request.node.id, "producer"))
            return .{ .clean = request.node.material.body };
        return .{ .built = request.node.material.body };
    }
};

fn seedPage(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    const history: *const store.Store = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    for (0..debt.page_size + 8) |sequence| {
        _ = history.appendInTransaction(tx, tx.writer.allocator, .{
            .run_id = origin,
            .source_id = "filler-page",
            .source_seq = @intCast(sequence),
            .event_type = "flows.engine.run-decision",
            .payload = .{ .integer = @intCast(sequence) },
        }, .{ .owned = owner }, write_services) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |operational| return operational,
            else => return error.InvalidStatement,
        };
    }
}

fn create(activation: runs.Store, id: []const u8) !void {
    try testing.expectEqual(.created, try activation.apply(id, .{ .create = "{\"version\":1,\"flowName\":\"DebtFixture\",\"payload\":null}" }));
    var prior = try activation.get(activation.writer.allocator, id);
    defer prior.deinit();
    const claim = try activation.apply(id, .{
        .claim_and_own = .{ .claim = .{ .expected = prior.row.snapshot, .claimant = owner, .now_ms = 110 } },
    });
    try testing.expect(claim.claim_and_own == .activated);
}

fn settle(history: store.Store, arena: Allocator, run_id: []const u8, key: []const u8, outcome: []const u8) !void {
    _ = try history.append(arena, .{
        .run_id = run_id,
        .source_id = "fixture-terminal",
        .source_seq = 0,
        .event_type = "flows.engine.node-settled",
        .payload = try json(arena, .{ .planKey = key, .outcome = outcome, .nodeId = "alternative display name" }),
    }, .{ .owned = owner }, write_services);
}

fn json(arena: Allocator, value: anytype) !std.json.Value {
    const bytes = try std.json.Stringify.valueAlloc(arena, value, .{});
    return std.json.parseFromSliceLeaky(std.json.Value, arena, bytes, .{ .allocate = .alloc_always });
}

fn wallTime(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return 110;
}

fn journalTime(_: ?*anyopaque, _: Io) model.JournalError!model.TimestampMs {
    return 111;
}

fn ignore(_: ?*anyopaque, _: *db.Transaction, _: []const u8, _: run_model.Fact, _: runs.OwnerId, _: ?i64) db.DatabaseError!void {}

fn measure(_: ?*anyopaque, _: Allocator, _: Io, _: dispatch.BoundaryRequest) dispatch.SchedulerError![]const plan.dispatch_identity.Hermetic.Read {
    return &.{};
}
