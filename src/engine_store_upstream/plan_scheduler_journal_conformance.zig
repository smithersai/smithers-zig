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

/// Both workers have already committed evidence when the coordinator reads
/// its first page. It sees the same symmetric relationship for each node.
pub fn verifyDeviations(writer: *db.DurableWriter) !void {
    const id = "scheduler-deviations-fixture";
    const allocator = writer.allocator;
    const io = writer.io;
    const store: runs.Store = .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = now },
        .consensus = .sql,
        .transitions = .{ .context = null, .record = ignore },
    };
    try std.testing.expectEqual(.created, try store.apply(id, .{ .create = "{\"version\":1,\"flowName\":\"SchedulerFixture\",\"payload\":null}" }));
    var initial = try store.get(allocator, id);
    defer initial.deinit();
    const claim = try store.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = initial.row.snapshot, .claimant = owner, .now_ms = 910 } } });
    try std.testing.expect(claim.claim_and_own == .activated);
    const source: native.Journal = .{
        .journal_store = .{ .writer = writer, .consensus = .sql },
        .services = .{ .clock = .{ .context = null, .now = clock }, .redactor = .structural, .digest = .standard },
    };
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "soft-boundary-fixture",
        .flow = "SchedulerFixture",
        .nodes = &.{
            .{ .id = "one", .material = .{ .body = .{ .string = "first" } }, .effects = .{ .boundary_mode = .expected } },
            .{ .id = "two", .material = .{ .body = .{ .string = "second" } }, .effects = .{ .boundary_mode = .expected } },
        },
    });
    defer compiled.deinit();
    const Worker = struct {
        journal: *const native.Journal,
        offers: std.atomic.Value(usize) = .init(0),
        complete: Io.Event = .unset,

        fn invokeSoft(ctx: ?*anyopaque, arena: Allocator, worker_io: Io, request: scheduler.Invocation) scheduler.Error!scheduler.Outcome {
            const harness: *@This() = @ptrCast(@alignCast(ctx orelse return error.DispatchFailed));
            const step = try requestDigest(request);
            const json = try std.json.Stringify.valueAlloc(arena, .{
                .runId = request.run.run_id,
                .stepKeyDigest = &step,
                .attempt = request.attempt,
                ._tag = "ExpectedSetDeviation",
                .paths = [_][]const u8{ "unexpected", "sample" },
                .diffIdentity = "recorded-diff",
            }, .{});
            const payload = std.json.parseFromSliceLeaky(std.json.Value, arena, json, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.DispatchFailed,
            };
            const source_id = try std.fmt.allocPrint(arena, "fixture-soft/node/{s}:attempt:{s}:{d}:deviation", .{ request.node.id, &step, request.attempt });
            _ = harness.journal.journal_store.append(arena, .{
                .run_id = request.run.run_id,
                .source_id = source_id,
                .source_seq = 0,
                .event_type = "flows.engine.expected-set-deviation",
                .payload = payload,
            }, .{ .owned = request.run.owner }, harness.journal.services) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |specific| return specific,
                else => return error.DispatchFailed,
            };
            if (harness.offers.fetchAdd(1, .acq_rel) == 1) harness.complete.set(worker_io);
            harness.complete.waitTimeout(worker_io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } }) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.Timeout => return error.DispatchFailed,
            };
            return .{ .built = request.node.material.body };
        }

        fn requestDigest(request: scheduler.Invocation) scheduler.Error![64]u8 {
            return @import("../crypto.zig").Digest.standard.digest(&request.dispatch.key.text());
        }
    };
    var worker: Worker = .{ .journal = &source };
    var report = try scheduler.run(allocator, io, compiled, .{ .run_id = id, .source_id = "fixture-soft", .owner = owner, .steps = 2 }, .{
        .digest = .standard,
        .boundary = .{ .measure = .{ .context = null, .measure = measure }, .environment = .{ .declared = true } },
        .executor = .{ .context = &worker, .run = Worker.invokeSoft },
        .recorder = source.recorder(),
        .deviations = source.deviations(),
    });
    defer report.deinit();
    try std.testing.expectEqual(@as(usize, 2), report.verdicts.len);
    for (report.verdicts) |decision| try std.testing.expect(decision.verdict == .factor_out);
    var entries = try source.journal_store.entries(allocator, .{ .run_id = id, .limit = 16 }, null);
    defer entries.deinit();
    try std.testing.expectEqual(@as(usize, 8), entries.entries.len);
    try std.testing.expectEqualStrings("flows.engine.node-reconciled", entries.entries[4].event_type);
    try std.testing.expectEqualStrings("flows.engine.node-settled", entries.entries[5].event_type);
    try std.testing.expectEqualStrings("flows.engine.node-reconciled", entries.entries[6].event_type);
    try std.testing.expectEqualStrings("flows.engine.node-settled", entries.entries[7].event_type);
}

pub fn verifySelection(writer: *db.DurableWriter) !void {
    const selection = @import("plan_selection.zig");
    const Harness = struct {
        consultations: usize = 0,
        calls: usize = 0,

        fn select(ctx: ?*anyopaque, arena: Allocator, _: Io, input: selection.Input) selection.Error![]const selection.Selected {
            const harness: *@This() = @ptrCast(@alignCast(ctx orelse return error.InvalidSelection));
            if (input.sinks.len != 2) return error.InvalidSelection;
            harness.consultations += 1;
            const edge: selection.Edge = .{ .scope = "fixture/**", .affects = "future-check", .confidence = 0.2, .validFromMs = 0, .evidence = &.{} };
            const debt: selection.Verdict = .{ .defer_node = .{ .edge = edge, .likelihood = 0.1 } };
            return try arena.dupe(selection.Selected, &.{
                .{ .node_id = "producer", .verdict = debt },
                .{ .node_id = "good-sink", .verdict = debt },
                .{ .node_id = "blocked-sink", .verdict = debt },
                .{ .node_id = "missing-flow", .verdict = .{ .propose = .{ .flow = "missing-flow", .edge = edge, .confidence = 0.2 } } },
            });
        }

        fn drive(ctx: ?*anyopaque, _: Allocator, _: Io, request: scheduler.Invocation) scheduler.Error!scheduler.Outcome {
            const harness: *@This() = @ptrCast(@alignCast(ctx orelse return error.DispatchFailed));
            harness.calls += 1;
            if (std.mem.eql(u8, request.node.id, "failure")) return .failed;
            if (std.mem.eql(u8, request.node.id, "blocked-sink")) return error.DispatchFailed;
            return .{ .built = request.node.material.body };
        }

        fn create(store: runs.Store, arbiter: runs.OwnerId, id: []const u8) !void {
            try std.testing.expectEqual(.created, try store.apply(id, .{ .create = "{\"version\":1,\"flowName\":\"SchedulerFixture\",\"payload\":null}" }));
            var initial = try store.get(store.writer.allocator, id);
            defer initial.deinit();
            const claim = try store.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = initial.row.snapshot, .claimant = arbiter, .now_ms = 910 } } });
            try std.testing.expect(claim.claim_and_own == .activated);
        }
    };
    const allocator = writer.allocator;
    const store: runs.Store = .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = now },
        .consensus = .sql,
        .transitions = .{ .context = null, .record = ignore },
    };
    const source: native.Journal = .{
        .journal_store = .{ .writer = writer, .consensus = .sql },
        .services = .{ .clock = .{ .context = null, .now = clock }, .redactor = .structural, .digest = .standard },
    };
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "selection-fixture",
        .flow = "SchedulerFixture",
        .nodes = &.{
            .{ .id = "producer", .material = .{ .body = .null } },
            .{ .id = "failure", .material = .{ .body = .{ .bool = false } } },
            .{ .id = "good-sink", .material = .{ .body = .null, .inputs = &.{.{ .pending = "producer" }} } },
            .{ .id = "blocked-sink", .material = .{ .body = .null, .inputs = &.{.{ .pending = "failure" }} } },
        },
    });
    defer compiled.deinit();
    var harness: Harness = .{};
    const services: scheduler.Services = .{
        .digest = .standard,
        .boundary = .{ .measure = .{ .context = null, .measure = measure }, .environment = .{ .declared = true } },
        .executor = .{ .context = &harness, .run = Harness.drive },
        .recorder = source.recorder(),
        .selector = .{ .context = &harness, .select = Harness.select },
    };
    var options: scheduler.Options = .{ .run_id = "scheduler-selection", .source_id = "selection", .owner = owner, .steps = 1 };
    try Harness.create(store, owner, options.run_id);
    var report = try scheduler.run(allocator, writer.io, compiled, options, services);
    defer report.deinit();
    try std.testing.expectEqual(@as(usize, 1), harness.consultations);
    try std.testing.expectEqual(@as(usize, 2), harness.calls);
    for (report.settlements) |entry| {
        if (std.mem.eql(u8, entry.node_id, "good-sink")) try std.testing.expectEqual(.deferred, entry.outcome);
        if (std.mem.eql(u8, entry.node_id, "blocked-sink")) try std.testing.expectEqual(.skipped, entry.outcome);
    }
    var entries = try source.journal_store.entries(allocator, .{ .run_id = options.run_id, .limit = 16 }, null);
    defer entries.deinit();
    try std.testing.expectEqualStrings("flows.engine.selection-inconsistent", entries.entries[0].event_type);
    try std.testing.expectEqualStrings("selection/selection/inconsistent/0", entries.entries[0].source_id);
    try std.testing.expectEqualStrings("flows.engine.selection-proposed", entries.entries[1].event_type);
    try std.testing.expectEqualStrings("selection/selection/proposed/3", entries.entries[1].source_id);
    var found: usize = 0;
    for (entries.entries, 0..) |entry, index| {
        if (!std.mem.eql(u8, entry.event_type, "flows.engine.selection-deferred")) continue;
        found += 1;
        try std.testing.expectEqualStrings("selection/node/good-sink/selection-deferred", entry.source_id);
        try std.testing.expectEqualStrings("selection/node/good-sink/settled", entries.entries[index + 1].source_id);
    }
    try std.testing.expectEqual(@as(usize, 1), found);
    options.run_id = "scheduler-selection-full";
    options.selection.full = true;
    try Harness.create(store, owner, options.run_id);
    var full = try scheduler.run(allocator, writer.io, compiled, options, services);
    defer full.deinit();
    try std.testing.expectEqual(@as(usize, 1), harness.consultations);
    try std.testing.expectEqual(@as(usize, 5), harness.calls);
    var override = try source.journal_store.entries(allocator, .{ .run_id = options.run_id, .limit = 1 }, null);
    defer override.deinit();
    try std.testing.expectEqualStrings("flows.engine.selection-overridden", override.entries[0].event_type);
}
