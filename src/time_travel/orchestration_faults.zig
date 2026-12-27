//! Cancellation, deadlines, lost leases, and exhaustion during orchestration.
const std = @import("std");
const run_store = @import("../run_store_upstream.zig");
const travel = @import("../time_travel.zig");
const audits = @import("rewind_audit.zig");
const doubles = @import("orchestration_doubles.zig");
const forks = @import("fork.zig");
const memory = @import("memory_store.zig");
const rewinds = @import("rewind.zig");

const testing = std.testing;
const Error = travel.TimeTravelError;
const Operation = travel.Operation;
const World = doubles.World;

const frame: travel.Position = .{ .run_id = "run", .frame = .{ .lineage_id = "run/root", .seq = 2 } };
const peer: run_store.OwnerId = .{ .host_id = "peer", .pid = 1, .nonce = "peer" };

/// Acts once, when the trace reaches a line.
const Watch = struct {
    line: []const u8,
    world: *World,
    act: enum { pause, seize, renew, stall, finish_late },
    reached: std.Io.Event = .unset,
    heartbeat: ?i64 = null,

    fn see(context: *anyopaque, io: std.Io, line: []const u8) std.Io.Cancelable!void {
        const watch: *Watch = @ptrCast(@alignCast(context));
        if (watch.reached.isSet() or !std.mem.eql(u8, line, watch.line)) return;
        watch.reached.set(io);
        const row = watch.world.find("run").?;
        switch (watch.act) {
            .pause => try io.sleep(.fromMilliseconds(40), .awake),
            .stall => try io.sleep(.fromSeconds(30), .awake),
            .finish_late => {
                const caller = io.swapCancelProtection(.blocked);
                defer _ = io.swapCancelProtection(caller);
                try io.sleep(.fromMilliseconds(60), .awake);
            },
            .seize => {
                {
                    try watch.world.gate.lock(io);
                    defer watch.world.gate.unlock(io);
                    row.snapshot.owner = peer;
                }
                try io.sleep(.fromSeconds(30), .awake);
            },
            .renew => {
                watch.world.input.now += 5_000;
                try io.sleep(.fromMilliseconds(60), .awake);
                try watch.world.gate.lock(io);
                defer watch.world.gate.unlock(io);
                watch.heartbeat = row.snapshot.heartbeatAtMs;
            },
        }
    }
};

const Rig = struct {
    scratch: std.heap.ArenaAllocator,
    level: std.log.Level,
    world: World = undefined,
    watch: Watch = undefined,

    /// The rig must stay in place because its world points at itself.
    fn init(rig: *Rig) !void {
        return rig.initWith(&.{});
    }

    /// Adds idle children that the run spawned after the frame.
    fn initWith(rig: *Rig, children: []const []const u8) !void {
        rig.* = .{ .scratch = .init(testing.allocator), .level = testing.log_level };
        errdefer rig.scratch.deinit();
        testing.log_level = .err;
        const arena = rig.scratch.allocator();
        var input = try doubles.baseInput(arena);
        const runs = try arena.alloc(doubles.RunInput, 1 + children.len);
        const edges = try arena.alloc(travel.LineageEdge, children.len);
        runs[0] = input.runs[0];
        for (runs[1..], edges, children, 3..) |*run, *edge, child, seq| {
            run.* = .{ .run_id = child, .status = .suspended, .state_json = "{}" };
            edge.* = .{ .parent_run_id = "run", .parent_seq = seq, .child_run_id = child, .kind = .child, .attached = true };
        }
        input.runs = runs;
        input.edges = edges;
        try rig.world.init(arena, input);
    }

    fn deinit(rig: *Rig) void {
        testing.log_level = rig.level;
        rig.scratch.deinit();
    }

    fn at(rig: *Rig, line: []const u8, act: @FieldType(Watch, "act")) void {
        rig.watch = .{ .line = line, .world = &rig.world, .act = act };
        rig.world.observer = .{ .context = &rig.watch, .see_fn = Watch.see };
    }

    fn operation(rig: *Rig) Operation {
        return .{ .io = testing.io, .arena = rig.scratch.allocator() };
    }

    fn rewind(rig: *Rig, op: *Operation, timeout_ms: u64) Error!rewinds.Result {
        var services = try rig.world.services(op);
        services.timing = .{ .interval_ms = 5, .tolerance_ms = 1_000 };
        return rewinds.rewind(op, services, .{
            .position = frame,
            .owner = rig.world.input.owner,
            .detached_children = .cancel,
            .compensation_timeout_ms = timeout_ms,
            .hook = rig.world.hook(rewinds.Step),
        });
    }

    fn fork(rig: *Rig, op: *Operation) Error!forks.Result {
        return forks.fork(op, try rig.world.services(op), .{ .parent = frame, .hook = rig.world.hook(forks.Step) });
    }

    fn row(rig: *Rig) *run_store.Row {
        return rig.world.find("run").?;
    }

    fn count(rig: *Rig, prefix: []const u8) usize {
        var found: usize = 0;
        for (rig.world.trace.items) |line| found += @intFromBool(std.mem.startsWith(u8, line, prefix));
        return found;
    }

    fn expectAudit(rig: *Rig, status: @FieldType(travel.rewind_store.Audit, "status"), phase: audits.Phase) !audits.Detail {
        const recorded = rig.world.store.state.audits;
        try testing.expectEqual(1, recorded.len);
        try testing.expectEqual(status, recorded[0].status);
        const detail = try audits.Detail.fromJson(rig.scratch.allocator(), recorded[0].detail);
        try testing.expectEqual(phase, detail.phase);
        return detail;
    }

    fn expectAtRest(rig: *Rig) !void {
        try testing.expectEqual(run_store.RunStatus.suspended, rig.row().snapshot.status);
        try testing.expectEqual(null, rig.row().snapshot.owner);
        try testing.expectEqual(null, rig.row().claim);
    }
};

test "a canceled rewind undoes itself before it returns" {
    for ([_][]const u8{
        "step:claim-run",
        "step:write-audit",
        "step:assess-boundary",
        "revert:mail-2",
        "step:compensate-effects",
        "restore:target",
        "step:restore-workspace",
        "step:archive-and-truncate",
    }) |line| {
        var rig: Rig = undefined;
        try rig.init();
        defer rig.deinit();
        rig.at(line, .pause);
        var op = rig.operation();
        var running = try testing.io.concurrent(Rig.rewind, .{ &rig, &op, 10_000 });
        try rig.watch.reached.wait(testing.io);
        try testing.expectError(error.Canceled, running.cancel(testing.io));
        try rig.expectAtRest();
        const detail = try rig.expectAudit(.failed, .rolled_back);
        try testing.expectEqualStrings("the operation was canceled", detail.failure.?);
        try testing.expectEqual(null, detail.compensation);
        try testing.expectEqual(rig.count("revert:"), rig.count("rollback:"));
        try testing.expectEqual(rig.count("restore:target"), rig.count("restore:current"));
        try testing.expectEqual(7, rig.world.store.state.records.len);
    }
}

test "a rewind canceled after its archive committed finishes forward" {
    var rig: Rig = undefined;
    try rig.init();
    defer rig.deinit();
    // The first write after the archive.
    rig.at("audit:7", .pause);
    var op = rig.operation();
    var running = try testing.io.concurrent(Rig.rewind, .{ &rig, &op, 10_000 });
    try rig.watch.reached.wait(testing.io);
    try testing.expectError(error.Canceled, running.cancel(testing.io));
    try rig.expectAtRest();
    _ = try rig.expectAudit(.completed, .completed);
    try testing.expectEqualStrings("{\"step\":2}", rig.row().state_json);
    try testing.expectEqual(0, rig.count("rollback:"));
    try testing.expectEqual(3, rig.world.store.state.records.len);
}

test "a rewind stops once a peer takes its run" {
    var rig: Rig = undefined;
    try rig.init();
    defer rig.deinit();
    rig.at("step:compensate-effects", .seize);
    var op = rig.operation();
    try testing.expectError(error.FenceLost, rig.rewind(&op, 10_000));
    try testing.expectEqualStrings("run run lost its ownership lease; restore run state returned FenceLost", op.refusal.message);
    // The peer keeps the run, and the audit stays open for whoever recovers it.
    try testing.expect(rig.row().snapshot.owner.?.eql(peer));
    try testing.expectEqual(run_store.RunStatus.running, rig.row().snapshot.status);
    const detail = try rig.expectAudit(.in_progress, .preflight_complete);
    try testing.expectEqual(null, detail.compensation);
    try testing.expectEqual(rig.count("revert:"), rig.count("rollback:"));
    try testing.expectEqual(0, rig.world.store.state.archived.len);
}

test "a slow rewind keeps renewing its lease" {
    var rig: Rig = undefined;
    try rig.init();
    defer rig.deinit();
    const started = rig.world.input.now;
    rig.at("step:load-suffix", .renew);
    var op = rig.operation();
    _ = try rig.rewind(&op, 10_000);
    try testing.expectEqual(started + 5_000, rig.watch.heartbeat.?);
    try rig.expectAtRest();
}

test "a handler that outlives its deadline is undone" {
    var rig: Rig = undefined;
    try rig.init();
    defer rig.deinit();
    rig.at("revert:mail-1", .stall);
    var op = rig.operation();
    try testing.expectError(error.CompensationFailed, rig.rewind(&op, 40));
    try testing.expectEqualStrings("could not compensate mail-1: Operation timed out after '40ms'", op.refusal.message);
    try rig.expectAtRest();
    _ = try rig.expectAudit(.failed, .rolled_back);
    // Only the receipt that was recorded can be rolled back.
    try testing.expectEqual(1, rig.count("rollback:mail-2"));
    try testing.expectEqual(0, rig.count("rollback:mail-1"));
}

test "a handler that finishes past its deadline keeps its receipt" {
    var rig: Rig = undefined;
    try rig.init();
    defer rig.deinit();
    rig.at("revert:mail-1", .finish_late);
    var op = rig.operation();
    _ = try rig.rewind(&op, 20);
    try testing.expectEqual(2, rig.world.store.state.receipts.len);
    _ = try rig.expectAudit(.completed, .completed);
}

test "a canceled fork leaves no lane" {
    for ([_][]const u8{ "step:provision-workspace", "add:", "step:commit-fork" }) |line| {
        var rig: Rig = undefined;
        try rig.init();
        defer rig.deinit();
        const lane = "smithers-fork-run-fork-2-1-18d2676d";
        rig.at(if (std.mem.eql(u8, line, "add:")) "add:" ++ lane ++ ":.flows/forks/" ++ lane ++ ":target" else line, .pause);
        var op = rig.operation();
        var running = try testing.io.concurrent(Rig.fork, .{ &rig, &op });
        try rig.watch.reached.wait(testing.io);
        try testing.expectError(error.Canceled, running.cancel(testing.io));
        try testing.expectEqual(7, rig.world.store.state.records.len);
        // A lane whose own creation was canceled never existed.
        try testing.expectEqual(@intFromBool(std.mem.eql(u8, line, "step:commit-fork")), rig.count("forget:"));
        // The reservation survives for the sweep.
        try testing.expectEqual(1, rig.world.store.state.reservations.len);
    }
}

test "forks of one service may overlap and close forgets every lane" {
    var rig: Rig = undefined;
    try rig.init();
    defer rig.deinit();
    var op = rig.operation();
    var services = try rig.world.services(&op);
    services.registry = .{};
    var opened = try travel.TimeTravel.open(&op, testing.allocator, services, .{ .handlers = rig.world.handlers });
    var arenas: [4]std.heap.ArenaAllocator = @splat(.init(testing.allocator));
    defer for (&arenas) |*arena| arena.deinit();
    var operations: [arenas.len]Operation = undefined;
    var forked: [arenas.len]std.Io.Future(Error!forks.Result) = undefined;
    for (&operations, &arenas, &forked) |*one, *arena, *future| {
        one.* = .{ .io = testing.io, .arena = arena.allocator() };
        future.* = try testing.io.concurrent(travel.TimeTravel.fork, .{ &opened.service, one, frame, .{} });
    }
    var succeeded: usize = 0;
    for (&forked) |*future| {
        if (future.await(testing.io)) |_| succeeded += 1 else |err| return err;
    }
    try testing.expectEqual(arenas.len, succeeded);
    opened.service.close();
    try testing.expectEqual(arenas.len, rig.count("forget:"));
}

test "a position that is not text is refused before any port sees it" {
    var rig: Rig = undefined;
    try rig.init();
    defer rig.deinit();
    var op = rig.operation();
    var services = try rig.world.services(&op);
    services.registry = .{};
    var opened = try travel.TimeTravel.open(&op, testing.allocator, services, .{ .handlers = rig.world.handlers });
    defer opened.service.close();
    const valid = frame.frame;
    for ([_]travel.Position{
        .{ .run_id = "run\xff", .frame = valid },
        .{ .run_id = "run", .frame = .{ .lineage_id = "\xc3", .seq = 2 } },
    }) |position| {
        try testing.expectError(error.Invalid, opened.service.fork(&op, position, .{}));
        try testing.expectError(error.Invalid, opened.service.rewind(&op, position, .{}));
    }
    try testing.expectEqual(0, rig.world.trace.items.len);
}

test "a rewind that runs out of memory settles after a restart" {
    for ([_][]const []const u8{ &.{}, &.{ "first", "second" } }) |children| {
        var fail_index: usize = 0;
        while (try starve(children, fail_index)) fail_index += 1;
        try testing.expect(fail_index > 50);
    }
}

/// Reports whether the rewind reached the allocation that fails.
fn starve(children: []const []const u8, fail_index: usize) !bool {
    var rig: Rig = undefined;
    try rig.initWith(children);
    defer rig.deinit();
    var limited: testing.FailingAllocator = .init(rig.scratch.allocator(), .{ .fail_index = fail_index, .resize_fail_index = 0 });
    var starved: Operation = .{ .io = testing.io, .arena = limited.allocator() };
    const outcome = rig.rewind(&starved, 10_000);
    if (!limited.has_induced_failure) {
        _ = try outcome;
        return false;
    }
    if (outcome) |_| {} else |err| try testing.expectEqual(error.OutOfMemory, err);

    rig.world.input.now += 60_000;
    var op = rig.operation();
    var services = try rig.world.services(&op);
    services.registry = .{};
    var opened = try travel.TimeTravel.open(&op, testing.allocator, services, .{ .handlers = rig.world.handlers });
    opened.service.close();
    try rig.expectAtRest();
    const state = rig.world.store.state;
    const committed = state.archived.len != 0;
    const settled: travel.rewind_store.AuditStatus = if (committed) .completed else .failed;
    for (state.audits) |audit| try testing.expectEqual(settled, audit.status);
    const freed: run_store.RunStatus = if (committed) .cancelled else .suspended;
    for (children) |child| {
        const row = rig.world.find(child).?;
        try testing.expectEqual(freed, row.snapshot.status);
        try testing.expectEqual(null, row.snapshot.owner);
        try testing.expectEqual(null, row.claim);
    }
    // Reversals either stay with the archive or are undone exactly once.
    try testing.expectEqual(if (committed) 0 else rig.count("revert:"), rig.count("rollback:"));
    return true;
}

test "a store write that runs out of memory changes nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn exercise(allocator: std.mem.Allocator) !void {
            var scratch: std.heap.ArenaAllocator = .init(allocator);
            defer scratch.deinit();
            var op: Operation = .{ .io = testing.io, .arena = scratch.allocator() };
            var store: memory.MemoryStore = try .init(allocator, .{ .state = .{ .run_owners = &.{.{ .run_id = "run", .owner = peer }} } });
            defer store.deinit();
            const history = store.service();
            for (0..3) |seq| {
                const before = store.state.records.len;
                store.append(&op, .{ .run_id = "run", .seq = seq, .event_id = "event", .event_type = "note" }) catch |err| {
                    try testing.expectEqual(before, store.state.records.len);
                    return err;
                };
            }
            const position: travel.Position = .{ .run_id = "run", .frame = .{ .lineage_id = "root", .seq = 1 } };
            const child = try history.nextForkId(&op, position);
            _ = history.createFork(&op, .{ .parent = position, .child_run_id = child }) catch |err| {
                try testing.expectEqual(3, store.state.records.len);
                try testing.expectEqual(0, store.state.edges.len);
                return err;
            };
            _ = history.archiveAndTruncate(&op, .{ .position = position, .owner = peer }) catch |err| {
                try testing.expectEqual(0, store.state.archived.len);
                return err;
            };
        }
    }.exercise, .{});
}
