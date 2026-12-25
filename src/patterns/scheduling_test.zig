//! Width, cancellation, and cleanup of the patterns that run members side by side.
const std = @import("std");
const common = @import("common.zig");
const flow_fault = @import("../flow_fault.zig");
const Burndown = @import("burndown.zig");
const CheckSuite = @import("check_suite.zig");
const DelegationChain = @import("delegation_chain.zig");
const Kanban = @import("kanban.zig");
const MapReduce = @import("map_reduce.zig");
const MergeQueue = @import("merge_queue.zig");
const Panel = @import("panel.zig");
const Recursion = @import("recursion.zig");
const Sidecar = @import("sidecar.zig");
const Supervisor = @import("supervisor.zig");
const Allocator = common.Allocator;
const Json = common.Json;
const testing = std.testing;
const runtime: common.Runtime = .{ .allocator = testing.allocator, .io = testing.io };
const timeout: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } };

/// Every member the pattern may overlap is scripted by `State.enter`. The others answer `true`.
fn Members(comptime State: type) type {
    return struct {
        state: *State,

        fn racing(members: @This(), comptime Input: type) common.Member(Input) {
            const Entry = struct {
                fn run(ptr: ?*anyopaque, _: Allocator, io: std.Io, _: Input) common.MemberError!common.Exit {
                    const state: *State = @ptrCast(@alignCast(ptr.?));
                    return state.enter(io);
                }
            };
            return .{ .context = members.state, .run = Entry.run };
        }
    };
}

fn constant(comptime Input: type, comptime text: []const u8) common.Member(Input) {
    const Entry = struct {
        fn run(_: ?*anyopaque, arena: Allocator, _: std.Io, _: Input) common.MemberError!common.Exit {
            const value = std.json.parseFromSliceLeaky(Json, arena, text, .{}) catch return error.OutOfMemory;
            return .{ .success = value };
        }
    };
    return .{ .run = Entry.run };
}

const Case = enum {
    burndown,
    panel,
    map_reduce,
    check_suite,
    discovered,
    merge_queue,
    kanban,
    supervisor,
    delegation_chain,
};

/// Runs five overlapping members of one pattern under `width`, tolerating failures where it can.
fn start(comptime State: type, case: Case, state: *State, width: usize, tolerant: bool) !common.Run {
    const members: Members(State) = .{ .state = state };
    const names = [_][]const u8{ "a", "b", "c", "d", "e" };
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const listed = try common.strings(arena_state.allocator(), &names);
    switch (case) {
        .burndown => {
            var faults = try flow_fault.Registry.initFlow(testing.allocator, testing.io);
            defer faults.deinit();
            var items: [names.len]Json = undefined;
            for (listed.array.items, &items) |name, *item| {
                item.* = try common.object(arena_state.allocator(), &.{.{ .name = "id", .value = name }});
            }
            return Burndown.round(runtime, &faults, .{
                .input = .null,
                .round = 0,
                .items = try common.array(arena_state.allocator(), &items),
            }, .{
                .key = "burn",
                .concurrency = width,
                .claim = constant(Burndown.ItemArgs, "true"),
                .work = members.racing(Burndown.WorkArgs),
                .release = constant(Burndown.ReleaseArgs, "true"),
            });
        },
        .panel => {
            var panelists: [names.len]Panel.Panelist = undefined;
            for (names, &panelists) |name, *slot| slot.* = .{ .name = name, .effect = members.racing(Json) };
            return Panel.run(runtime, .null, .{
                .panelists = &panelists,
                .moderator = constant(Panel.Moderate, "true"),
                .concurrency = if (width == names.len) null else width,
            });
        },
        .map_reduce => {
            const input = try common.object(arena_state.allocator(), &.{.{ .name = "shards", .value = listed }});
            return MapReduce.run(runtime, input, .{
                .map = members.racing(MapReduce.Map),
                .reduce = constant(MapReduce.Reduce, "true"),
                .concurrency = width,
                .on_empty = .fail,
            });
        },
        .check_suite => {
            var checks: [names.len]CheckSuite.Check = undefined;
            for (names, &checks) |name, *slot| slot.* = .{ .id = name, .effect = members.racing(Json) };
            return CheckSuite.run(runtime, .null, .{
                .checks = &checks,
                .strategy = .@"all-pass",
                .concurrency = width,
                .continue_on_fail = tolerant,
            });
        },
        .discovered => return CheckSuite.runDiscovered(runtime, listed, .null, .{
            .check = members.racing(CheckSuite.Discovered),
            .strategy = .@"all-pass",
            .concurrency = width,
            .continue_on_fail = tolerant,
            .on_empty = .fail,
        }),
        .merge_queue => {
            var queued: [names.len]MergeQueue.Member = undefined;
            for (names, &queued) |name, *slot| slot.* = .{ .id = name, .effect = members.racing(MergeQueue.Landing) };
            return MergeQueue.run(runtime, .null, .{
                .members = &queued,
                .concurrency = width,
                .failure_policy = .quarantine,
            });
        },
        .kanban => {
            var items: [names.len]Kanban.Item = undefined;
            for (names, &items) |name, *slot| slot.* = .{ .id = name, .value = .null };
            return Kanban.run(runtime, &items, .{
                .columns = &.{.{ .name = "todo", .effect = members.racing(Kanban.Card) }},
                .concurrency = width,
            });
        },
        .supervisor => return Supervisor.run(runtime, @import("../patterns.zig").canonical_fingerprint, .null, .{
            .plan = constant(Json,
                \\{"tasks":[{"id":"a","workerType":"w"},{"id":"b","workerType":"w"},{"id":"c","workerType":"w"},
                \\{"id":"d","workerType":"w"},{"id":"e","workerType":"w"}]}
            ),
            .worker = members.racing(Supervisor.Work),
            .review = constant(Supervisor.Review, "true"),
            .finalize = constant(Supervisor.Finalize, "true"),
            .max_rounds = 1,
            .max_tasks = names.len,
            .concurrency = width,
        }),
        .delegation_chain => return DelegationChain.run(runtime, "goal", .{
            .bounds = .{ .tier_order = &.{"only"}, .max_depth = names.len, .max_derisk_rounds = 1 },
            .refine = constant(DelegationChain.Refine, "true"),
            .plan = constant(DelegationChain.Plan,
                \\{"parallel":[{"agent":{"goal":"a"}},{"agent":{"goal":"b"}},{"agent":{"goal":"c"}},
                \\{"agent":{"goal":"d"}},{"agent":{"goal":"e"}}]}
            ),
            .derisk = constant(DelegationChain.Derisk, "true"),
            .execute = &.{.{ .name = "only", .effect = constant(DelegationChain.Work, "true") }},
            .review = members.racing(DelegationChain.Review),
            .settle = constant(DelegationChain.Settle, "true"),
            .concurrency = if (width == names.len) null else width,
        }),
    }
}

test "members overlap up to the declared width and never past it" {
    const Gauge = struct {
        width: usize,
        active: std.atomic.Value(usize) = .init(0),
        peak: std.atomic.Value(usize) = .init(0),
        full: std.Io.Event = .unset,

        fn enter(gauge: *@This(), io: std.Io) common.MemberError!common.Exit {
            const active = gauge.active.fetchAdd(1, .acq_rel) + 1;
            defer _ = gauge.active.fetchSub(1, .acq_rel);
            _ = gauge.peak.fetchMax(active, .acq_rel);
            if (active == gauge.width) gauge.full.set(io);
            gauge.full.waitTimeout(io, timeout) catch |err| switch (err) {
                error.Timeout => return .{ .defect = .{ .string = "the declared width never filled" } },
                error.Canceled => return error.Canceled,
            };
            // Holding the slot gives a member admitted past the width time to be counted.
            try std.Io.sleep(io, .fromMilliseconds(2), .awake);
            return .{ .success = .{ .bool = true } };
        }
    };
    for (std.enums.values(Case)) |case| for ([_]usize{ 1, 2, 3 }) |width| {
        errdefer std.debug.print("{t} at width {d}\n", .{ case, width });
        var gauge: Gauge = .{ .width = width };
        var result = try start(Gauge, case, &gauge, width, true);
        defer result.deinit();
        try testing.expect(result.exit == .success);
        try testing.expectEqual(width, gauge.peak.load(.acquire));
    };
    // A panel without a bound starts everyone.
    var gauge: Gauge = .{ .width = 5 };
    var result = try start(Gauge, .panel, &gauge, 5, true);
    defer result.deinit();
    try testing.expect(result.exit == .success);
}

/// The first member hangs until it is canceled. The second fails once the first is in flight.
const Race = struct {
    skip: usize = 0,
    arrivals: std.atomic.Value(usize) = .init(0),
    canceled: std.atomic.Value(usize) = .init(0),
    started: std.Io.Event = .unset,
    never: std.Io.Event = .unset,
    fails: bool = true,

    fn enter(race: *Race, io: std.Io) common.MemberError!common.Exit {
        const arrival = race.arrivals.fetchAdd(1, .acq_rel);
        if (arrival < race.skip) return .{ .success = .{ .bool = true } };
        if (arrival > race.skip and race.fails) {
            race.started.waitTimeout(io, timeout) catch |err| switch (err) {
                error.Timeout => return .{ .defect = .{ .string = "the sibling never started" } },
                error.Canceled => return error.Canceled,
            };
            return .{ .failure = .{ .string = "halt" } };
        }
        race.started.set(io);
        race.never.waitTimeout(io, timeout) catch |err| switch (err) {
            error.Timeout => return .{ .defect = .{ .string = "the member was never canceled" } },
            error.Canceled => {
                _ = race.canceled.fetchAdd(1, .acq_rel);
                return error.Canceled;
            },
        };
        unreachable;
    }
};

test "the first failure cancels a sibling in flight and admits nothing more" {
    for ([_]Case{ .panel, .map_reduce, .check_suite, .discovered, .delegation_chain }) |case| {
        errdefer std.debug.print("{t}\n", .{case});
        var race: Race = .{};
        var result = try start(Race, case, &race, 2, false);
        defer result.deinit();
        try testing.expectEqualStrings("halt", result.exit.failure.string);
        try testing.expectEqual(1, race.canceled.load(.acquire));
        try testing.expectEqual(2, race.arrivals.load(.acquire));
    }
    var tree = try std.json.parseFromSlice(Json, testing.allocator,
        \\{"input":"root","children":["left","right"]}
    , .{});
    defer tree.deinit();
    var race: Race = .{ .skip = 1 };
    const members: Members(Race) = .{ .state = &race };
    var recursed = try Recursion.run(runtime, tree.value, .{
        .envelope = .{ .fuel = 3, .depth = 2, .fanout = 2 },
        .child = members.racing(Recursion.Call),
    });
    defer recursed.deinit();
    try testing.expectEqualStrings("halt", recursed.exit.failure.string);
    try testing.expectEqual(1, race.canceled.load(.acquire));
}

test "a canceled run is interrupted, not settled with tolerated failures" {
    const Canceled = struct {
        fn tolerant(case: Case, race: *Race) anyerror!common.Run {
            return start(Race, case, race, 2, true);
        }

        fn sidecar(race: *Race) anyerror!common.Run {
            const members: Members(Race) = .{ .state = race };
            return Sidecar.run(runtime, .null, .{ .primary = members.racing(Json), .shadow = members.racing(Json) });
        }

        fn check(future: anytype, race: *Race) !void {
            try race.started.waitTimeout(testing.io, timeout);
            var result = try future.cancel(testing.io);
            defer result.deinit();
            try testing.expect(result.exit == .interrupted);
            try testing.expectEqual(race.arrivals.load(.acquire), race.canceled.load(.acquire));
        }
    };
    for (std.enums.values(Case)) |case| {
        errdefer std.debug.print("{t}\n", .{case});
        var race: Race = .{ .fails = false };
        var future = try testing.io.concurrent(Canceled.tolerant, .{ case, &race });
        try Canceled.check(&future, &race);
    }
    var race: Race = .{ .fails = false };
    var future = try testing.io.concurrent(Canceled.sidecar, .{&race});
    try Canceled.check(&future, &race);
}

test "names a record cannot hold twice are refused before any member runs" {
    const Never = struct {
        fn enter(_: *@This(), _: std.Io) common.MemberError!common.Exit {
            unreachable;
        }
    };
    var never: Never = .{};
    const members: Members(Never) = .{ .state = &never };
    var panel = try Panel.run(runtime, .null, .{
        .panelists = &.{
            .{ .name = "same", .effect = members.racing(Json) },
            .{ .name = "same", .effect = members.racing(Json) },
        },
        .moderator = members.racing(Panel.Moderate),
    });
    defer panel.deinit();
    try testing.expectEqualStrings("Panel panelist names must be unique", panel.exit.pattern_error.message);
    var suite = try CheckSuite.run(runtime, .null, .{
        .checks = &.{
            .{ .id = "same", .effect = members.racing(Json) },
            .{ .id = "same", .effect = members.racing(Json) },
        },
        .strategy = .majority,
        .concurrency = 1,
        .continue_on_fail = true,
    });
    defer suite.deinit();
    try testing.expectEqual(common.PatternErrorCode.invalid_decorator, suite.exit.pattern_error.code);
    try testing.expectEqualStrings("CheckSuite check ids must be unique", suite.exit.pattern_error.message);
}
