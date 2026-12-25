//! Replays scripted members against exits and call traces recorded from the pinned patterns.
//!
//! `oracle.json` holds original scenarios. Their `exit` and `calls` came from executing the
//! `run`, `round`, `runDiscovered`, `rows`, `verdict`, `passed`, `delta` and `bound` functions of
//! `@smthrs/patterns` at smithers 22e35152356d4d1a9f46e8e93a26be620af7a1a6 with vibelang 0.0.13.
//! `Recursion` has no `run` there, so its vectors execute the flow `recurse` declares on the
//! pinned in-memory engine, and its refusals are the errors `recurse` and the flow body throw.
//! Messages are recorded well-formed, because UTF-8 has no spelling for half a surrogate pair.
const std = @import("std");
const common = @import("common.zig");
const stall = @import("stall.zig");
const flow_fault = @import("../flow_fault.zig");
const Burndown = @import("burndown.zig");
const CheckSuite = @import("check_suite.zig");
const Debate = @import("debate.zig");
const DelegationChain = @import("delegation_chain.zig");
const DriftDetector = @import("drift_detector.zig");
const Kanban = @import("kanban.zig");
const MapReduce = @import("map_reduce.zig");
const MergeQueue = @import("merge_queue.zig");
const Optimizer = @import("optimizer.zig");
const Panel = @import("panel.zig");
const Recursion = @import("recursion.zig");
const Runbook = @import("runbook.zig");
const Sidecar = @import("sidecar.zig");
const Supervisor = @import("supervisor.zig");
const Allocator = common.Allocator;
const Json = common.Json;
const testing = std.testing;

const Scenario = struct {
    name: []const u8,
    pattern: []const u8,
    input: Json = .null,
    options: Json = .null,
    /// Script rules by member. A member without a matching rule answers with its own name.
    members: Json = .null,
    list: []const Entry = &.{},
    items: Json = .null,
    round: usize = 0,
    settled: []const []const u8 = &.{},
    rows: []const Burndown.Row = &.{},
    slots: ?usize = null,
    checks: Json = .null,
    baseline: Json = .null,
    values: Json = .null,
    ids: []const []const u8 = &.{},
    quarantined: bool = false,
    strategy: CheckSuite.Strategy = .@"all-pass",
    pairs: []const [2]f64 = &.{},
    tiers: []const []const u8 = &.{},
    bounds: Json = .null,
    /// Members overlap, so only the set of calls is comparable.
    sorted: bool = false,
    /// A sibling may or may not start before the exit is known.
    untraced: bool = false,
    /// Cancels the run once this many members hang.
    interrupt: usize = 0,
    exit: Json,
    calls: Json = .null,
};
const Entry = struct { name: []const u8, risk: Runbook.Risk = .safe, priority: ?i64 = null };

const Replay = struct {
    arena: std.heap.ArenaAllocator,
    scenario: Scenario,
    lock: std.Io.Mutex = .init,
    trace: std.ArrayList([]const u8) = .empty,
    hanging: std.atomic.Value(usize) = .init(0),
    ready: std.Io.Event = .unset,
    never: std.Io.Event = .unset,

    fn member(replay: *Replay, comptime Input: type, name: []const u8) Allocator.Error!common.Member(Input) {
        const Script = struct {
            replay: *Replay,
            name: []const u8,

            fn run(ptr: ?*anyopaque, arena: Allocator, io: std.Io, input: Input) common.MemberError!common.Exit {
                const script: *@This() = @ptrCast(@alignCast(ptr.?));
                const request = try toJson(arena, input);
                try script.replay.record(io, script.name, request);
                return script.replay.answer(arena, io, script.name, request);
            }
        };
        const script = try replay.arena.allocator().create(Script);
        script.* = .{ .replay = replay, .name = name };
        return .{ .context = script, .run = Script.run };
    }

    fn optional(replay: *Replay, comptime Input: type, name: []const u8) Allocator.Error!?common.Member(Input) {
        return if (common.get(replay.scenario.members, name) == null) null else try replay.member(Input, name);
    }

    fn record(replay: *Replay, io: std.Io, name: []const u8, request: Json) common.MemberError!void {
        try replay.lock.lock(io);
        defer replay.lock.unlock(io);
        const arena = replay.arena.allocator();
        try replay.trace.append(arena, try encode(arena, try common.array(arena, &.{ .{ .string = name }, request })));
    }

    fn answer(
        replay: *Replay,
        arena: Allocator,
        io: std.Io,
        name: []const u8,
        request: Json,
    ) common.MemberError!common.Exit {
        const script = common.get(replay.scenario.members, name) orelse .null;
        const rules: []const Json = if (script == .array) script.array.items else &.{};
        next: for (rules) |rule| {
            const conditions = common.get(rule, "when") orelse Json{ .object = .empty };
            for (conditions.object.keys(), conditions.object.values()) |path, expected| {
                const actual = at(request, path) orelse continue :next;
                if (!std.mem.eql(u8, try encode(arena, actual), try encode(arena, expected))) continue :next;
            }
            const then = common.get(rule, "then").?.array.items;
            const value = if (then.len > 1) try revive(arena, then[1]) else .null;
            const Kind = enum { succeed, get, fail, refuse, die, interrupt, hang };
            return switch (std.meta.stringToEnum(Kind, then[0].string).?) {
                .succeed => .{ .success = value },
                .get => .{ .success = at(request, value.string).? },
                .fail => .{ .failure = value },
                .refuse => .{ .pattern_error = .{
                    .code = std.meta.stringToEnum(common.PatternErrorCode, common.get(value, "code").?.string).?,
                    .message = common.get(value, "message").?.string,
                    .cause = common.get(value, "cause"),
                } },
                .die => .{ .defect = value },
                .interrupt => .interrupted,
                .hang => {
                    if (replay.hanging.fetchAdd(1, .acq_rel) + 1 == replay.scenario.interrupt) replay.ready.set(io);
                    try replay.never.wait(io);
                    unreachable;
                },
            };
        }
        return .{ .success = .{ .string = name } };
    }

    /// `{ path, equals }` stands for a predicate over the value it reads.
    fn reads(ptr: ?*anyopaque, value: Json) bool {
        const spec: *const Json = @ptrCast(@alignCast(ptr.?));
        const actual = at(value, common.get(spec.*, "path").?.string) orelse return false;
        var buffers: [2][256]u8 = undefined;
        const left = std.fmt.bufPrint(&buffers[0], "{f}", .{std.json.fmt(actual, .{})}) catch unreachable;
        const right = std.fmt.bufPrint(&buffers[1], "{f}", .{
            std.json.fmt(common.get(spec.*, "equals").?, .{}),
        }) catch unreachable;
        return std.mem.eql(u8, left, right);
    }

    fn settle(replay: *Replay) !common.Run {
        const io = testing.io;
        const runtime: common.Runtime = .{ .allocator = testing.allocator, .io = io };
        if (replay.scenario.interrupt == 0) return replay.run(runtime);
        var future = try io.concurrent(run, .{ replay, runtime });
        errdefer if (future.cancel(io)) |result| {
            var abandoned = result;
            abandoned.deinit();
        } else |_| {};
        try replay.ready.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } });
        return future.cancel(io);
    }

    fn run(replay: *Replay, runtime: common.Runtime) !common.Run {
        const arena = replay.arena.allocator();
        const s = replay.scenario;
        const options: Reader = .{ .value = try revive(arena, s.options) };
        const Pattern = enum {
            Debate,
            Panel,
            MapReduce,
            CheckSuite,
            @"CheckSuite.discovered",
            Runbook,
            MergeQueue,
            Kanban,
            Supervisor,
            DriftDetector,
            Sidecar,
            Optimizer,
            DelegationChain,
            Recursion,
            Burndown,
        };
        switch (std.meta.stringToEnum(Pattern, s.pattern) orelse return error.UnknownPattern) {
            .Debate => return Debate.run(runtime, s.input, .{
                .proponent = try replay.member(Debate.Propose, "proponent"),
                .opponent = try replay.member(Debate.Oppose, "opponent"),
                .judge = try replay.member(Debate.Judge, "judge"),
                .rounds = options.size("rounds").?,
            }),
            .Panel => {
                const panelists = try arena.alloc(Panel.Panelist, s.list.len);
                for (s.list, panelists) |entry, *panelist| {
                    panelist.* = .{ .name = entry.name, .effect = try replay.member(Json, entry.name) };
                }
                return Panel.run(runtime, s.input, .{
                    .panelists = panelists,
                    .moderator = try replay.member(Panel.Moderate, "moderator"),
                    .concurrency = options.size("concurrency"),
                });
            },
            .MapReduce => return MapReduce.run(runtime, s.input, .{
                .map = try replay.member(MapReduce.Map, "map"),
                .reduce = try replay.member(MapReduce.Reduce, "reduce"),
                .concurrency = options.size("concurrency").?,
                .on_empty = options.choice(MapReduce.OnEmpty, "onEmpty").?,
            }),
            .CheckSuite => {
                const checks = try arena.alloc(CheckSuite.Check, s.list.len);
                for (s.list, checks) |entry, *check| {
                    check.* = .{ .id = entry.name, .effect = try replay.member(Json, entry.name) };
                }
                return CheckSuite.run(runtime, s.input, .{
                    .checks = checks,
                    .strategy = options.choice(CheckSuite.Strategy, "strategy").?,
                    .concurrency = options.size("concurrency").?,
                    .continue_on_fail = options.flag("continueOnFail"),
                });
            },
            .@"CheckSuite.discovered" => return CheckSuite.runDiscovered(runtime, s.checks, s.input, .{
                .check = try replay.member(CheckSuite.Discovered, "check"),
                .strategy = options.choice(CheckSuite.Strategy, "strategy").?,
                .concurrency = options.size("concurrency").?,
                .continue_on_fail = options.flag("continueOnFail"),
                .on_empty = options.choice(CheckSuite.OnEmpty, "onEmpty").?,
            }),
            .Runbook => {
                const steps = try arena.alloc(Runbook.Step, s.list.len);
                for (s.list, steps) |entry, *step| step.* = .{
                    .id = entry.name,
                    .risk = entry.risk,
                    .effect = try replay.member(Runbook.Request, entry.name),
                };
                return Runbook.run(runtime, s.input, .{
                    .steps = steps,
                    .approve = try replay.member(Runbook.Request, "approve"),
                    .on_deny = options.choice(Runbook.OnDeny, "onDeny").?,
                });
            },
            .MergeQueue => {
                const members = try arena.alloc(MergeQueue.Member, s.list.len);
                for (s.list, members) |entry, *queued| queued.* = .{
                    .id = entry.name,
                    .priority = entry.priority,
                    .effect = try replay.member(MergeQueue.Landing, entry.name),
                };
                var config: MergeQueue.Options = .{
                    .members = members,
                    .failure_policy = options.choice(MergeQueue.FailurePolicy, "failurePolicy").?,
                };
                if (options.size("concurrency")) |concurrency| config.concurrency = concurrency;
                if (common.get(options.value, "priority")) |priority| config.priority = priority.integer;
                return MergeQueue.run(runtime, s.input, config);
            },
            .Kanban => {
                const items = try arena.alloc(Kanban.Item, s.items.array.items.len);
                for (s.items.array.items, items) |value, *item| item.* = .{ .id = common.get(value, "id").?.string, .value = value };
                const columns = try arena.alloc(Kanban.Column, s.list.len);
                for (s.list, columns) |entry, *column| {
                    column.* = .{ .name = entry.name, .effect = try replay.member(Kanban.Card, entry.name) };
                }
                return Kanban.run(runtime, items, .{
                    .columns = columns,
                    .concurrency = options.size("concurrency").?,
                    .max_iterations = options.size("maxIterations"),
                    .until = if (try options.pointer(arena, "until")) |spec|
                        .{ .context = spec, .done = reads }
                    else
                        null,
                    .on_complete = try replay.optional(Kanban.Complete, "onComplete"),
                });
            },
            .Supervisor => {
                var config: Supervisor.Options = .{
                    .plan = try replay.member(Json, "plan"),
                    .worker = try replay.member(Supervisor.Work, "worker"),
                    .review = try replay.member(Supervisor.Review, "review"),
                    .finalize = try replay.member(Supervisor.Finalize, "finalize"),
                    .max_rounds = options.size("maxRounds").?,
                    .max_tasks = options.size("maxTasks").?,
                    .concurrency = options.size("concurrency").?,
                };
                if (common.get(options.value, "stall")) |value| {
                    const declared: Reader = .{ .value = value };
                    config.stall = .{ .policy = .{ .rounds = declared.size("rounds").? } };
                    if (declared.choice(stall.On, "on")) |on| config.stall.?.policy.on = on;
                    const Signals = enum { failed, tree };
                    if (declared.choice(Signals, "signals")) |signals| config.stall.?.signals = switch (signals) {
                        .failed => failedChecks,
                        .tree => sameTree,
                    };
                }
                return Supervisor.run(runtime, @import("../patterns.zig").canonical_fingerprint, s.input, config);
            },
            .DriftDetector => return DriftDetector.run(runtime, s.input, .{
                .baseline = s.baseline,
                .capture = try replay.member(DriftDetector.Capture, "capture"),
                .compare = try replay.member(DriftDetector.Compare, "compare"),
                .alert_if = if (try options.pointer(arena, "alertIf")) |spec|
                    .{ .context = spec, .read = reads }
                else
                    null,
                .alert = try replay.optional(DriftDetector.Alert, "alert"),
            }),
            .Sidecar => return Sidecar.run(runtime, s.input, .{
                .primary = try replay.member(Json, "primary"),
                .shadow = try replay.member(Json, "shadow"),
                .score = try replay.optional(Sidecar.Score, "score"),
            }),
            .Optimizer => {
                var config: Optimizer.Options = .{
                    .generate = try replay.member(Optimizer.Generate, "generate"),
                    .evaluate = try replay.member(Optimizer.Evaluate, "evaluate"),
                    .max_iterations = options.size("maxIterations").?,
                };
                if (common.get(options.value, "targetScore")) |target| config.target_score = common.number(target).?;
                if (options.choice(Optimizer.OnMaxReached, "onMaxReached")) |policy| config.on_max_reached = policy;
                return Optimizer.run(runtime, s.input, config);
            },
            .DelegationChain => {
                const execute = try arena.alloc(DelegationChain.Tier, s.tiers.len);
                for (s.tiers, execute) |name, *tier| tier.* = .{
                    .name = name,
                    .effect = try replay.member(DelegationChain.Work, name),
                };
                var budget: ?DelegationChain.Budget = null;
                if (common.get(options.value, "budget")) |value| {
                    budget = .{ .max_minutes = if (common.get(value, "maxMinutes")) |most| common.number(most) else null };
                }
                return DelegationChain.run(runtime, s.input.string, .{
                    .bounds = try options.bounds(arena),
                    .refine = try replay.member(DelegationChain.Refine, "refine"),
                    .plan = try replay.member(DelegationChain.Plan, "plan"),
                    .derisk = try replay.member(DelegationChain.Derisk, "derisk"),
                    .execute = execute,
                    .review = try replay.member(DelegationChain.Review, "review"),
                    .settle = try replay.member(DelegationChain.Settle, "settle"),
                    .budget = budget,
                    .concurrency = options.size("concurrency"),
                });
            },
            .Burndown => {
                var faults = try flow_fault.Registry.initFlow(testing.allocator, testing.io);
                defer faults.deinit();
                var config: Burndown.Options = .{
                    .key = common.get(options.value, "key").?.string,
                    .concurrency = options.size("concurrency").?,
                    .select = try replay.optional(Burndown.ItemArgs, "select"),
                    .claim = try replay.member(Burndown.ItemArgs, "claim"),
                    .work = try replay.member(Burndown.WorkArgs, "work"),
                    .land = try replay.optional(Burndown.LandArgs, "land"),
                    .release = try replay.member(Burndown.ReleaseArgs, "release"),
                    .cancelled = try replay.optional(Burndown.WorkArgs, "cancelled"),
                    .capacity = try replay.optional(Burndown.CapacityArgs, "capacity"),
                };
                if (options.size("maxRequeues")) |most| config.max_requeues = most;
                if (options.size("landConcurrency")) |width| config.land_concurrency = width;
                if (common.get(options.value, "detail") != null) config.detail = .{ .render = renderDetail };
                return Burndown.round(runtime, &faults, .{
                    .input = s.input,
                    .round = s.round,
                    .items = s.items,
                    .settled = s.settled,
                    .rows = s.rows,
                    .slots = s.slots,
                }, config);
            },
            .Recursion => return Recursion.run(runtime, s.input, .{
                .envelope = options.envelope(),
                .parent = if (common.get(options.value, "parent")) |parent|
                    (Reader{ .value = parent }).envelope()
                else
                    null,
                .child = try replay.member(Recursion.Call, "child"),
            }),
        }
    }
};

const Reader = struct {
    value: Json,

    fn size(options: Reader, name: []const u8) ?usize {
        return @intCast((common.get(options.value, name) orelse return null).integer);
    }

    fn flag(options: Reader, name: []const u8) bool {
        return common.get(options.value, name).?.bool;
    }

    fn choice(options: Reader, comptime Choice: type, name: []const u8) ?Choice {
        return std.meta.stringToEnum(Choice, (common.get(options.value, name) orelse return null).string).?;
    }

    fn envelope(options: Reader) Recursion.Envelope {
        return .{
            .fuel = options.size("fuel").?,
            .depth = options.size("depth").?,
            .fanout = options.size("fanout").?,
        };
    }

    fn bounds(options: Reader, arena: Allocator) Allocator.Error!DelegationChain.Bounds {
        const declared = common.get(options.value, "tierOrder").?.array.items;
        const order = try arena.alloc([]const u8, declared.len);
        for (declared, order) |tier, *name| name.* = tier.string;
        return .{
            .tier_order = order,
            .max_depth = options.size("maxDepth").?,
            .max_derisk_rounds = options.size("maxDeriskRounds").?,
        };
    }

    fn pointer(options: Reader, arena: Allocator, name: []const u8) Allocator.Error!?*Json {
        const slot = try arena.create(Json);
        slot.* = common.get(options.value, name) orelse return null;
        return slot;
    }
};

fn renderDetail(_: ?*anyopaque, arena: Allocator, output: Json, landing: ?Json) Allocator.Error![]const u8 {
    return encode(arena, try common.array(arena, if (landing) |answer| &.{ output, answer } else &.{output}));
}

fn failedChecks(
    _: ?*anyopaque,
    arena: Allocator,
    results: []const Supervisor.Outcome,
) Allocator.Error!stall.Observation {
    var failed: std.ArrayList([]const u8) = .empty;
    for (results) |outcome| if (outcome.exit != .success) try failed.append(arena, outcome.task.id);
    return .{ .checks = failed.items };
}

fn sameTree(_: ?*anyopaque, _: Allocator, _: []const Supervisor.Outcome) Allocator.Error!stall.Observation {
    return .{ .tree = "same" };
}

/// The wire form of a member request: camel-case fields, with absent options left out.
fn toJson(arena: Allocator, value: anytype) Allocator.Error!Json {
    const T = @TypeOf(value);
    if (T == Json) return value;
    if (T == Kanban.Item) return value.value;
    if (T == []const u8) return .{ .string = value };
    switch (@typeInfo(T)) {
        .bool => return .{ .bool = value },
        .int => return .{ .integer = @intCast(value) },
        .float => return common.numeric(value),
        .@"enum" => return .{ .string = @tagName(value) },
        .pointer => {
            const items = try arena.alloc(Json, value.len);
            for (value, items) |item, *slot| slot.* = try toJson(arena, item);
            return common.array(arena, items);
        },
        .@"struct" => |info| {
            if (@hasDecl(T, "toValue")) return value.toValue(arena);
            var fields: std.json.ObjectMap = .empty;
            inline for (info.field_names) |field_name| {
                const field = @field(value, field_name);
                if (@typeInfo(@TypeOf(field)) == .optional) {
                    if (field) |present| try fields.put(arena, comptime camel(field_name), try toJson(arena, present));
                } else try fields.put(arena, comptime camel(field_name), try toJson(arena, field));
            }
            return .{ .object = fields };
        },
        // The active arm's name is the discriminant upstream calls `stage`.
        .@"union" => switch (value) {
            inline else => |request, stage| {
                var fields = try common.object(arena, &.{.{ .name = "stage", .value = .{ .string = @tagName(stage) } }});
                const rest = try toJson(arena, request);
                for (rest.object.keys(), rest.object.values()) |key, field| try fields.object.put(arena, key, field);
                return fields;
            },
        },
        else => comptime unreachable,
    }
}

fn camel(comptime name: []const u8) []const u8 {
    var text: []const u8 = "";
    var words = std.mem.splitScalar(u8, name, '_');
    while (words.next()) |word| {
        text = text ++ if (text.len == 0) word else .{std.ascii.toUpper(word[0])} ++ word[1..];
    }
    return text;
}

fn at(root: Json, path: []const u8) ?Json {
    if (path.len == 0) return root;
    var value = root;
    var keys = std.mem.splitScalar(u8, path, '.');
    while (keys.next()) |key| value = common.get(value, key) orelse return null;
    return value;
}

/// JSON cannot spell a non-finite number, so scenarios write `{ "$number": "NaN" }`.
fn revive(arena: Allocator, value: Json) Allocator.Error!Json {
    switch (value) {
        .array => |list| {
            const items = try arena.alloc(Json, list.items.len);
            for (list.items, items) |item, *slot| slot.* = try revive(arena, item);
            return common.array(arena, items);
        },
        .object => |fields| {
            if (fields.get("$number")) |text| {
                return .{ .float = std.fmt.parseFloat(f64, text.string) catch unreachable };
            }
            var copy: std.json.ObjectMap = .empty;
            for (fields.keys(), fields.values()) |key, item| try copy.put(arena, key, try revive(arena, item));
            return .{ .object = copy };
        },
        else => return value,
    }
}

fn encode(arena: Allocator, value: Json) Allocator.Error![]const u8 {
    return std.json.Stringify.valueAlloc(arena, value, .{});
}

fn exitValue(arena: Allocator, exit: common.Exit) Allocator.Error!Json {
    const value: Json = switch (exit) {
        .success, .failure, .defect => |value| value,
        .interrupted => .{ .bool = true },
        .pattern_error => |failure| blk: {
            var fields = try failure.toValue(arena);
            _ = fields.object.orderedRemove("_tag");
            break :blk fields;
        },
        .schema_error => |failure| .{
            .string = try std.fmt.allocPrint(arena, "Expected \"{s}\"", .{failure.expected}),
        },
    };
    return common.object(arena, &.{.{ .name = @tagName(exit), .value = value }});
}

fn lessThan(_: void, left: []const u8, right: []const u8) bool {
    return std.mem.lessThan(u8, left, right);
}

fn compare(replay: *Replay) !void {
    const arena = replay.arena.allocator();
    const s = replay.scenario;
    var result = try replay.settle();
    defer result.deinit();
    const thrown = common.get(common.get(s.exit, "defect") orelse .null, "$error");
    if (thrown != null) {
        try testing.expect(result.exit == .defect);
    } else try testing.expectEqualStrings(try encode(arena, s.exit), try encode(arena, try exitValue(arena, result.exit)));
    if (s.untraced) return;
    const calls = try arena.alloc([]const u8, s.calls.array.items.len);
    for (s.calls.array.items, calls) |call, *line| line.* = try encode(arena, call);
    if (s.sorted) {
        std.mem.sortUnstable([]const u8, calls, {}, lessThan);
        std.mem.sortUnstable([]const u8, replay.trace.items, {}, lessThan);
    }
    try testing.expectEqualStrings(
        try std.mem.join(arena, "\n", calls),
        try std.mem.join(arena, "\n", replay.trace.items),
    );
}

/// The pure readers take values instead of members. Returns null for a scenario that runs one.
fn pure(arena: Allocator, s: Scenario) !?Json {
    const Function = enum {
        @"CheckSuite.passed",
        @"CheckSuite.rows",
        @"DelegationChain.bound",
        @"Runbook.risk",
        @"Sidecar.delta",
    };
    switch (std.meta.stringToEnum(Function, s.pattern) orelse return null) {
        .@"CheckSuite.passed" => {
            const read = try arena.alloc(Json, s.values.array.items.len);
            for (s.values.array.items, read) |row, *slot| slot.* = .{ .bool = CheckSuite.passed(row) };
            return try common.array(arena, read);
        },
        .@"CheckSuite.rows" => {
            const results = try CheckSuite.rows(arena, s.values, s.ids, s.quarantined);
            return try (try CheckSuite.verdict(arena, results, s.strategy)).toValue(arena);
        },
        .@"DelegationChain.bound" => {
            const counts = try arena.alloc(Json, s.bounds.array.items.len);
            for (s.bounds.array.items, counts) |declared, *slot| {
                const bounds = try (Reader{ .value = declared }).bounds(arena);
                slot.* = .{ .integer = @intCast(DelegationChain.bound(bounds).?) };
            }
            return try common.array(arena, counts);
        },
        .@"Runbook.risk" => {
            var read: [std.enums.values(Runbook.Risk).len]Json = undefined;
            for (std.enums.values(Runbook.Risk), &read) |risk, *slot| slot.* = try common.array(arena, &.{
                .{ .bool = Runbook.gated(risk) }, .{ .bool = Runbook.elevated(risk) },
            });
            return try common.array(arena, &read);
        },
        .@"Sidecar.delta" => {
            const measured = try arena.alloc(Json, s.pairs.len);
            for (s.pairs, measured) |pair, *slot| slot.* = try Sidecar.delta(pair[0], pair[1]).?.toValue(arena);
            return try common.array(arena, measured);
        },
    }
}

fn exhaust(allocator: Allocator, scenario: Scenario) !void {
    var replay: Replay = .{ .arena = .init(testing.allocator), .scenario = scenario };
    defer replay.arena.deinit();
    var result = try replay.run(.{ .allocator = allocator, .io = testing.io });
    result.deinit();
}

test "every sequential scenario releases its memory wherever an allocation fails" {
    var oracle = try std.json.parseFromSlice([]const Scenario, testing.allocator, @embedFile("oracle.json"), .{});
    defer oracle.deinit();
    for (oracle.value) |scenario| {
        // Overlapping members allocate in no fixed order, so only sequential runs can be swept.
        if (scenario.sorted or scenario.untraced or scenario.calls == .null) continue;
        errdefer std.debug.print("{s}: {s}\n", .{ scenario.pattern, scenario.name });
        try testing.checkAllAllocationFailures(testing.allocator, exhaust, .{scenario});
    }
}

test "scripted runs reproduce the pinned exits, evidence order and member calls" {
    var oracle = try std.json.parseFromSlice([]const Scenario, testing.allocator, @embedFile("oracle.json"), .{});
    defer oracle.deinit();
    for (oracle.value) |scenario| {
        errdefer std.debug.print("{s}: {s}\n", .{ scenario.pattern, scenario.name });
        var replay: Replay = .{ .arena = .init(testing.allocator), .scenario = scenario };
        defer replay.arena.deinit();
        const arena = replay.arena.allocator();
        if (try pure(arena, scenario)) |value| {
            const expected = common.get(scenario.exit, "success").?;
            try testing.expectEqualStrings(try encode(arena, expected), try encode(arena, value));
        } else try compare(&replay);
    }
}
