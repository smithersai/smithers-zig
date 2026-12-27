//! Work one discovered backlog round: select, claim, work, land, and release every item.
//!
//! This is the round a dispatch runs outside a flow. Inside one, upstream also journals each
//! landing and release as a durable step, which needs the engine and is not done here.
const std = @import("std");
const common = @import("common.zig");
const flow_fault = @import("../flow_fault.zig");
const js = @import("../scorers/text.zig");
const parallel = @import("parallel.zig");
const Json = common.Json;
const Allocator = common.Allocator;
const Event = union(enum) { claimed: Reply, worked: Reply, asked: Reply, admitted: Reply, landed: Reply, released: Reply };
const Select = std.Io.Select(Event);

/// Every status but `skipped` and `requeued` is final for the lineage.
pub const Status = enum { landed, held, failed, skipped, requeued };

pub const Row = struct {
    id: []const u8,
    status: Status,
    detail: []const u8,
    /// Infrastructure requeues this item has spent, carried from round to round.
    requeues: ?usize = null,

    pub fn toValue(row: Row, arena: Allocator) Allocator.Error!Json {
        var value = try common.object(arena, &.{
            .{ .name = "id", .value = .{ .string = row.id } },
            .{ .name = "status", .value = .{ .string = @tagName(row.status) } },
            .{ .name = "detail", .value = .{ .string = row.detail } },
        });
        if (row.requeues) |count| try value.object.put(arena, "requeues", .{ .integer = @intCast(count) });
        return value;
    }
};

pub const held_tag = "flows/patterns/Burndown/Held";
pub const stop_tag = "flows/patterns/Burndown/Stop";

/// A claim answers this when another owner has the item. It is reported and never released.
pub fn held(arena: Allocator, text: []const u8) Allocator.Error!common.Exit {
    return tagged(arena, held_tag, text);
}

/// The only member failure that stops a round. Every other one settles its own item.
pub fn stop(arena: Allocator, text: []const u8) Allocator.Error!common.Exit {
    return tagged(arena, stop_tag, text);
}

fn tagged(arena: Allocator, tag: []const u8, text: []const u8) Allocator.Error!common.Exit {
    return .{ .failure = try common.object(arena, &.{
        .{ .name = "_tag", .value = .{ .string = tag } },
        .{ .name = "message", .value = .{ .string = text } },
    }) };
}

pub const ItemArgs = struct { input: Json, item: Json, round: usize };
/// `execution_id` is `key/id`. A rerun that executes under it reattaches to the same child.
pub const WorkArgs = struct { input: Json, item: Json, round: usize, execution_id: []const u8 };
pub const LandArgs = struct { input: Json, item: Json, round: usize, output: Json };
pub const ReleaseArgs = struct { input: Json, item: Json, round: usize, status: Status, detail: []const u8 };
pub const CapacityArgs = struct { input: Json, round: usize };
/// Renders a landed row from the work output and, when `land` ran, what it answered.
pub const Detail = struct {
    context: ?*anyopaque = null,
    render: *const fn (?*anyopaque, Allocator, Json, ?Json) Allocator.Error![]const u8,
};

pub const Input = struct {
    input: Json,
    round: usize,
    /// The discovered backlog: objects that each carry a unique nonblank string `id`.
    items: Json,
    /// Ids an earlier round settled. They are left alone.
    settled: []const []const u8 = &.{},
    /// Rows carried from earlier rounds, read for the requeues they counted.
    rows: []const Row = &.{},
    /// How many items launch before `capacity` is asked. Without it, all of them.
    slots: ?usize = null,
};

pub const Options = struct {
    key: []const u8,
    concurrency: usize,
    max_requeues: usize = 3,
    /// Answers `{ "_tag": "Ours" }` or `{ "_tag": "Skip", "detail": string }`. Defaults to ours.
    select: ?common.Member(ItemArgs) = null,
    /// Runs to completion once started, so a granted claim is always known and released.
    claim: common.Member(ItemArgs),
    work: common.Member(WorkArgs),
    land: ?common.Member(LandArgs) = null,
    land_concurrency: usize = 1,
    /// Called once for every granted claim, and also runs to completion once started.
    release: common.Member(ReleaseArgs),
    detail: ?Detail = null,
    /// Only `true` makes interrupted work final. Otherwise the item is requeued.
    cancelled: ?common.Member(WorkArgs) = null,
    /// Admits an item past `slots` when it answers `{ "_tag": "Available", "slots": n }`
    /// with more slots than the work in flight.
    capacity: ?common.Member(CapacityArgs) = null,
};

/// Settles with `{ rows, launched, deferred }`, with rows in discovery order. `faults` decides
/// which typed failures are infrastructure and therefore requeued.
pub fn round(
    runtime: common.Runtime,
    faults: *flow_fault.Registry,
    input: Input,
    options: Options,
) parallel.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, faults, input, options);
    return result;
}

fn refusal(arena: Allocator, input: Input, options: Options) Allocator.Error!?common.Exit {
    const most = common.max_safe_integer;
    if (options.max_requeues > most) {
        return common.refuse(.invalid_decorator, "Burndown maxRequeues must be a non-negative safe integer");
    }
    for (input.rows) |row| if ((row.requeues orelse 0) > most) {
        return common.refuse(.invalid_input, "Burndown rows must be valid outcome rows");
    };
    if (isBlank(options.key)) return common.refuse(.invalid_decorator, "Burndown key must be a nonblank string");
    if (!common.isPositive(options.concurrency)) return common.refuse(.invalid_decorator, try std.fmt.allocPrint(
        arena,
        "Burndown concurrency must be a positive safe integer, received {d}",
        .{options.concurrency},
    ));
    if (!common.isPositive(options.land_concurrency)) {
        return common.refuse(.invalid_decorator, "Burndown landConcurrency must be a positive safe integer");
    }
    if (input.round > most) {
        return common.refuse(.invalid_input, "Burndown round must be a non-negative safe integer");
    }
    if (input.slots) |slots| if (!common.isPositive(slots)) {
        return common.refuse(.invalid_input, "Burndown slots must be a positive safe integer");
    };
    if (input.items != .array) return common.refuse(.invalid_input, "Burndown items must be an array");
    var ids: std.StringHashMapUnmanaged(void) = .empty;
    for (input.items.array.items) |item| {
        const id = common.get(item, "id") orelse .null;
        if (id != .string or isBlank(id.string)) {
            return common.refuse(.invalid_input, "Burndown items must each have a nonblank string id");
        }
        if ((try ids.getOrPut(arena, id.string)).found_existing) {
            return common.refuse(.invalid_input, try std.fmt.allocPrint(
                arena,
                "Burndown item ids must be unique, \"{s}\" (length {d}) repeats",
                .{ try head(arena, id.string), js.utf16Len(id.string) orelse id.string.len },
            ));
        }
    }
    return null;
}

fn isBlank(text: []const u8) bool {
    return if (js.trim(text)) |trimmed| trimmed.len == 0 else false;
}

/// The first 64 UTF-16 units. A pair cut in half is written as the replacement character.
fn head(arena: Allocator, text: []const u8) Allocator.Error![]const u8 {
    var iter = (std.unicode.Utf8View.init(text) catch return text[0..@min(text.len, 64)]).iterator();
    var units: usize = 0;
    while (true) {
        const end = iter.i;
        const point = iter.nextCodepoint() orelse return text;
        units += if (point > 0xffff) 2 else 1;
        if (units == 65 and point > 0xffff) return std.mem.concat(arena, u8, &.{ text[0..end], "\u{fffd}" });
        if (units > 64) return text[0..end];
    }
}

const Card = struct {
    id: []const u8,
    execution_id: []const u8,
    item: Json,
    row: ?Row = null,
    /// Requeues the carried rows had counted, and what this round's row reports.
    spent: usize = 0,
    requeues: ?usize = null,
    output: Json = .null,
    /// The place in claim order, held from the granted claim until its release starts. The task
    /// working the card writes it, and the round reads it once that task has reported.
    claim: ?usize = null,
};
const Reply = struct { card: usize, exit: Allocator.Error!common.Exit };

fn execute(
    arena: Allocator,
    io: std.Io,
    faults: *flow_fault.Registry,
    input: Input,
    options: Options,
) parallel.Error!common.Exit {
    if (try refusal(arena, input, options)) |exit| return exit;
    const cards = try arena.alloc(Card, input.items.array.items.len);
    var places: std.StringHashMapUnmanaged(usize) = .empty;
    for (input.items.array.items, cards, 0..) |item, *card, index| {
        const id = try arena.dupe(u8, item.object.get("id").?.string);
        card.* = .{
            .id = id,
            .item = item,
            .execution_id = try std.fmt.allocPrint(arena, "{s}/{s}", .{ options.key, id }),
        };
        try places.put(arena, id, index);
    }
    for (input.rows) |row| if (row.requeues) |count| if (places.get(row.id)) |index| {
        cards[index].spent = count;
        cards[index].requeues = count;
    };
    var settled: std.StringHashMapUnmanaged(void) = .empty;
    for (input.settled) |id| try settled.put(arena, id, {});
    var fresh: std.ArrayList(usize) = .empty;
    for (cards, 0..) |card, index| if (!settled.contains(card.id)) try fresh.append(arena, index);

    var work: Round = .{ .arena = arena, .io = io, .faults = faults, .input = input, .options = options, .cards = cards };
    if (try work.choose(fresh.items)) |exit| return exit;
    if (try work.burn()) |exit| return exit;
    var rows: std.ArrayList(Json) = .empty;
    for (cards) |card| if (card.row) |row| try rows.append(arena, try row.toValue(arena));
    return .{ .success = try common.object(arena, &.{
        .{ .name = "rows", .value = try common.array(arena, rows.items) },
        .{ .name = "launched", .value = .{ .integer = @intCast(work.next) } },
        .{ .name = "deferred", .value = .{ .integer = @intCast(work.mine.items.len - work.next) } },
    }) };
}

/// The calling task owns every field. Members run in their own tasks and only report back.
const Round = struct {
    arena: Allocator,
    io: std.Io,
    faults: *flow_fault.Registry,
    input: Input,
    options: Options,
    cards: []Card,
    /// The items selection called ours, in discovery order. The first `next` have launched.
    mine: std.ArrayList(usize) = .empty,
    next: usize = 0,
    budget: usize = 0,
    /// Items claimed or worked right now, which is what a capacity answer is compared with.
    working: usize = 0,
    /// Freed slots waiting for an admission. Admissions are decided one at a time.
    freed: usize = 0,
    asking: bool = false,
    claims: std.atomic.Value(usize) = .init(0),
    landings: Line = .{},
    releases: Line = .{},
    inflight: usize = 0,

    /// Cards waiting for a stage in arrival order, and how many the stage may hold at once.
    const Line = struct {
        cards: std.ArrayList(usize) = .empty,
        head: usize = 0,
        width: usize = 0,
        active: usize = 0,

        fn take(line: *Line) ?usize {
            if (line.active == line.width or line.head == line.cards.items.len) return null;
            defer line.head += 1;
            line.active += 1;
            return line.cards.items[line.head];
        }
    };

    fn args(work: *const Round, card: *const Card) ItemArgs {
        return .{ .input = work.input.input, .item = card.item, .round = work.input.round };
    }

    fn workArgs(work: *const Round, card: *const Card) WorkArgs {
        return .{
            .input = work.input.input,
            .item = card.item,
            .round = work.input.round,
            .execution_id = card.execution_id,
        };
    }

    const Selection = struct {
        member: common.Member(ItemArgs),
        work: *const Round,
        fresh: []const usize,
        exits: []common.Exit,

        pub fn run(ctx: Selection, arena: Allocator, io: std.Io, index: usize) Allocator.Error!common.Exit {
            return ctx.member.call(arena, io, ctx.work.args(&ctx.work.cards[ctx.fresh[index]]));
        }

        pub fn collect(ctx: Selection, _: Allocator, index: usize, exit: common.Exit) Allocator.Error!?common.Exit {
            if (isTagged(exit, stop_tag)) return exit;
            ctx.exits[index] = exit;
            return null;
        }
    };

    /// Fills `mine`. A round that selection errors left with nothing to do stops instead of
    /// reporting an empty backlog.
    fn choose(work: *Round, fresh: []const usize) parallel.Error!?common.Exit {
        const arena = work.arena;
        const member = work.options.select orelse {
            try work.mine.appendSlice(arena, fresh);
            return null;
        };
        if (fresh.len == 0) return null;
        const exits = try arena.alloc(common.Exit, fresh.len);
        const context: Selection = .{ .member = member, .work = work, .fresh = fresh, .exits = exits };
        const width = @min(fresh.len, work.options.concurrency);
        if (try parallel.detached(Selection, context, arena, work.io, fresh.len, width)) |exit| return exit;
        var erred: std.ArrayList([]const u8) = .empty;
        var requeued = false;
        for (fresh, exits) |index, exit| {
            const card = &work.cards[index];
            var failed = true;
            if (exit == .success) {
                const detail = common.get(exit.success, "detail") orelse .null;
                const tag = common.get(exit.success, "_tag") orelse .null;
                if (common.isString(tag, "Ours")) {
                    try work.mine.append(arena, index);
                    continue;
                }
                failed = !common.isString(tag, "Skip") or detail != .string;
                settle(card, .skipped, if (failed) "selection did not answer ours" else try arena.dupe(u8, detail.string));
            } else if (exit != .defect and exit != .interrupted and (try work.fault(exit)).class != .infra) {
                settle(card, .skipped, try std.fmt.allocPrint(arena, "select failed: {s}", .{
                    try message(arena, exit),
                }));
            } else {
                try work.fail(card, "select", exit);
                failed = card.row.?.status == .failed;
                requeued = requeued or !failed;
            }
            if (failed) try erred.append(arena, try std.fmt.allocPrint(arena, "{s}: {s}", .{ card.id, card.row.?.detail }));
        }
        if (work.mine.items.len > 0 or requeued or erred.items.len == 0) return null;
        return try stop(arena, try std.fmt.allocPrint(
            arena,
            "round {d} launched nothing: selection failed for {d} of {d} items; {s}",
            .{
                work.input.round,
                erred.items.len,
                fresh.len,
                try std.mem.join(arena, "; ", erred.items[0..@min(erred.items.len, 3)]),
            },
        ));
    }

    /// Runs every launched item to its release, or cleans up and returns why the round ended.
    fn burn(work: *Round) parallel.Error!?common.Exit {
        const count = work.mine.items.len;
        if (count == 0) return null;
        work.budget = @min(work.input.slots orelse count, count);
        const width = @min(work.options.concurrency, work.budget);
        work.landings.width = @min(work.options.land_concurrency, count);
        work.releases.width = width;
        work.freed = width;
        const events = try work.arena.alloc(Event, 2 * width + work.landings.width);
        var select: Select = .init(work.io, events);
        const ended = work.schedule(&select) catch |err| {
            work.abandon(&select, false);
            return err;
        };
        const exit = ended orelse {
            // Every task has reported, but the last may still be leaving the select.
            select.cancelDiscard();
            return null;
        };
        work.abandon(&select, exit == .interrupted);
        return exit;
    }

    fn schedule(work: *Round, select: *Select) parallel.Error!?common.Exit {
        while (true) {
            try work.dispatch(select);
            if (work.inflight == 0) return null;
            const event = select.await() catch return .interrupted;
            work.inflight -= 1;
            if (try work.advance(select, event)) |exit| return exit;
        }
    }

    fn spawn(
        work: *Round,
        select: *Select,
        comptime stage: std.meta.Tag(Event),
        card: usize,
    ) std.Io.ConcurrentError!void {
        const Task = struct {
            fn run(ctx: *Round, index: usize) Reply {
                const options = ctx.options;
                const value = &ctx.cards[index];
                return .{ .card = index, .exit = switch (stage) {
                    .claimed => ctx.claim(value),
                    .worked => options.work.call(ctx.arena, ctx.io, ctx.workArgs(value)),
                    .asked => options.cancelled.?.call(ctx.arena, ctx.io, ctx.workArgs(value)),
                    .admitted => options.capacity.?.call(ctx.arena, ctx.io, .{
                        .input = ctx.input.input,
                        .round = ctx.input.round,
                    }),
                    .landed => options.land.?.call(ctx.arena, ctx.io, .{
                        .input = ctx.input.input,
                        .item = value.item,
                        .round = ctx.input.round,
                        .output = value.output,
                    }),
                    .released => ctx.release(value, value.row.?.status, value.row.?.detail),
                } };
            }
        };
        try select.concurrent(stage, Task.run, .{ work, card });
        work.inflight += 1;
    }

    /// Starts whatever a free lander, releaser, or slot can take.
    fn dispatch(work: *Round, select: *Select) std.Io.ConcurrentError!void {
        while (work.landings.take()) |card| try work.spawn(select, .landed, card);
        while (work.releases.take()) |card| try work.spawn(select, .released, card);
        while (work.freed > 0 and !work.asking) {
            if (work.next < work.budget) {
                try work.launch(select);
            } else if (work.next < work.mine.items.len and work.options.capacity != null) {
                work.asking = true;
                return work.spawn(select, .admitted, 0);
            } else work.freed -= 1;
        }
    }

    fn launch(work: *Round, select: *Select) std.Io.ConcurrentError!void {
        const card = work.mine.items[work.next];
        work.next += 1;
        work.freed -= 1;
        work.working += 1;
        try work.spawn(select, .claimed, card);
    }

    fn advance(work: *Round, select: *Select, event: Event) parallel.Error!?common.Exit {
        const reply = switch (event) {
            inline else => |reply| reply,
        };
        const exit = try reply.exit;
        const card = &work.cards[reply.card];
        if (isTagged(exit, stop_tag)) return exit;
        switch (event) {
            .claimed => {
                if (exit == .success) {
                    try work.spawn(select, .worked, reply.card);
                    return null;
                }
                if (isTagged(exit, held_tag)) {
                    settle(card, .held, try message(work.arena, exit));
                } else try work.fail(card, "claim", exit);
            },
            .worked => switch (exit) {
                .success => |output| {
                    card.output = output;
                    if (work.options.land != null) {
                        try work.landings.cards.append(work.arena, reply.card);
                    } else try work.land(card, null);
                },
                .interrupted => {
                    if (work.options.cancelled != null) {
                        try work.spawn(select, .asked, reply.card);
                        return null;
                    }
                    settle(card, .requeued, "work: interrupted");
                },
                else => try work.fail(card, "work", exit),
            },
            .asked => if (exit == .defect) {
                try work.fail(card, "cancelled", exit);
            } else {
                const final = exit == .success and common.isBool(exit.success, true);
                settle(card, if (final) .failed else .requeued, "work: interrupted");
            },
            .admitted => {
                work.asking = false;
                if (exit == .success and offers(exit.success, work.working)) {
                    try work.launch(select);
                } else work.freed -= 1;
                return null;
            },
            .landed => {
                work.landings.active -= 1;
                if (exit == .success) try work.land(card, exit.success) else try work.fail(card, "land", exit);
                try work.enqueueRelease(reply.card);
                return null;
            },
            .released => {
                work.releases.active -= 1;
                if (exit != .success) try work.unreleased(card, exit);
                return null;
            },
        }
        work.working -= 1;
        work.freed += 1;
        // Work waiting to land keeps its claim.
        if (card.row != null) try work.enqueueRelease(reply.card);
        return null;
    }

    fn enqueueRelease(work: *Round, index: usize) Allocator.Error!void {
        if (work.cards[index].claim != null) try work.releases.cards.append(work.arena, index);
    }

    fn land(work: *Round, card: *Card, landing: ?Json) Allocator.Error!void {
        const detail = work.options.detail orelse return settle(card, .landed, "");
        settle(card, .landed, try detail.render(detail.context, work.arena, card.output, landing));
    }

    /// A landed item stays landed: requeuing it would land it again. A failure that is not
    /// infrastructure only adds its text to any other row.
    fn unreleased(work: *Round, card: *Card, exit: common.Exit) Allocator.Error!void {
        const before = card.row.?;
        if (before.status == .landed or (exit != .defect and (try work.fault(exit)).class != .infra)) {
            settle(card, before.status, try work.describe("release", exit));
        } else try work.fail(card, "release", exit);
        if (before.detail.len == 0) return;
        card.row.?.detail = try std.fmt.allocPrint(work.arena, "{s}; {s}", .{ before.detail, card.row.?.detail });
    }

    /// Settles a failed stage, requeuing an infrastructure failure while its bound allows.
    fn fail(work: *Round, card: *Card, stage: []const u8, exit: common.Exit) Allocator.Error!void {
        const infra = exit != .defect and (try work.fault(exit)).class == .infra;
        const again = infra and card.spent < work.options.max_requeues;
        if (infra) card.requeues = if (again) card.spent + 1 else card.spent;
        settle(card, if (again) .requeued else .failed, try work.describe(stage, exit));
    }

    fn describe(work: *Round, stage: []const u8, exit: common.Exit) Allocator.Error![]const u8 {
        const text = try message(work.arena, exit);
        if (exit != .defect) return std.fmt.allocPrint(work.arena, "{s}: {s}", .{ stage, text });
        const found = try work.fault(exit);
        const evidence = try common.object(work.arena, &.{
            .{ .name = "class", .value = .{ .string = @tagName(found.class) } },
            .{ .name = "tag", .value = .{ .string = found.tag } },
        });
        return std.fmt.allocPrint(work.arena, "{s}: {s}; {f}", .{ stage, text, std.json.fmt(evidence, .{}) });
    }

    /// The registry's lock is a cancelation point, and taking the request there would hide it
    /// from the wait that ends the round.
    fn fault(work: *Round, exit: common.Exit) Allocator.Error!flow_fault.Fault {
        const io = work.faults.io;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const value = if (exit == .defect) exit.defect else try common.typedFailure(exit, work.arena) orelse Json.null;
        return work.faults.of(work.arena, value) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => unreachable,
        };
    }

    fn claim(work: *Round, card: *Card) Allocator.Error!common.Exit {
        work.io.checkCancel() catch return .interrupted;
        const protection = work.io.swapCancelProtection(.blocked);
        defer _ = work.io.swapCancelProtection(protection);
        const exit = try work.options.claim.call(work.arena, work.io, work.args(card));
        if (exit == .success) card.claim = work.claims.fetchAdd(1, .monotonic);
        return exit;
    }

    fn release(work: *Round, card: *Card, status: Status, detail: []const u8) Allocator.Error!common.Exit {
        card.claim = null;
        const protection = work.io.swapCancelProtection(.blocked);
        defer _ = work.io.swapCancelProtection(protection);
        return work.options.release.call(work.arena, work.io, .{
            .input = work.input.input,
            .item = card.item,
            .round = work.input.round,
            .status = status,
            .detail = detail,
        });
    }

    /// Cancels every task, then releases the claims still open. A settled item is released with
    /// its own row even when the round ended before its release could start.
    fn abandon(work: *Round, select: *Select, interrupted: bool) void {
        const protection = work.io.swapCancelProtection(.blocked);
        defer _ = work.io.swapCancelProtection(protection);
        select.cancelDiscard();
        work.sweep(interrupted) catch {};
        // The sweep needs memory and tasks. Without them the claims still go back one by one.
        for (work.cards) |*card| work.relinquish(card, interrupted);
    }

    const Sweep = struct {
        work: *Round,
        open: []const usize,
        interrupted: bool,

        pub fn run(ctx: Sweep, _: Allocator, _: std.Io, index: usize) Allocator.Error!common.Exit {
            ctx.work.relinquish(&ctx.work.cards[ctx.open[index]], ctx.interrupted);
            return .{ .success = .null };
        }

        pub fn collect(_: Sweep, _: Allocator, _: usize, _: common.Exit) Allocator.Error!?common.Exit {
            return null;
        }
    };

    fn sweep(work: *Round, interrupted: bool) parallel.Error!void {
        var open: std.ArrayList(usize) = .empty;
        for (work.cards, 0..) |card, index| if (card.claim != null) try open.append(work.arena, index);
        if (open.items.len == 0) return;
        std.mem.sortUnstable(usize, open.items, work.cards, claimedBefore);
        const context: Sweep = .{ .work = work, .open = open.items, .interrupted = interrupted };
        const width = @min(open.items.len, work.options.concurrency);
        _ = try parallel.collect(Sweep, context, work.arena, work.io, open.items.len, width);
    }

    fn claimedBefore(cards: []Card, left: usize, right: usize) bool {
        return cards[left].claim.? < cards[right].claim.?;
    }

    /// An interrupted round may resume, so its unsettled items go back as `requeued` unless a
    /// cancel was recorded. The round has already ended, so a failed release has no row to reach.
    fn relinquish(work: *Round, card: *Card, interrupted: bool) void {
        if (card.claim == null) return;
        const died = !interrupted or work.wasCancelled(card);
        const row: Row = card.row orelse if (died)
            .{ .id = card.id, .status = .failed, .detail = "round died" }
        else
            .{ .id = card.id, .status = .requeued, .detail = "round interrupted" };
        _ = work.release(card, row.status, row.detail) catch {};
    }

    fn wasCancelled(work: *Round, card: *const Card) bool {
        const member = work.options.cancelled orelse return false;
        const exit = member.call(work.arena, work.io, work.workArgs(card)) catch return false;
        return exit == .defect or isTagged(exit, stop_tag) or
            (exit == .success and common.isBool(exit.success, true));
    }
};

fn settle(card: *Card, status: Status, detail: []const u8) void {
    card.row = .{ .id = card.id, .status = status, .detail = detail, .requeues = card.requeues };
}

fn isTagged(exit: common.Exit, tag: []const u8) bool {
    return exit == .failure and common.isString(common.get(exit.failure, "_tag") orelse .null, tag);
}

fn offers(answer: Json, working: usize) bool {
    if (!common.isString(common.get(answer, "_tag") orelse .null, "Available")) return false;
    const slots = common.number(common.get(answer, "slots") orelse .null) orelse return false;
    return slots >= 1 and slots <= common.max_safe_integer and @trunc(slots) == slots and
        @as(usize, @intFromFloat(slots)) > working;
}

/// A failure's own `message`, or the text JavaScript would coerce the value to.
fn message(arena: Allocator, exit: common.Exit) Allocator.Error![]const u8 {
    switch (exit) {
        .failure, .defect => |value| {
            const own = common.get(value, "message") orelse return common.text(arena, value);
            return if (own == .string) arena.dupe(u8, own.string) else common.text(arena, value);
        },
        .pattern_error => |failure| return failure.message,
        .schema_error => |failure| return std.fmt.allocPrint(arena, "Expected \"{s}\"", .{failure.expected}),
        .interrupted => return "All fibers interrupted without error",
        .success => unreachable,
    }
}

const testing = std.testing;
const patience: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } };

/// Three items, `a` to `c`, whose stages are scripted per test and counted by the round.
fn Bench(comptime Script: type) type {
    return struct {
        script: Script = .{},
        grants: [3]std.atomic.Value(usize) = @splat(.init(0)),
        returns: [3]std.atomic.Value(usize) = @splat(.init(0)),
        statuses: [3]Status = undefined,

        const Self = @This();

        fn place(item: Json) usize {
            return item.object.get("id").?.string[0] - 'a';
        }

        fn claim(ptr: ?*anyopaque, _: Allocator, io: std.Io, args: ItemArgs) common.MemberError!common.Exit {
            const bench: *Self = @ptrCast(@alignCast(ptr.?));
            if (@hasDecl(Script, "claim")) try bench.script.claim(io, place(args.item));
            _ = bench.grants[place(args.item)].fetchAdd(1, .acq_rel);
            return .{ .success = .null };
        }

        fn work(ptr: ?*anyopaque, arena: Allocator, io: std.Io, args: WorkArgs) common.MemberError!common.Exit {
            const bench: *Self = @ptrCast(@alignCast(ptr.?));
            return bench.script.work(arena, io, place(args.item));
        }

        fn land(ptr: ?*anyopaque, _: Allocator, io: std.Io, args: LandArgs) common.MemberError!common.Exit {
            const bench: *Self = @ptrCast(@alignCast(ptr.?));
            return bench.script.land(io, place(args.item));
        }

        fn release(ptr: ?*anyopaque, _: Allocator, io: std.Io, args: ReleaseArgs) common.MemberError!common.Exit {
            const bench: *Self = @ptrCast(@alignCast(ptr.?));
            const index = place(args.item);
            bench.statuses[index] = args.status;
            _ = bench.returns[index].fetchAdd(1, .acq_rel);
            if (@hasDecl(Script, "release")) try bench.script.release(io, index);
            return .{ .success = .null };
        }

        fn capacity(ptr: ?*anyopaque, arena: Allocator, io: std.Io, _: CapacityArgs) common.MemberError!common.Exit {
            const bench: *Self = @ptrCast(@alignCast(ptr.?));
            return .{ .success = try common.object(arena, &.{
                .{ .name = "_tag", .value = .{ .string = "Available" } },
                .{ .name = "slots", .value = .{ .integer = bench.script.capacity(io) } },
            }) };
        }

        fn run(bench: *Self, runtime: common.Runtime, concurrency: usize) !common.Run {
            var faults = try flow_fault.Registry.initFlow(testing.allocator, testing.io);
            defer faults.deinit();
            const backlog = "[{\"id\":\"a\"},{\"id\":\"b\"},{\"id\":\"c\"}]";
            var items = try std.json.parseFromSlice(Json, testing.allocator, backlog, .{});
            defer items.deinit();
            const limited = @hasDecl(Script, "capacity");
            var result = try round(runtime, &faults, .{
                .input = .null,
                .round = 0,
                .items = items.value,
                .slots = if (limited) 2 else null,
            }, .{
                .key = "bench",
                .concurrency = concurrency,
                .claim = .{ .context = bench, .run = claim },
                .work = .{ .context = bench, .run = work },
                .land = if (@hasDecl(Script, "land")) .{ .context = bench, .run = land } else null,
                .release = .{ .context = bench, .run = release },
                .capacity = if (limited) .{ .context = bench, .run = capacity } else null,
            });
            errdefer result.deinit();
            try bench.balanced();
            return result;
        }

        fn balanced(bench: *Self) !void {
            for (&bench.grants, &bench.returns) |*granted, *returned| {
                try testing.expectEqual(granted.load(.acquire), returned.load(.acquire));
                try testing.expect(granted.load(.acquire) <= 1);
            }
        }
    };
}

fn pause(event: *std.Io.Event, io: std.Io) common.MemberError!?common.Exit {
    event.waitTimeout(io, patience) catch |err| switch (err) {
        error.Timeout => return .{ .defect = .{ .string = "an expected stage never ran" } },
        error.Canceled => return error.Canceled,
    };
    return null;
}

test "work lands in the order it finished, one at a time, while other work still runs" {
    const Script = struct {
        landing: [3]std.Io.Event = @splat(.unset),
        landed: [3]std.Io.Event = @splat(.unset),
        worked: std.Io.Event = .unset,
        active: std.atomic.Value(usize) = .init(0),
        order: [3]usize = undefined,
        count: usize = 0,

        // `c` finishes first, `b` while `c` is landing, and `a` only after `b` has landed.
        pub fn work(script: *@This(), _: Allocator, io: std.Io, index: usize) common.MemberError!common.Exit {
            if (index == 1) if (try pause(&script.landing[2], io)) |exit| return exit;
            if (index == 0) if (try pause(&script.landed[1], io)) |exit| return exit;
            if (index == 1) script.worked.set(io);
            return .{ .success = .null };
        }

        pub fn land(script: *@This(), io: std.Io, index: usize) common.MemberError!common.Exit {
            const alone = script.active.fetchAdd(1, .acq_rel) == 0;
            defer _ = script.active.fetchSub(1, .acq_rel);
            script.order[script.count] = index;
            script.count += 1;
            script.landing[index].set(io);
            if (index == 2) {
                if (try pause(&script.worked, io)) |exit| return exit;
                try std.Io.sleep(io, .fromMilliseconds(5), .awake);
            }
            script.landed[index].set(io);
            return if (alone) .{ .success = .null } else .{ .defect = .{ .string = "landings overlapped" } };
        }
    };
    var bench: Bench(Script) = .{};
    var result = try bench.run(.{ .allocator = testing.allocator, .io = testing.io }, 3);
    defer result.deinit();
    try testing.expectEqualSlices(usize, &.{ 2, 1, 0 }, &bench.script.order);
    for (result.exit.success.object.get("rows").?.array.items, "abc") |row, id| {
        try testing.expectEqualStrings(&.{id}, row.object.get("id").?.string);
        try testing.expectEqualStrings("landed", row.object.get("status").?.string);
    }
}

test "a stop cancels work in flight, lets a started release finish, and returns every claim once" {
    const Script = struct {
        hanging: std.Io.Event = .unset,
        releasing: std.Io.Event = .unset,
        never: std.Io.Event = .unset,
        canceled: bool = false,
        finished: bool = false,
        cleanup: Meeting = .{ .size = 2 },

        pub fn work(script: *@This(), arena: Allocator, io: std.Io, index: usize) common.MemberError!common.Exit {
            switch (index) {
                0 => {
                    if (try pause(&script.hanging, io)) |exit| return exit;
                    if (try pause(&script.releasing, io)) |exit| return exit;
                    return stop(arena, "halt");
                },
                1 => {
                    script.hanging.set(io);
                    script.never.waitTimeout(io, patience) catch |err| {
                        script.canceled = err == error.Canceled;
                        return error.Canceled;
                    };
                    unreachable;
                },
                else => return .{ .success = .null },
            }
        }

        pub fn release(script: *@This(), io: std.Io, index: usize) common.MemberError!void {
            if (index != 2) return script.cleanup.join(io);
            script.releasing.set(io);
            try std.Io.sleep(io, .fromMilliseconds(20), .awake);
            script.finished = true;
        }
    };
    var bench: Bench(Script) = .{};
    var result = try bench.run(.{ .allocator = testing.allocator, .io = testing.io }, 3);
    defer result.deinit();
    try testing.expectEqualStrings(stop_tag, result.exit.failure.object.get("_tag").?.string);
    try testing.expect(bench.script.canceled);
    try testing.expect(bench.script.finished);
    try testing.expect(bench.script.cleanup.met);
    try testing.expectEqualSlices(Status, &.{ .failed, .failed, .landed }, &bench.statuses);
}

/// Holds each caller until `size` of them are present, so a narrower schedule never meets.
const Meeting = struct {
    size: usize,
    present: std.atomic.Value(usize) = .init(0),
    full: std.Io.Event = .unset,
    met: bool = false,

    fn join(meeting: *Meeting, io: std.Io) common.MemberError!void {
        if (meeting.present.fetchAdd(1, .acq_rel) + 1 == meeting.size) {
            meeting.met = true;
            meeting.full.set(io);
        } else if (try pause(&meeting.full, io) != null) {
            _ = meeting.present.fetchSub(1, .acq_rel);
        }
    }
};

test "a claim under way when the round stops is still granted and returned" {
    const Script = struct {
        claiming: std.Io.Event = .unset,

        pub fn claim(script: *@This(), io: std.Io, index: usize) common.MemberError!void {
            if (index != 1) return;
            script.claiming.set(io);
            try std.Io.sleep(io, .fromMilliseconds(20), .awake);
        }

        pub fn work(script: *@This(), arena: Allocator, io: std.Io, index: usize) common.MemberError!common.Exit {
            if (index != 0) return .{ .failure = .{ .string = "worked after the stop" } };
            if (try pause(&script.claiming, io)) |exit| return exit;
            return stop(arena, "halt");
        }
    };
    var bench: Bench(Script) = .{};
    var result = try bench.run(.{ .allocator = testing.allocator, .io = testing.io }, 2);
    defer result.deinit();
    try testing.expectEqualStrings(stop_tag, result.exit.failure.object.get("_tag").?.string);
    try testing.expectEqual(1, bench.returns[1].load(.acquire));
    try testing.expectEqual(Status.failed, bench.statuses[1]);
}

test "releases overlap up to the width of the round" {
    const Script = struct {
        meeting: Meeting = .{ .size = 3 },

        pub fn work(_: *@This(), _: Allocator, _: std.Io, _: usize) common.MemberError!common.Exit {
            return .{ .success = .null };
        }

        pub fn release(script: *@This(), io: std.Io, _: usize) common.MemberError!void {
            try script.meeting.join(io);
        }
    };
    var bench: Bench(Script) = .{};
    var result = try bench.run(.{ .allocator = testing.allocator, .io = testing.io }, 3);
    defer result.deinit();
    try testing.expect(result.exit == .success);
    try testing.expect(bench.script.meeting.met);
}

test "a freed slot admits an item only past the work still in flight" {
    const Script = struct {
        asked: std.Io.Event = .unset,
        working: std.atomic.Value(usize) = .init(0),
        crowded: bool = false,

        // `b` is still working when the slot of `a` frees, so one available slot is already taken.
        pub fn work(script: *@This(), _: Allocator, io: std.Io, index: usize) common.MemberError!common.Exit {
            if (script.working.fetchAdd(1, .acq_rel) > 0 and index == 2) script.crowded = true;
            defer _ = script.working.fetchSub(1, .acq_rel);
            if (index == 1) {
                if (try pause(&script.asked, io)) |exit| return exit;
                try std.Io.sleep(io, .fromMilliseconds(10), .awake);
            }
            return .{ .success = .null };
        }

        pub fn capacity(script: *@This(), io: std.Io) i64 {
            script.asked.set(io);
            return 1;
        }
    };
    var bench: Bench(Script) = .{};
    var result = try bench.run(.{ .allocator = testing.allocator, .io = testing.io }, 2);
    defer result.deinit();
    try testing.expectEqual(3, result.exit.success.object.get("launched").?.integer);
    try testing.expect(!bench.script.crowded);
}

const Plain = struct {
    pub fn work(_: *@This(), arena: Allocator, _: std.Io, _: usize) common.MemberError!common.Exit {
        // Larger than an arena chunk's slack, so the run keeps asking its allocator for memory.
        return .{ .success = .{ .string = try arena.alloc(u8, 16 * 1024) } };
    }

    pub fn land(_: *@This(), _: std.Io, _: usize) common.MemberError!common.Exit {
        return .{ .success = .null };
    }
};

test "granted claims are returned wherever an allocation fails" {
    var index: usize = 0;
    var recovered: usize = 0;
    while (true) : (index += 1) {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = index });
        var bench: Bench(Plain) = .{};
        const ended = bench.run(.{ .allocator = failing.allocator(), .io = testing.io }, 2);
        try bench.balanced();
        if (ended) |result| {
            var settled = result;
            settled.deinit();
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            for (&bench.grants) |*granted| recovered += granted.load(.acquire);
        }
        if (!failing.has_induced_failure) break;
    }
    try testing.expect(recovered > 0);
}

test "a host without the declared concurrency fails and still gets its claims back" {
    const Script = struct {
        never: std.Io.Event = .unset,

        // Work that never ends keeps its worker, so the run cannot finish on fewer than three.
        pub fn work(script: *@This(), _: Allocator, io: std.Io, _: usize) common.MemberError!common.Exit {
            return (try pause(&script.never, io)).?;
        }
    };
    for (0..3) |limit| {
        var threaded: std.Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(limit) });
        defer threaded.deinit();
        var bench: Bench(Script) = .{};
        const ended = bench.run(.{ .allocator = testing.allocator, .io = threaded.io() }, 3);
        try testing.expectError(error.ConcurrencyUnavailable, ended);
        try bench.balanced();
    }
}
