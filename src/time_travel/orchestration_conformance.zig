//! Runs the recorded scenarios of the pinned package against this port.
const std = @import("std");
const journal = @import("../journal.zig");
const travel = @import("../time_travel.zig");
const boundary = @import("effect_boundary.zig");
const doubles = @import("orchestration_doubles.zig");
const forks = @import("fork.zig");
const history_store = @import("history_store.zig");
const memory = @import("memory_store.zig");
const recovery = @import("recovery.zig");
const rewinds = @import("rewind.zig");
const run_port = @import("runs.zig");
const wire = @import("wire.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = travel.TimeTravelError;
const Operation = travel.Operation;
const World = doubles.World;

const scenario_count = 171;
const Kind = enum { names, descendants, fold, guard, project, store, rewind, recover, fork, service, crash };

test "every recorded scenario matches the pinned package" {
    // Many scenarios fail a cleanup on purpose, and each one logs a warning.
    const level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = level;
    var fixture: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer fixture.deinit();
    var lines = std.mem.tokenizeScalar(u8, doubles.oracle, '\n');
    const base = try std.json.parseFromSliceLeaky(Json, fixture.allocator(), lines.next().?, .{});
    var failed: usize = 0;
    var ran: usize = 0;
    while (lines.next()) |line| : (ran += 1) {
        const scenario = try std.json.parseFromSliceLeaky(Json, fixture.allocator(), line, .{});
        var scratch: std.heap.ArenaAllocator = .init(std.testing.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const kind = std.meta.stringToEnum(Kind, scenario.object.get("op").?.string).?;
        const actual = try execute(arena, std.testing.io, kind, base, scenario.object.get("input").?);
        const expected = scenario.object.get("expected").?;
        if (wire.equal(expected, actual)) continue;
        failed += 1;
        std.debug.print("\n{s}\n  expected {f}\n  actual   {f}\n", .{
            scenario.object.get("name").?.string,
            std.json.fmt(expected, .{}),
            std.json.fmt(actual, .{}),
        });
    }
    try std.testing.expectEqual(0, failed);
    try std.testing.expectEqual(scenario_count, ran);
}

fn execute(arena: Allocator, io: std.Io, kind: Kind, base: Json, input: Json) !Json {
    var op: Operation = .{ .io = io, .arena = arena };
    switch (kind) {
        .names => {
            var names: std.json.Array = .init(arena);
            for (input.object.get("ids").?.array.items) |id| try names.append(.{ .string = try forks.workspaceName(arena, id.string) });
            return .{ .array = names };
        },
        .descendants => {
            const edges = try doubles.decode([]const travel.LineageEdge, arena, input.object.get("edges").?);
            const found = try travel.descendants(arena, edges, try doubles.decode(travel.Position, arena, input));
            return doubles.encode(arena, .{ .attached = found.attached, .detached = found.detached });
        },
        .fold => return fold(&op, input),
        .guard => return guard(&op, input),
        .project => return project(&op, input),
        .store => return store(&op, input),
        .crash => return crashes(arena, io, try merge(arena, base, input)),
        .rewind, .recover, .fork, .service => {
            var world: World = undefined;
            const merged = try merge(arena, base, input);
            try world.init(arena, try doubles.decode(doubles.Input, arena, merged));
            var outcome: wire.Builder = .{ .arena = arena };
            switch (kind) {
                .rewind => try report(&op, &outcome, rewind(&world, &op)),
                .recover => try outcome.put("outcomes", try recover(&world, &op)),
                .service => return service(&world, &op, merged.object.get("calls").?),
                else => try report(&op, &outcome, fork(&world, &op)),
            }
            try changes(&world, &outcome);
            return outcome.build();
        },
    }
}

fn merge(arena: Allocator, base: Json, delta: Json) !Json {
    var merged = try base.object.clone(arena);
    for (delta.object.keys(), delta.object.values()) |key, value| {
        if (value == .null) _ = merged.orderedRemove(key) else try merged.put(arena, key, value);
    }
    return .{ .object = merged };
}

fn report(op: *Operation, outcome: *wire.Builder, result: anyerror!Json) !void {
    if (result) |value| return outcome.put("result", value) else |err| try outcome.put("error", try refusal(op, err));
}

fn refusal(op: *Operation, err: anyerror) !Json {
    var fields: wire.Builder = .{ .arena = op.arena };
    const known: Error = @errorCast(err);
    try fields.text("code", @tagName(travel.errorCode(known) orelse return err));
    try fields.text("message", op.refusal.message);
    try fields.number("checkpointSeq", op.refusal.checkpoint_seq);
    if (op.refusal.blocked.len != 0) try fields.put("blocked", try doubles.encode(op.arena, op.refusal.blocked));
    return fields.build();
}

const RewindInput = struct {
    run_id: []const u8,
    frame: travel.Frame,
    page_size: usize = travel.default_page_size,
    max_entries: usize = travel.default_max_history_entries,
    detached_children: rewinds.ChildPolicy = .block,
    whole_repo: bool = false,
    rate_limit: ?rewinds.RateLimit.Decision = null,
    expected: ?rewinds.Observed = null,
};

fn rewind(world: *World, op: *Operation) !Json {
    const input = try doubles.decode(RewindInput, op.arena, world.input.options);
    const services = try world.services(op);
    const position: travel.Position = .{ .run_id = input.run_id, .frame = input.frame };
    const observed = input.expected orelse try rewinds.validate(op, services.history, position, input.page_size, input.max_entries);
    var decision = input.rate_limit;
    const result = try rewinds.rewind(op, services, .{
        .position = position,
        .owner = world.input.owner,
        .expected = observed,
        .page_size = input.page_size,
        .max_entries = input.max_entries,
        .detached_children = input.detached_children,
        .whole_repository = input.whole_repo,
        .rate_limit = if (decision) |*fixed| .{ .context = fixed, .decide_fn = decide } else null,
        .hook = world.hook(rewinds.Step),
    });
    var assessments: std.json.Array = .init(op.arena);
    for (result.assessments) |assessment| try assessments.append(try doubles.encode(op.arena, .{
        .id = assessment.effect.id,
        .classification = assessment.classification,
        .reason = assessment.reason,
        .residue = assessment.residue,
    }));
    return doubles.encode(op.arena, .{
        .audit_id = result.audit_id,
        .frame = result.frame,
        .archive = result.archive,
        .assessments = @as(Json, .{ .array = assessments }),
        .warnings = result.warnings,
        .cancelled_children = result.cancelled_children,
    });
}

fn decide(context: ?*anyopaque, _: *Operation, _: travel.Position, _: i64) Error!rewinds.RateLimit.Decision {
    return @as(*const rewinds.RateLimit.Decision, @ptrCast(@alignCast(context.?))).*;
}

fn recover(world: *World, op: *Operation) !Json {
    const outcomes = try recovery.recover(op, try world.services(op), .{ .owner = world.input.owner });
    var reported: std.json.Array = .init(op.arena);
    for (outcomes) |outcome| {
        const tag, const refused: ?recovery.Refused = switch (outcome.result) {
            .completed => .{ "Completed", null },
            .rolled_back => .{ "RolledBack", null },
            .busy => |refused| .{ "Busy", refused },
            .failed => |refused| .{ "Failed", refused },
        };
        var fields: wire.Builder = .{ .arena = op.arena };
        try fields.text("tag", tag);
        try fields.text("auditId", outcome.audit_id);
        if (refused) |reason| {
            try fields.text("code", @tagName(travel.errorCode(reason.err).?));
            try fields.text("message", reason.message);
        }
        try reported.append(fields.build());
    }
    return .{ .array = reported };
}

const ForkInput = struct {
    run_id: []const u8,
    frame: travel.Frame,
    page_size: usize = travel.default_page_size,
    max_entries: usize = travel.default_max_history_entries,
    override: ?history_store.StepOverride = null,
    rebind: ?history_store.Rebinding = null,
};

fn fork(world: *World, op: *Operation) !Json {
    const input = try doubles.decode(ForkInput, op.arena, world.input.options);
    var rebinding = input.rebind;
    const result = try forks.fork(op, try world.services(op), .{
        .parent = .{ .run_id = input.run_id, .frame = input.frame },
        .page_size = input.page_size,
        .max_entries = input.max_entries,
        .override = input.override,
        .rebind = if (rebinding) |*fixed| .{ .context = fixed, .bind_fn = bind } else null,
        .hook = world.hook(forks.Step),
    });
    return doubles.encode(op.arena, .{ .run_id = result.run_id, .edge = result.edge, .warnings = result.warnings });
}

fn bind(context: ?*anyopaque, _: *Operation, _: journal.RunId) Error!history_store.Rebinding {
    return @as(*const history_store.Rebinding, @ptrCast(@alignCast(context.?))).*;
}

const Call = struct {
    do: enum { open, close, replay, rewind, fork },
    at: ?i64 = null,
    position: ?travel.Position = null,
    options: struct {
        compensation_timeout: ?u64 = null,
        recovery_timeout: ?u64 = null,
        max_history_entries: ?usize = null,
        page_size: usize = travel.default_page_size,
        workspace_root: []const u8 = forks.default_workspace_root,
        retain_workspace: bool = false,
        override: ?history_store.StepOverride = null,
    } = .{},
};

/// Drives one composed service after another over the same history.
fn service(world: *World, op: *Operation, script: Json) !Json {
    const arena = op.arena;
    const calls = try doubles.decode([]const Call, arena, script);
    var results: std.json.Array = .init(arena);
    var opened: ?travel.TimeTravel = null;
    defer if (opened) |*present| present.close();
    for (calls) |call| {
        if (call.at) |now| world.input.now = now;
        op.refusal = .{};
        if (call.do == .close) {
            opened.?.close();
            opened = null;
            continue;
        }
        var fields: wire.Builder = .{ .arena = arena };
        if (perform(world, op, call, &opened)) |value| {
            try fields.put("result", value);
        } else |err| {
            const known = try refusal(op, err);
            try fields.put("error", if (call.do == .replay) try doubles.encode(arena, .{ .code = known.object.get("code").? }) else known);
        }
        try results.append(fields.build());
    }
    var outcome: wire.Builder = .{ .arena = arena };
    try outcome.put("results", .{ .array = results });
    try changes(world, &outcome);
    const text = try hideOwners(arena, try std.json.Stringify.valueAlloc(arena, outcome.build(), .{}));
    return std.json.parseFromSliceLeaky(Json, arena, text, .{});
}

fn perform(world: *World, op: *Operation, call: Call, opened: *?travel.TimeTravel) !Json {
    const options = call.options;
    switch (call.do) {
        .open => {
            if (opened.*) |*present| present.close();
            opened.* = null;
            var services = try world.services(op);
            services.registry = .{};
            const result = try travel.TimeTravel.open(op, std.testing.allocator, services, .{
                .compensation_timeout_ms = options.compensation_timeout orelse 180_000,
                .recovery_timeout_ms = options.recovery_timeout,
                .max_history_entries = options.max_history_entries orelse travel.default_max_history_entries,
                .handlers = world.handlers,
            });
            opened.* = result.service;
            return .{ .string = "open" };
        },
        .close => unreachable,
        .replay => {
            const count = try opened.*.?.readOnly().replay(std.testing.allocator, call.position.?, i64, .{ .initial = 0, .reduce_fn = increment }, .{});
            return .{ .integer = count };
        },
        .rewind => {
            const result = try opened.*.?.rewind(op, call.position.?, .{ .page_size = options.page_size, .max_history_entries = options.max_history_entries });
            return doubles.encode(op.arena, .{ .audit_id = result.audit_id, .archive = result.archive });
        },
        .fork => {
            const result = try opened.*.?.fork(op, call.position.?, .{
                .page_size = options.page_size,
                .max_history_entries = options.max_history_entries,
                .workspace_root = options.workspace_root,
                .retain_workspace = options.retain_workspace,
                .override = options.override,
            });
            return doubles.encode(op.arena, .{ .run_id = result.run_id, .edge = result.edge, .warnings = result.warnings });
        },
    }
}

fn increment(_: ?*anyopaque, count: i64, _: journal.Entry, _: ?Json) Error!i64 {
    return count + 1;
}

/// Kills the host at every write in turn and restarts it once its lease lapsed.
fn crashes(arena: Allocator, io: std.Io, merged: Json) !Json {
    const Plan = struct { first: enum { open, rewind, fork }, position: ?travel.Position = null, options: RewindChoice = .{} };
    const plan = try doubles.decode(Plan, arena, merged);
    const input = try doubles.decode(doubles.Input, arena, merged);
    var survivors: std.json.Array = .init(arena);
    for ([_]bool{ false, true }) |replies_lost| {
        var dies_at: usize = 1;
        while (true) : (dies_at += 1) {
            var op: Operation = .{ .io = io, .arena = arena };
            var world: World = undefined;
            try world.init(arena, input);
            const host = &world.host;
            if (plan.first == .open) host.* = .{ .dies_at = dies_at, .replies_lost = replies_lost };
            if (openPlain(&world, &op)) |opened| {
                var living = opened;
                defer living.close();
                if (plan.first != .open) host.* = .{ .dies_at = dies_at, .replies_lost = replies_lost };
                switch (plan.first) {
                    .open => {},
                    .rewind => _ = living.rewind(&op, plan.position.?, .{ .detached_children = plan.options.detached_children }) catch {},
                    .fork => _ = living.fork(&op, plan.position.?, .{}) catch {},
                }
            } else |_| {}
            if (!host.dead) break;
            _ = try world.log(io, "restart", .{});
            host.* = .{};
            world.input.now += 600_000;
            if (openPlain(&world, &op)) |opened| {
                var living = opened;
                living.close();
            } else |_| {}
            try survivors.append(try summarize(&world, replies_lost, dies_at));
        }
    }
    return .{ .array = survivors };
}

const RewindChoice = struct { detached_children: rewinds.ChildPolicy = .block };

fn openPlain(world: *World, op: *Operation) Error!travel.TimeTravel {
    var services = try world.services(op);
    services.registry = .{};
    return (try travel.TimeTravel.open(op, std.testing.allocator, services, .{ .handlers = world.handlers })).service;
}

fn summarize(world: *World, replies_lost: bool, dies_at: usize) !Json {
    const arena = world.arena;
    const state = world.store.state;
    var outcome: wire.Builder = .{ .arena = arena };
    try changes(world, &outcome);
    const run_lines = try arena.alloc([]const u8, if (outcome.object.contains("runs")) world.rows.len else 0);
    for (run_lines, world.rows[0..run_lines.len]) |*line, row| line.* = try hideOwners(arena, try std.fmt.allocPrint(arena, "{s} {t} {s} {s} {s}", .{
        row.run_id,
        row.snapshot.status,
        if (row.snapshot.owner) |owner| owner.nonce else "-",
        if (row.claim) |claim| claim.owner.nonce else "-",
        row.state_json,
    }));
    const audit_lines = try arena.alloc([]const u8, if (outcome.object.contains("audits")) state.audits.len else 0);
    for (audit_lines, state.audits[0..audit_lines.len]) |*line, audit| {
        const detail = try travel.rewind_audit.Detail.fromJson(arena, audit.detail);
        line.* = try std.fmt.allocPrint(arena, "{t} {t} {s}", .{ audit.status, detail.phase, detail.failure orelse "-" });
    }
    return doubles.encode(arena, .{
        .replies_lost = replies_lost,
        .dies_at = dies_at,
        .trace = @as([]const u8, try std.mem.join(arena, " ", world.trace.items)),
        .runs = @as([]const []const u8, run_lines),
        .audits = @as([]const []const u8, audit_lines),
        .records = state.records.len,
        .archived = state.archived.len,
        .receipts = state.receipts.len,
        .edges = state.edges.len,
    });
}

/// A service mints its owner, which differs on every run.
fn hideOwners(arena: Allocator, text: []const u8) ![]const u8 {
    const prefix = "time-travel:";
    var hidden: std.ArrayList(u8) = .empty;
    var rest = text;
    while (std.mem.indexOf(u8, rest, prefix)) |start| {
        var end = start + prefix.len;
        var separators: usize = 0;
        while (end < rest.len) : (end += 1) {
            if (rest[end] == ':' and separators < 2) separators += 1 else if (!std.ascii.isHex(rest[end])) break;
        }
        try hidden.print(arena, "{s}OWNER", .{rest[0..start]});
        rest = rest[end..];
    }
    try hidden.appendSlice(arena, rest);
    return hidden.items;
}

const StoreCall = struct {
    do: enum { next, renew, abandon, forget, create, state, attempts, snapshot, latest, archived },
    at: ?i64 = null,
    run_id: []const u8 = "",
    frame: travel.Frame = .{ .lineage_id = "", .seq = 0 },
    seq: u64 = 0,
    stamp: u64 = 0,
    child: []const u8 = "",
};

fn store(op: *Operation, input: Json) !Json {
    const arena = op.arena;
    var world: World = undefined;
    try world.init(arena, try doubles.decode(doubles.Input, arena, input));
    var results: std.json.Array = .init(arena);
    for (try doubles.decode([]const StoreCall, arena, input.object.get("calls").?)) |call| {
        world.input.now = call.at orelse world.input.now;
        if (call.at == null and results.items.len == 0) world.input.now = 0;
        var fields: wire.Builder = .{ .arena = arena };
        try report(op, &fields, lookup(op, world.store.service(), call));
        try results.append(fields.build());
    }
    return .{ .array = results };
}

fn lookup(op: *Operation, history: travel.HistoryStore, call: StoreCall) anyerror!Json {
    const arena = op.arena;
    const position: travel.Position = .{ .run_id = call.run_id, .frame = call.frame };
    switch (call.do) {
        .next => return doubles.encode(arena, try history.nextForkId(op, position)),
        .renew => try history.renewForkIntent(op, call.run_id),
        .abandon => return doubles.encode(arena, try history.abandonForkIntents(op, call.stamp)),
        .forget => try history.forgetForkIntent(op, call.run_id, call.stamp),
        .create => return doubles.encode(arena, try history.createFork(op, .{ .parent = position, .child_run_id = call.child })),
        .state => return doubles.encode(arena, try history.stateAt(op, position)),
        .attempts => return doubles.encode(arena, try history.attemptsAt(op, position)),
        .snapshot => return doubles.encode(arena, try history.snapshotAt(op, position)),
        .latest => return doubles.encode(arena, try history.latestSnapshots(op, call.run_id)),
        .archived => return doubles.encode(arena, try history.archivedAt(op, call.run_id, call.seq, call.stamp)),
    }
    return .null;
}

/// Adds the trace and every part of the state that the operation changed.
fn changes(world: *World, outcome: *wire.Builder) !void {
    const arena = world.arena;
    const input = world.input;
    const state = world.store.state;
    try outcome.put("trace", try doubles.encode(arena, @as([]const []const u8, world.trace.items)));
    const rows = try arena.alloc(ShownRun, world.rows.len);
    const initial = try arena.alloc(ShownRun, world.rows.len);
    for (rows, initial, world.rows, input.runs) |*row, *first, now, before| {
        row.* = .{
            .run_id = now.run_id,
            .status = now.snapshot.status,
            .owner = try doubles.encode(arena, now.snapshot.owner),
            .claim = try doubles.encode(arena, if (now.claim) |claim| claim.owner else null),
            .state_json = now.state_json,
        };
        first.* = .{
            .run_id = before.run_id,
            .status = before.status,
            .owner = try doubles.encode(arena, before.owner),
            .claim = try doubles.encode(arena, before.claim),
            .state_json = before.state_json,
        };
    }
    try changed(arena, outcome, "runs", @as([]const ShownRun, initial), @as([]const ShownRun, rows));
    try changed(arena, outcome, "records", try recordNames(arena, input.records), try recordNames(arena, state.records));
    const archived = try arena.alloc([]const u8, state.archived.len);
    for (archived, state.archived) |*name, item| name.* = try std.fmt.allocPrint(arena, "{s}:{d}:{s}:{d}", .{
        item.record.run_id, item.record.seq, item.record.event_id, item.generation,
    });
    try changed(arena, outcome, "archived", @as([]const []const u8, &.{}), @as([]const []const u8, archived));
    inline for (.{ "edges", "snapshots", "audits" }) |name| try changed(arena, outcome, name, @field(input, name), @field(state, name));
    if (state.receipts.len != 0) try outcome.put("receipts", try doubles.encode(arena, state.receipts));
}

const ShownRun = struct { run_id: []const u8, status: run_port.Status, owner: Json, claim: Json, state_json: []const u8 };

fn changed(arena: Allocator, outcome: *wire.Builder, name: []const u8, before: anytype, after: anytype) !void {
    const encoded = try doubles.encode(arena, after);
    if (!wire.equal(try doubles.encode(arena, before), encoded)) try outcome.put(name, encoded);
}

fn recordNames(arena: Allocator, records: []const memory.Record) ![]const []const u8 {
    const names = try arena.alloc([]const u8, records.len);
    for (names, records) |*name, record| name.* = try std.fmt.allocPrint(arena, "{s}:{d}:{s}", .{ record.run_id, record.seq, record.event_id });
    return names;
}

fn fold(op: *Operation, input: Json) !Json {
    const arena = op.arena;
    const records = try doubles.decode([]const memory.Record, arena, input.object.get("records").?);
    const entries = try arena.alloc(journal.Entry, records.len);
    for (entries, records) |*entry, record| entry.* = try doubles.entryOf(arena, record);
    var outcome: wire.Builder = .{ .arena = arena };
    if (boundary.fromEntries(op, entries)) |effects| {
        var folded: std.json.Array = .init(arena);
        for (effects) |effect| try folded.append(try effect.toJson(arena));
        try outcome.put("records", .{ .array = folded });
    } else |err| try outcome.put("error", try refusal(op, err));
    return outcome.build();
}

fn project(op: *Operation, input: Json) !Json {
    const arena = op.arena;
    const Bounds = struct { run_id: []const u8, page_size: usize = 200, up_to: ?u64 = null, max_entries: ?usize = null };
    const bounds = try doubles.decode(Bounds, arena, input.object.get("options").?);
    const missing: Json = .{ .array = .init(arena) };
    var world: World = undefined;
    try world.init(arena, .{
        .now = 0,
        .owner = .{ .host_id = "host", .pid = 0, .nonce = "projector" },
        .records = try doubles.decode([]const memory.Record, arena, input.object.get("records").?),
        .snapshots = try doubles.decode([]const history_store.Snapshot, arena, input.object.get("snapshots") orelse missing),
    });
    const services = try world.services(op);
    var outcome: wire.Builder = .{ .arena = arena };
    if (travel.snapshot_projector.project(op, services.history, services.store, bounds.run_id, .{
        .page_size = bounds.page_size,
        .up_to = bounds.up_to,
        .max_entries = bounds.max_entries,
    })) |state| {
        var lineages: wire.Builder = .{ .arena = arena };
        for (state.lineages.keys(), state.lineages.values()) |name, lineage| try lineages.put(name, try doubles.encode(arena, lineage));
        try outcome.put("state", try doubles.encode(arena, .{ .anchors = state.anchors, .lineages = lineages.build() }));
    } else |err| try outcome.put("error", try refusal(op, err));
    try outcome.put("snapshots", try doubles.encode(arena, world.store.state.snapshots));
    return outcome.build();
}

const Script = struct {
    arena: Allocator,
    replies: []const Json,
    fails: bool,
    value: Json,
    performed: usize = 0,
    emitted: std.json.Array,

    fn emit(context: *const anyopaque, _: std.Io, _: Allocator, input: journal.Input, _: journal.OwnerId) journal.JournalError!journal.DurableReceipt {
        const script: *Script = @ptrCast(@alignCast(@constCast(context)));
        const event = try doubles.encode(script.arena, .{ .source_seq = input.source_seq.?, .payload = input.payload, .meta = input.meta });
        try script.emitted.append(wire.clone(Json, script.arena, event) catch return error.OutOfMemory);
        const count = script.emitted.items.len;
        const reply = if (count <= script.replies.len) script.replies[count - 1].string else "accepted";
        if (std.mem.eql(u8, reply, "accepted")) return .{ .accepted = .{ .seq = count, .source_seq = input.source_seq.? } };
        if (std.mem.eql(u8, reply, "duplicate")) return .{ .duplicate = .{ .seq = 1, .source_seq = input.source_seq.?, .status = .committed } };
        return if (std.mem.eql(u8, reply, "sink_failed")) error.SinkFailed else error.IdempotencyConflict;
    }

    fn perform(script: *Script, op: *Operation) Error!Json {
        script.performed += 1;
        return if (script.fails) op.refuse(error.Unknown, "the action failed", .{}) else script.value;
    }
};

fn guard(op: *Operation, input: Json) !Json {
    const arena = op.arena;
    const action = input.object.get("action").?.object;
    var script: Script = .{
        .arena = arena,
        .replies = input.object.get("replies").?.array.items,
        .fails = action.contains("fails"),
        .value = action.get("value") orelse .null,
        .emitted = .init(arena),
    };
    const description = try doubles.decode(boundary.Description, arena, input.object.get("description").?);
    var outcome: wire.Builder = .{ .arena = arena };
    if (boundary.guard(op, .{ .context = &script, .emit_fn = Script.emit }, description, Script.perform, .{ &script, op })) |value| {
        try outcome.put("value", value);
    } else |err| try outcome.put("error", try refusal(op, err));
    try outcome.put("performed", .{ .integer = @intCast(script.performed) });
    try outcome.put("emitted", .{ .array = script.emitted });
    return outcome.build();
}
