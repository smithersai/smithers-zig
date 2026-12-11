//! Control's trigger and fire listings backed by the scheduler's scoped store.
const std = @import("std");
const triggers = @import("../triggers.zig");
const json = @import("../rpc/json.zig");
const offset = @import("offset.zig");
const protocol = @import("protocol.zig");
const read = @import("read.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const max_next = 5;

pub const Kind = enum { triggers, fires };
pub const Result = protocol.DomainPage;
pub const Store = triggers.SqlStore;

const Trigger = struct {
    triggerId: []const u8,
    flowId: []const u8,
    input: json.Json,
    cron: []const u8,
    timezone: ?[]const u8,
    overlap: triggers.Overlap,
    catchUp: triggers.CatchUp,
    maxCatchUp: usize,
    enabled: bool,
    revision: u64,
    lastFiredAtMs: ?i64,
    pendingAtMs: ?i64,
    activeRunId: ?[]const u8,
    nextOccurrencesMs: [max_next]i64,
    schedulerLastTickMs: ?i64,
};

const Fire = struct {
    triggerId: []const u8,
    occurrenceAtMs: i64,
    outcome: json.Json,
    runId: ?[]const u8,
    @"error": ?[]const u8,
};

const Filters = struct {
    trigger_id: ?[]const u8 = null,
    flow_id: ?[]const u8 = null,
    enabled: ?bool = null,
    run_id: ?[]const u8 = null,
    outcome: ?triggers.ClaimDecision.Outcome = null,

    fn decode(root: json.Object, kind: Kind) error{InvalidPayload}!Filters {
        const raw = root.get("filters") orelse return .{};
        const fields = try json.object(raw);
        const trigger_id = try json.optional(fields, "triggerId");
        return switch (kind) {
            .triggers => .{
                .trigger_id = trigger_id,
                .flow_id = try json.optional(fields, "flowId"),
                .enabled = if (fields.get("enabled")) |value| enabled: {
                    if (value != .bool) return error.InvalidPayload;
                    break :enabled value.bool;
                } else null,
            },
            .fires => .{
                .trigger_id = trigger_id,
                .run_id = try json.optional(fields, "runId"),
                .outcome = if (try json.optional(fields, "outcome")) |value|
                    std.meta.stringToEnum(triggers.ClaimDecision.Outcome, value) orelse return error.InvalidPayload
                else
                    null,
            },
        };
    }
};

pub fn list(arena: Allocator, io: Io, access: protocol.Access, store: ?Store, catalog: read.Catalog, kind: Kind, fields: json.Object) !Result {
    const request = try offset.Request.decode(fields);
    const filters = try Filters.decode(fields, kind);
    const start = request.start() catch return .{ .fail = .{ .InvalidInput = "cursor: must be a cursor this listing returned" } };
    if (kind == .triggers and !access.sees_all_runs) return page(arena, .triggers, @as([]const Trigger, &.{}), null);
    const source = store orelse return .{ .fail = .{ .InvalidInput = "this host serves no trigger store" } };
    return switch (kind) {
        .triggers => listTriggers(arena, io, source, request, start, filters),
        .fires => listFires(arena, io, access, source, catalog, request, start, filters),
    };
}

fn listTriggers(arena: Allocator, io: Io, store: Store, request: offset.Request, start: u64, filters: Filters) !Result {
    const now = store.clock.now(store.clock.context, io);
    const allocator = store.writer.allocator;
    var beat = store.lastHeartbeat(allocator) catch |err| return storeFailure(.triggers, err);
    defer if (beat) |*current| current.deinit();
    var entries = store.list(allocator) catch |err| return storeFailure(.triggers, err);
    defer entries.deinit();
    var rows: std.ArrayList(Trigger) = .empty;
    defer rows.deinit(arena);
    var position: u64 = 0;
    for (entries.items) |listing| {
        try io.checkCancel();
        const item = listing.entry catch |err| return storeFailure(.triggers, err);
        const value = item.trigger;
        const schedule = value.schedule;
        var upcoming: [max_next]i64 = undefined;
        var from = now;
        for (&upcoming) |*next| {
            from = schedule.cron.next(from) catch |err| return storeFailure(.triggers, err);
            next.* = from;
        }
        if (!matches(filters.trigger_id, value.id) or !matches(filters.flow_id, value.flow_id)) continue;
        if (filters.enabled) |enabled| if (enabled != value.enabled) continue;
        const index = position;
        position += 1;
        if (index < start or rows.items.len == request.limit) continue;
        try rows.append(arena, .{
            .triggerId = value.id,
            .flowId = value.flow_id,
            .input = value.input,
            .cron = schedule.cron.expression,
            .timezone = schedule.cron.timezone_name,
            .overlap = schedule.overlap,
            .catchUp = schedule.catch_up,
            .maxCatchUp = schedule.max_catch_up,
            .enabled = value.enabled,
            .revision = item.revision,
            .lastFiredAtMs = item.last_fired_at,
            .pendingAtMs = item.pending_at,
            .activeRunId = if (triggers.ClaimDecision.isReservation(item.active_run_id)) null else item.active_run_id,
            .nextOccurrencesMs = upcoming,
            .schedulerLastTickMs = if (beat) |current| current.ticked_at else null,
        });
    }
    const after = start + rows.items.len;
    return page(arena, .triggers, rows.items, if (after < position) after else null);
}

fn listFires(arena: Allocator, io: Io, access: protocol.Access, store: Store, catalog: read.Catalog, request: offset.Request, start: u64, filters: Filters) !Result {
    const allocator = store.writer.allocator;
    var owned: std.heap.ArenaAllocator = .init(allocator);
    defer owned.deinit();
    const scratch = owned.allocator();
    var rows: std.ArrayList(Fire) = .empty;
    var query: Store.HistoryQuery = .{
        .trigger_id = filters.trigger_id,
        .run_id = filters.run_id,
        .outcome = filters.outcome,
        .limit = 128,
    };
    var after_id: ?[]u8 = null;
    defer if (after_id) |id| allocator.free(id);
    var position: u64 = 0;
    const actor = access.principal.actor;
    const scope: protocol.Launcher = .{ .id = actor.id, .kind = actor.kind };
    while (true) {
        try io.checkCancel();
        var history = store.history(allocator, query) catch |err| return storeFailure(.fires, err);
        defer history.deinit();
        for (history.items) |record| {
            try io.checkCancel();
            const run = if (triggers.ClaimDecision.isReservation(record.run_id)) null else record.run_id;
            if (filters.run_id != null and (run == null or !matches(filters.run_id, run.?))) continue;
            if (!access.sees_all_runs) {
                const id = run orelse continue;
                if (std.mem.startsWith(u8, id, "plan:")) continue;
                var check_arena: std.heap.ArenaAllocator = .init(allocator);
                defer check_arena.deinit();
                const row = (catalog.find(catalog.context, check_arena.allocator(), io, id, scope) catch |err| switch (err) {
                    error.PersistenceFailed => return failed(.fires),
                    else => |host| return host,
                }) orelse continue;
                if (!std.mem.eql(u8, row.key.runId, id) or !scope.admits(row.launched_by)) continue;
            }
            const index = position;
            position += 1;
            if (index < start) continue;
            if (rows.items.len == request.limit)
                return page(arena, .fires, rows.items, start + rows.items.len);
            try rows.append(scratch, .{
                .triggerId = try scratch.dupe(u8, record.fire.trigger_id),
                .occurrenceAtMs = record.fire.occurrence,
                .outcome = if (record.outcome) |outcome| .{ .string = @tagName(outcome) } else .null,
                .runId = if (run) |id| try scratch.dupe(u8, id) else null,
                .@"error" = if (record.detail) |detail| try scratch.dupe(u8, detail) else null,
            });
        }
        const next = history.next_cursor orelse break;
        const id = try allocator.dupe(u8, next.trigger_id);
        if (after_id) |old| allocator.free(old);
        after_id = id;
        query.cursor = .{ .trigger_id = id, .occurrence = next.occurrence };
    }
    return page(arena, .fires, rows.items, null);
}

fn page(arena: Allocator, kind: Kind, rows: anytype, next: ?u64) !Result {
    return .{ .page = try protocol.objectFrom(arena, .{
        ._tag = @tagName(kind),
        .items = rows,
        .nextCursor = if (next) |after| try std.fmt.allocPrint(arena, "{d}", .{after}) else null,
    }) };
}

fn matches(expected: ?[]const u8, actual: []const u8) bool {
    return if (expected) |value| std.mem.eql(u8, value, actual) else true;
}

fn storeFailure(kind: Kind, err: triggers.Error) (Allocator.Error || Io.Cancelable)!Result {
    return switch (err) {
        error.Canceled, error.OutOfMemory => |host| host,
        else => failed(kind),
    };
}

fn failed(kind: Kind) Result {
    return .{ .fail = .{ .PersistenceError = @tagName(kind) } };
}
