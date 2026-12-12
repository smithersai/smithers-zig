//! Owner-fenced scheduler receipts in the pinned engine journal envelope.
const std = @import("std");
const journal = @import("../journal.zig");
const store = @import("../journal_upstream_store.zig");
const provenance = @import("provenance.zig");
const scheduler = @import("plan_scheduler.zig");
const evidence = @import("plan_deviations.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const AdmissionObserver = struct {
    context: ?*anyopaque,
    admitted: *const fn (?*anyopaque, Io, scheduler.RunIdentity, @FieldType(scheduler.Event, "admission")) void,
};

pub const Journal = struct {
    journal_store: store.Store,
    services: store.AppendServices,
    lineage_id: ?[]const u8 = null,
    observer: ?AdmissionObserver = null,

    pub fn recorder(journal_port: *const Journal) scheduler.Recorder {
        return .{ .context = @constCast(journal_port), .record = record };
    }

    pub fn deviations(journal_port: *const Journal) evidence.Reader {
        return .{ .context = @constCast(journal_port), .read = readDeviations };
    }

    fn readDeviations(context: ?*anyopaque, arena: Allocator, io: Io, run_id: []const u8, after: ?u64) evidence.Error!evidence.Page {
        const journal_port: *const Journal = @ptrCast(@alignCast(context orelse return error.DeviationReadFailed));
        try io.checkCancel();
        var found = journal_port.journal_store.entries(arena, .{
            .run_id = run_id,
            .after = after,
            .limit = 512,
            .event_types = &.{evidence.event_type},
        }, null) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |specific| return specific,
            else => return error.DeviationReadFailed,
        };
        defer found.deinit();
        const items = try arena.alloc(evidence.Entry, found.entries.len);
        for (items, found.entries) |*item, entry| {
            item.* = .{ .seq = entry.seq, .payload_json = try arena.dupe(u8, entry.payload_json) };
        }
        return .{ .entries = items, .has_more = found.has_more };
    }

    fn record(context: ?*anyopaque, allocator: Allocator, io: Io, run: scheduler.RunIdentity, event: scheduler.Event) scheduler.Error!void {
        const journal_port: *const Journal = @ptrCast(@alignCast(context orelse return error.ScheduleRecordFailed));
        try io.checkCancel();
        if (event == .admission) {
            if (journal_port.observer) |observer| observer.admitted(observer.context, io, run, event.admission);
            return;
        }
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const meta = try provenance.object(arena, &.{.{
            "lineageId",
            .{ .string = journal_port.lineage_id orelse try provenance.journalLineage(arena, run.run_id) },
        }});
        const input = try encode(arena, run, event, meta);
        _ = journal_port.journal_store.append(arena, input, .{ .owned = run.owner }, journal_port.services) catch |err| switch (err) {
            error.FenceLost, error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ScheduleRecordFailed,
        };
    }
};

fn encode(arena: Allocator, run: scheduler.RunIdentity, event: scheduler.Event, meta: Json) scheduler.Error!journal.Input {
    return switch (event) {
        .admission => error.InvalidSettlement,
        .scheduled => |row| scheduled: {
            const step = row.plan_key.text();
            const dispatch = row.dispatch_key.text();
            var payload = try provenance.object(arena, &.{
                .{ "planId", .{ .string = run.plan_id } },
                .{ "nodeId", .{ .string = row.node_id } },
                .{ "kind", .{ .string = @tagName(row.kind) } },
                .{ "planKey", .{ .string = try arena.dupe(u8, &step) } },
                .{ "dispatchKey", .{ .string = try arena.dupe(u8, &dispatch) } },
                .{ "attempt", .{ .integer = row.attempt } },
                .{ "priority", .{ .integer = row.priority } },
                .{ "waited", .{ .integer = std.math.cast(i64, row.waited) orelse return error.InvalidSettlement } },
            });
            if (row.action) |action| try payload.object.put(arena, "action", .{ .string = action });
            break :scheduled .{
                .run_id = run.run_id,
                .source_id = try std.fmt.allocPrint(arena, "{s}/node/{s}/{d}", .{ run.source_id, row.node_id, row.attempt }),
                .source_seq = 0,
                .event_type = "flows.engine.node-scheduled",
                .payload = payload,
                .meta = meta,
            };
        },
        .settled => |row| settled: {
            const key = row.plan_key.text();
            var payload = try provenance.object(arena, &.{
                .{ "planId", .{ .string = run.plan_id } },
                .{ "nodeId", .{ .string = row.node_id } },
                .{ "planKey", .{ .string = try arena.dupe(u8, &key) } },
                .{ "dispatchKey", .{ .string = if (row.dispatch_key) |step| try arena.dupe(u8, &step.text()) else "" } },
                .{ "outcome", .{ .string = @tagName(row.outcome) } },
                .{ "attempts", .{ .integer = row.attempts } },
                .{ "rebases", .{ .integer = row.rebases } },
            });
            if (row.action) |action| try payload.object.put(arena, "action", .{ .string = action });
            break :settled .{
                .run_id = run.run_id,
                .source_id = try std.fmt.allocPrint(arena, "{s}/node/{s}/settled", .{ run.source_id, row.node_id }),
                .source_seq = 0,
                // Replay can report the same completed action as clean after
                // the original worker observed its successful execution.
                .dedupe = if (row.outcome == .clean) .identity else .content,
                .event_type = "flows.engine.node-settled",
                .payload = payload,
                .meta = meta,
            };
        },
        .reconciled => |row| reconciled: {
            const decision = row.decision;
            const payload = try provenance.object(arena, &.{
                .{ "planId", .{ .string = run.plan_id } },
                .{ "nodeId", .{ .string = decision.node_id } },
                .{ "trigger", .{ .string = @tagName(decision.trigger) } },
                .{ "verdict", try typedJson(arena, decision.verdict) },
            });
            break :reconciled .{
                .run_id = run.run_id,
                .source_id = try std.fmt.allocPrint(arena, "{s}/node/{s}/reconciled/{d}", .{ run.source_id, decision.node_id, row.ordinal }),
                .source_seq = 0,
                .event_type = "flows.engine.node-reconciled",
                .payload = payload,
                .meta = meta,
            };
        },
        .selection_observed => |observation| selectionObservation(arena, run, observation, meta),
        .selection_deferred => |row| .{
            .run_id = run.run_id,
            .source_id = try std.fmt.allocPrint(arena, "{s}/node/{s}/selection-deferred", .{ run.source_id, row.node_id }),
            .source_seq = 0,
            .event_type = "flows.engine.selection-deferred",
            .payload = try provenance.object(arena, &.{
                .{ "planId", .{ .string = run.plan_id } },
                .{ "nodeId", .{ .string = row.node_id } },
                .{ "planKey", .{ .string = try arena.dupe(u8, &row.debt.plan_key.text()) } },
                .{ "edge", try typedJson(arena, row.debt.edge) },
                .{ "likelihood", .{ .float = row.debt.likelihood } },
            }),
            .meta = meta,
        },
    };
}

fn selectionObservation(arena: Allocator, run: scheduler.RunIdentity, observation: @FieldType(scheduler.Event, "selection_observed"), meta: Json) scheduler.Error!journal.Input {
    var input: journal.Input = .{ .run_id = run.run_id, .source_id = "", .source_seq = 0, .event_type = "", .payload = .null, .meta = meta };
    switch (observation) {
        .overridden => {
            input.source_id = try std.fmt.allocPrint(arena, "{s}/selection/override", .{run.source_id});
            input.event_type = "flows.engine.selection-overridden";
            input.payload = try provenance.object(arena, &.{
                .{ "planId", .{ .string = run.plan_id } },
                .{ "mode", .{ .string = "full" } },
            });
        },
        .proposed => |row| {
            input.source_id = try std.fmt.allocPrint(arena, "{s}/selection/proposed/{d}", .{ run.source_id, row.index });
            input.event_type = "flows.engine.selection-proposed";
            input.payload = try provenance.object(arena, &.{
                .{ "planId", .{ .string = run.plan_id } },
                .{ "flow", .{ .string = row.proposal.flow } },
                .{ "edge", try typedJson(arena, row.proposal.edge) },
                .{ "confidence", .{ .float = row.proposal.confidence } },
            });
        },
        .inconsistent => |row| {
            input.source_id = try std.fmt.allocPrint(arena, "{s}/selection/inconsistent/{d}", .{ run.source_id, row.index });
            input.event_type = "flows.engine.selection-inconsistent";
            input.payload = try provenance.object(arena, &.{
                .{ "planId", .{ .string = run.plan_id } },
                .{ "nodeId", .{ .string = row.node_id } },
                .{ "verdict", .{ .string = @tagName(row.verdict) } },
                .{ "reason", .{ .string = @tagName(row.reason) } },
            });
        },
    }
    return input;
}

fn typedJson(arena: Allocator, value: anytype) scheduler.Error!Json {
    const encoded = try std.json.Stringify.valueAlloc(arena, value, .{});
    return std.json.parseFromSliceLeaky(Json, arena, encoded, .{}) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidSettlement,
    };
}
