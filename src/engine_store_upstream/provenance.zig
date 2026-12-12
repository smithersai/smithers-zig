//! Pinned EngineStore admission decisions and time-travel spawn evidence.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const native_journal = @import("../journal_upstream_store.zig");
const run_store = @import("../run_store_upstream.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Json = std.json.Value;

pub const run_decision = "flows.engine.run-decision";
pub const effect_boundary = "flows.time-travel.effect-boundary";
pub const spawn_kind = "flows/engine-store/child-spawn";

pub const Baseline = enum { created, legacy };
pub const Facts = struct {
    context: ?*anyopaque,
    /// Projects the execution observation with the same transaction and
    /// writer as the run. JSON is owned by the supplied scratch allocator.
    project: *const fn (?*anyopaque, *Tx, Allocator, run_store.Row, Baseline) db.DatabaseError!Json,
};

pub const Provenance = struct {
    journal_store: native_journal.Store,
    services: native_journal.AppendServices,
    source_id: []const u8,
    facts: Facts,

    pub fn decision(provenance: Provenance, tx: *Tx, scratch: Allocator, row: run_store.Row, event: Decision) native_journal.TransactionError!void {
        var fields: std.json.ObjectMap = .{};
        const baseline: Baseline = if (event == .created) .created else .legacy;
        try fields.put(scratch, "decision", string(switch (event) {
            .created => "created",
            .parent_recorded => "parent-recorded",
            .cancel_requested => "cancel-requested",
        }));
        switch (event) {
            .created => |created| {
                try fields.put(scratch, "state", created.state);
                try fields.put(scratch, "parentExecutionId", string(created.parent));
            },
            .parent_recorded => |parent| try fields.put(scratch, "parentExecutionId", string(parent)),
            .cancel_requested => {},
        }
        try fields.put(scratch, "executionFact", try provenance.facts.project(provenance.facts.context, tx, scratch, row, baseline));
        const lineage = try journalLineage(scratch, row.run_id);
        try provenance.append(tx, scratch, .{
            .run_id = row.run_id,
            .source_id = provenance.source_id,
            .event_type = run_decision,
            .payload = .{ .object = fields },
            .meta = try object(scratch, &.{.{ "lineageId", string(lineage) }}),
        });
    }

    pub fn spawn(provenance: Provenance, tx: *Tx, scratch: Allocator, parent: []const u8, child: []const u8, flow: []const u8) native_journal.TransactionError!void {
        const lineage = try journalLineage(scratch, parent);
        const id = try std.fmt.allocPrint(scratch, "{s}:spawn:{s}", .{ parent, child });
        const source = try std.fmt.allocPrint(scratch, "{s}:effect:{s}:succeeded", .{ provenance.source_id, id });
        const residue = try std.fmt.allocPrint(scratch, "Child run {s} exists and keeps its own journal; rewinding past its spawn orphans it.", .{child});
        const output = try object(scratch, &.{
            .{ "childRunId", string(child) },
            .{ "flowName", string(flow) },
            .{ "attached", .{ .bool = false } },
        });
        const effect = try object(scratch, &.{
            .{ "id", string(id) },
            .{ "kind", string(spawn_kind) },
            .{ "tier", string("irreversible") },
            .{ "status", string("succeeded") },
            .{ "runId", string(parent) },
            .{ "lineageId", string(lineage) },
            .{ "attempt", .{ .integer = 1 } },
            .{ "durableBoundary", .{ .bool = true } },
            .{ "providerStream", .{ .bool = false } },
            .{ "output", output },
            .{ "residue", string(residue) },
        });
        const time_travel = try object(scratch, &.{
            .{ "effectId", string(id) },
            .{ "kind", string(spawn_kind) },
            .{ "tier", string("irreversible") },
            .{ "status", string("succeeded") },
        });
        try provenance.append(tx, scratch, .{
            .run_id = parent,
            .source_id = source,
            .source_seq = 0,
            .event_type = effect_boundary,
            .payload = try object(scratch, &.{ .{ "version", .{ .integer = 1 } }, .{ "effect", effect } }),
            .meta = try object(scratch, &.{ .{ "lineageId", string(lineage) }, .{ "timeTravel", time_travel } }),
        });
    }

    fn append(provenance: Provenance, tx: *Tx, allocator: Allocator, input: journal.Input) native_journal.TransactionError!void {
        _ = try provenance.journal_store.appendInTransaction(tx, allocator, input, .unfenced, provenance.services);
    }
};

pub const Decision = union(enum) {
    created: struct { state: Json, parent: []const u8 },
    parent_recorded: []const u8,
    cancel_requested,
};

pub fn journalLineage(allocator: Allocator, run: []const u8) Allocator.Error![]const u8 {
    const tuple = try std.json.Stringify.valueAlloc(allocator, [_][]const u8{run}, .{});
    defer allocator.free(tuple);
    return std.mem.concat(allocator, u8, &.{ "smithers-journal-lineage/v1:", tuple });
}

pub fn object(allocator: Allocator, pairs: []const struct { []const u8, Json }) Allocator.Error!Json {
    var fields: std.json.ObjectMap = .{};
    errdefer fields.deinit(allocator);
    for (pairs) |pair| try fields.put(allocator, pair[0], pair[1]);
    return .{ .object = fields };
}

fn string(raw: []const u8) Json {
    return .{ .string = raw };
}
