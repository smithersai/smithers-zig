//! Pinned plan-recorded and subgraph-appended events for SQL merge commits.
const std = @import("std");
const db = @import("../database.zig");
const physical = @import("../journal_upstream_store.zig");
const model = @import("../journal/model.zig");
const plan = @import("../plan.zig");
const wire = @import("../plan/wire.zig");
const runs = @import("../run_store_upstream.zig");
const lineage = @import("../trampoline.zig").JournalLineageId;

const Allocator = std.mem.Allocator;
pub const Error = physical.TransactionError;
pub const Prepared = model.PreparedAppend;

pub const Journal = struct {
    store: physical.Store,
    services: physical.AppendServices,

    pub fn recordBase(events: Journal, tx: *db.Transaction, allocator: Allocator, run: []const u8, source: []const u8, owner: runs.OwnerId, value: plan.Plan) Error!void {
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const source_id = try std.fmt.allocPrint(arena, "{s}/plan/{s}", .{ source, value.plan_id });
        const body = try wire.object(arena, &.{
            .{ .name = "planId", .value = wire.str(value.plan_id) },
            .{ .name = "flow", .value = wire.str(value.flow) },
            .{ .name = "digest", .value = wire.str(try arena.dupe(u8, &value.digest.text())) },
            .{ .name = "baseDigest", .value = wire.str(try arena.dupe(u8, &value.base_digest.text())) },
            .{ .name = "generation", .value = .{ .integer = value.generation } },
            .{ .name = "nodes", .value = .{ .integer = @intCast(value.nodes.len) } },
            .{ .name = "outcome", .value = wire.str("Recorded") },
            .{ .name = "graph", .value = try nodeGraph(arena, value.nodes) },
        });
        const event = try input(arena, run, source, source_id, "flows.engine.plan-recorded", body);
        _ = try events.store.appendInTransaction(tx, arena, event, fence(owner), events.services);
    }

    pub fn prepareAppend(events: Journal, arena: Allocator, run: []const u8, source: []const u8, owner: runs.OwnerId, value: plan.Plan) Error!Prepared {
        const suffix = value.nodes[plan.generationStart(value)..];
        const source_id = try std.fmt.allocPrint(arena, "{s}/plan/{s}/{d}", .{ source, value.plan_id, value.generation });
        const ids = try wire.array(arena, suffix.len);
        for (suffix, ids.array.items) |node, *id| id.* = wire.str(node.id);
        const body = try wire.object(arena, &.{
            .{ .name = "planId", .value = wire.str(value.plan_id) },
            .{ .name = "digest", .value = wire.str(try arena.dupe(u8, &value.digest.text())) },
            .{ .name = "baseDigest", .value = wire.str(try arena.dupe(u8, &value.base_digest.text())) },
            .{ .name = "generation", .value = .{ .integer = value.generation } },
            .{ .name = "nodeIds", .value = ids },
            .{ .name = "graph", .value = try nodeGraph(arena, suffix) },
        });
        const event = try input(arena, run, source, source_id, "flows.engine.subgraph-appended", body);
        return events.store.prepare(arena, event, fence(owner), events.services);
    }

    pub fn append(events: Journal, tx: *db.Transaction, allocator: Allocator, owner: runs.OwnerId, event: Prepared) Error!void {
        _ = try events.store.appendPreparedInTransaction(tx, allocator, event, fence(owner), events.services.digest);
    }
};

fn input(arena: Allocator, run: []const u8, source: []const u8, source_id: []const u8, name: []const u8, body: std.json.Value) Error!model.Input {
    if (source.len == 0) return error.InvalidEvent;
    const route = lineage.root(arena, run) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidEvent,
    };
    return .{
        .run_id = run,
        .source_id = source_id,
        .event_type = name,
        .payload = body,
        .meta = try wire.object(arena, &.{.{ .name = "lineageId", .value = wire.str(route.bytes) }}),
    };
}

fn nodeGraph(arena: Allocator, nodes: []const plan.PlanNode) Allocator.Error!std.json.Value {
    const summaries = try wire.array(arena, nodes.len);
    for (nodes, summaries.array.items) |node, *summary| {
        summary.* = try wire.object(arena, &.{
            .{ .name = "id", .value = wire.str(node.id) },
            .{ .name = "kind", .value = wire.str(@tagName(node.kind)) },
            .{ .name = "dependsOn", .value = try wire.strings(arena, node.depends_on) },
            .{ .name = "tier", .value = wire.str(@tagName(node.material.kind)) },
            .{ .name = "key", .value = wire.str(try arena.dupe(u8, &node.key.text())) },
            .{ .name = "generation", .value = .{ .integer = node.generation } },
        });
        if (actionOf(node.material.body)) |action| try summary.object.put(arena, "action", wire.str(action));
    }
    return wire.object(arena, &.{.{ .name = "nodes", .value = summaries }});
}

fn actionOf(body: std.json.Value) ?[]const u8 {
    if (body != .object) return null;
    const action = body.object.get("action") orelse .null;
    const named = if (action == .string) action else body.object.get("flow") orelse .null;
    return if (named == .string and named.string.len != 0) named.string else null;
}

fn fence(owner: runs.OwnerId) model.Fence {
    return .{ .owned = .{ .host_id = owner.host_id, .pid = owner.pid, .nonce = owner.nonce } };
}
