//! Builds the upstream Control review card and the digest of its approved intent.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const json = @import("../rpc/json.zig");
const protocol = @import("protocol.zig");
const plans = @import("plan_list.zig");

const Allocator = std.mem.Allocator;

pub const Source = struct {
    id: []const u8,
    flow: []const u8,
    payload: json.Json,
    envelope: json.Json,
    deploy: bool,
    execution_digest: ?[]const u8 = null,
    compiled: ?json.Json = null,
    statuses: ?json.Object = null,
    graph: ?json.Json = null,
    key: ?[]const u8 = null,
};

pub fn make(arena: Allocator, digest: crypto.Digest, source: Source) !json.Json {
    const envelope: json.Json = .{ .object = try plans.envelope(arena, source.envelope) };
    var projected: std.ArrayList(json.Json) = .empty;
    const plan_digest: json.Json = if (source.compiled) |plan| plan_fields: {
        const fields = try json.object(plan);
        const id = try json.field(fields, "planId");
        const flow = try json.field(fields, "flow");
        if (!std.mem.eql(u8, id, source.id) or !std.mem.eql(u8, flow, source.flow)) return error.InvalidPayload;
        const nodes = try json.require(fields, "nodes");
        if (nodes != .array) return error.InvalidPayload;
        try projected.ensureTotalCapacity(arena, nodes.array.items.len);
        for (nodes.array.items) |node| {
            const declaration = try json.object(node);
            const name = try json.field(declaration, "id");
            var fields_copy = try declaration.clone(arena);
            const status = if (source.statuses) |statuses| (try json.optional(statuses, name)) orelse "run" else "run";
            if (!std.mem.eql(u8, status, "run") and !std.mem.eql(u8, status, "cached")) return error.InvalidPayload;
            try fields_copy.put(arena, "status", .{ .string = status });
            projected.appendAssumeCapacity(.{ .object = fields_copy });
        }
        break :plan_fields .{ .string = try json.field(fields, "digest") };
    } else .null;
    const hash = try reviewDigest(arena, digest, source, envelope, plan_digest);
    const summary = try canonical.serialize(arena, source.payload);
    const target = try protocol.objectFrom(arena, .{ ._tag = "Plan", .planId = source.id, .digest = hash[0..], .envelope = envelope });
    return protocol.objectFrom(arena, .{
        .planId = source.id,
        .flowId = source.flow,
        .digest = hash[0..],
        .inputSummary = summary,
        .envelope = envelope,
        .deployClass = source.deploy,
        .executionDigest = source.execution_digest,
        .plan = source.compiled,
        .nodes = projected.items,
        .graph = source.graph,
        .approval = .{
            .target = target,
            .scope = "run",
            .idempotencyKey = source.key orelse try std.fmt.allocPrint(arena, "approve:{s}", .{source.id}),
        },
    });
}

pub fn reviewDigest(arena: Allocator, digest: crypto.Digest, source: Source, envelope: json.Json, plan_digest: json.Json) ![64]u8 {
    const intent = try protocol.objectFrom(arena, .{
        .flowId = source.flow,
        .input = source.payload,
        .envelope = envelope,
        .deployClass = source.deploy,
        .executionDigest = source.execution_digest,
        .persistedPlan = plan_digest,
    });
    const bytes = try canonical.serialize(arena, intent);
    return digest.digest(bytes);
}

pub fn withBudget(arena: Allocator, envelope: json.Json, budget: ?json.Object) !json.Json {
    var held = try plans.envelope(arena, envelope);
    if (budget) |updates| {
        const value = held.getPtr("budget") orelse return error.InvalidPayload;
        var items = updates.iterator();
        while (items.next()) |item| try value.object.put(arena, item.key_ptr.*, item.value_ptr.*);
    }
    return .{ .object = held };
}

test "Control plan card matches the pinned Effect-backed review projection" {
    var scratch: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const envelope = try std.json.parseFromSliceLeaky(json.Json, arena, "{\"capabilities\":[\"fs:read:src/**\"],\"flows\":[],\"budget\":{\"tokens\":42}}", .{});
    const base = try std.json.parseFromSliceLeaky(json.Json, arena, "{\"planId\":\"plan-fixture\",\"flow\":\"fixture\",\"digest\":\"graph-fixture\",\"nodes\":[{\"id\":\"build\"}]}", .{});
    const wanted = try std.json.parseFromSliceLeaky(json.Json, arena, "{\"build\":\"cached\"}", .{});
    const payload = try std.json.parseFromSliceLeaky(json.Json, arena, "{\"z\":\"é\",\"a\":1}", .{});
    const result = (try make(arena, .standard, .{
        .id = "plan-fixture",
        .flow = "fixture",
        .payload = payload,
        .envelope = envelope,
        .deploy = false,
        .execution_digest = "implementation-fixture",
        .compiled = base,
        .statuses = wanted.object,
    })).object;
    const approval = result.get("approval").?.object;
    const expected = "881af6eef66c879ed7e62d96811d038233774b50799d77d6807087498492477c";
    try std.testing.expectEqualStrings(expected, try json.field(result, "digest"));
    try std.testing.expectEqualStrings(expected, try json.field(approval.get("target").?.object, "digest"));
    try std.testing.expectEqualStrings("{\"a\":1,\"z\":\"é\"}", try json.field(result, "inputSummary"));
    try std.testing.expectEqualStrings("cached", try json.field(result.get("nodes").?.array.items[0].object, "status"));
    try std.testing.expectEqualStrings("approve:plan-fixture", try json.field(approval, "idempotencyKey"));
}
