//! Read-only plan projections and stable snapshots for test assertions.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const flow = @import("../flow.zig");
const keys = @import("../keys.zig");
const native_plan = @import("../plan.zig");
const identity = @import("../plan/identity.zig");
const wire = @import("../plan/wire.zig");
const unicode = @import("../canonical/unicode.zig");

const Allocator = std.mem.Allocator;
pub const Placement = struct { tag: []const u8, options: std.json.ObjectMap = .{} };
pub const Edge = struct {
    from: []const u8,
    to: []const u8,

    fn lessThan(_: void, left: Edge, right: Edge) bool {
        if (std.mem.eql(u8, left.from, right.from)) return unicode.lessThan(left.to, right.to);
        return unicode.lessThan(left.from, right.from);
    }
};
pub const Node = struct {
    id: []const u8,
    key: []const u8,
    kind: []const u8,
    placement: ?Placement = null,
    effects: []const []const u8 = &.{},
    mode: ?[]const u8 = null,
    tier: []const u8,
    sealed: bool,

    fn lessThan(_: void, left: Node, right: Node) bool {
        return unicode.lessThan(left.id, right.id);
    }
};

pub const PlanLike = struct {
    nodes: []const Node,
    edges: []const Edge = &.{},
    envelope: ?std.json.ObjectMap = null,
    digest: ?[]const u8 = null,

    pub fn node(plan: PlanLike, id: []const u8) ?Node {
        for (plan.nodes) |candidate| if (std.mem.eql(u8, candidate.id, id)) return candidate;
        return null;
    }

    /// Allocates stable, line-oriented text without changing the built plan.
    pub fn render(plan: PlanLike, allocator: Allocator) RenderError![]u8 {
        return plan.renderAlloc(allocator) catch |err| switch (err) {
            error.WriteFailed => error.OutOfMemory,
            else => |cause| cause,
        };
    }

    fn renderAlloc(plan: PlanLike, allocator: Allocator) RenderError![]u8 {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const nodes = try scratch.dupe(Node, plan.nodes);
        const edges = try scratch.dupe(Edge, plan.edges);
        std.mem.sort(Node, nodes, {}, Node.lessThan);
        std.mem.sort(Edge, edges, {}, Edge.lessThan);
        var output: std.Io.Writer.Allocating = .init(allocator);
        defer output.deinit();
        if (plan.digest) |digest| try output.writer.print("digest {s}", .{digest});
        if (plan.envelope) |envelope| {
            try line(&output);
            try output.writer.writeAll("envelope ");
            try writeOptions(&output.writer, scratch, envelope);
        }
        for (nodes) |item| {
            try line(&output);
            try output.writer.print("node {s} key={s} kind={s}", .{ item.id, item.key, item.kind });
            if (item.placement) |placement| {
                try output.writer.print(" placement={s}", .{placement.tag});
                if (placement.options.count() != 0) try writeOptions(&output.writer, scratch, placement.options);
            }
            if (item.mode) |mode| try output.writer.print(" mode={s}", .{mode});
            try output.writer.print(" tier={s} sealed={} effects=[", .{ item.tier, item.sealed });
            const effects = try scratch.dupe([]const u8, item.effects);
            std.mem.sort([]const u8, effects, {}, textLessThan);
            for (effects, 0..) |effect, index| {
                if (index != 0) try output.writer.writeByte(',');
                try output.writer.writeAll(effect);
            }
            try output.writer.writeByte(']');
        }
        for (edges) |edge| {
            try line(&output);
            try output.writer.print("edge {s} -> {s}", .{ edge.from, edge.to });
        }
        return output.toOwnedSlice();
    }
};

pub const RenderError = canonical.CanonicalError || error{InvalidPlanSnapshot};
pub const ProjectionError = native_plan.Error || RenderError || error{InvalidPlacement};

pub const Options = struct {
    run_id: []const u8 = "plan",
    envelope: ?std.json.ObjectMap = null,
    digest: ?[]const u8 = null,
};

/// The view borrows the compiled plan and presentation metadata. Keep both
/// alive through deinit, or use planOf to own the compiled plan as well.
pub const Projection = struct {
    arena: std.heap.ArenaAllocator,
    view: PlanLike,

    pub fn deinit(projection: *Projection) void {
        projection.arena.deinit();
        projection.* = undefined;
    }
};

/// Project a compiled plan in dependency order. The native plan stores the
/// effective boundary mode, so the view includes it even for default effects.
pub fn fromPlan(allocator: Allocator, digest: crypto.Digest, compiled: native_plan.Plan, options: Options) ProjectionError!Projection {
    var owned: std.heap.ArenaAllocator = .init(allocator);
    errdefer owned.deinit();
    const arena = owned.allocator();
    const nodes = try arena.alloc(Node, compiled.nodes.len);
    var edges: std.ArrayList(Edge) = .empty;
    var indices: std.StringHashMapUnmanaged(usize) = .empty;
    defer indices.deinit(allocator);
    const resolved = try allocator.alloc(?identity.KeyText, nodes.len);
    defer allocator.free(resolved);
    @memset(resolved, null);
    for (compiled.nodes, nodes, 0..) |item, *node, index| {
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const temporary = scratch.allocator();
        const sealed = item.material.kind == .sealed;
        const material = if (sealed)
            try identity.node(temporary, item.declaration(), indices, resolved)
        else
            try wire.object(temporary, &.{
                .{ .name = "kind", .value = wire.str("ordinal") },
                .{ .name = "runId", .value = wire.str(options.run_id) },
                .{ .name = "parentScope", .value = wire.str(item.id) },
                .{ .name = "ordinal", .value = .{ .integer = @intCast(index) } },
                .{ .name = "tier", .value = wire.str(@tagName(item.material.kind)) },
            });
        const key = try keys.deriveKey(allocator, digest, material);
        resolved[index] = key.text();
        const entry = try indices.getOrPut(allocator, item.id);
        if (entry.found_existing) return error.DuplicateNode;
        entry.value_ptr.* = index;
        node.* = .{
            .id = item.id,
            .kind = @tagName(item.kind),
            .key = try arena.dupe(u8, &key.text()),
            .placement = if (item.material.placement) |value| try projectPlacement(arena, value) else null,
            .effects = try projectEffects(arena, temporary, item.effects),
            .mode = @tagName(item.effects.boundary_mode),
            .tier = @tagName(item.material.kind),
            .sealed = sealed,
        };
        for (item.depends_on) |from| try edges.append(arena, .{ .from = from, .to = item.id });
    }
    return .{
        .arena = owned,
        .view = .{ .nodes = nodes, .edges = edges.items, .envelope = options.envelope, .digest = options.digest },
    };
}

fn projectPlacement(arena: Allocator, value: std.json.Value) ProjectionError!Placement {
    if (value != .object) return error.InvalidPlacement;
    const tag = value.object.get("_tag") orelse return error.InvalidPlacement;
    if (tag != .string) return error.InvalidPlacement;
    var options: std.json.ObjectMap = .empty;
    var iter = value.object.iterator();
    while (iter.next()) |entry| {
        if (std.mem.eql(u8, entry.key_ptr.*, "_tag")) continue;
        try options.put(arena, entry.key_ptr.*, entry.value_ptr.*);
    }
    return .{ .tag = tag.string, .options = options };
}

fn projectEffects(arena: Allocator, scratch: Allocator, effects: native_plan.NodeEffects) RenderError![]const []const u8 {
    const value = (try wire.effects(scratch, effects)).object;
    const reads = value.get("reads").?.array.items;
    const writes = value.get("writes").?.array.items;
    const removes = if (value.get("removes")) |items| items.array.items else &.{};
    const out = try arena.alloc([]const u8, reads.len + writes.len + removes.len);
    var index: usize = 0;
    for ([_][]const std.json.Value{ reads, writes, removes }, [_][]const u8{ "read:", "write:", "remove:" }) |items, prefix| {
        for (items) |item| {
            const text = if (item == .string) item.string else try renderValue(scratch, item);
            out[index] = try std.mem.concat(arena, u8, &.{ prefix, text });
            index += 1;
        }
    }
    std.mem.sort([]const u8, out, {}, textLessThan);
    return out;
}

pub const FlowPlan = struct {
    compiled: native_plan.Plan,
    projection: Projection,

    pub fn deinit(result: *FlowPlan) void {
        result.projection.deinit();
        result.compiled.deinit();
        result.* = undefined;
    }
};

/// Apply the same payload decoder and plan builder as native admission.
pub fn planOf(
    allocator: Allocator,
    io: std.Io,
    digest: crypto.Digest,
    definition: flow.Flow,
    payload: std.json.Value,
    options: Options,
) (ProjectionError || flow.FlowError)!FlowPlan {
    if (definition.tag.len == 0 or !std.unicode.utf8ValidateSlice(definition.tag)) return error.InvalidFlow;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const encoded = try definition.encode_payload(definition.context, scratch.allocator(), io, payload);
    var compiled = try definition.body(definition.context, allocator, io, digest, encoded);
    errdefer compiled.deinit();
    if (!std.mem.eql(u8, compiled.flow, definition.tag)) return error.InvalidFlow;
    return .{ .compiled = compiled, .projection = try fromPlan(allocator, digest, compiled, options) };
}

pub fn textLessThan(_: void, left: []const u8, right: []const u8) bool {
    return unicode.lessThan(left, right);
}

fn line(output: *std.Io.Writer.Allocating) std.Io.Writer.Error!void {
    if (output.written().len != 0) try output.writer.writeByte('\n');
}

fn writeOptions(writer: *std.Io.Writer, allocator: Allocator, options: std.json.ObjectMap) RenderError!void {
    const rendered = try renderValue(allocator, .{ .object = options });
    defer allocator.free(rendered);
    try writer.writeAll(rendered);
}

fn renderValue(allocator: Allocator, value: std.json.Value) RenderError![]u8 {
    const rendered = try canonical.serializeWith(allocator, value, .{
        .object_order = .javascript,
        .lone_surrogates = .escape,
        .non_finite = .stringify_null,
    });
    return switch (rendered) {
        .ok => |bytes| bytes,
        .refused => {
            rendered.deinit(allocator);
            return error.InvalidPlanSnapshot;
        },
    };
}

test "plan view renders stable node, edge, effect and placement order" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var options: std.json.ObjectMap = .{};
    defer options.deinit(allocator);
    try options.put(allocator, "target", .{ .string = "native" });
    try options.put(allocator, "image", .{ .string = "fixture" });
    const nodes = [_]Node{
        .{ .id = "review", .key = "key:review", .kind = "agent", .placement = .{ .tag = "container", .options = options }, .tier = "compensable", .sealed = false },
        .{ .id = "read", .key = "key:read", .kind = "step", .effects = &.{ "write:result", "read:input" }, .mode = "hard", .tier = "sealed", .sealed = true },
    };
    const graph: PlanLike = .{ .nodes = &nodes, .edges = &.{.{ .from = "read", .to = "review" }}, .digest = "fixture" };
    const text = try graph.render(allocator);
    defer allocator.free(text);
    try testing.expectEqualStrings(
        "digest fixture\n" ++
            "node read key=key:read kind=step mode=hard tier=sealed sealed=true effects=[read:input,write:result]\n" ++
            "node review key=key:review kind=agent placement=container{\"image\":\"fixture\",\"target\":\"native\"} tier=compensable sealed=false effects=[]\n" ++
            "edge read -> review",
        text,
    );
    try testing.expectEqualStrings("review", nodes[0].id);
    try testing.expectEqualStrings("write:result", nodes[1].effects[0]);
    const bare: PlanLike = .{ .nodes = &.{}, .digest = "fixture" };
    try testing.expectError(error.OutOfMemory, bare.render(testing.failing_allocator));
}

test "plan projection rekeys ordinal parents and their dependent content keys" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const placement = try std.json.parseFromSlice(std.json.Value, allocator, "{\"image\":\"fixture\",\"_tag\":\"container\"}", .{});
    defer placement.deinit();
    const drafts = [_]native_plan.NodeDraft{
        .{ .id = "read", .material = .{ .body = .null } },
        .{
            .id = "review",
            .kind = .agent,
            .material = .{ .kind = .compensable, .body = .null, .inputs = &.{.{ .pending = "read" }}, .placement = placement.value },
            .effects = .{ .reads = &.{.{ .path = "input" }}, .writes = &.{.{ .tree_artifact = "output" }}, .removes = &.{"old"}, .boundary_mode = .expected },
        },
        .{ .id = "publish", .material = .{ .body = .null, .inputs = &.{.{ .ref = .{ .from = "review", .path = &.{"score"} } }} } },
    };
    var compiled = try native_plan.compile(allocator, .standard, .{ .plan_id = "fixture", .flow = "Review", .nodes = &drafts });
    defer compiled.deinit();
    var projected = try fromPlan(allocator, .standard, compiled, .{});
    defer projected.deinit();
    var other = try fromPlan(allocator, .standard, compiled, .{ .run_id = "other", .digest = "presented" });
    defer other.deinit();
    try testing.expectEqualStrings(&compiled.nodes[0].key.text(), projected.view.node("read").?.key);
    const review = projected.view.node("review").?;
    // SHA-256 of the pinned Plan.ts ordinal object in RFC 8785 key order.
    // The runId field is the only difference between these two vectors.
    try testing.expectEqualStrings("key1_73e04ab178d669a18a1f8763fa5f0f9f696dafff647bb79348c95795c89cc04b", review.key);
    try testing.expectEqualStrings("key1_d07eb76a9186ee2ec895c47776725386fa45941feeeda3acbe0e7475a5b46ee0", other.view.node("review").?.key);
    try testing.expect(!std.mem.eql(u8, projected.view.node("publish").?.key, other.view.node("publish").?.key));
    try testing.expect(!std.mem.eql(u8, projected.view.node("publish").?.key, &compiled.nodes[2].key.text()));
    try testing.expectEqualStrings("container", review.placement.?.tag);
    try testing.expectEqualStrings("fixture", review.placement.?.options.get("image").?.string);
    try testing.expectEqualStrings("expected", review.mode.?);
    try testing.expectEqual(3, review.effects.len);
    try testing.expectEqualStrings("read:input", review.effects[0]);
    try testing.expectEqualStrings("remove:old", review.effects[1]);
    try testing.expectEqualStrings("write:{\"_tag\":\"TreeArtifact\",\"path\":\"output\"}", review.effects[2]);
    try testing.expectEqualDeep(@as([]const Edge, &.{
        .{ .from = "read", .to = "review" },
        .{ .from = "review", .to = "publish" },
    }), projected.view.edges);
    try testing.expectEqual(null, projected.view.digest);
    try testing.expectEqualStrings("presented", other.view.digest.?);
}

test "planOf decodes input before planning and owns the result through assertion rendering" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const Fixture = struct {
        fn encode(_: ?*anyopaque, arena: Allocator, _: std.Io, payload: std.json.Value) flow.FlowError!std.json.Value {
            if (payload != .null) return error.InvalidPayload;
            return .{ .string = try arena.dupe(u8, "defaulted") };
        }

        fn build(pointer: ?*anyopaque, owner: Allocator, _: std.Io, digest: crypto.Digest, encoded: std.json.Value) flow.FlowError!native_plan.Plan {
            const calls: *usize = @ptrCast(@alignCast(pointer.?));
            calls.* += 1;
            return native_plan.compile(owner, digest, .{
                .plan_id = "fixture",
                .flow = "Review",
                .nodes = &.{.{ .id = encoded.string, .material = .{ .body = encoded } }},
            });
        }
    };
    var calls: usize = 0;
    const definition: flow.Flow = .{ .tag = "Review", .context = &calls, .encode_payload = Fixture.encode, .body = Fixture.build };
    try testing.expectError(error.InvalidPayload, planOf(allocator, testing.io, .standard, definition, .{ .bool = false }, .{}));
    try testing.expectEqual(0, calls);
    var result = try planOf(allocator, testing.io, .standard, definition, .null, .{});
    defer result.deinit();
    try testing.expectEqual(1, calls);
    const snapshot = try result.projection.view.render(allocator);
    defer allocator.free(snapshot);
    try testing.expect(std.mem.startsWith(u8, snapshot, "node defaulted key=key1_"));
    try testing.expectEqualStrings(&result.compiled.nodes[0].key.text(), result.projection.view.node("defaulted").?.key);
}
