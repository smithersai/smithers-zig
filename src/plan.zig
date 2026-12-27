//! Compile inert DAG declarations to Smithers plan and step identities.
const std = @import("std");
const canonical = @import("canonical.zig");
const crypto = @import("crypto.zig");
const keys = @import("keys.zig");
const decode_wire = @import("plan/decode.zig");
const graph = @import("plan/graph.zig");
const model = @import("plan/model.zig");
const identity = @import("plan/identity.zig");
const wire = @import("plan/wire.zig");

pub const envelope = @import("plan/envelope.zig");
pub const file_set = @import("plan/file_set.zig");
pub const dispatch_identity = @import("plan/dispatch_identity.zig");
pub const plan_diff = @import("plan/plan_diff.zig");
pub const scheduling = @import("plan/scheduling.zig");
pub const authoring = @import("plan/node.zig");
pub const Node = authoring.Node;
pub const InputRef = model.InputRef;
pub const KeyMaterial = model.KeyMaterial;
pub const NodeEffects = model.NodeEffects;
pub const NodeDraft = model.NodeDraft;
pub const NodeKind = model.NodeKind;
pub const PlanError = model.PlanError;
pub const PlanErrorCode = model.PlanErrorCode;
pub const GraphBuildError = model.GraphBuildError;
pub const ConflictAnnotation = model.ConflictAnnotation;
pub const ConflictStrategy = model.ConflictStrategy;
pub const RuntimeStrategy = model.RuntimeStrategy;
pub const Tier = model.Tier;
pub const project = identity.project;
pub const Error = PlanError || keys.KeyDerivationError;

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const PlanNode = struct {
    id: []const u8,
    kind: NodeKind,
    key: keys.StoredKey,
    material: KeyMaterial,
    effects: NodeEffects,
    depends_on: []const []const u8,
    conflicts: []const ConflictAnnotation,
    strategy: ConflictStrategy,
    runtime: RuntimeStrategy,
    priority: i64,
    generation: u32,

    pub fn declaration(node: PlanNode) NodeDraft {
        return .{
            .id = node.id,
            .kind = node.kind,
            .material = node.material,
            .effects = node.effects,
            .priority = node.priority,
            .conflict_strategy = node.strategy,
            .runtime_strategy = node.runtime,
        };
    }
};

pub const Plan = struct {
    arena: *std.heap.ArenaAllocator,
    plan_id: []const u8,
    flow: []const u8,
    generation: u32,
    base_digest: keys.StoredKey,
    digest: keys.StoredKey,
    nodes: []const PlanNode,

    pub fn deinit(plan: *Plan) void {
        const allocator = plan.arena.child_allocator;
        plan.arena.deinit();
        allocator.destroy(plan.arena);
    }

    /// Encodes the TypeScript plan wire projection as canonical JSON. The caller owns the bytes.
    pub fn encode(plan: Plan, allocator: Allocator) canonical.CanonicalError![]u8 {
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const nodes = try wire.array(arena, plan.nodes.len);
        for (plan.nodes, nodes.array.items) |node, *out| out.* = try nodeValue(arena, node, true);
        const contents = try wire.object(arena, &.{
            .{ .name = "planId", .value = wire.str(plan.plan_id) },
            .{ .name = "flow", .value = wire.str(plan.flow) },
            .{ .name = "generation", .value = .{ .integer = plan.generation } },
            .{ .name = "baseDigest", .value = try keyValue(arena, plan.base_digest) },
            .{ .name = "digest", .value = try keyValue(arena, plan.digest) },
            .{ .name = "nodes", .value = nodes },
        });
        return canonical.serialize(allocator, contents);
    }
};

pub const Options = struct {
    plan_id: []const u8,
    flow: []const u8,
    nodes: []const NodeDraft,
};

pub fn compile(allocator: Allocator, digest: crypto.Digest, options: Options) Error!Plan {
    if (options.nodes.len > model.maximum_nodes) return error.GraphTooLarge;
    const sources = try allocator.alloc(graph.Source, options.nodes.len);
    defer allocator.free(sources);
    for (options.nodes, sources) |draft, *source| source.* = .{ .draft = draft, .generation = 0 };
    return build(allocator, digest, options.plan_id, options.flow, 0, sources);
}

/// Rebuilds the declaration and verifies every persisted approval and node field.
pub fn decode(allocator: Allocator, digest: crypto.Digest, bytes: []const u8) Error!Plan {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const value = std.json.parseFromSliceLeaky(Json, arena, bytes, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidPlan,
    };
    return decodeValue(allocator, arena, digest, value);
}

/// Verifies a decoded wire value and returns a plan with independent ownership.
pub fn decodeValue(allocator: Allocator, scratch: Allocator, digest: crypto.Digest, value: Json) Error!Plan {
    const input = try decode_wire.plan(scratch, value);
    var checked = build(allocator, digest, input.plan_id, input.flow, input.generation, input.sources) catch |err| {
        return switch (err) {
            error.OutOfMemory, error.DigestFailed, error.GraphTooLarge => |specific| specific,
            else => error.InvalidPlan,
        };
    };
    errdefer checked.deinit();
    const supplied = canonical.serialize(allocator, value) catch |err| return invalidWire(err);
    defer allocator.free(supplied);
    const expected = checked.encode(allocator) catch |err| return invalidWire(err);
    defer allocator.free(expected);
    if (!std.mem.eql(u8, supplied, expected)) return error.InvalidPlan;
    return checked;
}

/// Encodes a full plan node using the same projection as the plan wire format.
pub fn encodeNode(allocator: Allocator, node: PlanNode) canonical.CanonicalError![]u8 {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    return canonical.serialize(allocator, try nodeValue(scratch.allocator(), node, true));
}

/// Derives the prior generation's approval identity from a verified snapshot.
pub fn prefixDigest(allocator: Allocator, digest: crypto.Digest, verified: Plan) Error!keys.StoredKey {
    if (verified.generation == 0) return error.InvalidPlan;
    const first = generationStart(verified);
    if (first == verified.nodes.len) return error.InvalidPlan;
    return approvalDigest(allocator, digest, verified.plan_id, verified.flow, verified.nodes[0..first]);
}

pub fn generationStart(plan: Plan) usize {
    var start = plan.nodes.len;
    while (start > 0 and plan.nodes[start - 1].generation == plan.generation) start -= 1;
    return start;
}

pub fn append(plan: Plan, allocator: Allocator, digest: crypto.Digest, nodes: []const NodeDraft) Error!Plan {
    if (nodes.len == 0) return error.InvalidNode;
    if (plan.nodes.len +| nodes.len > model.maximum_nodes) return error.GraphTooLarge;
    var verified = try verify(plan, allocator, digest);
    defer verified.deinit();
    const generation = verified.generation + 1;
    const sources = try allocator.alloc(graph.Source, verified.nodes.len + nodes.len);
    defer allocator.free(sources);
    for (verified.nodes, sources[0..verified.nodes.len]) |node, *source| {
        source.* = .{ .draft = node.declaration(), .generation = node.generation };
    }
    for (nodes, sources[verified.nodes.len..]) |draft, *source| {
        source.* = .{ .draft = draft, .generation = generation };
    }
    return build(allocator, digest, verified.plan_id, verified.flow, generation, sources);
}

/// Rebuilds a typed plan and checks its complete wire projection before returning an owned snapshot.
pub fn verify(plan: Plan, allocator: Allocator, digest: crypto.Digest) Error!Plan {
    if (plan.nodes.len > model.maximum_nodes or plan.generation > model.maximum_nodes) return error.InvalidPlan;
    const sources = try allocator.alloc(graph.Source, plan.nodes.len);
    defer allocator.free(sources);
    var generation: u32 = 0;
    for (plan.nodes, sources) |node, *source| {
        if (node.generation < generation or node.generation > generation + 1) return error.InvalidPlan;
        generation = node.generation;
        source.* = .{ .draft = node.declaration(), .generation = generation };
    }
    if (generation != plan.generation) return error.InvalidPlan;
    var checked = build(allocator, digest, plan.plan_id, plan.flow, generation, sources) catch |err| switch (err) {
        error.OutOfMemory, error.DigestFailed => |operational| return operational,
        else => return error.InvalidPlan,
    };
    errdefer checked.deinit();
    const supplied = plan.encode(allocator) catch |err| return invalidWire(err);
    defer allocator.free(supplied);
    const expected = checked.encode(allocator) catch |err| return invalidWire(err);
    defer allocator.free(expected);
    if (!std.mem.eql(u8, supplied, expected)) return error.InvalidPlan;
    return checked;
}

fn invalidWire(err: canonical.CanonicalError) Error {
    return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidPlan;
}

fn build(
    allocator: Allocator,
    digest: crypto.Digest,
    id: []const u8,
    flow: []const u8,
    generation: u32,
    sources: []const graph.Source,
) Error!Plan {
    if (id.len == 0 or flow.len == 0) return error.InvalidNode;
    const arena_state = try allocator.create(std.heap.ArenaAllocator);
    errdefer allocator.destroy(arena_state);
    arena_state.* = std.heap.ArenaAllocator.init(allocator);
    errdefer arena_state.deinit();
    const arena = arena_state.allocator();
    const plan_id = try cloneText(arena, id);
    const plan_flow = try cloneText(arena, flow);
    const captured = try arena.alloc(graph.Source, sources.len);
    for (captured, sources) |*out, source| {
        out.* = .{ .draft = try snapshot(arena, allocator, source.draft), .generation = source.generation };
    }
    const topology = try graph.compile(arena, allocator, captured);
    const node_keys = try allocator.alloc(?identity.KeyText, sources.len);
    defer allocator.free(node_keys);
    @memset(node_keys, null);
    const nodes = try arena.alloc(PlanNode, sources.len);
    var base: usize = 0;
    for (topology.sorted, nodes) |index, *node| {
        const vertex = &topology.vertices[index];
        node.* = try keyNode(arena, allocator, digest, topology, vertex, node_keys);
        node_keys[index] = node.key.text();
        if (vertex.source.generation == 0) base += 1;
    }
    const plan_digest = try approvalDigest(allocator, digest, plan_id, plan_flow, nodes);
    const base_digest = if (generation == 0)
        plan_digest
    else
        try approvalDigest(allocator, digest, plan_id, plan_flow, nodes[0..base]);
    return .{
        .arena = arena_state,
        .plan_id = plan_id,
        .flow = plan_flow,
        .generation = generation,
        .base_digest = base_digest,
        .digest = plan_digest,
        .nodes = nodes,
    };
}

fn keyNode(
    arena: Allocator,
    scratch: Allocator,
    digest: crypto.Digest,
    topology: graph.Graph,
    vertex: *const graph.Vertex,
    node_keys: []const ?identity.KeyText,
) Error!PlanNode {
    const draft = vertex.source.draft;
    const deps = try arena.alloc([]const u8, vertex.material.len + vertex.ordering.items.len);
    for (deps[0..vertex.material.len], vertex.material) |*out, index| out.* = topology.vertices[index].source.draft.id;
    for (deps[vertex.material.len..], vertex.ordering.items) |*out, index| {
        out.* = topology.vertices[index].source.draft.id;
    }
    return .{
        .id = draft.id,
        .kind = draft.kind,
        .key = try deriveNodeKey(scratch, digest, draft, topology.indices, node_keys),
        .material = draft.material,
        .effects = draft.effects,
        .depends_on = deps,
        .conflicts = vertex.conflicts.items,
        .strategy = draft.conflict_strategy,
        .runtime = draft.runtime_strategy,
        .priority = draft.priority,
        .generation = vertex.source.generation,
    };
}

fn cloneText(arena: Allocator, value: []const u8) Error![]const u8 {
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidNode;
    return arena.dupe(u8, value);
}

fn cloneTexts(arena: Allocator, values: []const []const u8) Error![]const []const u8 {
    const out = try arena.alloc([]const u8, values.len);
    for (values, out) |value, *slot| slot.* = try cloneText(arena, value);
    return out;
}

fn cloneJson(arena: Allocator, scratch: Allocator, value: Json) Error!Json {
    const json = canonical.serialize(scratch, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidNode,
    };
    defer scratch.free(json);
    return std.json.parseFromSliceLeaky(Json, arena, json, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidNode,
    };
}

fn snapshot(arena: Allocator, scratch: Allocator, draft: NodeDraft) Error!NodeDraft {
    if (draft.id.len == 0 or @abs(draft.priority) > model.max_safe_integer) return error.InvalidNode;
    const inputs = try arena.alloc(InputRef, draft.material.inputs.len);
    for (draft.material.inputs, inputs) |input, *out| out.* = switch (input) {
        .literal => |literal| .{ .literal = if (literal) |value| try cloneJson(arena, scratch, value) else null },
        .pending => |from| .{ .pending = try cloneText(arena, from) },
        .ref => |ref| .{ .ref = .{ .from = try cloneText(arena, ref.from), .path = try cloneTexts(arena, ref.path) } },
    };
    var captured = draft;
    captured.id = try cloneText(arena, draft.id);
    captured.material.body = try cloneJson(arena, scratch, draft.material.body);
    captured.material.inputs = inputs;
    captured.material.layers = try cloneTexts(arena, draft.material.layers);
    captured.material.capabilities = try cloneTexts(arena, draft.material.capabilities);
    if (draft.material.placement) |placement| captured.material.placement = try cloneJson(arena, scratch, placement);
    captured.effects = snapshotEffects(arena, draft.effects) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidPath => return error.InvalidNode,
    };
    return captured;
}

fn snapshotEffects(arena: Allocator, effects: NodeEffects) file_set.Error!NodeEffects {
    const reads = try arena.alloc(file_set.Declaration, effects.reads.len);
    const writes = try arena.alloc(file_set.Declaration, effects.writes.len);
    for (effects.reads, reads) |entry, *out| out.* = try entry.snapshot(arena, true);
    for (effects.writes, writes) |entry, *out| out.* = try entry.snapshot(arena, false);
    return .{
        .reads = reads,
        .writes = writes,
        .removes = if (effects.removes) |removals| try file_set.clonePaths(arena, removals) else null,
        .boundary_mode = effects.boundary_mode,
    };
}

fn deriveNodeKey(
    allocator: Allocator,
    digest: crypto.Digest,
    draft: NodeDraft,
    indices: std.StringHashMapUnmanaged(usize),
    resolved: []const ?identity.KeyText,
) Error!keys.StoredKey {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const contents = try identity.node(scratch.allocator(), draft, indices, resolved);
    return keys.deriveKey(allocator, digest, contents);
}

fn keyValue(arena: Allocator, key: keys.StoredKey) Allocator.Error!Json {
    return wire.str(try arena.dupe(u8, &key.text()));
}

fn approvalDigest(
    allocator: Allocator,
    digest: crypto.Digest,
    id: []const u8,
    flow: []const u8,
    nodes: []const PlanNode,
) Error!keys.StoredKey {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const node_values = try wire.array(arena, nodes.len);
    for (nodes, node_values.array.items) |node, *item| item.* = try nodeValue(arena, node, false);
    const body = try wire.object(arena, &.{
        .{ .name = "kind", .value = wire.str("plan") },
        .{ .name = "planId", .value = wire.str(id) },
        .{ .name = "flow", .value = wire.str(flow) },
    });
    const encoded_nodes = try identity.literalIdentity(arena, node_values);
    const inputs = try wire.object(arena, &.{.{ .name = "nodes", .value = encoded_nodes }});
    const approval = try wire.object(arena, &.{
        .{ .name = "kind", .value = wire.str("content") },
        .{ .name = "body", .value = body },
        .{ .name = "inputs", .value = inputs },
        .{ .name = "layers", .value = try wire.array(arena, 0) },
        .{ .name = "capabilities", .value = .{ .object = .empty } },
    });
    return keys.deriveKey(allocator, digest, approval);
}

fn nodeValue(arena: Allocator, node: PlanNode, full: bool) Allocator.Error!Json {
    const effect_json = try wire.effects(arena, node.effects);
    var out = try wire.object(arena, &.{
        .{ .name = "id", .value = wire.str(node.id) },
        .{ .name = "kind", .value = wire.str(@tagName(node.kind)) },
        .{ .name = "key", .value = try keyValue(arena, node.key) },
        .{ .name = "effects", .value = effect_json },
        .{ .name = "dependsOn", .value = try wire.strings(arena, node.depends_on) },
        .{ .name = "conflicts", .value = try wire.conflicts(arena, node.conflicts) },
        .{ .name = "strategy", .value = wire.str(@tagName(node.strategy)) },
        .{ .name = "runtime", .value = wire.str(@tagName(node.runtime)) },
        .{ .name = "priority", .value = .{ .integer = node.priority } },
    });
    if (full) {
        try out.object.put(arena, "material", try wire.material(arena, node.material, effect_json));
        try out.object.put(arena, "generation", .{ .integer = node.generation });
    }
    return out;
}

test "pinned Smithers plan and step digest vectors" {
    const allocator = std.testing.allocator;
    const run = try std.json.parseFromSlice(Json, allocator, "{\"action\":\"run-tests\"}", .{});
    defer run.deinit();
    const read = try std.json.parseFromSlice(Json, allocator, "{\"action\":\"read-pr\",\"pr\":4821}", .{});
    defer read.deinit();
    const drafts = [_]NodeDraft{
        .{
            .id = "run-tests",
            .material = .{ .body = run.value, .inputs = &.{.{ .ref = .{ .from = "read-pr" } }} },
            .effects = .{ .reads = &.{.{ .path = "pr.json" }}, .writes = &.{.{ .path = "report.json" }} },
        },
        .{
            .id = "read-pr",
            .material = .{ .body = read.value },
            .effects = .{ .writes = &.{.{ .path = "pr.json" }} },
        },
    };
    var plan = try compile(allocator, .standard, .{
        .plan_id = "review-4821",
        .flow = "example/Review",
        .nodes = &drafts,
    });
    defer plan.deinit();
    try std.testing.expectEqualStrings("read-pr", plan.nodes[0].id);
    try std.testing.expectEqualStrings("read-pr", plan.nodes[1].depends_on[0]);
    try std.testing.expectEqualStrings(
        "key1_6353326ab2a03804d6acfe916debc4f04f09f9deb8f0e93c1ebea3cdd983db18",
        &plan.nodes[0].key.text(),
    );
    try std.testing.expectEqualStrings(
        "key1_e58229e3be2f6abf6f818baf8577fe7045edba6f5e88097b633898478da93985",
        &plan.nodes[1].key.text(),
    );
    try std.testing.expectEqualStrings(
        "key1_61edccc875ff69b798e0c3874d167f65ff0a250b9fe67d27558b854fa2832302",
        &plan.digest.text(),
    );
}

test "plan append keeps approval and previous nodes, and wire decode rejects tampering" {
    const allocator = std.testing.allocator;
    const json = try std.json.parseFromSlice(Json, allocator, "[1,2]", .{});
    defer json.deinit();
    const first: NodeDraft = .{
        .id = "first",
        .material = .{ .body = json.value },
        .effects = .{ .writes = &.{.{ .path = "same" }} },
    };
    const after: NodeDraft = .{
        .id = "after",
        .material = .{ .body = .null },
        .effects = .{ .writes = &.{.{ .path = "same" }} },
    };
    var base = try compile(allocator, .standard, .{ .plan_id = "id", .flow = "test", .nodes = &.{first} });
    defer base.deinit();
    try std.testing.expect(base.nodes[0].material.body.array.allocator.ptr == @as(*anyopaque, base.arena));
    var grown = try append(base, allocator, .standard, &.{after});
    defer grown.deinit();
    try std.testing.expectEqual(base.digest, grown.base_digest);
    try std.testing.expectEqual(base.nodes[0].key, grown.nodes[0].key);
    try std.testing.expectEqual(@as(usize, 0), grown.nodes[0].conflicts.len);
    try std.testing.expectEqualStrings("first", grown.nodes[1].conflicts[0].with);
    try std.testing.expectEqualStrings("first", grown.nodes[1].depends_on[0]);

    const bytes = try grown.encode(allocator);
    defer allocator.free(bytes);
    var imported = try decode(allocator, .standard, bytes);
    defer imported.deinit();
    try std.testing.expectEqual(grown.digest, imported.digest);
    const priority = "\"priority\":0";
    const start = std.mem.find(u8, bytes, priority).?;
    bytes[start + priority.len - 1] = '1';
    try std.testing.expectError(error.InvalidPlan, decode(allocator, .standard, bytes));
}

test "cyclic, unknown, duplicate and forbidden plans fail before dispatch" {
    const allocator = std.testing.allocator;
    const missing: NodeDraft = .{ .id = "one", .material = .{ .body = .null, .inputs = &.{.{ .pending = "two" }} } };
    const cycle: NodeDraft = .{ .id = "two", .material = .{ .body = .null, .inputs = &.{.{ .pending = "one" }} } };
    var options: Options = .{ .plan_id = "id", .flow = "test", .nodes = &.{missing} };
    try std.testing.expectError(error.UnknownDependency, compile(allocator, .standard, options));
    options.nodes = &.{ missing, cycle };
    try std.testing.expectError(error.Cycle, compile(allocator, .standard, options));
    options.nodes = &.{ missing, missing };
    try std.testing.expectError(error.DuplicateNode, compile(allocator, .standard, options));
    const effects: NodeEffects = .{ .writes = &.{.{ .path = "out" }} };
    const writes: NodeDraft = .{ .id = "one", .material = .{ .body = .null }, .effects = effects };
    var forbidden: NodeDraft = .{ .id = "two", .material = .{ .body = .null }, .effects = effects };
    forbidden.conflict_strategy = .fail;
    options.nodes = &.{ writes, forbidden };
    try std.testing.expectError(error.OverlapForbidden, compile(allocator, .standard, options));
    forbidden.effects.removes = &.{"out"};
    options.nodes = &.{forbidden};
    try std.testing.expectError(error.InvalidEffects, compile(allocator, .standard, options));
}

test {
    _ = authoring;
    _ = dispatch_identity;
    _ = envelope;
    _ = scheduling;
    _ = @import("plan/conformance.zig");
    _ = @import("plan/observed_path.zig");
}
