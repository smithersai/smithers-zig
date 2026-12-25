//! What changed between two plans of one flow, as sets of node ids. Keys decide, fields only explain.
const std = @import("std");
const canonical = @import("../canonical.zig");
const keys = @import("../keys.zig");
const plan = @import("../plan.zig");
const model = @import("model.zig");
const wire = @import("wire.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Rekeyed = struct {
    /// The id in the newer plan.
    id: []const u8,
    from: keys.StoredKey,
    to: keys.StoredKey,
    /// Declared fields that differ, such as `body` or `input[1]`. A reference whose upstream moved
    /// counts as a change to that input. Never part of any digest.
    changed: []const []const u8,
};

/// Every list follows its plan's node order. `removed` holds ids of the older plan and the rest hold
/// ids of the newer one, so a step that only moved can appear in `unchanged` beside its old id in `removed`.
pub const PlanDiff = struct {
    arena: std.heap.ArenaAllocator,
    added: []const []const u8,
    removed: []const []const u8,
    rekeyed: []const Rekeyed,
    unchanged: []const []const u8,

    pub fn deinit(result: PlanDiff) void {
        result.arena.deinit();
    }
};

/// Pairs nodes by id and key, then by key alone, then by id alone. Positional ids shift when a step is
/// inserted, and the second pass reports that as one addition. The result borrows nothing from either plan.
pub fn diff(allocator: Allocator, previous: plan.Plan, next: plan.Plan) Allocator.Error!PlanDiff {
    var state: std.heap.ArenaAllocator = .init(allocator);
    errdefer state.deinit();
    const arena = state.allocator();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();

    var before: std.StringHashMapUnmanaged(usize) = .empty;
    for (previous.nodes, 0..) |node, index| try before.put(temporary, node.id, index);
    const pairs = try pairNodes(temporary, previous.nodes, next.nodes, before);

    // Attribution follows a reference's id and not the pairing, because two
    // upstream nodes can exchange keys and still pair as unchanged moved steps.
    var moved: std.StringHashMapUnmanaged(void) = .empty;
    for (next.nodes) |node| {
        const same = if (before.get(node.id)) |index| sameKey(previous.nodes[index], node) else false;
        if (!same) try moved.put(temporary, node.id, {});
    }

    const kept = try temporary.alloc(bool, previous.nodes.len);
    @memset(kept, false);
    var added: std.ArrayList([]const u8) = .empty;
    var removed: std.ArrayList([]const u8) = .empty;
    var rekeyed: std.ArrayList(Rekeyed) = .empty;
    var unchanged: std.ArrayList([]const u8) = .empty;
    for (next.nodes, pairs) |node, pair| {
        const id = try arena.dupe(u8, node.id);
        const index = pair orelse {
            try added.append(arena, id);
            continue;
        };
        kept[index] = true;
        const original = previous.nodes[index];
        if (sameKey(original, node)) {
            try unchanged.append(arena, id);
            continue;
        }
        try rekeyed.append(arena, .{
            .id = id,
            .from = original.key,
            .to = node.key,
            .changed = try changedFields(arena, allocator, original, node, moved),
        });
    }
    for (previous.nodes, kept) |node, paired| {
        if (!paired) try removed.append(arena, try arena.dupe(u8, node.id));
    }
    return .{
        .arena = state,
        .added = added.items,
        .removed = removed.items,
        .rekeyed = rekeyed.items,
        .unchanged = unchanged.items,
    };
}

/// Maps each newer node to the older node it continues.
fn pairNodes(
    arena: Allocator,
    previous: []const plan.PlanNode,
    next: []const plan.PlanNode,
    before: std.StringHashMapUnmanaged(usize),
) Allocator.Error![]const ?usize {
    const pairs = try arena.alloc(?usize, next.len);
    const paired = try arena.alloc(bool, previous.len);
    @memset(paired, false);
    for (next, pairs) |node, *pair| {
        pair.* = null;
        const index = before.get(node.id) orelse continue;
        if (!sameKey(previous[index], node)) continue;
        pair.* = index;
        paired[index] = true;
    }
    // Nodes that share a key pair in plan order, so each key heads a list built backwards.
    var heads: std.AutoHashMapUnmanaged([64]u8, usize) = .empty;
    const following = try arena.alloc(?usize, previous.len);
    var index = previous.len;
    while (index > 0) {
        index -= 1;
        if (paired[index]) continue;
        const head = try heads.getOrPut(arena, previous[index].key.hash);
        following[index] = if (head.found_existing) head.value_ptr.* else null;
        head.value_ptr.* = index;
    }
    for (next, pairs) |node, *pair| {
        if (pair.* != null) continue;
        const head = heads.getPtr(node.key.hash) orelse continue;
        pair.* = head.*;
        paired[head.*] = true;
        if (following[head.*]) |rest| head.* = rest else _ = heads.remove(node.key.hash);
    }
    for (next, pairs) |node, *pair| {
        if (pair.* != null) continue;
        const original = before.get(node.id) orelse continue;
        if (paired[original]) continue;
        pair.* = original;
        paired[original] = true;
    }
    return pairs;
}

fn sameKey(left: plan.PlanNode, right: plan.PlanNode) bool {
    return std.mem.eql(u8, &left.key.hash, &right.key.hash);
}

/// Names every hashed field that differs. The material version is missing because this port admits only one.
fn changedFields(
    arena: Allocator,
    allocator: Allocator,
    previous: plan.PlanNode,
    next: plan.PlanNode,
    moved: std.StringHashMapUnmanaged(void),
) Allocator.Error![]const []const u8 {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    const before = previous.material;
    const after = next.material;
    var changed: std.ArrayList([]const u8) = .empty;
    if (before.kind != after.kind) try changed.append(arena, "kind");
    if (!try sameField(temporary, before.body, after.body)) try changed.append(arena, "body");
    if (before.nondeterministic != after.nondeterministic) try changed.append(arena, "nondeterministic");
    const effects = try wire.effects(temporary, previous.effects);
    if (!try sameField(temporary, effects, try wire.effects(temporary, next.effects))) {
        try changed.append(arena, "effects");
    }
    if (!try sameField(temporary, before.placement, after.placement)) try changed.append(arena, "placement");
    for (0..@max(before.inputs.len, after.inputs.len)) |index| {
        if (index < before.inputs.len and index < after.inputs.len) {
            const input = after.inputs[index];
            const same = try sameField(
                temporary,
                try wire.inputValue(temporary, before.inputs[index]),
                try wire.inputValue(temporary, input),
            );
            const upstream = input.dependency();
            if (same and (upstream == null or !moved.contains(upstream.?))) continue;
        }
        try changed.append(arena, try std.fmt.allocPrint(arena, "input[{d}]", .{index}));
    }
    if (!sameStrings(before.layers, after.layers)) try changed.append(arena, "layers");
    if (!sameStrings(before.capabilities, after.capabilities)) try changed.append(arena, "capabilities");
    return changed.items;
}

/// Compares hashed forms, so member order and number spelling never read as a change. Text that has no
/// canonical form equals nothing.
fn sameField(arena: Allocator, before: ?Json, after: ?Json) Allocator.Error!bool {
    const left = before orelse return after == null;
    const right = after orelse return false;
    const old = (try hashed(arena, left)) orelse return false;
    const new = (try hashed(arena, right)) orelse return false;
    return std.mem.eql(u8, old, new);
}

fn hashed(arena: Allocator, value: Json) Allocator.Error!?[]const u8 {
    return canonical.serialize(arena, value) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}

fn sameStrings(left: []const []const u8, right: []const []const u8) bool {
    if (left.len != right.len) return false;
    for (left, right) |a, b| if (!std.mem.eql(u8, a, b)) return false;
    return true;
}
