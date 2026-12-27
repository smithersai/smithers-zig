//! Compile and comparison vectors. Running Plan.compile, Plan.append and PlanDiff.diff from
//! @smthrs/plan at Smithers 22e35152356d4d1a9f46e8e93a26be620af7a1a6 over the listed declarations
//! produced every digest, order, refusal and difference in plan_oracle.json.
const std = @import("std");
const canonical = @import("../canonical.zig");
const plan = @import("../plan.zig");
const decode_wire = @import("decode.zig");
const wire = @import("wire.zig");

const allocator = std.testing.allocator;
const Allocator = std.mem.Allocator;
const Json = std.json.Value;

const Oracle = struct {
    compile: []const Compile,
    diff: []const Comparison,
    /// The whole pinned plan for the vector with distinct names outside ASCII.
    recorded: Json,

    const Compile = struct {
        name: []const u8,
        nodes: []const Row,
        appended: ?[]const Row = null,
        digest: ?[]const u8 = null,
        dependsOn: ?Json = null,
        refusal: ?[]const u8 = null,
    };

    const Comparison = struct {
        name: []const u8,
        previous: []const Row,
        next: []const Row,
        diff: Difference,
    };

    const Difference = struct {
        added: []const []const u8,
        removed: []const []const u8,
        rekeyed: []const struct { id: []const u8, from: []const u8, to: []const u8, changed: []const []const u8 },
        unchanged: []const []const u8,
    };

    fn load(arena: Allocator) !Oracle {
        return std.json.parseFromSliceLeaky(Oracle, arena, @embedFile("plan_oracle.json"), .{});
    }
};

/// One declaration with every default left out. An explicit null placement stays distinct from none.
const Row = struct {
    members: Json,

    pub fn jsonParse(arena: Allocator, source: anytype, options: std.json.ParseOptions) !Row {
        return .{ .members = try std.json.innerParse(Json, arena, source, options) };
    }

    fn get(row: Row, name: []const u8, default: Json) Json {
        return row.members.object.get(name) orelse default;
    }

    fn value(row: Row, arena: Allocator) !Json {
        const none: Json = .{ .array = .init(arena) };
        var material = try wire.object(arena, &.{
            .{ .name = "version", .value = wire.str("flows/key-material/v2") },
            .{ .name = "kind", .value = row.get("tier", wire.str("sealed")) },
            .{ .name = "body", .value = row.get("body", .null) },
            .{ .name = "inputs", .value = row.get("inputs", none) },
            .{ .name = "layers", .value = row.get("layers", none) },
            .{ .name = "capabilities", .value = row.get("capabilities", none) },
        });
        var effects = try wire.object(arena, &.{
            .{ .name = "reads", .value = row.get("reads", none) },
            .{ .name = "writes", .value = row.get("writes", none) },
            .{ .name = "boundaryMode", .value = row.get("mode", wire.str("hard")) },
        });
        for ([_][]const u8{ "placement", "nondeterministic" }) |name| {
            if (row.members.object.get(name)) |member| try material.object.put(arena, name, member);
        }
        if (row.members.object.get("removes")) |paths| try effects.object.put(arena, "removes", paths);
        return wire.object(arena, &.{
            .{ .name = "id", .value = row.get("id", .null) },
            .{ .name = "kind", .value = wire.str("step") },
            .{ .name = "priority", .value = .{ .integer = 0 } },
            .{ .name = "strategy", .value = row.get("strategy", wire.str("serialize")) },
            .{ .name = "runtime", .value = row.get("runtime", wire.str("delay-rebase")) },
            .{ .name = "generation", .value = .{ .integer = 0 } },
            .{ .name = "material", .value = material },
            .{ .name = "effects", .value = effects },
        });
    }
};

fn drafts(arena: Allocator, rows: []const Row) ![]const plan.NodeDraft {
    const nodes = try wire.array(arena, rows.len);
    for (rows, nodes.array.items) |row, *node| node.* = try row.value(arena);
    const declaration = try decode_wire.plan(arena, try wire.object(arena, &.{
        .{ .name = "planId", .value = wire.str("oracle") },
        .{ .name = "flow", .value = wire.str("example/Oracle") },
        .{ .name = "generation", .value = .{ .integer = 0 } },
        .{ .name = "nodes", .value = nodes },
    }));
    const result = try arena.alloc(plan.NodeDraft, declaration.sources.len);
    for (declaration.sources, result) |source, *draft| draft.* = source.draft;
    return result;
}

fn compile(owner: Allocator, nodes: []const plan.NodeDraft) plan.Error!plan.Plan {
    return plan.compile(owner, .standard, .{ .plan_id = "oracle", .flow = "example/Oracle", .nodes = nodes });
}

fn grow(owner: Allocator, nodes: []const plan.NodeDraft, appended: []const plan.NodeDraft) plan.Error!plan.Plan {
    var base = try compile(owner, nodes);
    if (appended.len == 0) return base;
    defer base.deinit();
    return plan.append(base, owner, .standard, appended);
}

fn expectStrings(expected: []const []const u8, actual: []const []const u8) !void {
    try std.testing.expectEqual(expected.len, actual.len);
    for (expected, actual) |left, right| try std.testing.expectEqualStrings(left, right);
}

fn expectCompiled(arena: Allocator, vector: Oracle.Compile) !void {
    const appended = if (vector.appended) |rows| try drafts(arena, rows) else &.{};
    const result = grow(allocator, try drafts(arena, vector.nodes), appended);
    if (vector.refusal) |code| {
        var accepted = result catch |err| switch (err) {
            error.OutOfMemory, error.DigestFailed, error.CanonicalizationFailed => return err,
            else => |refusal| {
                return std.testing.expectEqualStrings(code, @tagName(plan.PlanErrorCode.fromError(refusal)));
            },
        };
        accepted.deinit();
        return error.TestExpectedError;
    }
    var compiled = try result;
    defer compiled.deinit();
    for (compiled.nodes) |node| {
        const order = vector.dependsOn.?.object.get(node.id).?.array.items;
        try std.testing.expectEqual(order.len, node.depends_on.len);
        for (order, node.depends_on) |id, actual| try std.testing.expectEqualStrings(id.string, actual);
    }
    try std.testing.expectEqualStrings(vector.digest.?, &compiled.digest.text());
    const bytes = try compiled.encode(allocator);
    defer allocator.free(bytes);
    var decoded = try plan.decode(allocator, .standard, bytes);
    decoded.deinit();
}

test "pinned compile vectors keep digests, orders and the first refusal" {
    var state: std.heap.ArenaAllocator = .init(allocator);
    defer state.deinit();
    const arena = state.allocator();
    for ((try Oracle.load(arena)).compile) |vector| {
        expectCompiled(arena, vector) catch |err| {
            std.debug.print("vector: {s}\n", .{vector.name});
            return err;
        };
    }
}

test "a recorded plan with names outside ASCII decodes and refuses an added order" {
    var state: std.heap.ArenaAllocator = .init(allocator);
    defer state.deinit();
    const arena = state.allocator();
    const recorded = (try Oracle.load(arena)).recorded;
    const bytes = try canonical.serialize(arena, recorded);
    var decoded = try plan.decode(allocator, .standard, bytes);
    defer decoded.deinit();
    const encoded = try decoded.encode(arena);
    try std.testing.expectEqualStrings(bytes, encoded);

    const second = "\"generation\":0,\"id\":\"b\"";
    const orders = "\"dependsOn\":[],";
    const end = std.mem.indexOf(u8, bytes, second).?;
    const start = std.mem.lastIndexOf(u8, bytes[0..end], orders).?;
    const ordered = try std.mem.concat(arena, u8, &.{ bytes[0..start], "\"dependsOn\":[\"a\"],", bytes[start + orders.len ..] });
    try std.testing.expectError(error.InvalidPlan, plan.decode(allocator, .standard, ordered));
    const renamed = try std.mem.replaceOwned(u8, arena, bytes, "語", "日本");
    try std.testing.expectError(error.InvalidPlan, plan.decode(allocator, .standard, renamed));
}

test "pinned plan differences outlive both plans" {
    var state: std.heap.ArenaAllocator = .init(allocator);
    defer state.deinit();
    const arena = state.allocator();
    for ((try Oracle.load(arena)).diff) |vector| {
        errdefer std.debug.print("vector: {s}\n", .{vector.name});
        const actual = result: {
            var previous = try compile(allocator, try drafts(arena, vector.previous));
            defer previous.deinit();
            var next = try compile(allocator, try drafts(arena, vector.next));
            defer next.deinit();
            break :result try plan.plan_diff.diff(allocator, previous, next);
        };
        defer actual.deinit();
        try expectStrings(vector.diff.added, actual.added);
        try expectStrings(vector.diff.removed, actual.removed);
        try expectStrings(vector.diff.unchanged, actual.unchanged);
        try std.testing.expectEqual(vector.diff.rekeyed.len, actual.rekeyed.len);
        for (vector.diff.rekeyed, actual.rekeyed) |expected, rekeyed| {
            try std.testing.expectEqualStrings(expected.id, rekeyed.id);
            try std.testing.expectEqualStrings(expected.from, &rekeyed.from.text());
            try std.testing.expectEqualStrings(expected.to, &rekeyed.to.text());
            try expectStrings(expected.changed, rekeyed.changed);
        }
    }
}

test "effect analysis admits sparse writers and stops at the pinned overlap budget" {
    var state: std.heap.ArenaAllocator = .init(allocator);
    defer state.deinit();
    const arena = state.allocator();
    var sparse: [100]plan.NodeDraft = undefined;
    for (&sparse, 0..) |*node, index| {
        const writes = try arena.alloc(plan.file_set.Declaration, 50);
        for (writes, 0..) |*write, output| {
            write.* = .{ .path = try std.fmt.allocPrint(arena, "out/{d}/{d}", .{ index, output }) };
        }
        node.* = .{
            .id = try std.fmt.allocPrint(arena, "n{d}", .{index}),
            .material = .{ .body = .null },
            .effects = .{ .writes = writes },
        };
    }
    var independent = try compile(allocator, &sparse);
    defer independent.deinit();
    try std.testing.expectEqualStrings(
        "key1_31264813436b2c3c1de55ebb4850e35ac9295118cba747c62e7ff445e76724d8",
        &independent.digest.text(),
    );

    // Two writers that repeat one path compare every pair of entries, and 3161 is the last count the pin accepts.
    var repeated: [3162]plan.file_set.Declaration = @splat(.{ .path = "x" });
    var pair: [2]plan.NodeDraft = .{
        .{ .id = "a", .material = .{ .body = .null }, .effects = .{ .writes = &repeated } },
        .{ .id = "b", .material = .{ .body = .null }, .effects = .{ .writes = &repeated } },
    };
    try std.testing.expectError(error.GraphTooLarge, compile(allocator, &pair));
    for (&pair) |*node| node.effects.writes = repeated[1..];
    var last = try compile(allocator, &pair);
    defer last.deinit();
    try std.testing.expectEqualStrings(
        "key1_adaf94abbcc05518c7d225da725358d390e9a61c1bfb81a33ce14d338b48bf05",
        &last.digest.text(),
    );
}

test "analysis and comparison release every partial allocation" {
    var state: std.heap.ArenaAllocator = .init(allocator);
    defer state.deinit();
    const arena = state.allocator();
    const oracle = try Oracle.load(arena);
    const Fixture = struct {
        fn run(owner: Allocator, nodes: []const plan.NodeDraft, appended: []const plan.NodeDraft) !void {
            var previous = try compile(owner, nodes);
            defer previous.deinit();
            var next = try plan.append(previous, owner, .standard, appended);
            defer next.deinit();
            const difference = try plan.plan_diff.diff(owner, next, previous);
            defer difference.deinit();
            try std.testing.expectEqual(appended.len, difference.removed.len);
        }
    };
    for (oracle.compile) |vector| {
        const appended = vector.appended orelse continue;
        try std.testing.checkAllAllocationFailures(allocator, Fixture.run, .{
            try drafts(arena, vector.nodes), try drafts(arena, appended),
        });
    }
}
