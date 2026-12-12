//! Durable Trellis rounds compiled onto the native plan and trampoline runtime.
const std = @import("std");
const trellis = @import("trellis.zig");
const common = @import("common.zig");
const plan = @import("../plan.zig");
const wire = @import("../plan/wire.zig");
const flow = @import("../flow.zig");
const runtime = @import("../flow_runtime.zig");
const trampoline = @import("../trampoline.zig");
const engine = @import("../engine.zig");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const member_tag = "smithers.zig/TrellisLocal/v1";

pub const Declaration = struct {
    name: []const u8,
    envelope: trellis.Envelope,
    author: plan.NodeDraft,
    leaf: plan.NodeDraft,
    continuation: ?plan.NodeDraft = null,

    /// The host-owned member declarations and the returned declaration's
    /// address remain stable while a round registry refers to them.
    pub fn definition(declaration: *Declaration) flow.FlowError!runtime.Definition {
        if (!declaration.envelope.valid() or declaration.envelope.fuel > common.max_safe_integer - 2) return error.InvalidFlow;
        if (declaration.name.len == 0 or !std.unicode.utf8ValidateSlice(declaration.name)) return error.InvalidFlow;
        if (!memberValid(declaration.author) or !memberValid(declaration.leaf)) return error.InvalidFlow;
        if (declaration.continuation) |continuation| if (!memberValid(continuation)) return error.InvalidFlow;
        return .{
            .flow = .{ .tag = declaration.name, .context = declaration, .encode_payload = encode, .body = compile },
            .settle = settle,
        };
    }

    pub fn startOptions(declaration: Declaration, execution_id: []const u8, payload: Json) trampoline.Options {
        return .{ .execution_id = execution_id, .flow = declaration.name, .payload = payload, .max_rounds = declaration.envelope.fuel +| 2 };
    }

    fn encode(_: ?*anyopaque, _: Allocator, _: Io, input: Json) flow.FlowError!Json {
        if (input != .object or !input.object.contains("input")) return error.InvalidPayload;
        return input;
    }

    fn compile(context: ?*anyopaque, allocator: Allocator, io: Io, digest: crypto.Digest, payload: Json) flow.FlowError!plan.Plan {
        const declaration: *const Declaration = @ptrCast(@alignCast(context orelse return error.InvalidFlow));
        try io.checkCancel();
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const scratch = memory.allocator();
        const input = common.get(payload, "input") orelse return error.InvalidPayload;
        const identity = keys.deriveKey(allocator, digest, payload) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidPayload,
        };
        const plan_id = identity.text();
        var graph: Graph = .{ .allocator = scratch };
        var measured: ?trellis.Tree = null;
        defer if (measured) |*checked| checked.deinit();
        if (common.get(payload, "round")) |raw| {
            measured = try declaration.compileRound(allocator, &graph, input, raw);
        } else {
            try graph.call(declaration.author, "author", .{ .literal = input }, null);
            try graph.local("return", .author, &.{ reference("author"), .{ .literal = input }, integerInput(declaration.envelope.fuel) });
        }
        return plan.compile(allocator, digest, .{ .plan_id = &plan_id, .flow = declaration.name, .nodes = graph.nodes.items });
    }

    fn compileRound(declaration: *const Declaration, allocator: Allocator, graph: *Graph, input: Json, raw: Json) flow.FlowError!?trellis.Tree {
        const state = (try CheckedRound.read(allocator, raw, declaration.envelope)) orelse {
            const failure: trellis.TrellisError = .{
                .code = .invalid_envelope,
                .path = "root",
                .message = "Trellis round claims fuel its settled rounds and envelope do not account for",
            };
            try graph.refuse(failure, &.{}, 0, &.{});
            return null;
        };
        var checked = try trellis.validate(allocator, state.plan, declaration.envelope);
        errdefer checked.deinit();
        if (checked.refusals.len != 0) {
            try graph.refuse(checked.refusals[0], state.rounds.items, state.remaining, checked.refusals);
            return checked;
        }
        if (checked.leaves.len > state.remaining) {
            const failure: trellis.TrellisError = .{
                .code = .fuel_exhausted,
                .path = "root",
                .message = try std.fmt.allocPrint(graph.allocator, "Round {d} needs {d} leaf calls but only {d} fuel remains", .{
                    state.ordinal, checked.leaves.len, state.remaining,
                }),
            };
            try graph.refuse(failure, state.rounds.items, state.remaining, &.{});
            return checked;
        }
        const remaining = state.remaining - checked.leaves.len;
        try graph.compileTree(declaration.leaf, checked.nodes);
        if (declaration.continuation) |continuation| {
            try graph.local("continue-input", .continuation_input, &.{
                .{ .literal = state.plan }, reference("root"), integerInput(state.ordinal), integerInput(remaining),
            });
            try graph.call(continuation, "continue", reference("continue-input"), null);
        }
        try graph.local("return", if (declaration.continuation != null) .continue_or_done else .done, &.{
            .{ .literal = input },                                                                  .{ .literal = state.plan }, reference("root"),
            .{ .literal = .{ .array = state.rounds } },                                             integerInput(remaining),    integerInput(declaration.envelope.depth),
            if (declaration.continuation != null) reference("continue") else .{ .literal = .null },
        });
        return checked;
    }

    fn settle(context: ?*anyopaque, _: Allocator, result: Json) trampoline.Error!trampoline.Outcome {
        const declaration: *const Declaration = @ptrCast(@alignCast(context orelse return error.InvalidLineage));
        if (!common.isString(common.get(result, "_tag") orelse .null, member_tag)) return error.InvalidLineage;
        const value = common.get(result, "value") orelse return error.InvalidLineage;
        const kind = common.get(result, "kind") orelse return error.InvalidLineage;
        if (common.isString(kind, "to")) return .{ .to = .{ .flow = declaration.name, .payload = value } };
        if (common.isString(kind, "done")) return .{ .done = value };
        return error.InvalidLineage;
    }
};

pub const OwnedDeclaration = struct {
    allocator: Allocator,
    declaration: *Declaration,
    author: plan.Plan,
    leaf: plan.Plan,
    continuation: ?plan.Plan,

    pub fn deinit(owned: *OwnedDeclaration) void {
        if (owned.continuation) |*continuation| continuation.deinit();
        owned.leaf.deinit();
        owned.author.deinit();
        owned.allocator.free(owned.declaration.name);
        owned.allocator.destroy(owned.declaration);
        owned.* = undefined;
    }
};

/// Owns each member's normalized wire declaration separately. Compiling
/// templates independently avoids inferring conflicts between different rounds.
pub fn make(allocator: Allocator, digest: crypto.Digest, declaration: Declaration) flow.FlowError!OwnedDeclaration {
    var proposed = declaration;
    _ = try proposed.definition();
    const name = try allocator.dupe(u8, declaration.name);
    errdefer allocator.free(name);
    const owned = try allocator.create(Declaration);
    errdefer allocator.destroy(owned);
    var author = try template(allocator, digest, declaration.author);
    errdefer author.deinit();
    var leaf = try template(allocator, digest, declaration.leaf);
    errdefer leaf.deinit();
    var continuation = if (declaration.continuation) |member| try template(allocator, digest, member) else null;
    errdefer if (continuation) |*member| member.deinit();
    owned.* = .{
        .name = name,
        .envelope = declaration.envelope,
        .author = author.nodes[0].declaration(),
        .leaf = leaf.nodes[0].declaration(),
        .continuation = if (continuation) |member| member.nodes[0].declaration() else null,
    };
    return .{ .allocator = allocator, .declaration = owned, .author = author, .leaf = leaf, .continuation = continuation };
}

fn template(allocator: Allocator, digest: crypto.Digest, declaration: plan.NodeDraft) plan.Error!plan.Plan {
    var member = declaration;
    member.id = "member";
    return plan.compile(allocator, digest, .{ .plan_id = "trellis-template", .flow = "trellis-template", .nodes = &.{member} });
}

fn memberValid(draft: plan.NodeDraft) bool {
    return draft.material.inputs.len == 0 and !common.isString(common.get(draft.material.body, "_tag") orelse .null, member_tag);
}

const CheckedRound = struct {
    ordinal: usize,
    remaining: usize,
    rounds: std.json.Array,
    plan: Json,

    fn read(allocator: Allocator, raw: Json, envelope: trellis.Envelope) Allocator.Error!?CheckedRound {
        const ordinal = natural(common.get(raw, "round")) orelse return null;
        const remaining = natural(common.get(raw, "remaining")) orelse return null;
        const previous = common.get(raw, "rounds") orelse return null;
        if (previous != .array or ordinal == 0 or ordinal - 1 != previous.array.items.len) return null;
        var spent: usize = 0;
        for (previous.array.items) |settled| {
            var accepted = try trellis.admit(allocator, common.get(settled, "plan") orelse return null, envelope);
            defer accepted.deinit();
            if (accepted.refusals.len != 0 or accepted.leaves.len > envelope.fuel - spent) return null;
            spent += accepted.leaves.len;
        }
        if (remaining != envelope.fuel - spent) return null;
        return .{ .ordinal = ordinal, .remaining = remaining, .rounds = previous.array, .plan = common.get(raw, "plan") orelse .null };
    }
};

const Operation = enum { collect, author, continuation_input, continue_or_done, done, refuse };

const Graph = struct {
    allocator: Allocator,
    nodes: std.ArrayList(plan.NodeDraft) = .empty,

    fn call(graph: *Graph, member: plan.NodeDraft, id: []const u8, input: plan.InputRef, gate: ?[]const u8) Allocator.Error!void {
        var draft = member;
        draft.id = id;
        draft.material.inputs = if (gate) |dependency|
            try graph.allocator.dupe(plan.InputRef, &.{ input, .{ .pending = dependency } })
        else
            try graph.allocator.dupe(plan.InputRef, &.{input});
        try graph.nodes.append(graph.allocator, draft);
    }

    fn local(graph: *Graph, id: []const u8, operation: Operation, inputs: []const plan.InputRef) Allocator.Error!void {
        const body = try wire.object(graph.allocator, &.{
            .{ .name = "_tag", .value = wire.str(member_tag) },
            .{ .name = "operation", .value = wire.str(@tagName(operation)) },
        });
        try graph.nodes.append(graph.allocator, .{ .id = id, .material = .{
            .body = body,
            .inputs = try graph.allocator.dupe(plan.InputRef, inputs),
        } });
    }

    fn compileTree(graph: *Graph, member: plan.NodeDraft, nodes: []const trellis.Node) Allocator.Error!void {
        const gates = try graph.allocator.alloc(?[]const u8, nodes.len);
        @memset(gates, null);
        for (nodes, 0..) |node, index| switch (node.body) {
            .agent => |leaf| {
                var value = try wire.object(graph.allocator, &.{
                    .{ .name = "goal", .value = wire.str(leaf.goal) },
                    .{ .name = "path", .value = wire.str(leaf.path) },
                });
                if (leaf.seat) |seat| try value.object.put(graph.allocator, "seat", wire.str(seat));
                try graph.call(member, node.path, .{ .literal = value }, gates[index]);
            },
            .sequence, .parallel => |children| {
                const refs = try graph.allocator.alloc(plan.InputRef, children.len);
                for (children, refs, 0..) |child, *ref, position| {
                    gates[child] = if (node.body == .sequence and position != 0)
                        nodes[children[position - 1]].path
                    else
                        gates[index];
                    ref.* = reference(nodes[child].path);
                }
                try graph.local(node.path, .collect, refs);
            },
        };
    }

    fn refuse(graph: *Graph, issue: trellis.TrellisError, previous: []const Json, remaining: usize, reasons: []const trellis.TrellisError) Allocator.Error!void {
        const allocator = graph.allocator;
        var failure = try issue.toValue(allocator);
        var rounds: std.json.Array = .init(allocator);
        try rounds.appendSlice(previous);
        var cause = try wire.object(allocator, &.{
            .{ .name = "rounds", .value = .{ .array = rounds } },
            .{ .name = "remaining", .value = integer(remaining) },
        });
        if (reasons.len != 0) {
            const all = try wire.array(allocator, reasons.len);
            for (reasons, all.array.items) |reason, *value| value.* = try wire.object(allocator, &.{
                .{ .name = "code", .value = wire.str(@tagName(reason.code)) },
                .{ .name = "path", .value = wire.str(reason.path) },
                .{ .name = "message", .value = wire.str(reason.message) },
            });
            try cause.object.put(allocator, "refusals", all);
        }
        try failure.object.put(allocator, "cause", cause);
        try graph.local("return", .refuse, &.{.{ .literal = failure }});
    }
};

fn reference(name: []const u8) plan.InputRef {
    return .{ .ref = .{ .from = name } };
}

fn natural(value: ?Json) ?usize {
    const number = value orelse return null;
    if (number != .integer or number.integer < 0 or number.integer > common.max_safe_integer) return null;
    return std.math.cast(usize, number.integer);
}

fn integer(number: usize) Json {
    return .{ .integer = @intCast(number) };
}

fn integerInput(number: usize) plan.InputRef {
    return .{ .literal = integer(number) };
}

/// Evaluates only generated data nodes. Member actions remain with the
/// explicitly supplied engine action service and its existing authority checks.
pub const Actions = struct {
    members: engine.Actions,

    pub fn service(actions: *Actions) engine.Actions {
        return .{ .context = actions, .run = run };
    }

    fn run(context: ?*anyopaque, allocator: Allocator, io: Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
        const actions: *const Actions = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
        const body = request.step.material.body;
        if (!common.isString(common.get(body, "_tag") orelse .null, member_tag))
            return actions.members.run(actions.members.context, allocator, io, request);
        const tag = common.get(body, "operation") orelse return error.InvalidRunState;
        if (tag != .string) return error.InvalidRunState;
        const operation = std.meta.stringToEnum(Operation, tag.string) orelse return error.InvalidRunState;
        const input = request.input;
        switch (operation) {
            .collect => {
                const gathered = try wire.array(allocator, input.len);
                for (input, gathered.array.items) |value, *item| item.* = value orelse return error.InvalidRunState;
                return .{ .success = gathered };
            },
            .author => {
                if (input.len != 3) return error.InvalidRunState;
                return .{ .success = try next(allocator, input[1] orelse return error.InvalidRunState, input[0] orelse return error.InvalidRunState, 1, input[2] orelse return error.InvalidRunState, try wire.array(allocator, 0)) };
            },
            .refuse => {
                if (input.len != 1) return error.InvalidRunState;
                return .{ .failure = input[0] orelse return error.InvalidRunState };
            },
            .continuation_input => {
                if (input.len != 4) return error.InvalidRunState;
                return .{ .success = try wire.object(allocator, &.{
                    .{ .name = "plan", .value = input[0] orelse return error.InvalidRunState },
                    .{ .name = "result", .value = input[1] orelse return error.InvalidRunState },
                    .{ .name = "round", .value = input[2] orelse return error.InvalidRunState },
                    .{ .name = "remaining", .value = input[3] orelse return error.InvalidRunState },
                }) };
            },
            .continue_or_done, .done => return .{ .success = try finish(allocator, operation, input) },
        }
    }
};

fn finish(allocator: Allocator, operation: Operation, input: []const ?Json) engine.RuntimeError!Json {
    if (input.len != 7) return error.InvalidRunState;
    const previous = input[3] orelse return error.InvalidRunState;
    const remaining = input[4] orelse return error.InvalidRunState;
    const depth = natural(input[5]) orelse return error.InvalidRunState;
    const candidate = input[6] orelse return error.InvalidRunState;
    if (previous != .array) return error.InvalidRunState;
    const prior = previous.array.items;
    const rounds = try wire.array(allocator, prior.len + 1);
    @memcpy(rounds.array.items[0..prior.len], prior);
    rounds.array.items[prior.len] = try wire.object(allocator, &.{
        .{ .name = "plan", .value = input[1] orelse return error.InvalidRunState },
        .{ .name = "result", .value = input[2] orelse return error.InvalidRunState },
    });
    if (operation == .continue_or_done and candidate != .null and !try noWork(allocator, candidate, depth))
        return next(allocator, input[0] orelse return error.InvalidRunState, candidate, rounds.array.items.len + 1, remaining, rounds);
    return outcome(allocator, "done", try wire.object(allocator, &.{
        .{ .name = "rounds", .value = rounds },
        .{ .name = "remaining", .value = remaining },
    }));
}

fn next(allocator: Allocator, input: Json, authored: Json, ordinal: usize, remaining: Json, rounds: Json) Allocator.Error!Json {
    const state = try wire.object(allocator, &.{
        .{ .name = "plan", .value = authored },
        .{ .name = "round", .value = integer(ordinal) },
        .{ .name = "remaining", .value = remaining },
        .{ .name = "rounds", .value = rounds },
    });
    return outcome(allocator, "to", try wire.object(allocator, &.{
        .{ .name = "input", .value = input },
        .{ .name = "round", .value = state },
    }));
}

fn outcome(allocator: Allocator, kind: []const u8, value: Json) Allocator.Error!Json {
    return wire.object(allocator, &.{
        .{ .name = "_tag", .value = wire.str(member_tag) },
        .{ .name = "kind", .value = wire.str(kind) },
        .{ .name = "value", .value = value },
    });
}

/// A continuation made entirely of empty containers terminates without
/// opening a no-progress round. Everything else is validated in that round.
fn noWork(allocator: Allocator, value: Json, depth: usize) Allocator.Error!bool {
    const Item = struct { node: Json, depth: usize };
    var stack: std.ArrayList(Item) = .empty;
    defer stack.deinit(allocator);
    try stack.append(allocator, .{ .node = value, .depth = depth });
    while (stack.pop()) |item| {
        if (item.depth == 0 or item.node != .object or item.node.object.count() != 1) return false;
        const name = item.node.object.keys()[0];
        if (!std.mem.eql(u8, name, "sequence") and !std.mem.eql(u8, name, "parallel")) return false;
        const children = item.node.object.values()[0];
        if (children != .array) return false;
        for (children.array.items) |child| try stack.append(allocator, .{ .node = child, .depth = item.depth - 1 });
    }
    return true;
}

test "durable Trellis reopens an authored round and never repeats its settled member calls" {
    if (@import("builtin").os.tag != .linux and @import("builtin").os.tag != .macos) return error.SkipZigTest;
    const Fixture = struct {
        author_calls: usize = 0,
        leaf_calls: usize = 0,
        continued: usize = 0,
        declaration: runtime.Definition,

        fn resolve(context: ?*anyopaque, name: []const u8) ?runtime.Definition {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            return if (std.mem.eql(u8, name, fixture.declaration.flow.tag)) fixture.declaration else null;
        }

        fn now(_: ?*anyopaque, _: Io) i64 {
            return 100;
        }

        fn observe(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}

        fn doMember(context: ?*anyopaque, allocator: Allocator, _: Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            const body = request.step.material.body;
            const input = request.input[0] orelse return error.InvalidRunState;
            if (common.isString(body, "fixture-author")) {
                if (!common.isString(input, "task")) return error.InvalidRunState;
                fixture.author_calls += 1;
                return parse(allocator,
                    \\{"sequence":[{"agent":{"goal":"first"}},{"parallel":[{"agent":{"goal":"second"}}]}]}
                );
            }
            if (common.isString(body, "fixture-leaf")) {
                fixture.leaf_calls += 1;
                const goal = common.get(input, "goal") orelse return error.InvalidRunState;
                if (common.isString(goal, "second") and fixture.leaf_calls != 2) return error.InvalidRunState;
                return .{ .success = goal };
            }
            if (common.isString(body, "fixture-continuation")) {
                fixture.continued += 1;
                const ordinal = natural(common.get(input, "round")) orelse return error.InvalidRunState;
                if (ordinal == 1) return parse(allocator,
                    \\{"agent":{"goal":"third"}}
                );
                return parse(allocator,
                    \\{"parallel":[{"sequence":[]}]}
                );
            }
            return error.UnresolvedAction;
        }

        fn parse(allocator: Allocator, bytes: []const u8) engine.RuntimeError!engine.ActionOutcome {
            const parsed = std.json.parseFromSliceLeaky(Json, allocator, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidRunState,
            };
            return .{ .success = parsed };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const engine_store = @import("../engine_store.zig");
    const physical: engine_store.FileStore = .{ .directory = temporary.dir, .digest = .standard };
    var declaration: Declaration = .{
        .name = "fixture-trellis",
        .envelope = .{ .fuel = 3, .depth = 3, .fanout = 2 },
        .author = .{ .id = "template", .material = .{ .body = wire.str("fixture-author") } },
        .leaf = .{ .id = "template", .material = .{ .body = wire.str("fixture-leaf") } },
        .continuation = .{ .id = "template", .material = .{ .body = wire.str("fixture-continuation") } },
    };
    var owned = try make(allocator, .standard, declaration);
    defer owned.deinit();
    declaration.author.material.body = wire.str("changed-after-construction");
    var fixture: Fixture = .{ .declaration = try owned.declaration.definition() };
    var actions: Actions = .{ .members = .{ .context = &fixture, .run = Fixture.doMember } };
    var random = std.Random.DefaultPrng.init(7);
    var driver: runtime.RoundDriver = .{
        .engine = .{
            .allocator = allocator,
            .io = io,
            .store = physical.service(),
            .actions = actions.service(),
            .clock = .{ .context = null, .now_ms = Fixture.now },
            .digest = .standard,
            .random = random.random(),
            .policy = .{ .initial_ms = 1, .max_ms = 1, .factor = 1, .max_attempts = 1 },
            .observer = .{ .context = null, .transition = Fixture.observe },
        },
        .registry = .{ .context = &fixture, .resolve = Fixture.resolve },
    };
    var line: trampoline.Runtime = .{
        .allocator = allocator,
        .io = io,
        .store = physical.service(),
        .digest = .standard,
        .driver = driver.service(),
        .clock = .{ .context = null, .now_ms = Fixture.now },
    };
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const payload = try wire.object(memory.allocator(), &.{.{ .name = "input", .value = wire.str("task") }});
    const root = "trellis-lineage-fixture";
    try std.testing.expectEqual(.running, try line.start(owned.declaration.startOptions(root, payload)));
    try std.testing.expectEqual(.running, try line.advance(root));
    try std.testing.expectEqual(.running, try line.advance(root));
    {
        var state = try line.poll(root);
        defer state.deinit();
        try std.testing.expectEqual(@as(u64, 1), state.parsed.value.round);
    }
    try std.testing.expectEqual(@as(usize, 1), fixture.author_calls);
    const reopened = try temporary.dir.openDir(io, ".", .{ .iterate = true });
    defer reopened.close(io);
    const rebuilt: engine_store.FileStore = .{ .directory = reopened, .digest = .standard };
    driver.engine.store = rebuilt.service();
    line.store = rebuilt.service();
    var status: trampoline.Status = .running;
    for (0..32) |_| {
        status = try line.advance(root);
        if (status != .running) break;
    }
    try std.testing.expectEqual(.completed, status);
    var settled = try line.poll(root);
    defer settled.deinit();
    const result = settled.parsed.value.value;
    const rounds = result.object.get("rounds").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), rounds.len);
    try std.testing.expectEqual(@as(i64, 0), result.object.get("remaining").?.integer);
    try std.testing.expectEqualStrings("second", rounds[0].object.get("result").?.array.items[1].array.items[0].string);
    try std.testing.expectEqualStrings("third", rounds[1].object.get("result").?.string);
    try std.testing.expectEqual(@as(usize, 1), fixture.author_calls);
    try std.testing.expectEqual(@as(usize, 3), fixture.leaf_calls);
    try std.testing.expectEqual(@as(usize, 2), fixture.continued);
    try std.testing.expectEqual(.completed, try line.advance(root));
    try std.testing.expectEqual(@as(usize, 3), fixture.leaf_calls);
}
