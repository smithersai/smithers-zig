//! Bounded admission of data-only agent, sequence, and parallel plans.
const std = @import("std");
const common = @import("common.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const TrellisErrorCode = enum { invalid_envelope, invalid_plan, depth_exceeded, fanout_exceeded, fuel_exhausted };
pub const TrellisError = struct {
    code: TrellisErrorCode,
    path: []const u8,
    message: []const u8,

    pub const tag = "flows/patterns/TrellisError";

    pub fn toValue(failure: TrellisError, allocator: Allocator) Allocator.Error!Json {
        return common.object(allocator, &.{
            .{ .name = "_tag", .value = .{ .string = tag } },
            .{ .name = "code", .value = .{ .string = @tagName(failure.code) } },
            .{ .name = "path", .value = .{ .string = failure.path } },
            .{ .name = "message", .value = .{ .string = failure.message } },
        });
    }
};

pub const Envelope = struct {
    fuel: usize,
    depth: usize,
    fanout: usize,

    pub fn valid(envelope: Envelope) bool {
        return common.isPositive(envelope.fuel) and common.isPositive(envelope.depth) and common.isPositive(envelope.fanout);
    }
};

pub const Leaf = struct { goal: []const u8, seat: ?[]const u8 = null, path: []const u8 };
pub const Node = struct {
    path: []const u8,
    parent: ?usize,
    position: usize,
    body: union(enum) { agent: Leaf, sequence: []const usize, parallel: []const usize },

    pub fn children(node: Node) []const usize {
        return switch (node.body) {
            .agent => &.{},
            .sequence, .parallel => |members| members,
        };
    }
};

pub const Tree = struct {
    arena: std.heap.ArenaAllocator,
    nodes: []const Node,
    leaves: []const Leaf,
    refusals: []const TrellisError,

    pub fn deinit(tree: *Tree) void {
        tree.arena.deinit();
        tree.* = undefined;
    }
};

pub fn validate(allocator: Allocator, value: Json, envelope: Envelope) Allocator.Error!Tree {
    return measure(allocator, value, envelope, false);
}

pub fn admit(allocator: Allocator, value: Json, envelope: Envelope) Allocator.Error!Tree {
    return measure(allocator, value, envelope, true);
}

fn measure(allocator: Allocator, value: Json, envelope: Envelope, first_only: bool) Allocator.Error!Tree {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const pass = try measureInto(arena.allocator(), allocator, value, envelope, first_only);
    return .{
        .arena = arena,
        .nodes = if (pass.refusals.items.len == 0) pass.nodes.items else &.{},
        .leaves = if (pass.refusals.items.len == 0) pass.leaves.items else &.{},
        .refusals = pass.refusals.items,
    };
}

fn measureInto(owner: Allocator, transient: Allocator, value: Json, envelope: Envelope, first_only: bool) Allocator.Error!Pass {
    var pass: Pass = .{ .allocator = owner, .envelope = envelope };
    if (!envelope.valid()) {
        try pass.add(.invalid_envelope, "root", "Trellis envelope fuel, depth, and fanout must be positive safe integers");
    } else {
        var temp: std.heap.ArenaAllocator = .init(transient);
        defer temp.deinit();
        try pass.visit(temp.allocator(), value, first_only);
    }
    return pass;
}

const Kind = enum { agent, sequence, parallel };
const Visit = struct {
    value: Json,
    path: []const u8,
    depth: usize,
    parent: ?usize = null,
    position: usize = 0,
    slot: ?*usize = null,
};

const Pending = union(enum) { visit: Visit, leave: [*][]const u8 };

const Pass = struct {
    allocator: Allocator,
    envelope: Envelope,
    nodes: std.ArrayList(Node) = .empty,
    leaves: std.ArrayList(Leaf) = .empty,
    refusals: std.ArrayList(TrellisError) = .empty,

    fn visit(pass: *Pass, transient: Allocator, value: Json, first_only: bool) Allocator.Error!void {
        var stack: std.ArrayList(Pending) = .empty;
        var ancestors: std.AutoHashMapUnmanaged([*][]const u8, void) = .empty;
        try stack.append(transient, .{ .visit = .{ .value = value, .path = "root", .depth = 1 } });
        while (stack.pop()) |pending| {
            if (first_only and pass.refusals.items.len != 0) break;
            switch (pending) {
                .leave => |object| _ = ancestors.remove(object),
                .visit => |item| try pass.enter(transient, item, &ancestors, &stack, first_only),
            }
        }
        if (pass.refusals.items.len == 0 and pass.leaves.items.len > pass.envelope.fuel) {
            try pass.add(.fuel_exhausted, "root", try std.fmt.allocPrint(pass.allocator, "Plan needs {d} leaf calls but only {d} fuel remains", .{
                pass.leaves.items.len, pass.envelope.fuel,
            }));
        }
    }

    fn enter(pass: *Pass, transient: Allocator, item: Visit, ancestors: *std.AutoHashMapUnmanaged([*][]const u8, void), stack: *std.ArrayList(Pending), first_only: bool) Allocator.Error!void {
        const kind = shape(item.value) orelse {
            try pass.add(.invalid_plan, item.path, "A plan node must be exactly one of agent, sequence, or parallel");
            return;
        };
        const object = item.value.object.keys().ptr;
        if (ancestors.contains(object)) {
            try pass.add(.invalid_plan, item.path, "A plan node must not contain a cycle");
            return;
        }
        if (item.depth > pass.envelope.depth) {
            try pass.add(.depth_exceeded, item.path, try std.fmt.allocPrint(pass.allocator, "Plan depth {d} exceeds the envelope depth {d}", .{
                item.depth, pass.envelope.depth,
            }));
            return;
        }
        const body = item.value.object.values()[0];
        if (kind == .agent) return pass.agent(item, body, first_only);
        if (body != .array) {
            const path = try std.fmt.allocPrint(pass.allocator, "{s}.{s}", .{ item.path, @tagName(kind) });
            try pass.add(.invalid_plan, path, try std.fmt.allocPrint(pass.allocator, "{s} must be an array", .{@tagName(kind)}));
            return;
        }
        const children = body.array.items;
        if (children.len == 0) {
            try pass.add(.invalid_plan, item.path, try std.fmt.allocPrint(pass.allocator, "{s} must hold at least one member", .{@tagName(kind)}));
            return;
        }
        if (children.len > pass.envelope.fanout) {
            try pass.add(.fanout_exceeded, item.path, try std.fmt.allocPrint(pass.allocator, "{s} declares {d} members, above the envelope fan-out {d}", .{
                @tagName(kind), children.len, pass.envelope.fanout,
            }));
            return;
        }
        const slots = try pass.allocator.alloc(usize, children.len);
        const index = try pass.node(item, if (kind == .sequence) .{ .sequence = slots } else .{ .parallel = slots });
        try ancestors.put(transient, object, {});
        try stack.append(transient, .{ .leave = object });
        var position = children.len;
        while (position != 0) {
            position -= 1;
            try stack.append(transient, .{ .visit = .{
                .value = children[position],
                .path = try std.fmt.allocPrint(pass.allocator, "{s}.{s}[{d}]", .{ item.path, @tagName(kind), position }),
                .depth = item.depth + 1,
                .parent = index,
                .position = position,
                .slot = &slots[position],
            } });
        }
    }

    fn agent(pass: *Pass, item: Visit, raw: Json, first_only: bool) Allocator.Error!void {
        if (raw != .object) {
            try pass.add(.invalid_plan, try std.fmt.allocPrint(pass.allocator, "{s}.agent", .{item.path}), "agent must be an object");
            return;
        }
        const before = pass.refusals.items.len;
        const goal = raw.object.get("goal") orelse .null;
        if (goal != .string or goal.string.len == 0 or !std.unicode.utf8ValidateSlice(goal.string)) {
            try pass.add(.invalid_plan, try std.fmt.allocPrint(pass.allocator, "{s}.agent.goal", .{item.path}), "agent.goal must be a non-empty string");
            if (first_only) return;
        }
        const seat = raw.object.get("seat");
        if (seat) |value| {
            if (value != .string or !std.unicode.utf8ValidateSlice(value.string))
                try pass.add(.invalid_plan, try std.fmt.allocPrint(pass.allocator, "{s}.agent.seat", .{item.path}), "agent.seat must be a string");
        }
        if (pass.refusals.items.len != before) return;
        const leaf: Leaf = .{
            .path = item.path,
            .goal = try pass.allocator.dupe(u8, goal.string),
            .seat = if (seat) |value| try pass.allocator.dupe(u8, value.string) else null,
        };
        try pass.leaves.append(pass.allocator, leaf);
        _ = try pass.node(item, .{ .agent = leaf });
    }

    fn node(pass: *Pass, item: Visit, body: @FieldType(Node, "body")) Allocator.Error!usize {
        const index = pass.nodes.items.len;
        try pass.nodes.append(pass.allocator, .{ .path = item.path, .parent = item.parent, .position = item.position, .body = body });
        if (item.slot) |slot| slot.* = index;
        return index;
    }

    fn add(pass: *Pass, code: TrellisErrorCode, path: []const u8, message: []const u8) Allocator.Error!void {
        try pass.refusals.append(pass.allocator, .{ .code = code, .path = path, .message = message });
    }
};

fn shape(value: Json) ?Kind {
    if (value != .object or value.object.count() != 1) return null;
    return std.meta.stringToEnum(Kind, value.object.keys()[0]);
}

test "Trellis admits a detached plan in exact leaf order and accounts for fuel as a unit" {
    const allocator = std.testing.allocator;
    var parsed = try std.json.parseFromSlice(Json, allocator,
        \\{"parallel":[{"sequence":[{"agent":{"goal":"one"}},{"agent":{"goal":"two","seat":"slow"}}]},{"agent":{"goal":"three"}}]}
    , .{});
    const envelope: Envelope = .{ .depth = 3, .fanout = 2, .fuel = 3 };
    var tree = try validate(allocator, parsed.value, envelope);
    defer tree.deinit();
    var refused = try validate(allocator, parsed.value, .{ .depth = 3, .fanout = 2, .fuel = 2 });
    defer refused.deinit();
    parsed.deinit();
    try std.testing.expectEqual(@as(usize, 0), tree.refusals.len);
    try std.testing.expectEqual(@as(usize, 3), tree.leaves.len);
    try std.testing.expectEqualStrings("root.parallel[0].sequence[1]", tree.leaves[1].path);
    try std.testing.expectEqualStrings("slow", tree.leaves[1].seat.?);
    try std.testing.expectEqualStrings("three", tree.leaves[2].goal);
    try std.testing.expectEqual(TrellisErrorCode.fuel_exhausted, refused.refusals[0].code);
    try std.testing.expectEqual(@as(usize, 0), refused.nodes.len);
}

pub const ExecuteOptions = struct {
    leaf: common.Member(Leaf),
    concurrency: usize,
};

/// Runs one admitted plan. Every branch shares the same leaf budget, and
/// arrays settle in source order regardless of which parallel branch finishes first.
pub fn execute(runtime: common.Runtime, value: Json, options: ExecuteOptions) Allocator.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    const owner = result.allocator();
    if (!common.isPositive(options.concurrency)) {
        const refusal: TrellisError = .{
            .code = .invalid_envelope,
            .path = "root",
            .message = try std.fmt.allocPrint(owner, "Trellis concurrency must be a positive safe integer, received {d}", .{options.concurrency}),
        };
        result.exit = .{ .failure = try refusal.toValue(owner) };
        return result;
    }
    // Use the run arena for the detached plan too. Leaves can return values
    // borrowing fields of their admitted input, and their result owns them.
    const measured = try measureInto(owner, runtime.allocator, value, .{
        .fuel = common.max_safe_integer,
        .depth = common.max_safe_integer,
        .fanout = common.max_safe_integer,
    }, true);
    if (measured.refusals.items.len != 0) {
        result.exit = .{ .failure = try measured.refusals.items[0].toValue(owner) };
        return result;
    }
    var work: Execution = .{
        .allocator = runtime.allocator,
        .owner = owner,
        .io = runtime.io,
        .leaf = options.leaf,
        .nodes = measured.nodes.items,
        .bound = @min(options.concurrency, measured.leaves.items.len),
        .settled = try runtime.allocator.alloc(Settled, measured.nodes.items.len),
    };
    defer runtime.allocator.free(work.settled);
    @memset(work.settled, .{});
    defer work.ready.deinit(runtime.allocator);
    result.exit = try work.run();
    return result;
}

const Settled = struct { value: Json = .null, children: usize = 0 };
const Completion = struct { index: usize, outcome: Allocator.Error!common.Exit };
const Outcome = union(enum) { leaf: Completion };
const Io = std.Io;

const Execution = struct {
    allocator: Allocator,
    owner: Allocator,
    io: Io,
    leaf: common.Member(Leaf),
    nodes: []const Node,
    bound: usize,
    settled: []Settled,
    ready: std.ArrayList(usize) = .empty,
    head: usize = 0,
    inflight: usize = 0,
    /// Set by a leaf that did not succeed. A leaf run inline may have taken the run's own
    /// cancellation with it, so waiting for its report would let the next leaf start first.
    ended: std.atomic.Value(bool) = .init(false),

    fn run(work: *Execution) Allocator.Error!common.Exit {
        const slots = try work.allocator.alloc(Outcome, work.bound);
        defer work.allocator.free(slots);
        var pending: Io.Select(Outcome) = .init(work.io, slots);
        defer pending.cancelDiscard();
        try work.ready.append(work.allocator, 0);
        while (true) {
            try work.startReady(&pending);
            if (work.inflight == 0) return common.refuse(.invalid_input, "Trellis plan could not advance");
            const completed = (pending.await() catch return .interrupted).leaf;
            work.inflight -= 1;
            const exit = try completed.outcome;
            switch (exit) {
                .success => |value| if (try work.settle(completed.index, value)) |result| return .{ .success = result },
                else => return exit,
            }
        }
    }

    fn startReady(work: *Execution, pending: *Io.Select(Outcome)) Allocator.Error!void {
        while (work.head < work.ready.items.len) {
            const index = work.ready.items[work.head];
            switch (work.nodes[index].body) {
                .agent => |leaf| {
                    if (work.inflight == work.bound or work.ended.load(.acquire)) break;
                    work.inflight += 1;
                    // Inline is the fallback of a host without a worker to spare.
                    pending.concurrent(.leaf, dispatch, .{ work, index, leaf }) catch
                        pending.async(.leaf, dispatch, .{ work, index, leaf });
                },
                .sequence => |children| try work.ready.append(work.allocator, children[0]),
                .parallel => |children| try work.ready.appendSlice(work.allocator, children),
            }
            work.head += 1;
        }
        if (work.head == work.ready.items.len) {
            work.head = 0;
            work.ready.clearRetainingCapacity();
        }
    }

    fn dispatch(work: *Execution, index: usize, input: Leaf) Completion {
        const outcome = work.leaf.call(work.owner, work.io, input);
        if (outcome) |exit| {
            if (exit != .success) work.ended.store(true, .release);
        } else |_| work.ended.store(true, .release);
        return .{ .index = index, .outcome = outcome };
    }

    fn settle(work: *Execution, child: usize, output: Json) Allocator.Error!?Json {
        var index = child;
        var value = output;
        while (true) {
            work.settled[index].value = value;
            const node = work.nodes[index];
            const parent = node.parent orelse return value;
            const siblings = work.nodes[parent].children();
            const state = &work.settled[parent];
            state.children += 1;
            if (state.children != siblings.len) {
                if (work.nodes[parent].body == .sequence)
                    try work.ready.append(work.allocator, siblings[node.position + 1]);
                return null;
            }
            var gathered: std.json.Array = .init(work.owner);
            try gathered.ensureTotalCapacity(siblings.len);
            for (siblings) |sibling| gathered.appendAssumeCapacity(work.settled[sibling].value);
            value = .{ .array = gathered };
            index = parent;
        }
    }
};

test "Trellis shares one leaf limit across branches and returns plan-ordered arrays" {
    const Fixture = struct {
        active: std.atomic.Value(usize) = .init(0),
        total: std.atomic.Value(usize) = .init(0),
        overlap: Io.Event = .unset,
        first_done: Io.Event = .unset,

        fn run(context: ?*anyopaque, _: Allocator, io: Io, leaf: Leaf) common.MemberError!common.Exit {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            const n = fixture.active.fetchAdd(1, .monotonic) + 1;
            defer _ = fixture.active.fetchSub(1, .monotonic);
            if (n > 2) return common.refuse(.invalid_input, "leaf gate exceeded");
            _ = fixture.total.fetchAdd(1, .monotonic);
            if (n == 2) fixture.overlap.set(io);
            fixture.overlap.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.Timeout => return common.refuse(.invalid_input, "parallel branches did not overlap"),
            };
            if (std.mem.eql(u8, leaf.goal, "one")) fixture.first_done.set(io);
            if (std.mem.eql(u8, leaf.goal, "two") and !fixture.first_done.isSet()) return common.refuse(.invalid_input, "sequence advanced early");
            return .{ .success = .{ .string = leaf.goal } };
        }
    };
    const runtime: common.Runtime = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    var parsed = try std.json.parseFromSlice(Json, runtime.allocator,
        \\{"parallel":[{"sequence":[{"agent":{"goal":"one"}},{"agent":{"goal":"two"}}]},{"agent":{"goal":"three"}},{"agent":{"goal":"four"}}]}
    , .{});
    defer parsed.deinit();
    var fixture: Fixture = .{};
    var run = try execute(runtime, parsed.value, .{ .leaf = .{ .context = &fixture, .run = Fixture.run }, .concurrency = 2 });
    defer run.deinit();
    try std.testing.expectEqual(.success, std.meta.activeTag(run.exit));
    const values = run.exit.success.array.items;
    try std.testing.expectEqualStrings("one", values[0].array.items[0].string);
    try std.testing.expectEqualStrings("two", values[0].array.items[1].string);
    try std.testing.expectEqualStrings("three", values[1].string);
    try std.testing.expectEqualStrings("four", values[2].string);
    try std.testing.expectEqual(@as(usize, 4), fixture.total.load(.monotonic));
}

test "Trellis reports ordered malformed members and rejects cyclic plans before a leaf can run" {
    const Fixture = struct {
        fn run(context: ?*anyopaque, _: Allocator, _: Io, _: Leaf) common.MemberError!common.Exit {
            const count: *usize = @ptrCast(@alignCast(context.?));
            count.* += 1;
            return .{ .success = .null };
        }
    };
    const runtime: common.Runtime = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    var invalid = try std.json.parseFromSlice(Json, runtime.allocator,
        \\{"sequence":[{"agent":{"goal":"","seat":17}},{"parallel":[]}]}
    , .{});
    defer invalid.deinit();
    var measured = try validate(runtime.allocator, invalid.value, .{ .depth = 3, .fanout = 2, .fuel = 2 });
    defer measured.deinit();
    try std.testing.expectEqual(@as(usize, 3), measured.refusals.len);
    try std.testing.expectEqualStrings("root.sequence[0].agent.goal", measured.refusals[0].path);
    try std.testing.expectEqualStrings("root.sequence[0].agent.seat", measured.refusals[1].path);
    try std.testing.expectEqualStrings("root.sequence[1]", measured.refusals[2].path);
    var nodes: std.json.Array = .init(runtime.allocator);
    defer nodes.deinit();
    try nodes.append(.null);
    var root: std.json.ObjectMap = .empty;
    defer root.deinit(runtime.allocator);
    try root.put(runtime.allocator, "parallel", .{ .array = nodes });
    const cycle: Json = .{ .object = root };
    nodes.items[0] = cycle;
    var calls: usize = 0;
    var result = try execute(runtime, cycle, .{ .leaf = .{ .context = &calls, .run = Fixture.run }, .concurrency = 1 });
    defer result.deinit();
    try std.testing.expectEqualStrings(TrellisError.tag, result.exit.failure.object.get("_tag").?.string);
    try std.testing.expectEqualStrings("root.parallel[0]", result.exit.failure.object.get("path").?.string);
    try std.testing.expectEqual(@as(usize, 0), calls);
}

test "a leaf that ends the plan admits no other on a host without workers" {
    const Case = struct {
        calls: usize = 0,

        fn leaf(ptr: ?*anyopaque, _: Allocator, _: Io, _: Leaf) common.MemberError!common.Exit {
            const case: *@This() = @ptrCast(@alignCast(ptr.?));
            case.calls += 1;
            return error.Canceled;
        }
    };
    var threaded: Io.Threaded = .init(std.testing.allocator, .{ .async_limit = .nothing, .concurrent_limit = .nothing });
    defer threaded.deinit();
    var plan = try std.json.parseFromSlice(Json, std.testing.allocator,
        \\{"parallel":[{"agent":{"goal":"a"}},{"agent":{"goal":"b"}}]}
    , .{});
    defer plan.deinit();
    var case: Case = .{};
    var result = try execute(.{ .allocator = std.testing.allocator, .io = threaded.io() }, plan.value, .{
        .leaf = .{ .context = &case, .run = Case.leaf },
        .concurrency = 2,
    });
    defer result.deinit();
    try std.testing.expect(result.exit == .interrupted);
    try std.testing.expectEqual(1, case.calls);
}
