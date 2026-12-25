//! Expand a literal tree under one shared fuel, depth, and fan-out envelope.
const std = @import("std");
const common = @import("common.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const Envelope = @import("trellis.zig").Envelope;
/// The envelope left once this call is paid for: fuel after it, and depth below it.
pub const Call = struct { input: Json, envelope: Envelope };

pub const Options = struct {
    envelope: Envelope,
    /// A nested recursion may only narrow the envelope it was given.
    parent: ?Envelope = null,
    child: common.Member(Call),
};

/// A value with an `input` key is a branch and may carry `children`. Anything else is a leaf.
/// The whole tree is admitted before the first call. A branch's children start together once
/// its own call succeeds, and the branch settles with their values under `child-N`.
pub fn run(runtime: common.Runtime, input: Json, options: Options) Allocator.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, input, options);
    return result;
}

const Node = struct {
    call: Call,
    parent: ?usize,
    position: usize,
    children: []usize = &.{},
    value: Json = .null,
    settled: usize = 0,
};

fn refuse(message: []const u8) common.Exit {
    return common.refuse(.recursion_bound, message);
}

fn refusal(arena: Allocator, options: Options) Allocator.Error!?common.Exit {
    const envelope = options.envelope;
    if (!envelope.valid()) return refuse("Recursion bounds must be positive safe integers");
    const parent = options.parent orelse return null;
    inline for (.{ "fuel", "depth", "fanout" }) |field| {
        const value = @field(parent, field);
        if (!common.isPositive(value)) return refuse(try std.fmt.allocPrint(
            arena,
            "Recursion parent " ++ field ++ " must be a positive safe integer, received {d}",
            .{value},
        ));
    }
    if (envelope.fuel > parent.fuel or envelope.depth > parent.depth or envelope.fanout > parent.fanout) {
        return refuse("Nested recursion may attenuate but cannot widen its parent envelope");
    }
    return null;
}

const Admission = union(enum) { nodes: []Node, refused: common.Exit };

fn admit(arena: Allocator, input: Json, envelope: Envelope) Allocator.Error!Admission {
    const Visit = struct { value: Json, depth: usize, parent: ?usize = null, position: usize = 0 };
    var nodes: std.ArrayList(Node) = .empty;
    var stack: std.ArrayList(Visit) = .empty;
    try stack.append(arena, .{ .value = input, .depth = envelope.depth });
    while (stack.pop()) |item| {
        if (nodes.items.len == envelope.fuel) return .{ .refused = refuse("Recursion fuel is exhausted") };
        const own = common.get(item.value, "input");
        const declared = if (own == null) null else item.value.object.get("children");
        const children: []const Json = if (declared) |value| switch (value) {
            .array => |list| list.items,
            else => return .{ .refused = refuse(try std.fmt.allocPrint(
                arena,
                "Recursive branch children must be an array when present, received {s}",
                .{typeName(value)},
            )) },
        } else &.{};
        if (children.len > envelope.fanout) {
            return .{ .refused = refuse("Recursive child fan-out exceeds the envelope") };
        }
        if (children.len > 0 and item.depth <= 1) {
            return .{ .refused = refuse("Recursive child depth exceeds the envelope") };
        }
        const index = nodes.items.len;
        try nodes.append(arena, .{
            .call = .{ .input = own orelse item.value, .envelope = .{
                .fuel = envelope.fuel - index - 1,
                .depth = item.depth - 1,
                .fanout = envelope.fanout,
            } },
            .parent = item.parent,
            .position = item.position,
            .children = try arena.alloc(usize, children.len),
        });
        if (item.parent) |parent| nodes.items[parent].children[item.position] = index;
        var position = children.len;
        while (position > 0) {
            position -= 1;
            try stack.append(arena, .{
                .value = children[position],
                .depth = item.depth - 1,
                .parent = index,
                .position = position,
            });
        }
    }
    return .{ .nodes = nodes.items };
}

fn typeName(value: Json) []const u8 {
    return switch (value) {
        .bool => "boolean",
        .integer, .float, .number_string => "number",
        .string => "string",
        .null, .object, .array => "object",
    };
}

fn execute(arena: Allocator, io: std.Io, input: Json, options: Options) Allocator.Error!common.Exit {
    if (try refusal(arena, options)) |exit| return exit;
    const nodes = switch (try admit(arena, input, options.envelope)) {
        .nodes => |nodes| nodes,
        .refused => |exit| return exit,
    };
    var work: Expansion = .{ .arena = arena, .io = io, .child = options.child, .nodes = nodes };
    var pending: Expansion.Pending = .init(io, try arena.alloc(Expansion.Event, nodes.len));
    defer pending.cancelDiscard();
    work.start(&pending, 0);
    while (true) {
        const finished = (pending.await() catch return .interrupted).finished;
        const exit = try finished.exit;
        if (exit != .success) return exit;
        const children = nodes[finished.index].children;
        for (children) |child| {
            if (work.ended.load(.acquire)) break;
            work.start(&pending, child);
        }
        if (children.len > 0) continue;
        if (try settle(arena, nodes, finished.index, exit.success)) |value| return .{ .success = value };
    }
}

const Expansion = struct {
    arena: Allocator,
    io: std.Io,
    child: common.Member(Call),
    nodes: []const Node,
    /// Set by a call that did not succeed. A call run inline may have taken the run's own
    /// cancellation with it, so waiting for its report would let a sibling start first.
    ended: std.atomic.Value(bool) = .init(false),

    const Finished = struct { index: usize, exit: Allocator.Error!common.Exit };
    const Event = union(enum) { finished: Finished };
    const Pending = std.Io.Select(Event);

    fn start(work: *Expansion, pending: *Pending, index: usize) void {
        // Inline is the fallback of a host without a worker to spare.
        pending.concurrent(.finished, call, .{ work, index }) catch
            pending.async(.finished, call, .{ work, index });
    }

    fn call(work: *Expansion, index: usize) Finished {
        const outcome = work.child.call(work.arena, work.io, work.nodes[index].call);
        if (outcome) |exit| {
            if (exit != .success) work.ended.store(true, .release);
        } else |_| work.ended.store(true, .release);
        return .{ .index = index, .exit = outcome };
    }
};

/// Records a finished subtree and completes every ancestor whose last child it was.
fn settle(arena: Allocator, nodes: []Node, leaf: usize, output: Json) Allocator.Error!?Json {
    var index = leaf;
    var value = output;
    while (true) {
        nodes[index].value = value;
        const parent = &nodes[nodes[index].parent orelse return value];
        parent.settled += 1;
        if (parent.settled < parent.children.len) return null;
        var branch: std.json.ObjectMap = .empty;
        try branch.ensureTotalCapacity(arena, parent.children.len);
        for (parent.children, 0..) |child, position| {
            branch.putAssumeCapacity(try std.fmt.allocPrint(arena, "child-{d}", .{position}), nodes[child].value);
        }
        value = .{ .object = branch };
        index = nodes[index].parent.?;
    }
}

test "a call that ends the recursion admits no sibling on a host without workers" {
    const Case = struct {
        calls: usize = 0,

        fn child(ptr: ?*anyopaque, _: Allocator, _: std.Io, _: Call) common.MemberError!common.Exit {
            const case: *@This() = @ptrCast(@alignCast(ptr.?));
            case.calls += 1;
            return if (case.calls == 1) .{ .success = .null } else error.Canceled;
        }
    };
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{ .async_limit = .nothing, .concurrent_limit = .nothing });
    defer threaded.deinit();
    var tree = try std.json.parseFromSlice(Json, std.testing.allocator, "{\"input\":0,\"children\":[1,2]}", .{});
    defer tree.deinit();
    var case: Case = .{};
    var result = try run(.{ .allocator = std.testing.allocator, .io = threaded.io() }, tree.value, .{
        .envelope = .{ .fuel = 3, .depth = 2, .fanout = 2 },
        .child = .{ .context = &case, .run = Case.child },
    });
    defer result.deinit();
    try std.testing.expect(result.exit == .interrupted);
    try std.testing.expectEqual(2, case.calls);
}
