//! Resolves every declared action before admitting execution of a pinned plan.
const std = @import("std");
const implementations = @import("action_implementations.zig");
const engine = @import("engine.zig");
const keys = @import("keys.zig");
const plan = @import("plan.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Error = Allocator.Error || Io.Cancelable || error{
    IncompleteGraph,
    UnresolvedAction,
    MissingImplementationVersion,
    ImplementationVersionMismatch,
};

pub const Issue = struct {
    pub const tag = "@smthrs/flow/InterpreterError";
    pub const Code = enum {
        incomplete_graph,
        unresolved_action,
        missing_implementation_version,
        implementation_version_mismatch,
    };
    code: Code,
    flow: []const u8,
    node: []const u8,
};

pub const Declaration = struct {
    action: []const u8,
    implementation_version: ?[]const u8 = null,
    has_idempotency_key: bool = false,
};

pub const Declarations = struct {
    context: ?*anyopaque,
    /// Resolves the authored declaration carried by a node. A returned null
    /// selects the caller's non-action driver.
    declaration: *const fn (?*anyopaque, Allocator, Io, *const plan.PlanNode) Error!?Declaration,
};

const Entry = struct {
    key: keys.StoredKey,
    lease: ?implementations.Lease,
};

pub const Prepared = struct {
    arena: std.heap.ArenaAllocator,
    entries: std.StringHashMapUnmanaged(Entry),
    driver: ?engine.Actions,

    pub fn deinit(prepared: *Prepared) void {
        var iter = prepared.entries.valueIterator();
        while (iter.next()) |entry| if (entry.lease) |*lease| {
            lease.release();
        };
        prepared.arena.deinit();
        prepared.* = undefined;
    }

    pub fn actions(prepared: *Prepared) engine.Actions {
        return .{ .context = prepared, .run = dispatch };
    }

    fn dispatch(context: ?*anyopaque, allocator: Allocator, io: Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
        const prepared: *const Prepared = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
        try io.checkCancel();
        const entry = prepared.entries.get(request.step.id) orelse return error.ExecutionIdentityConflict;
        if (!std.mem.eql(u8, &entry.key.hash, &request.step.key.hash)) return error.ExecutionIdentityConflict;
        if (entry.lease) |lease| return lease.run(allocator, io, request);
        const driver = prepared.driver orelse return error.ActionDispatchFailed;
        return driver.run(driver.context, allocator, io, request);
    }
};

/// The optional issue borrows the input plan's strings.
pub fn prepare(allocator: Allocator, io: Io, registry: *implementations.Registry, compiled: plan.Plan, declarations: Declarations, driver: ?engine.Actions, issue: ?*?Issue) Error!Prepared {
    if (issue) |out| out.* = null;
    if (compiled.nodes.len > @import("plan/model.zig").maximum_nodes) return error.IncompleteGraph;
    var prepared: Prepared = .{ .arena = .init(allocator), .entries = .empty, .driver = driver };
    errdefer prepared.deinit();
    const arena = prepared.arena.allocator();
    try prepared.entries.ensureTotalCapacity(arena, @intCast(compiled.nodes.len));
    for (compiled.nodes) |*node| {
        try io.checkCancel();
        if (prepared.entries.contains(node.id)) return refuse(issue, compiled.flow, node.id, .incomplete_graph);
        const key = try arena.dupe(u8, node.id);
        const declared = declarations.declaration(declarations.context, arena, io, node) catch |err| {
            if (err == error.IncompleteGraph) return refuse(issue, compiled.flow, node.id, .incomplete_graph);
            return err;
        };
        const lease: ?implementations.Lease = if (declared) |reference|
            try resolve(registry, compiled.flow, node.*, reference, issue)
        else if (driver == null)
            return refuse(issue, compiled.flow, node.id, .incomplete_graph)
        else
            null;
        prepared.entries.putAssumeCapacityNoClobber(key, .{ .key = node.key, .lease = lease });
    }
    return prepared;
}

fn resolve(registry: *implementations.Registry, flow: []const u8, node: plan.PlanNode, reference: Declaration, issue: ?*?Issue) Error!implementations.Lease {
    var lease = registry.acquire(reference.action) orelse return refuse(issue, flow, node.id, .unresolved_action);
    errdefer lease.release();
    if (node.material.kind == .sealed and reference.has_idempotency_key and reference.implementation_version == null)
        return refuse(issue, flow, node.id, .missing_implementation_version);
    const declared = reference.implementation_version;
    const actual = lease.version();
    if ((declared == null) != (actual == null)) return refuse(issue, flow, node.id, .implementation_version_mismatch);
    if (declared) |version| if (!std.mem.eql(u8, version, actual.?))
        return refuse(issue, flow, node.id, .implementation_version_mismatch);
    return lease;
}

fn refuse(issue: ?*?Issue, flow: []const u8, node: []const u8, code: Issue.Code) Error {
    if (issue) |out| out.* = .{ .flow = flow, .node = node, .code = code };
    return switch (code) {
        .incomplete_graph => error.IncompleteGraph,
        .unresolved_action => error.UnresolvedAction,
        .missing_implementation_version => error.MissingImplementationVersion,
        .implementation_version_mismatch => error.ImplementationVersionMismatch,
    };
}

test "action plans resolve and pin every implementation before durable dispatch" {
    const Fixture = struct {
        version: ?[]const u8 = null,
        called: usize = 0,

        fn declare(context: ?*anyopaque, _: Allocator, _: Io, node: *const plan.PlanNode) Error!?Declaration {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.IncompleteGraph));
            if (node.material.body != .string) return error.IncompleteGraph;
            const tag = node.material.body.string;
            const keyed = std.mem.eql(u8, tag, "step/b");
            return .{ .action = tag, .has_idempotency_key = keyed, .implementation_version = if (keyed) fixture.version else null };
        }

        fn run(context: ?*anyopaque, _: Allocator, _: Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
            fixture.called += 1;
            if (request.input.len == 0) return .{ .success = .{ .integer = 3 } };
            const first = request.input[0] orelse return error.ActionDispatchFailed;
            if (first != .integer or first.integer != 3) return error.ActionDispatchFailed;
            return .{ .success = .{ .integer = 7 } };
        }

        fn replaced(_: ?*anyopaque, _: Allocator, _: Io, _: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            return error.ActionDispatchFailed;
        }

        fn now(_: ?*anyopaque, _: Io) i64 {
            return 100;
        }

        fn observe(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const scope = @import("scope.zig");
    var fixture: Fixture = .{};
    var registry = implementations.Registry.init(allocator, io);
    defer registry.deinit() catch |err| std.log.err("Closing plan test registry failed {t}", .{err});
    var owner = scope.Scope.init(allocator, io, .sequential);
    defer {
        var report = owner.close(.success);
        report.deinit();
    }
    const a: implementations.Implementation = .{
        .name = "step/a",
        .actions = .{ .context = &fixture, .run = Fixture.run },
    };
    const b: implementations.Implementation = .{
        .name = "step/b",
        .implementation_version = "v1",
        .actions = .{ .context = &fixture, .run = Fixture.run },
    };
    try registry.add(&owner, &a, false);
    var compiled = try plan.compile(allocator, .standard, .{
        .flow = "fixture",
        .plan_id = "fixture",
        .nodes = &.{
            .{ .id = "a", .material = .{ .body = .{ .string = a.name } } },
            .{ .id = "b", .material = .{ .body = .{ .string = b.name }, .inputs = &.{.{ .ref = .{ .from = "a" } }} } },
        },
    });
    defer compiled.deinit();
    const declarations: Declarations = .{ .context = &fixture, .declaration = Fixture.declare };
    var issue: ?Issue = null;
    try std.testing.expectError(error.UnresolvedAction, prepare(allocator, io, &registry, compiled, declarations, null, &issue));
    try std.testing.expectEqualStrings("b", issue.?.node);
    try registry.add(&owner, &b, false);
    try std.testing.expectError(error.MissingImplementationVersion, prepare(allocator, io, &registry, compiled, declarations, null, &issue));
    fixture.version = "v0";
    try std.testing.expectError(error.ImplementationVersionMismatch, prepare(allocator, io, &registry, compiled, declarations, null, &issue));
    try std.testing.expectEqual(@as(usize, 0), fixture.called);
    fixture.version = "v1";
    var prepared = try prepare(allocator, io, &registry, compiled, declarations, null, &issue);
    defer prepared.deinit();
    try std.testing.expect(issue == null);
    const swapped: implementations.Implementation = .{
        .name = "step/b",
        .implementation_version = "v1",
        .actions = .{ .context = null, .run = Fixture.replaced },
    };
    try registry.add(&owner, &swapped, true);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: @import("engine_store.zig").FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var prng = std.Random.DefaultPrng.init(3);
    const runtime: engine.Runtime = .{
        .allocator = allocator,
        .io = io,
        .store = store.service(),
        .actions = prepared.actions(),
        .clock = .{ .context = null, .now_ms = Fixture.now },
        .digest = .standard,
        .random = prng.random(),
        .policy = .{ .initial_ms = 1, .factor = 1, .max_ms = 1 },
        .observer = .{ .context = null, .transition = Fixture.observe },
    };
    try std.testing.expectEqual(.pending, try runtime.admit("run", compiled, .null));
    try std.testing.expectEqual(.pending, try runtime.advance("run", compiled));
    try std.testing.expectEqual(.completed, try runtime.advance("run", compiled));
    var finished = try runtime.poll("run");
    defer finished.deinit();
    try std.testing.expectEqual(@as(i64, 7), finished.state.result.?.integer);
    try std.testing.expectEqual(@as(usize, 2), fixture.called);
}
