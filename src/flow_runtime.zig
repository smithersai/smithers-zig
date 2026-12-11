//! Composition of authored flow declarations with the durable plan and lineage runtimes.
const std = @import("std");
const capability = @import("capability.zig");
const engine = @import("engine.zig");
const flow = @import("flow.zig");
const trampoline = @import("trampoline.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Definition = struct {
    flow: flow.Flow,
    /// Converts a validated success value into an authored settlement. A value with a similar JSON shape is ordinary data.
    settle: ?*const fn (?*anyopaque, Allocator, Json) trampoline.Error!trampoline.Outcome = null,
};

pub const Registry = struct {
    context: ?*anyopaque,
    resolve: *const fn (?*anyopaque, []const u8) ?Definition,
};

pub const RoundDriver = struct {
    engine: engine.Runtime,
    registry: Registry,

    pub fn service(driver: *RoundDriver) trampoline.Driver {
        return .{ .context = driver, .advance = advance };
    }

    fn advance(context: ?*anyopaque, allocator: Allocator, io: std.Io, request: trampoline.Request) trampoline.Error!trampoline.Outcome {
        const driver: *const RoundDriver = @ptrCast(@alignCast(context orelse return error.InvalidLineage));
        const definition = driver.registry.resolve(driver.registry.context, request.flow) orelse return error.FlowNotRegistered;
        const declaration = definition.flow;
        if (!std.mem.eql(u8, declaration.tag, request.flow)) return error.FlowNotRegistered;

        var inner = driver.engine;
        inner.io = io;
        const groups = try parseGroups(allocator, request.ceilings);
        var guards: ScopedActions = .{ .groups = groups, .delegate = inner.actions };
        inner.actions = .{ .context = &guards, .run = ScopedActions.dispatch };

        const payload = declaration.encode_payload(declaration.context, allocator, io, request.payload) catch |err| {
            return convertError(err);
        };
        var compiled = declaration.body(declaration.context, inner.allocator, io, inner.digest, payload) catch |err| {
            return convertError(err);
        };
        defer compiled.deinit();
        if (!std.mem.eql(u8, compiled.flow, request.flow)) return error.InvalidLineage;
        _ = inner.admit(request.id, compiled, payload) catch |err| return convertError(err);
        if (request.wake_value) |value| {
            try deliverWake(&inner, request.id, request.wake_token orelse return error.InvalidLineage, value);
        }
        const status = inner.advance(request.id, compiled) catch |err| return convertError(err);
        if (status == .running or status == .pending) return .running;
        return settled(allocator, inner, definition, request.id);
    }
};

fn settled(allocator: Allocator, runtime: engine.Runtime, definition: Definition, id: []const u8) trampoline.Error!trampoline.Outcome {
    var execution = runtime.poll(id) catch |err| return convertError(err);
    defer execution.deinit();
    const state = execution.state;
    return switch (state.status) {
        .pending, .running => .running,
        .cancelled => .{ .failed = .{ .string = "cancelled" } },
        .failed => .{ .failed = try detached(allocator, state.failure orelse .null) },
        .suspended => parked: {
            const wait = state.waiting orelse return error.InvalidLineage;
            break :parked .{ .park = .{
                .reason = try allocator.dupe(u8, wait.reason),
                .token = if (wait.token) |token| try allocator.dupe(u8, token) else null,
                .wake_at_ms = wait.wakeAt,
            } };
        },
        .completed => done: {
            const value = try detached(allocator, state.result orelse .null);
            if (definition.settle) |convert| break :done try convert(definition.flow.context, allocator, value);
            break :done .{ .done = value };
        },
    };
}

fn deliverWake(runtime: *engine.Runtime, id: []const u8, granted: []const u8, value: Json) trampoline.Error!void {
    var execution = runtime.poll(id) catch |err| return convertError(err);
    defer execution.deinit();
    const wait = execution.state.waiting orelse return;
    const token = wait.token orelse return;
    if (!std.mem.eql(u8, granted, token)) return;
    runtime.wake(id, token, value) catch |err| switch (err) {
        // Another follower already delivered the same wake.
        error.StaleWait => return,
        else => return convertError(err),
    };
}

fn detached(arena: Allocator, value: Json) trampoline.Error!Json {
    const bytes = try std.json.Stringify.valueAlloc(arena, value, .{});
    defer arena.free(bytes);
    return std.json.parseFromSliceLeaky(Json, arena, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidLineage,
    };
}

const Group = []const capability.CapabilityPattern;

fn parseGroups(arena: Allocator, ceilings: []const trampoline.Ceiling) trampoline.Error![]const Group {
    const groups = try arena.alloc(Group, ceilings.len);
    for (ceilings, groups) |ceiling, *group| {
        const typed = try arena.alloc(capability.CapabilityPattern, ceiling.len);
        for (ceiling, typed) |pattern, *item| item.* = capability.parsePattern(pattern) catch return error.InvalidLineage;
        group.* = typed;
    }
    return groups;
}

const ScopedActions = struct {
    groups: []const Group,
    delegate: engine.Actions,

    fn dispatch(context: ?*anyopaque, allocator: Allocator, io: std.Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
        const self: *const ScopedActions = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
        for (request.step.material.capabilities) |claim| {
            const requested = capability.parsePattern(claim) catch return error.CapabilityOutsideGrant;
            for (self.groups) |group| {
                for (group) |grant| {
                    if (capability.subsumes(grant, requested)) break;
                } else return error.CapabilityOutsideGrant;
            }
        }
        return self.delegate.run(self.delegate.context, allocator, io, request);
    }
};

fn convertError(err: flow.FlowError) trampoline.Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.CommitUncertain => error.CommitUncertain,
        error.RevisionConflict => error.RevisionConflict,
        error.StoreUnavailable => error.StoreUnavailable,
        error.ExecutionIdentityConflict => error.LineageConflict,
        else => error.InvalidLineage,
    };
}

test "child capability ceiling cannot widen the enclosing flow permissions" {
    const plan = @import("plan.zig");
    const Harness = struct {
        fn dispatch(_: ?*anyopaque, _: Allocator, _: std.Io, _: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            return .{ .success = .null };
        }
    };
    const allocator = std.testing.allocator;
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    var compiled = try plan.compile(allocator, .standard, .{ .plan_id = "cap", .flow = "f", .nodes = &.{.{
        .id = "read",
        .material = .{ .body = .null, .capabilities = &.{"fs:read:private"} },
    }} });
    defer compiled.deinit();
    var guards: ScopedActions = .{
        .groups = try parseGroups(scratch.allocator(), &.{ &.{"fs:read:**"}, &.{"fs:read:public"} }),
        .delegate = .{ .context = null, .run = Harness.dispatch },
    };
    const request: engine.ActionRequest = .{
        .execution_id = "run",
        .step = &compiled.nodes[0],
        .attempt = 1,
        .lease_until_ms = 1000,
        .payload = .null,
        .input = &.{},
        .resume_value = null,
    };
    try std.testing.expectError(error.CapabilityOutsideGrant, ScopedActions.dispatch(&guards, allocator, std.testing.io, request));
}
