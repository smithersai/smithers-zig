//! Renders a reviewed native Markdown step for an explicitly scoped executor.
const std = @import("std");
const capability = @import("../capability.zig");
const frontmatter = @import("../core/skill.zig");
const crypto = @import("../crypto.zig");
const engine = @import("../engine.zig");
const keys = @import("../keys.zig");
const registry = @import("../registry.zig");
const runs = @import("../run_store.zig");
const json = @import("../rpc/json.zig");
const session = @import("session.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Request = struct {
    execution_id: []const u8,
    step: keys.StoredKey,
    attempt: u64,
    lease_until_ms: i64,
    fence: engine.DispatchFence,
    flow: []const u8,
    seats: []const []const u8,
    prompt: []const u8,
    resume_value: ?json.Json,
    authority: *const capability.CapabilitySet,
};

pub const Executor = struct {
    context: ?*anyopaque,
    /// The host owns model selection and durable idempotency for this step key.
    /// Any model or tool work must remain inside the passed authority.
    run: *const fn (?*anyopaque, Allocator, Io, Request) engine.RuntimeError!engine.ActionOutcome,
};

pub const Action = struct {
    registry: *registry.Registry,
    store: runs.RunStore,
    renderer: session.Renderer,
    executor: Executor,

    pub fn service(action: *Action) engine.Actions {
        return .{ .context = action, .run = dispatch };
    }

    fn dispatch(context: ?*anyopaque, allocator: Allocator, io: Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
        const action: *const Action = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
        const allowed = request.authority orelse return error.CapabilityOutsideGrant;
        const fence = request.fence orelse return error.RevisionConflict;
        try io.checkCancel();
        const fields = json.object(request.step.material.body) catch return error.ActionDispatchFailed;
        const name = json.field(fields, "action") catch return error.ActionDispatchFailed;
        if (!std.mem.eql(u8, name, request.step.id) or request.step.material.placement != null) return error.ActionDispatchFailed;
        const digest = crypto.parseDigest(json.field(fields, "promptDigest") catch return error.ActionDispatchFailed) catch return error.ActionDispatchFailed;

        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        var store = action.store;
        store.io = io;
        store.allocator = arena;
        var current = store.get(request.execution_id) catch |err| return actionError(err);
        defer current.deinit();
        const row = current.row();
        try checkFence(&current, fence);
        const State = struct { flowName: []const u8 };
        const state = std.json.parseFromSliceLeaky(State, arena, row.stateJson, .{ .ignore_unknown_fields = true }) catch |err| return actionError(err);
        if (!std.mem.eql(u8, state.flowName, name)) return error.ExecutionIdentityConflict;
        const launch = row.launch orelse return error.ActionDispatchFailed;
        const review = launch.review orelse return error.ActionDispatchFailed;
        const execution = crypto.parseDigest(review.executionDigest orelse return error.ActionDispatchFailed) catch return error.ActionDispatchFailed;

        var view = action.registry.view() catch |err| return actionError(err);
        defer view.deinit();
        const selected = (view.get(name) catch |err| return actionError(err)).*;
        var body = action.registry.loadBody(arena, selected, execution) catch |err| return actionError(err);
        defer body.deinit(arena);
        const measured = try store.digest.digest(frontmatter.splitFrontmatter(body.bytes).body);
        if (!std.mem.eql(u8, &measured, &digest)) return error.ExecutionIdentityConflict;
        const prompt = action.renderer.render(action.renderer.context, arena, io, selected, body.bytes, request.payload) catch |err| return actionError(err);
        if (prompt.len == 0 or prompt.len > 64 * 1024 or !std.unicode.utf8ValidateSlice(prompt)) return error.ActionDispatchFailed;
        const seats = try seatNames(arena, fields.get("model") orelse return error.ActionDispatchFailed);
        try io.checkCancel();
        var refreshed = store.get(request.execution_id) catch |err| return actionError(err);
        defer refreshed.deinit();
        try checkFence(&refreshed, fence);
        const executor = action.executor;
        return executor.run(executor.context, allocator, io, .{
            .execution_id = request.execution_id,
            .step = request.step.key,
            .attempt = request.attempt,
            .lease_until_ms = request.lease_until_ms,
            .fence = fence,
            .flow = name,
            .seats = seats,
            .prompt = prompt,
            .resume_value = request.resume_value,
            .authority = allowed,
        });
    }
};

pub fn checkFence(state: *runs.Read, fence: engine.DispatchFence) engine.RuntimeError!void {
    const row = state.row();
    if (row.cancelRequestedAtMs != null) return error.Canceled;
    if (state.revision != fence.revision or row.snapshot.status != .running or
        !fence.owner.eql(row.snapshot.owner orelse return error.RevisionConflict) or
        row.rewindAuditId != null or row.controlPaused) return error.RevisionConflict;
}

fn seatNames(arena: Allocator, value: json.Json) engine.RuntimeError![]const []const u8 {
    if (value == .string) {
        if (!validSeat(value.string)) return error.ActionDispatchFailed;
        return arena.dupe([]const u8, &.{value.string});
    }
    if (value != .array or value.array.items.len == 0 or value.array.items.len > 64) return error.ActionDispatchFailed;
    const seats = try arena.alloc([]const u8, value.array.items.len);
    for (value.array.items, seats) |raw, *name| {
        if (raw != .string or !validSeat(raw.string)) return error.ActionDispatchFailed;
        name.* = raw.string;
    }
    return seats;
}

fn validSeat(name: []const u8) bool {
    return name.len != 0 and name.len <= 4096 and std.mem.indexOfScalar(u8, name, 0) == null and std.unicode.utf8ValidateSlice(name);
}

fn actionError(err: anyerror) engine.RuntimeError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.ExecutionChanged, error.BodyUnavailable => error.ExecutionIdentityConflict,
        else => error.ActionDispatchFailed,
    };
}
