//! Renders a reviewed native Markdown step for an explicitly scoped executor.
const std = @import("std");
const capability = @import("../capability.zig");
const frontmatter = @import("../core/skill.zig");
const crypto = @import("../crypto.zig");
const engine = @import("../engine.zig");
const keys = @import("../keys.zig");
const registry = @import("../registry.zig");
const historical = @import("../registry/historical_source.zig");
const runs = @import("../run_store.zig");
const json = @import("../rpc/json.zig");
const markdown_source = @import("markdown_source.zig");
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
    /// Authority for the approved run and for admitting the host model.
    authority: *const capability.CapabilitySet,
    /// Additional declaration ceiling for the tools invoked by this source.
    executable_authority: ?*const capability.CapabilitySet = null,

    pub fn toolAuthority(request: Request) engine.RuntimeError!*const capability.CapabilitySet {
        const tools = request.executable_authority orelse return request.authority;
        if (!tools.within(request.authority)) return error.CapabilityOutsideGrant;
        return tools;
    }
};

pub const Executor = struct {
    context: ?*anyopaque,
    /// The host owns model selection and durable idempotency for this step key.
    /// Models use the host authority and tool work uses `toolAuthority`.
    run: *const fn (?*anyopaque, Allocator, Io, Request) engine.RuntimeError!engine.ActionOutcome,
};

pub const Action = struct {
    registry: *registry.Registry,
    store: runs.RunStore,
    renderer: session.Renderer,
    executor: Executor,
    archive: ?historical.Archive = null,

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

        var selected = try action.selectSource(arena, io, name, execution, digest, allowed);
        defer selected.deinit();
        const source = selected.source();
        const prompt = action.renderer.render(action.renderer.context, arena, io, source.descriptor().*, source.bytes(), request.payload) catch |err| return actionError(err);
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
            .executable_authority = selected.executableAuthority(),
        });
    }

    fn selectSource(action: *const Action, arena: Allocator, io: Io, name: []const u8, execution: [64]u8, prompt: [64]u8, allowed: *const capability.CapabilitySet) engine.RuntimeError!Selected {
        if (action.archive) |archive| {
            const reader: markdown_source.Reader = .{ .sources = .{ .registry = action.registry, .archive = archive }, .digest = action.store.digest };
            const selected = reader.load(arena, io, .{
                .flow = name,
                .execution = execution,
                .prompt = prompt,
                .phase = .approved_execution,
                .authority = allowed,
            }) catch |err| return actionError(err);
            return .{ .scoped = selected };
        }

        var view = action.registry.view() catch |err| return actionError(err);
        errdefer view.deinit();
        const entry = view.get(name) catch |err| return actionError(err);
        var body = action.registry.loadBody(arena, entry.*, execution) catch |err| return actionError(err);
        errdefer body.deinit(arena);
        const measured = try action.store.digest.digest(frontmatter.splitFrontmatter(body.bytes).body);
        if (!std.mem.eql(u8, &measured, &prompt)) return error.ExecutionIdentityConflict;
        return .{ .live = .{ .live = .{ .allocator = arena, .view = view, .selected = entry, .body = body } } };
    }
};

const Selected = union(enum) {
    live: historical.Source,
    scoped: markdown_source.Selection,

    fn source(selection: *const Selected) *const historical.Source {
        return switch (selection.*) {
            .live => |*live| live,
            .scoped => |*scoped| &scoped.source,
        };
    }

    fn executableAuthority(selection: *const Selected) ?*const capability.CapabilitySet {
        return switch (selection.*) {
            .live => null,
            .scoped => |*scoped| scoped.executableAuthority(),
        };
    }

    fn deinit(selection: *Selected) void {
        switch (selection.*) {
            .live => |*live| live.deinit(),
            .scoped => |*scoped| scoped.deinit(),
        }
    }
};

pub fn checkFence(state: *runs.Read, fence: engine.DispatchFence) engine.RuntimeError!void {
    const row = state.row();
    // `error.Canceled` is reserved for host task cancellation, which stops the worker.
    // A durable cancel request only ends this dispatch; the next drive settles the run.
    if (row.cancelRequestedAtMs != null) return error.RevisionConflict;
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
        error.ExecutionChanged, error.BodyUnavailable, error.ExecutionIdentityConflict => error.ExecutionIdentityConflict,
        error.CapabilityOutsideGrant => error.CapabilityOutsideGrant,
        else => error.ActionDispatchFailed,
    };
}

test {
    _ = @import("markdown_action_archive_conformance.zig");
}
