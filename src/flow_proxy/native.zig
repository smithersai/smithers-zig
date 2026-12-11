//! Wire the authenticated FlowProxy to the owner-fenced native runtime.
const std = @import("std");
const runtime = @import("../flows/runtime.zig");
const engine = @import("../engine.zig");
const server = @import("server.zig");
const registry = @import("registry.zig");
const crypto = @import("../crypto.zig");
const capability = @import("../capability.zig");
const rpc = @import("../rpc/service.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const Error = Allocator.Error || Io.Cancelable || error{FlowHandlerDefect};

pub const Wake = struct {
    execution_id: []const u8,
    flow: []const u8,
    reason: Reason,

    pub const Reason = enum { discard, @"resume", poll, cancel };
};

pub const Scheduler = struct {
    context: ?*anyopaque,
    /// Wakes can repeat. A worker reloads the run and its admitted authority.
    /// Own any request strings the implementation retains after returning.
    wake: *const fn (?*anyopaque, Io, Wake) Error!void,
    /// Waits for a durable update or a bounded polling interval.
    wait: *const fn (?*anyopaque, Io, []const u8, u64) Io.Cancelable!void = timedWait,

    fn timedWait(_: ?*anyopaque, io: Io, _: []const u8, _: u64) Io.Cancelable!void {
        try io.sleep(.fromMilliseconds(100), .awake);
    }
};

pub const Observer = struct {
    context: ?*anyopaque,
    /// Cancellation is already durable. Normal worker recovery can replay it.
    cancel_wake_failed: *const fn (?*anyopaque, []const u8, Error) void,
};

pub const Binding = struct {
    runtime: *const runtime.Runtime,
    scheduler: Scheduler,
    observer: Observer,

    pub fn service(binding: *Binding) server.Engine {
        return .{ .context = binding, .dispatch = dispatch };
    }

    fn dispatch(context: ?*anyopaque, arena: Allocator, io: Io, invocation: server.Invocation) Error!server.Outcome {
        try io.checkCancel();
        const binding: *const Binding = @ptrCast(@alignCast(context orelse return error.FlowHandlerDefect));
        const host_io = binding.runtime.host.run_store.io;
        if (io.userdata != host_io.userdata or io.vtable != host_io.vtable) return error.FlowHandlerDefect;
        return switch (invocation.scope.operation) {
            .execute, .discard => binding.start(arena, io, invocation),
            .@"resume", .interrupt => binding.control(io, invocation),
        };
    }

    fn start(binding: *const Binding, arena: Allocator, io: Io, invocation: server.Invocation) Error!server.Outcome {
        const rt = binding.runtime;
        const payload = invocation.scope.payload orelse return error.FlowHandlerDefect;
        var diagnostic: engine.AdmissionDiagnostic = .{ .allocator = arena };
        defer diagnostic.deinit();
        const admission = rt.startScopedDiagnosed(invocation.scope.flow_tag, payload, invocation.execution_id, invocation.authority, &diagnostic) catch |err| {
            if (err == error.ExecutionIdentityConflict) return identityConflict(arena, diagnostic.conflict orelse return error.FlowHandlerDefect);
            return mapError(err);
        };
        defer rt.host.run_store.allocator.free(admission.execution_id);
        if (invocation.scope.operation == .discard) {
            if (!terminal(admission.status)) try binding.schedule(io, invocation, .discard);
            return .{ .success = .null };
        }
        return binding.join(arena, io, invocation);
    }

    fn control(binding: *const Binding, io: Io, invocation: server.Invocation) Error!server.Outcome {
        var execution = binding.runtime.poll(invocation.execution_id) catch |err| switch (err) {
            error.FlowExecutionNotFound => return .{ .success = .null },
            else => return mapError(err),
        };
        defer execution.deinit();
        const state = execution.state;
        if (!std.mem.eql(u8, state.flowName, invocation.scope.flow_tag)) return .{ .success = .null };
        if (!try binding.allowed(state, invocation)) return error.FlowHandlerDefect;
        if (terminal(state.status)) return .{ .success = .null };

        switch (invocation.scope.operation) {
            .@"resume" => try binding.schedule(io, invocation, if (invocation.poll orelse false) .poll else .@"resume"),
            .interrupt => switch (binding.runtime.requestCancellation(invocation.execution_id) catch |err| switch (err) {
                error.Canceled, error.OutOfMemory => return mapError(err),
                else => return .cancel_failed,
            }) {
                .not_found, .terminal => {},
                .requested, .already_requested => binding.schedule(io, invocation, .cancel) catch |err|
                    binding.observer.cancel_wake_failed(binding.observer.context, invocation.execution_id, err),
            },
            else => return error.FlowHandlerDefect,
        }
        return .{ .success = .null };
    }

    fn join(binding: *const Binding, arena: Allocator, io: Io, invocation: server.Invocation) Error!server.Outcome {
        const rt = binding.runtime;
        const id = invocation.execution_id;
        const scheduler = binding.scheduler;
        while (true) {
            try io.checkCancel();
            var execution = rt.poll(id) catch |err| return mapError(err);
            defer execution.deinit();
            const state = execution.state;
            if (!std.mem.eql(u8, state.flowName, invocation.scope.flow_tag) or
                !try binding.allowed(state, invocation)) return error.FlowHandlerDefect;
            switch (state.status) {
                .completed => return .{ .success = try copyJson(arena, state.result orelse return error.FlowHandlerDefect) },
                .failed => return .{ .flow_failure = try copyJson(arena, state.failure orelse return error.FlowHandlerDefect) },
                .cancelled => return error.FlowHandlerDefect,
                else => {},
            }
            const clock = rt.host.run_store.clock;
            const now = clock.now_ms(clock.context, io);
            const ready = execution.cancellation_requested or switch (state.status) {
                .pending => true,
                .running => (state.leaseUntil orelse return error.FlowHandlerDefect) <= now,
                .suspended => if (state.waiting.?.wakeAt) |at| at <= now else false,
                else => return error.FlowHandlerDefect,
            };
            if (ready) {
                const advanced = rt.advanceScoped(id, invocation.authority, null) catch |err| switch (err) {
                    error.Busy, error.FenceLost, error.EvidenceRequired, error.CancellationRequested => {
                        try scheduler.wait(scheduler.context, io, id, execution.revision);
                        continue;
                    },
                    else => return mapError(err),
                };
                if (advanced != state.status or advanced == .pending) continue;
            }
            try scheduler.wait(scheduler.context, io, id, execution.revision);
        }
    }

    fn allowed(binding: *const Binding, state: engine.State, invocation: server.Invocation) Error!bool {
        const allocator = binding.runtime.host.run_store.allocator;
        return binding.runtime.admitWithin(allocator, state, invocation.authority) catch |err| mapError(err);
    }

    fn schedule(binding: *const Binding, io: Io, invocation: server.Invocation, reason: Wake.Reason) Error!void {
        const scheduler = binding.scheduler;
        try scheduler.wake(scheduler.context, io, .{ .execution_id = invocation.execution_id, .flow = invocation.scope.flow_tag, .reason = reason });
    }
};

fn terminal(status: engine.Status) bool {
    return status == .completed or status == .failed or status == .cancelled;
}

fn identityConflict(arena: Allocator, detail: engine.AdmissionDiagnostic.Conflict) Error!server.Outcome {
    const field: @FieldType(server.IdentityConflict, "field") = switch (detail.field) {
        .flow => .flow,
        .payload => .payload,
        .capabilities => .capabilities,
        .plan => return error.FlowHandlerDefect,
    };
    const expected = try arena.dupe(u8, detail.expected);
    errdefer arena.free(expected);
    return .{ .identity_conflict = .{
        .field = field,
        .expected = expected,
        .actual = try arena.dupe(u8, detail.actual),
        .status = switch (detail.status) {
            .pending => .pending,
            .running => .running,
            .suspended => .suspended,
            .completed => .completed,
            .failed => .failed,
            .cancelled => .cancelled,
        },
    } };
}

fn copyJson(arena: Allocator, value: Json) Error!Json {
    const bytes = try std.json.Stringify.valueAlloc(arena, value, .{});
    defer arena.free(bytes);
    return std.json.parseFromSliceLeaky(Json, arena, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.FlowHandlerDefect,
    };
}

fn mapError(err: runtime.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.FlowHandlerDefect,
    };
}

/// Principal IDs are unique within the issuer namespace selected by the host.
pub const ExecutionScope = struct {
    issuer: []const u8,
    digest: crypto.Digest,
    context: ?*anyopaque,
    ceiling: *const fn (?*anyopaque, Io, rpc.Principal) Io.Cancelable!?*const capability.CapabilitySet,

    pub fn service(scope: *ExecutionScope) server.Access {
        return .{ .context = scope, .ceiling = authorized, .execution_id = scopedId };
    }

    fn authorized(context: ?*anyopaque, io: Io, principal: rpc.Principal) Io.Cancelable!?*const capability.CapabilitySet {
        const scope: *const ExecutionScope = @ptrCast(@alignCast(context orelse return null));
        return scope.ceiling(scope.context, io, principal);
    }

    fn scopedId(context: ?*anyopaque, arena: Allocator, io: Io, request: server.ScopeRequest) (Allocator.Error || Io.Cancelable)!?[]const u8 {
        try io.checkCancel();
        const scope: *const ExecutionScope = @ptrCast(@alignCast(context orelse return null));
        if (scope.issuer.len == 0 or request.principal.id.len == 0 or
            registry.unitCount(scope.issuer) == null or
            registry.unitCount(request.principal.id) == null) return null;
        const material = try std.json.Stringify.valueAlloc(arena, [5][]const u8{
            "smithers.flow-proxy.v1", scope.issuer, request.principal.id, request.flow_tag, request.client_id,
        }, .{});
        defer arena.free(material);
        const digest = scope.digest.digest(material) catch return null;
        return try arena.dupe(u8, &digest);
    }
};
