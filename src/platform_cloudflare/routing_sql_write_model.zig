//! Scoped mutations that publish the SQLite evidence consumed by routing.
const std = @import("std");
const database = @import("../database.zig");
const json = @import("../rpc/json.zig");
const runs = @import("../run_store.zig");
const routing = @import("routing.zig");
const sql = @import("routing_sql.zig");

const Allocator = std.mem.Allocator;
pub const Error = routing.Error || error{ SourceChanged, ScopeMismatch, SnapshotChanged, FenceLost, GuardFailed, IntentConflict, CommitUncertain, RunParentCycleError };
const max_state_bytes = 8 * 1024 * 1024;
const max_batch_bytes = 64 * 1024 * 1024;

pub const Scope = struct {
    source: [32]u8,
    execution_id: []const u8,
    related: []const []const u8 = &.{},
    owner: ?runs.OwnerId = null,

    pub fn validate(scope: Scope, allocator: Allocator) Error!Authority {
        if (!sql.validSource(&scope.source) or !routing.identifier(scope.execution_id)) return error.InvalidRouteState;
        if (scope.related.len > routing.max_routes) return error.RouteLimit;
        if (scope.owner) |owner| {
            if (!routing.identifier(owner.host_id) or !routing.identifier(owner.nonce) or
                owner.pid > json.max_safe_integer) return error.InvalidRouteState;
        }
        var allowed: std.StringHashMapUnmanaged(void) = .empty;
        errdefer allowed.deinit(allocator);
        try allowed.put(allocator, scope.execution_id, {});
        for (scope.related) |id| {
            if (!routing.identifier(id)) return error.InvalidRouteState;
            if ((try allowed.getOrPut(allocator, id)).found_existing) return error.InvalidRouteState;
        }
        return .{ .scope = scope, .allowed = allowed };
    }
};

pub const Authority = struct {
    scope: Scope,
    allowed: std.StringHashMapUnmanaged(void),

    pub fn deinit(authority: *Authority, allocator: Allocator) void {
        authority.allowed.deinit(allocator);
    }

    fn allow(authority: Authority, id: []const u8) Error!void {
        if (!routing.identifier(id)) return error.InvalidRouteState;
        if (!authority.allowed.contains(id)) return error.ScopeMismatch;
    }

    fn owned(authority: Authority, id: []const u8) Error!void {
        try authority.allow(id);
        if (!std.mem.eql(u8, authority.scope.execution_id, id)) return error.ScopeMismatch;
        if (authority.scope.owner == null) return error.FenceLost;
    }
};

pub const Batch = struct {
    expected: routing.Position,
    operation_id: []const u8,
    mutations: []const Mutation,

    pub fn validate(batch: Batch, allocator: Allocator, io: std.Io, authority: Authority) Error!void {
        if (!routing.identifier(batch.operation_id) or batch.expected.revision > json.max_safe_integer) return error.InvalidRouteState;
        if (!std.mem.eql(u8, &batch.expected.source, &authority.scope.source)) return error.SourceChanged;
        if (batch.mutations.len == 0 or batch.mutations.len > routing.max_routes) return error.RouteLimit;
        var bytes: usize = 0;
        for (batch.mutations) |mutation| {
            try io.checkCancel();
            var scratch: std.heap.ArenaAllocator = .init(allocator);
            defer scratch.deinit();
            bytes +|= try mutation.validate(authority, scratch.allocator());
            if (bytes > max_batch_bytes) return error.RouteLimit;
        }
    }
};

pub const Admission = struct {
    id: []const u8,
    created_at_ms: i64,
    state_json: []const u8,
    parent_run_id: ?[]const u8 = null,
    lineage: ?struct { id: []const u8, ordinal: u64 } = null,
};

pub const Transition = struct {
    id: []const u8,
    status: runs.RunStatus,
    state_json: []const u8,
    finished_at_ms: ?i64 = null,
    waiting: ?runs.Waiting = null,
    cancel_guard: runs.RunStore.TransitionGuard = .cancel_absent,
};

pub const Link = struct { child: []const u8, parent: []const u8 };
pub const DeferredAddress = struct { execution_id: []const u8, flow: []const u8, name: []const u8 };
pub const ClockAddress = struct { execution_id: []const u8, flow: []const u8, name: []const u8 };
pub const Completion = struct {
    address: DeferredAddress,
    exit_json: []const u8,
    metadata_json: ?[]const u8 = null,
    completed_at_ms: i64,
};
pub const Deadline = struct { address: ClockAddress, deferred_name: []const u8, due_at_ms: i64 };

pub const Mutation = union(enum) {
    admit: Admission,
    transition: Transition,
    link: Link,
    complete_deferred: Completion,
    consume_deferred: struct { address: DeferredAddress, consumed_at_ms: i64 },
    schedule_clock: Deadline,
    complete_clock: struct { address: ClockAddress, completed_at_ms: i64 },

    fn validate(mutation: Mutation, authority: Authority, allocator: Allocator) Error!usize {
        switch (mutation) {
            .admit => |admit| {
                try authority.allow(admit.id);
                try stamp(admit.created_at_ms);
                if (admit.parent_run_id) |parent| {
                    try authority.allow(parent);
                    if (std.mem.eql(u8, parent, admit.id)) return error.InvalidRouteState;
                }
                if (admit.lineage) |lineage| {
                    try authority.allow(lineage.id);
                    if (lineage.ordinal == 0 or lineage.ordinal > json.max_safe_integer or
                        std.mem.eql(u8, lineage.id, admit.id)) return error.InvalidRouteState;
                }
                try validateState(allocator, authority, admit.id, admit.state_json, true);
                return admit.state_json.len;
            },
            .transition => |change| {
                try authority.owned(change.id);
                if (change.status == .pending or runs.terminal(change.status) != (change.finished_at_ms != null) or
                    (change.status == .suspended) != (change.waiting != null)) return error.InvalidRouteState;
                if (change.finished_at_ms) |finished| try stamp(finished);
                var request_bytes: usize = 0;
                if (change.waiting) |waiting| {
                    if (!routing.identifier(waiting.reason)) return error.InvalidRouteState;
                    if (waiting.wakeAt) |wake| try stamp(wake);
                    if (waiting.token) |token| if (!routing.identifier(token)) return error.InvalidRouteState;
                    if (waiting.request) |request| {
                        try validateJson(allocator, request);
                        request_bytes = request.len;
                    }
                }
                try validateState(allocator, authority, change.id, change.state_json, false);
                return change.state_json.len + request_bytes;
            },
            .link => |link| {
                try authority.allow(link.child);
                try authority.allow(link.parent);
                if (std.mem.eql(u8, link.child, link.parent)) return error.RunParentCycleError;
                return 0;
            },
            .complete_deferred => |completion| {
                try address(authority, completion.address);
                try stamp(completion.completed_at_ms);
                try validateJson(allocator, completion.exit_json);
                if (completion.metadata_json) |metadata| try validateJson(allocator, metadata);
                const metadata_bytes = if (completion.metadata_json) |metadata| metadata.len else 0;
                return completion.exit_json.len + metadata_bytes;
            },
            .consume_deferred => |change| {
                try address(authority, change.address);
                try stamp(change.consumed_at_ms);
                return 0;
            },
            .schedule_clock => |deadline| {
                try address(authority, deadline.address);
                try authority.owned(deadline.address.execution_id);
                if (!routing.identifier(deadline.deferred_name)) return error.InvalidRouteState;
                try stamp(deadline.due_at_ms);
                return 0;
            },
            .complete_clock => |change| {
                try address(authority, change.address);
                try stamp(change.completed_at_ms);
                return 0;
            },
        }
    }
};

fn address(authority: Authority, value: anytype) Error!void {
    try authority.allow(value.execution_id);
    if (!routing.identifier(value.flow) or !routing.identifier(value.name)) return error.InvalidRouteState;
}

fn validateState(allocator: Allocator, authority: Authority, id: []const u8, data: []const u8, pending: bool) Error!void {
    if (data.len > max_state_bytes) return error.RouteLimit;
    const state = try routing.decodeState(allocator, data);
    if (pending) {
        _ = (try routing.optionalId(state, "flowName")) orelse return error.InvalidRouteState;
        _ = routing.field(state, "payload") orelse return error.InvalidRouteState;
    }
    if (try routing.optionalId(state, "parentExecutionId")) |parent| try related(authority, id, parent);
    if (routing.field(state, "cancellation")) |cancelled| {
        if (try routing.optionalId(cancelled, "run")) |run| try related(authority, id, run);
    }
}

fn related(authority: Authority, id: []const u8, target: []const u8) Error!void {
    if (std.mem.eql(u8, id, target)) return error.InvalidRouteState;
    try authority.allow(target);
}

fn validateJson(allocator: Allocator, raw: []const u8) Error!void {
    json.preflight(allocator, raw, .{ .max_frame = max_state_bytes }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ResourceLimit => return error.RouteLimit,
        else => return error.InvalidRouteState,
    };
}

fn stamp(value: i64) Error!void {
    if (value < 0 or value > json.max_safe_integer) return error.InvalidRouteState;
}

pub fn text(value: ?[]const u8) database.Value {
    return if (value) |bytes| .{ .text = bytes } else .null;
}

pub fn time(value: ?i64) database.Value {
    return if (value) |ms| .{ .integer = ms } else .null;
}
