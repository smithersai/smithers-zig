//! Request-scoped handlers for generated flow proxy operations.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const capability = @import("../capability.zig");
const json = @import("../rpc/json.zig");
const rpc = @import("../rpc/service.zig");
const registry = @import("registry.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Set = capability.CapabilitySet;

pub const max_ceiling_groups = 64;
pub const max_ceiling_patterns = 256;

pub const ScopeRequest = struct {
    principal: rpc.Principal,
    flow_tag: []const u8,
    operation: registry.Operation,
    client_id: []const u8,
    payload: ?json.Json,
};

pub const Access = struct {
    context: ?*anyopaque,
    /// Resolve the authenticated principal's ceiling. Null denies admission.
    ceiling: *const fn (?*anyopaque, Io, rpc.Principal) Io.Cancelable!?*const Set,
    /// Only the returned ID reaches the runtime. Null never selects the wire ID.
    execution_id: *const fn (?*anyopaque, Allocator, Io, ScopeRequest) (Allocator.Error || Io.Cancelable)!?[]const u8,
};

pub const Invocation = struct {
    scope: ScopeRequest,
    execution_id: []const u8,
    authority: *const Set,
    poll: ?bool,
};

pub const IdentityConflict = struct {
    field: enum { flow, payload, capabilities, lineage, round, parent, retry },
    expected: []const u8,
    actual: []const u8,
    status: enum { pending, running, suspended, completed, failed, cancelled, unknown } = .unknown,
};

pub const Outcome = union(enum) {
    success: json.Json,
    flow_failure: json.Json,
    identity_conflict: IdentityConflict,
    cancel_failed,
};

pub const Engine = struct {
    context: ?*anyopaque,
    /// The invocation and its authority borrow this call's lifetime. Return
    /// values use the request arena or immutable storage independent of the ceiling.
    dispatch: *const fn (?*anyopaque, Allocator, Io, Invocation) (Allocator.Error || Io.Cancelable || error{FlowHandlerDefect})!Outcome,
};

pub const Fault = enum { scope_refused, handler_failed, invalid_result };
pub const Observer = struct {
    context: ?*anyopaque,
    event: *const fn (?*anyopaque, []const u8, registry.Operation, Fault) void,
};

pub const Server = struct {
    group: *const registry.Group,
    access: Access,
    engine: Engine,
    observer: ?Observer = null,

    /// The caller owns the method array and keeps Server and Group in stable storage.
    pub fn makeRpcMethods(server: *Server, allocator: Allocator) Allocator.Error![]rpc.Method {
        const methods = try allocator.alloc(rpc.Method, server.group.entries.len);
        for (server.group.entries, methods) |entry, *method| {
            method.* = .{ .tag = entry.rpc_tag, .context = server, .requires_reply = true, .handle = rpcCall };
        }
        return methods;
    }

    /// The HTTP transport authenticates the principal before invoking this mount.
    pub fn httpCall(server: *const Server, arena: Allocator, io: Io, method: std.http.Method, path: []const u8, principal: rpc.Principal, body: json.Json) rpc.Error!rpc.Completion {
        if (method != .POST) return error.UnknownRpc;
        const entry = server.group.httpEndpoint(path) orelse return error.UnknownRpc;
        return server.dispatch(arena, io, principal, entry, body);
    }

    pub fn rpcRequest(server: *const Server, arena: Allocator, io: Io, principal: rpc.Principal, request: @import("../rpc/wire.zig").Request) rpc.Error!rpc.Completion {
        const endpoint = server.group.rpcEndpoint(request.tag) orelse return error.UnknownRpc;
        if (request.discard or request.notification) return error.InvalidPayload;
        return server.dispatch(arena, io, principal, endpoint, request.payload);
    }

    fn rpcCall(context: ?*anyopaque, arena: Allocator, io: Io, invocation: rpc.Invocation) rpc.Error!rpc.Completion {
        const server: *const Server = @ptrCast(@alignCast(context orelse return error.ProtocolFailed));
        return server.rpcRequest(arena, io, invocation.principal, invocation.request);
    }

    fn dispatch(server: *const Server, arena: Allocator, io: Io, principal: rpc.Principal, endpoint: *const registry.Endpoint, body: json.Json) rpc.Error!rpc.Completion {
        try io.checkCancel();
        const parent = (try server.access.ceiling(server.access.context, io, principal)) orelse return error.Unauthorized;
        const request = try decode(arena, endpoint, body);
        const scope: ScopeRequest = .{
            .principal = principal,
            .flow_tag = endpoint.flow.tag,
            .operation = endpoint.operation,
            .client_id = request.client_id,
            .payload = request.payload,
        };
        const execution_id = (try server.access.execution_id(server.access.context, arena, io, scope)) orelse
            return server.noId(arena, endpoint);
        if (!validId(execution_id)) return server.noId(arena, endpoint);
        var ceiling = parent.attenuate(arena, request.groups) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidPayload,
        };
        defer ceiling.deinit();
        const outcome = server.engine.dispatch(server.engine.context, arena, io, .{
            .scope = scope,
            .execution_id = execution_id,
            .authority = &ceiling,
            .poll = if (endpoint.operation == .@"resume") request.poll else null,
        }) catch |err| switch (err) {
            error.FlowHandlerDefect => return server.defect(arena, endpoint, .handler_failed),
            else => |host| return host,
        };
        return server.finish(arena, endpoint, execution_id, outcome);
    }

    fn finish(server: *const Server, arena: Allocator, endpoint: *const registry.Endpoint, execution_id: []const u8, outcome: Outcome) rpc.Error!rpc.Completion {
        return switch (outcome) {
            .success => |value| result: {
                if (endpoint.operation != .execute) break :result .{ .success = .null };
                if (!try validResult(arena, value)) return server.defect(arena, endpoint, .invalid_result);
                endpoint.flow.success(value) catch return server.defect(arena, endpoint, .invalid_result);
                break :result .{ .success = value };
            },
            .flow_failure => |value| result: {
                if (endpoint.operation != .execute) return server.defect(arena, endpoint, .invalid_result);
                if (!try validResult(arena, value)) return server.defect(arena, endpoint, .invalid_result);
                endpoint.flow.failure(value) catch return server.defect(arena, endpoint, .invalid_result);
                break :result .{ .failure = value };
            },
            .identity_conflict => |conflict| result: {
                if ((endpoint.operation != .execute and endpoint.operation != .discard) or
                    registry.unitCount(conflict.expected) == null or registry.unitCount(conflict.actual) == null)
                    return server.defect(arena, endpoint, .invalid_result);
                break :result .{ .failure = try object(arena, .{
                    ._tag = "@smthrs/engine/ExecutionIdentityConflict",
                    .code = "execution_identity_conflict",
                    .executionId = execution_id,
                    .field = conflict.field,
                    .expected = conflict.expected,
                    .actual = conflict.actual,
                    .status = conflict.status,
                    .message = "Execution identity conflicts with the durable run",
                }) };
            },
            .cancel_failed => result: {
                if (endpoint.operation != .interrupt) return server.defect(arena, endpoint, .invalid_result);
                break :result .{ .failure = try object(arena, .{
                    ._tag = "@smthrs/flow/CancelRequestFailed",
                    .code = "cancel_request_failed",
                    .executionId = execution_id,
                    .reason = "Could not record the cancellation",
                }) };
            },
        };
    }

    fn noId(server: *const Server, arena: Allocator, endpoint: *const registry.Endpoint) rpc.Error!rpc.Completion {
        if (server.observer) |observer| observer.event(observer.context, endpoint.flow.tag, endpoint.operation, .scope_refused);
        return .{ .defect = try object(arena, .{
            ._tag = "@smthrs/flow/ExecutionIdRequired",
            .code = "execution_id_required",
            .flowName = endpoint.flow.tag,
        }) };
    }

    fn defect(server: *const Server, arena: Allocator, endpoint: *const registry.Endpoint, fault: Fault) rpc.Error!rpc.Completion {
        if (server.observer) |observer| observer.event(observer.context, endpoint.flow.tag, endpoint.operation, fault);
        const diagnostic = switch (fault) {
            .handler_failed => "Flow handler failed",
            .invalid_result => "Flow handler returned an invalid result",
            .scope_refused => "Execution scope refused the request",
        };
        return .{ .defect = try object(arena, .{
            ._tag = "@smthrs/engine/FlowHandlerDefect",
            .code = "flow_handler_defect",
            .flowName = endpoint.flow.tag,
            .diagnostic = diagnostic,
            .message = diagnostic,
        }) };
    }
};

const Request = struct {
    client_id: []const u8,
    payload: ?json.Json = null,
    groups: []const Set.Group = &.{},
    poll: ?bool = null,
};

fn decode(arena: Allocator, endpoint: *const registry.Endpoint, body: json.Json) rpc.Error!Request {
    const record = try json.object(body);
    const client_id = try json.field(record, "executionId");
    if (!validId(client_id)) return error.InvalidPayload;
    var request: Request = .{ .client_id = client_id, .groups = try decodeGroups(arena, record.get("capabilityCeilings")) };
    switch (endpoint.operation) {
        .execute, .discard => {
            const input = try json.require(record, "payload");
            _ = try json.object(input);
            try endpoint.flow.payload(input);
            request.payload = input;
        },
        .@"resume", .interrupt => if (record.get("poll")) |value| {
            if (value != .bool) return error.InvalidPayload;
            request.poll = value.bool;
        },
    }
    return request;
}

fn decodeGroups(arena: Allocator, raw: ?json.Json) rpc.Error![]const Set.Group {
    const value = raw orelse return &.{};
    if (value != .array or value.array.items.len > max_ceiling_groups) return error.InvalidPayload;
    const groups = try arena.alloc(Set.Group, value.array.items.len);
    for (value.array.items, groups) |group, *out| {
        if (group != .array or group.array.items.len > max_ceiling_patterns) return error.InvalidPayload;
        const patterns = try arena.alloc(capability.CapabilityPattern, group.array.items.len);
        for (group.array.items, patterns) |entry, *item| {
            const pattern = try json.object(entry);
            const action = std.meta.stringToEnum(capability.PatternAction, try json.field(pattern, "action")) orelse return error.InvalidPayload;
            const resource = try json.field(pattern, "resource");
            item.* = capability.CapabilityPattern.init(action, resource) catch return error.InvalidPayload;
        }
        out.* = patterns;
    }
    return groups;
}

fn validId(id: []const u8) bool {
    const units = registry.unitCount(id) orelse return false;
    return units != 0;
}

fn validResult(allocator: Allocator, value: json.Json) Allocator.Error!bool {
    var result = try bounded.admit(allocator, value, .{
        .max_bytes = 8 * 1024 * 1024,
        .max_depth = 64,
        .max_members = 50_000,
        .max_total_members = 100_000,
        .max_nodes = 100_001,
    }, .{});
    defer result.deinit();
    return result == .ok;
}

fn object(arena: Allocator, value: anytype) rpc.Error!json.Json {
    const bytes = try std.json.Stringify.valueAlloc(arena, value, .{});
    defer arena.free(bytes);
    return std.json.parseFromSliceLeaky(json.Json, arena, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.ProtocolFailed,
    };
}
