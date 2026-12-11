//! Headless Cloudflare execution object bindings and namespace transport.
const std = @import("std");
const execution = @import("execution_object.zig");
const routing = @import("routing.zig");
const wire = @import("execution_wire.zig");
const inbox = @import("execution_inbox.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const HostError = Allocator.Error || Io.Cancelable;
pub const Error = execution.Error || wire.Error || inbox.Error || error{ Unauthorized, Forbidden, AuthorizationUnavailable, ReadFailed };
pub const Options = wire.Options;

/// The namespace and name come from the host's resolved object binding.
/// Neither is inferred from the submitted intent body.
pub const Target = struct {
    namespace: []const u8,
    execution_id: []const u8,

    fn valid(target: Target) bool {
        return routing.identifier(target.namespace) and routing.identifier(target.execution_id);
    }
};

pub const Action = enum { start, wake, cancel, alarm, advance, signal, answer };
pub const Decision = enum { authorized, unauthenticated, denied };
pub const AlarmTicket = struct {
    namespace: []const u8,
    object_key: []const u8,
    position: execution.AlarmPosition,
};

/// The evidence is opaque to this adapter. The host can bind a verified
/// principal, an internal namespace capability, or a platform event.
pub const Proof = ?*const anyopaque;
pub const Authorization = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, Io, Target, Action, Proof) (HostError || error{AuthorizationUnavailable})!Decision,

    fn require(authority: Authorization, io: Io, target: Target, action: Action, proof: Proof) Error!void {
        try io.checkCancel();
        if (!target.valid()) return error.Forbidden;
        const decision = try authority.check(authority.context, io, target, action, proof);
        try io.checkCancel();
        return switch (decision) {
            .authorized => {},
            .unauthenticated => error.Unauthorized,
            .denied => error.Forbidden,
        };
    }
};

pub const Body = struct {
    context: ?*anyopaque,
    /// Zero means EOF. Read at most output.len bytes from this request body.
    read: *const fn (?*anyopaque, Io, []u8) (HostError || error{ReadFailed})!usize,
};

pub const Request = struct {
    method: std.http.Method,
    pathname: []const u8,
    proof: Proof = null,
    content_length: ?usize = null,
    body: ?Body = null,
};

pub const Response = struct {
    status: u16,
    content_type: []const u8,
    body: []const u8,
    allow: ?[]const u8 = null,
    owned: ?[]u8 = null,

    pub fn deinit(response: *Response, allocator: Allocator) void {
        if (response.owned) |bytes| allocator.free(bytes);
        response.* = undefined;
    }
};

/// One server-resolved Durable Object binding. The caller keeps the
/// underlying object and its dependencies alive for outstanding calls.
pub const Binding = struct {
    object: *execution.ExecutionObject,
    target: Target,
    authorization: Authorization,
    options: Options = .{},
    inputs: ?inbox.Inputs = null,

    /// The Workerd object fetch surface uses literal paths and text replies.
    /// Platform alarm and cancellation use their typed entry points below.
    pub fn fetch(binding: Binding, allocator: Allocator, io: Io, request: Request) HostError!Response {
        try io.checkCancel();
        const action: Action = if (std.mem.eql(u8, request.pathname, "/start"))
            .start
        else if (std.mem.eql(u8, request.pathname, "/wake"))
            .wake
        else
            return problem(404, "NotFound");
        if (request.method != .POST) {
            var response = problem(405, "MethodNotAllowed");
            response.allow = "POST";
            return response;
        }
        binding.authorization.require(io, binding.target, action, request.proof) catch |err|
            return binding.refusal(allocator, err);

        if (action == .wake) {
            const armed = binding.object.wake() catch |err| return binding.refusal(allocator, err);
            return reply(if (armed) "armed" else "idle");
        }

        const raw = readBody(allocator, io, request, binding.options) catch |err| return binding.refusal(allocator, err);
        defer allocator.free(raw);
        var decoded = wire.decode(allocator, raw, binding.options) catch |err| return binding.refusal(allocator, err);
        defer decoded.deinit();
        binding.startAuthorized(io, decoded.value) catch |err| return binding.refusal(allocator, err);
        return reply("accepted");
    }

    pub fn start(binding: Binding, allocator: Allocator, io: Io, proof: Proof, intent: execution.Intent) Error!void {
        try binding.authorization.require(io, binding.target, .start, proof);
        try binding.scope(intent);
        var checked = try wire.admit(allocator, intent);
        defer checked.deinit();
        var value = intent;
        value.payload = checked.ok.value;
        try binding.startAuthorized(io, value);
    }

    pub fn wake(binding: Binding, io: Io, proof: Proof) Error!bool {
        try binding.authorization.require(io, binding.target, .wake, proof);
        return binding.object.wake();
    }

    pub fn cancel(binding: Binding, io: Io, proof: Proof) Error!void {
        try binding.authorization.require(io, binding.target, .cancel, proof);
        return binding.object.cancel();
    }

    /// The caller releases the returned result with the object's allocator.
    pub fn alarm(binding: Binding, io: Io, proof: Proof) Error!execution.Result {
        try binding.authorization.require(io, binding.target, .alarm, proof);
        return binding.object.alarm();
    }

    /// Delivers an observed alarm from the namespace's durable scheduler.
    /// The result, when present, is owned by the execution object's allocator.
    pub fn alarmScheduled(binding: Binding, io: Io, proof: Proof, ticket: AlarmTicket) Error!?execution.Result {
        try binding.authorization.require(io, binding.target, .alarm, proof);
        if (!std.mem.eql(u8, ticket.namespace, binding.target.namespace) or
            !std.mem.eql(u8, ticket.object_key, binding.object.key)) return error.Forbidden;
        return binding.object.alarmScheduled(ticket.position);
    }

    pub fn advance(binding: Binding, io: Io, proof: Proof) Error!void {
        try binding.authorization.require(io, binding.target, .advance, proof);
        var result = try binding.object.alarm();
        result.deinit(binding.object.allocator);
    }

    /// Records a successful null completion before arming the same intent.
    pub fn signal(binding: Binding, allocator: Allocator, io: Io, proof: Proof, name: []const u8) Error!void {
        try binding.authorization.require(io, binding.target, .signal, proof);
        if (!routing.identifier(name)) return error.InvalidSignal;
        const inputs = binding.inputs orelse return error.InputUnavailable;
        var observed = (try binding.object.observeIntent(allocator)) orelse return;
        defer observed.deinit(allocator);
        var input_scope: std.heap.ArenaAllocator = .init(allocator);
        defer input_scope.deinit();
        _ = try binding.inputAccess(inputs, input_scope.allocator(), io, proof, &observed, .signal, name);
        _ = try inputs.store.put(inputs.store.context, allocator, io, .{
            .address = .{ .flow_name = observed.flow, .execution_id = observed.execution_id, .deferred_name = name },
            .value = .signal,
        });
        try io.checkCancel();
        _ = try binding.object.wakeObserved(observed.identity);
    }

    /// Completes the approval observed for this task. A second submission to
    /// the same open token succeeds with the original persisted answer.
    pub fn answer(binding: Binding, allocator: Allocator, io: Io, proof: Proof, task: []const u8, value: std.json.Value) Error!bool {
        try binding.authorization.require(io, binding.target, .answer, proof);
        if (!routing.identifier(task)) return false;
        const inputs = binding.inputs orelse return error.InputUnavailable;
        var observed = (try binding.object.observeIntent(allocator)) orelse return false;
        defer observed.deinit(allocator);
        var input_scope: std.heap.ArenaAllocator = .init(allocator);
        defer input_scope.deinit();
        const principal = try binding.inputAccess(inputs, input_scope.allocator(), io, proof, &observed, .answer, task);
        if (!inputs.registered(observed.flow)) return false;
        const token = (try inputs.store.waiting(inputs.store.context, allocator, io, observed.execution_id)) orelse return false;
        defer allocator.free(token);
        var parsed = (try inbox.parseToken(allocator, token)) orelse return false;
        defer parsed.deinit();
        const address = parsed.address;
        if (!inbox.validAddress(address) or !std.mem.eql(u8, address.flow_name, observed.flow) or
            !std.mem.eql(u8, address.execution_id, observed.execution_id) or
            !std.mem.eql(u8, inbox.taskFromDeferred(address.deferred_name) orelse return false, task) or
            !try inbox.exactToken(allocator, address, token))
            return false;

        const encoded = (try inbox.encodeAnswer(allocator, value)) orelse return false;
        defer allocator.free(encoded);
        const result = try inputs.store.put(inputs.store.context, allocator, io, .{
            .address = address,
            .value = .{ .answer = .{ .token = token, .principal = principal, .json = encoded } },
        });
        if (result == .not_waiting) return false;
        try io.checkCancel();
        _ = try binding.object.wakeObserved(observed.identity);
        return true;
    }

    fn inputAccess(
        binding: Binding,
        inputs: inbox.Inputs,
        allocator: Allocator,
        io: Io,
        proof: Proof,
        observed: *const execution.IntentAddress,
        action: inbox.Action,
        name: []const u8,
    ) Error!?[]const u8 {
        const target: Target = .{ .namespace = binding.target.namespace, .execution_id = observed.execution_id };
        if (!std.mem.eql(u8, binding.target.execution_id, target.execution_id)) {
            const required: Action = if (action == .answer) .answer else .signal;
            try binding.authorization.require(io, target, required, proof);
        }
        const decision = try inputs.access.authorize(inputs.access.context, allocator, io, .{
            .namespace = target.namespace,
            .execution_id = target.execution_id,
            .action = action,
            .name = name,
            .proof = proof,
        });
        try io.checkCancel();
        return switch (decision) {
            .allowed => |principal| principal,
            .denied => error.Forbidden,
        };
    }

    fn scope(binding: Binding, intent: execution.Intent) Error!void {
        if (!std.mem.eql(u8, binding.target.execution_id, intent.executionId)) return error.Forbidden;
    }

    fn startAuthorized(binding: Binding, io: Io, intent: execution.Intent) Error!void {
        try io.checkCancel();
        try binding.scope(intent);
        _ = try binding.object.start(intent);
    }

    fn refusal(binding: Binding, allocator: Allocator, err: Error) HostError!Response {
        return switch (err) {
            error.OutOfMemory, error.Canceled => |host| host,
            error.Unauthorized => problem(401, "Unauthorized"),
            error.Forbidden => problem(403, "Forbidden"),
            error.InvalidIntent, error.ReadFailed => problem(400, "InvalidIntent"),
            error.RequestTooLarge => problem(413, "RequestTooLarge"),
            error.IntentConflict => conflict(allocator, binding.target.execution_id),
            else => problem(503, "ExecutionUnavailable"),
        };
    }
};

fn readBody(allocator: Allocator, io: Io, request: Request, options: Options) Error![]u8 {
    try options.validate();
    const limit = request.content_length orelse options.max_request_bytes;
    if (limit > options.max_request_bytes) return error.RequestTooLarge;
    const reader = request.body orelse return error.InvalidIntent;
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    var scratch: [8192]u8 = undefined;
    while (true) {
        try io.checkCancel();
        const remaining = limit - body.items.len;
        const output = scratch[0..@min(scratch.len, remaining + 1)];
        const count = try reader.read(reader.context, io, output);
        if (count > output.len) return error.ReadFailed;
        if (count > remaining) return if (request.content_length == null) error.RequestTooLarge else error.InvalidIntent;
        if (count == 0) break;
        try body.appendSlice(allocator, scratch[0..count]);
    }
    if (request.content_length) |known| if (known != body.items.len) return error.InvalidIntent;
    return body.toOwnedSlice(allocator);
}

fn reply(body: []const u8) Response {
    return .{ .status = 200, .content_type = "text/plain;charset=UTF-8", .body = body };
}

fn problem(status: u16, comptime tag: []const u8) Response {
    return .{ .status = status, .content_type = "application/json", .body = "{\"_tag\":\"" ++ tag ++ "\"}" };
}

fn conflict(allocator: Allocator, execution_id: []const u8) Allocator.Error!Response {
    const message = try std.fmt.allocPrint(allocator, "Execution {s} already holds a different intent", .{execution_id});
    defer allocator.free(message);
    const bytes = try std.json.Stringify.valueAlloc(allocator, .{
        ._tag = execution.intent_conflict_tag,
        .executionId = execution_id,
        .message = message,
    }, .{});
    return .{ .status = 409, .content_type = "application/json", .body = bytes, .owned = bytes };
}

pub const Outbound = struct {
    target: Target,
    url: []const u8,
    method: std.http.Method = .POST,
    proof: Proof = null,
    body: ?[]const u8 = null,
    content_type: ?[]const u8 = null,
    /// The platform returns redirects as responses to the one request.
    redirect: enum { manual } = .manual,
};

pub const Namespace = struct {
    context: ?*anyopaque,
    /// Resolve the target through the host's namespace binding, send one
    /// request, and release its response before returning the status.
    send: *const fn (?*anyopaque, Allocator, Io, Outbound) (HostError || error{RouteFailed})!u16,
};

/// Implements the ExecutionObject router over a host namespace transport.
pub const Router = struct {
    allocator: Allocator,
    namespace: []const u8,
    transport: Namespace,
    authorization: Authorization,
    proof: Proof = null,
    options: Options = .{},

    pub fn service(router: *const Router) execution.Router {
        return .{ .context = @constCast(router), .start = start, .wake = wake };
    }

    fn start(context: ?*anyopaque, io: Io, intent: execution.Intent) execution.DriveError!void {
        const router: *const Router = @ptrCast(@alignCast(context orelse return error.RouteFailed));
        const destination = try router.target(io, intent.executionId, .start);
        const body = wire.encode(router.allocator, intent, router.options) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.RouteFailed,
        };
        defer router.allocator.free(body);
        return router.send(io, .{ .target = destination, .url = "https://object/start", .proof = router.proof, .body = body, .content_type = "text/plain;charset=UTF-8" });
    }

    fn wake(context: ?*anyopaque, io: Io, execution_id: []const u8) execution.DriveError!void {
        const router: *const Router = @ptrCast(@alignCast(context orelse return error.RouteFailed));
        const destination = try router.target(io, execution_id, .wake);
        return router.send(io, .{ .target = destination, .url = "https://object/wake", .proof = router.proof });
    }

    fn target(router: *const Router, io: Io, id: []const u8, action: Action) execution.DriveError!Target {
        const object: Target = .{ .namespace = router.namespace, .execution_id = id };
        router.authorization.require(io, object, action, router.proof) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            else => return error.RouteFailed,
        };
        return object;
    }

    fn send(router: *const Router, io: Io, request: Outbound) execution.DriveError!void {
        try io.checkCancel();
        const status = try router.transport.send(router.transport.context, router.allocator, io, request);
        if (status < 200 or status >= 300) return error.RouteFailed;
    }
};
