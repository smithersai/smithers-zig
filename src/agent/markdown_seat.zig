//! Binds a reviewed Markdown step to an explicitly configured model and Zig interpreter.
const std = @import("std");
const action = @import("markdown_action.zig");
const cell = @import("markdown_cell.zig");
const capability = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const engine = @import("../engine.zig");
const runs = @import("../run_store.zig");
const chain = @import("../codemode/chain.zig");
const author = @import("../harness/model_author.zig");
const model = @import("../model.zig");
const endpoint = @import("../model/endpoint.zig");
const model_host = @import("../model_host.zig");
const secrets = @import("../secrets.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const RouteError = model.route.RuntimeError;

pub const One = struct {
    name: []const u8,
    model_id: []const u8,
    route: model.route.Route,
    execution_digest: [64]u8,
    max_output_tokens: ?u32 = null,
    outcomes: model_host.outcome.Durable,
    credentials: []const secrets.binding.Redacted = &.{},
    interpreter: chain.Chain,
    store: runs.RunStore,

    pub fn service(seat: *One) cell.Seats {
        return .{ .context = seat, .resolve = resolve };
    }

    fn resolve(context: ?*anyopaque, arena: Allocator, io: Io, request: action.Request) engine.RuntimeError!cell.Seat {
        const seat: *const One = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
        try io.checkCancel();
        for (request.seats) |name| {
            if (std.mem.eql(u8, name, seat.name)) break;
        } else return error.ActionDispatchFailed;
        if (seat.route.extra_body != null) return error.ActionDispatchFailed;

        var address = endpoint.make(arena, seat.route.endpoint_options, true) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidRequest => error.ActionDispatchFailed,
        };
        defer address.deinit();
        const url = try address.render(arena);
        const resource = modelResource(arena, url, seat.model_id) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidRequest => error.ActionDispatchFailed,
        };
        if (!request.authority.allows(.{ .action = .@"model:call", .resource = resource }))
            return error.CapabilityOutsideGrant;

        const scope = try arena.create(Scope);
        scope.* = .{
            .route = seat.route,
            .url = url,
            .model_id = seat.model_id,
            .permission = seat.route.permission,
            .transport = seat.route.transport,
            .store = seat.store,
            .execution = request.execution_id,
            .fence = request.fence,
            .deadline = request.lease_until_ms,
            .source = undefined,
            .authoring = undefined,
        };
        scope.store.io = io;
        scope.route.permission = .{ .context = scope, .check = Scope.check };
        scope.route.transport = .{ .context = scope, .send = Scope.send };
        scope.source = .{ .model = scope.route.model(), .credentials = seat.credentials };
        var outcomes = seat.outcomes;
        outcomes.io = io;
        scope.authoring = .{
            .route = &scope.route,
            .source = &scope.source,
            .outcomes = outcomes,
            .model_id = seat.model_id,
            .max_output_tokens = seat.max_output_tokens,
        };
        return .{
            .name = seat.name,
            .model = seat.model_id,
            .execution_digest = seat.execution_digest,
            .author = scope.authoring.author(),
            .chain = seat.interpreter,
        };
    }
};

const Scope = struct {
    route: model.route.Route,
    url: []const u8,
    model_id: []const u8,
    permission: model.route.Permission,
    transport: model.route.Transport,
    store: runs.RunStore,
    execution: []const u8,
    fence: engine.DispatchFence,
    deadline: i64,
    source: model_host.Source,
    authoring: author.ModelAuthor,
    active: ?model.route.Response = null,

    fn check(context: ?*anyopaque, io: Io, model_id: []const u8, url: []const u8) RouteError!void {
        const scope: *Scope = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (!std.mem.eql(u8, scope.model_id, model_id) or !std.mem.eql(u8, scope.url, url)) return error.PermissionDenied;
        try scope.recheck(io);
        try scope.permission.check(scope.permission.context, io, model_id, url);
    }

    fn send(context: ?*anyopaque, io: Io, request: model.route.Request, timeout: Io.Timeout) RouteError!model.route.Response {
        const scope: *Scope = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (scope.active != null or !std.mem.eql(u8, request.public.modelId, scope.model_id) or
            !std.mem.eql(u8, request.public.url, scope.url)) return error.PermissionDenied;
        try scope.recheck(io);
        const response = try scope.transport.send(scope.transport.context, io, request, try scope.limit(io, timeout));
        scope.active = response;
        return .{ .context = scope, .status = response.status, .headers = response.headers, .read = read, .close = close };
    }

    fn read(context: ?*anyopaque, io: Io, buffer: []u8, timeout: Io.Timeout) RouteError!usize {
        const scope: *Scope = @ptrCast(@alignCast(context orelse return error.Transport));
        const response = scope.active orelse return error.Transport;
        try scope.recheck(io);
        return response.read(response.context, io, buffer, try scope.limit(io, timeout));
    }

    fn close(context: ?*anyopaque, io: Io) void {
        const scope: *Scope = @ptrCast(@alignCast(context orelse return));
        const response = scope.active orelse return;
        scope.active = null;
        response.close(response.context, io);
    }

    fn recheck(scope: *Scope, io: Io) RouteError!void {
        try io.checkCancel();
        var store = scope.store;
        store.io = io;
        var row = store.get(scope.execution) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            error.NotFoundRow => error.PermissionDenied,
            else => error.GrantStoreError,
        };
        defer row.deinit();
        action.checkFence(&row, scope.fence) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            else => error.PermissionDenied,
        };
    }

    fn limit(scope: *const Scope, io: Io, timeout: Io.Timeout) RouteError!Io.Timeout {
        const clock = scope.store.clock;
        const now = clock.now_ms(clock.context, io);
        if (now < 0 or now >= scope.deadline) return error.CallTimeout;
        const remaining = Io.Duration.fromMilliseconds(scope.deadline - now);
        const provided = timeout.toDurationFromNow(io) orelse return .{ .duration = .{ .raw = remaining, .clock = .awake } };
        return .{ .duration = .{ .raw = .{ .nanoseconds = @min(provided.raw.nanoseconds, remaining.nanoseconds) }, .clock = .awake } };
    }
};

/// Projects a validated model endpoint onto the upstream model:call resource.
/// The exact endpoint is checked separately for every provider request.
pub fn modelResource(allocator: Allocator, url: []const u8, model_id: []const u8) endpoint.Error![]u8 {
    if (model_id.len == 0 or !capability.isLiteralResource(model_id)) return error.InvalidRequest;
    const uri = std.Uri.parse(url) catch return error.InvalidRequest;
    const secure = std.mem.eql(u8, uri.scheme, "https");
    if (!secure and !std.mem.eql(u8, uri.scheme, "http")) return error.InvalidRequest;
    if (uri.user != null or uri.password != null or uri.fragment != null) return error.InvalidRequest;
    const component = uri.host orelse return error.InvalidRequest;
    var host_buffer: [253]u8 = undefined;
    const raw = component.toRaw(&host_buffer) catch return error.InvalidRequest;
    const host = if (std.mem.endsWith(u8, raw, ".")) raw[0 .. raw.len - 1] else raw;
    if (host.len == 0) return error.InvalidRequest;
    var lower: [253]u8 = undefined;
    for (host, lower[0..host.len]) |byte, *normalized| normalized.* = std.ascii.toLower(byte);
    const port = uri.port orelse if (secure) @as(u16, 443) else 80;
    const default_port: u16 = if (secure) 443 else 80;
    const prefix = if (secure) "" else "http://";
    const result = if (port == default_port)
        try std.fmt.allocPrint(allocator, "{s}{s}/{s}", .{ prefix, lower[0..host.len], model_id })
    else
        try std.fmt.allocPrint(allocator, "{s}{s}:{d}/{s}", .{ prefix, lower[0..host.len], port, model_id });
    errdefer allocator.free(result);
    _ = capability.Capability.init(.@"model:call", result) catch return error.InvalidRequest;
    return result;
}

test "model identity includes endpoint authority and transport as in the pinned guard" {
    const allocator = std.testing.allocator;
    const tls = try modelResource(allocator, "https://Fixture.Example.:443/v1/chat?trace=1", "family/model");
    defer allocator.free(tls);
    try std.testing.expectEqualStrings("fixture.example/family/model", tls);
    const local = try modelResource(allocator, "http://127.0.0.1:29001/v1/chat", "mock");
    defer allocator.free(local);
    try std.testing.expectEqualStrings("http://127.0.0.1:29001/mock", local);
    try std.testing.expectError(error.InvalidRequest, modelResource(allocator, "https://fixture.example/v1", "family/*"));
}
