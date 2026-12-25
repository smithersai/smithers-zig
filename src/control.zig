//! Headless control RPCs over the injected gateway and durable run services.
const std = @import("std");
const gateway = @import("gateway.zig");
const flow_proxy = @import("flow_proxy.zig");
const rpc_json = @import("rpc/json.zig");
const rpc_service = @import("rpc/service.zig");
const wire = @import("rpc/wire.zig");
const framing = @import("rpc/ndjson.zig");

pub const protocol = @import("control/protocol.zig");
pub const auth = @import("control/auth.zig");
pub const read = @import("control/read.zig");
pub const watch = @import("control/watch.zig");
pub const cancel = @import("control/cancel.zig");
pub const steer = @import("control/steer.zig");
pub const signal = @import("control/signal.zig");
pub const signal_delivery = @import("control/signal_delivery.zig");
pub const resume_run = @import("control/resume.zig");
pub const pause_run = @import("control/pause.zig");
pub const flow_list = @import("control/flow_list.zig");
pub const remote_flows = @import("control/remote_flows.zig");
pub const trigger_list = @import("control/trigger_list.zig");
pub const execution_list = @import("control/execution_list.zig");
pub const plan_list = @import("control/plan_list.zig");
pub const plan_write = @import("control/plan_write.zig");
pub const markdown_registry = @import("control/markdown_registry.zig");
pub const markdown_approval = @import("control/markdown_approval.zig");
pub const approval_authority = @import("control/approval_authority.zig");
pub const plan_approval = @import("control/plan_approval.zig");
pub const launch = @import("control/launch.zig");
pub const drive = @import("control/drive.zig");
pub const worker = @import("control/worker.zig");
pub const credential_cipher = @import("control/credential_cipher.zig");
pub const credential = @import("control/credential.zig");
pub const credential_store = @import("control/credential_store.zig");
pub const migration_set = @import("control/schema_sql.zig").set;
pub const SqlExecutions = @import("control/execution_sql.zig").SqliteSource;
const follow = @import("control/follow.zig");
pub const ReadService = read.ReadService;
pub const BearerAuthenticator = auth.BearerAuthenticator;
pub const SqlCatalog = @import("control/sql_catalog.zig").SqlCatalog;
pub const testing = @import("control/conformance.zig");

test {
    _ = remote_flows;
}

pub const Mount = struct {
    service: ReadService,
    authenticator: auth.Authenticator,
    fallback: ?gateway.Mounts = null,
    flows: ?*const flow_proxy.Server = null,
    limits: wire.Limits = .{},
    watch_service: ?watch.Service = null,
    cancel_service: ?cancel.Port = null,
    steer_service: ?steer.Port = null,
    signal_service: ?signal.Port = null,
    resume_service: ?resume_run.Port = null,
    pause_service: ?pause_run.Port = null,
    flow_source: ?flow_list.Source = null,
    trigger_store: ?trigger_list.Store = null,
    execution_source: ?execution_list.Source = null,
    plan_source: ?plan_list.Source = null,
    planner: ?plan_write.Port = null,
    plan_decisions: ?plan_approval.Port = null,
    run_admission: ?launch.Port = null,
    retry_service: ?launch.RetryPort = null,
    max_watch_bytes: usize = 8 * 1024 * 1024,

    pub fn mounts(mount: *Mount) gateway.Mounts {
        return .{ .context = mount, .dispatch = dispatch, .flow_proxy = mount.flows != null };
    }

    fn dispatch(context: ?*anyopaque, allocator: std.mem.Allocator, io: std.Io, routed: gateway.Routed, listener: gateway.Listener) anyerror!void {
        const mount: *Mount = @ptrCast(@alignCast(context.?));
        if (routed.route == .flow_proxy) return mount.flowHttp(allocator, io, routed, listener);
        if (routed.route != .@"/rpc" or routed.request.method != .POST) {
            if (mount.fallback) |fallback| return fallback.dispatch(fallback.context, allocator, io, routed, listener);
            return listener.send(listener.context, io, .{ .status = .not_found });
        }

        var requests: Frames = .{ .allocator = allocator, .limits = mount.limits };
        defer requests.deinit();
        var decoder: wire.Ndjson = .init(allocator, mount.limits.max_frame);
        defer decoder.deinit();
        const decoded = decoder.push(routed.body, .{ .context = &requests, .receive = Frames.accept });
        var output: std.Io.Writer.Allocating = .init(allocator);
        defer output.deinit();
        var batch: follow.Batch = .{ .millis = routed.heartbeat_millis };
        defer batch.deinit();
        if (decoded) {
            const live = if (listener.stream != null) &batch else null;
            var ended = false;
            // The HTTP transport admits complete input frames before starting the response.
            for (requests.values.items) |message| switch (message.value) {
                .request => |request| {
                    if (ended or batch.has(request.id)) continue;
                    var call_arena: std.heap.ArenaAllocator = .init(mount.service.store.allocator);
                    defer call_arena.deinit();
                    try mount.procedure(call_arena.allocator(), io, &output, routed.request.authorization, request, live);
                },
                .ping => if (!ended) try wire.writeServer(allocator, &output.writer, .pong),
                .interrupt => |id| {
                    const active = batch.interrupt(id);
                    if (active or !ended)
                        try wire.writeServer(allocator, &output.writer, .{ .exit = .{ .id = id, .exit = .{ .failure = &.{.{ .interrupt = null }} } } });
                },
                .eof => ended = true,
                .ack => {},
            };
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => try wire.writeServer(allocator, &output.writer, .{ .defect = try defect(allocator) }),
        }
        var reply: gateway.Reply = .{ .status = .ok, .content_type = framing.content_type, .cache_control = "no-store" };
        if (batch.count != 0) {
            batch.initial = output.written();
            return listener.stream.?(listener.context, io, reply, batch.producer());
        }
        reply.body = output.written();
        return listener.send(listener.context, io, reply);
    }

    fn flowHttp(mount: *const Mount, arena: std.mem.Allocator, io: std.Io, routed: gateway.Routed, listener: gateway.Listener) !void {
        const flows = mount.flows orelse return listener.send(listener.context, io, .{ .status = .not_found });
        const endpoint = flows.group.httpEndpoint(routed.path) orelse return listener.send(listener.context, io, .{ .status = .not_found });
        var parsed = rpc_json.parse(arena, routed.body, mount.limits) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ResourceLimit => return listener.send(listener.context, io, .{ .status = .payload_too_large }),
            else => return listener.send(listener.context, io, .{ .status = .bad_request }),
        };
        defer parsed.deinit();
        const access = mount.authenticator.authenticate(mount.authenticator.context, arena, io, .{
            .authorization = routed.request.authorization,
            .tag = endpoint.rpc_tag,
            .payload = parsed.value,
        }) catch |err| switch (err) {
            error.Unauthorized => return listener.send(listener.context, io, .{ .status = .unauthorized }),
            error.AuthenticationFailed => return listener.send(listener.context, io, .{ .status = .internal_server_error }),
            else => |host| return host,
        };
        const principal: rpc_service.Principal = .{ .id = access.principal.actor.id, .kind = access.principal.actor.kind };
        const result = flows.httpCall(arena, io, routed.request.method, routed.path, principal, parsed.value) catch |err| switch (err) {
            error.InvalidPayload => return listener.send(listener.context, io, .{ .status = .bad_request }),
            error.Unauthorized => return listener.send(listener.context, io, .{ .status = .unauthorized }),
            error.UnknownRpc => return listener.send(listener.context, io, .{ .status = .not_found }),
            error.OutOfMemory, error.Canceled => |host| return host,
            else => return listener.send(listener.context, io, .{ .status = .internal_server_error }),
        };
        const status: std.http.Status, const value: wire.Json = switch (result) {
            .success => |value| ok: {
                if (endpoint.operation != .execute) return listener.send(listener.context, io, .{ .status = .no_content });
                break :ok .{ .ok, value };
            },
            .failure, .defect => |value| .{ .internal_server_error, value },
        };
        const body = try std.json.Stringify.valueAlloc(arena, value, .{ .escape_unicode = true });
        defer arena.free(body);
        return listener.send(listener.context, io, .{ .status = status, .cache_control = "no-store", .content_type = "application/json", .body = body });
    }

    fn procedure(mount: Mount, arena: std.mem.Allocator, io: std.Io, output: *std.Io.Writer.Allocating, transport: ?[]const u8, request: wire.Request, batch: ?*follow.Batch) !void {
        const authorization = auth.select(transport, request.headers) catch {
            try respond(arena, &output.writer, request, try failed(arena, .{ .Unauthorized = {} }));
            return;
        };
        const access = mount.authenticator.authenticate(mount.authenticator.context, arena, io, .{
            .authorization = authorization,
            .tag = request.tag,
            .payload = request.payload,
        }) catch |err| switch (err) {
            error.Unauthorized => {
                try respond(arena, &output.writer, request, try failed(arena, .{ .Unauthorized = {} }));
                return;
            },
            error.AuthenticationFailed => {
                try respond(arena, &output.writer, request, try died(arena));
                return;
            },
            else => |host| return host,
        };
        if (std.mem.eql(u8, request.tag, "Watch")) {
            if (batch) |live| {
                if (try mount.followRequest(arena, &output.writer, access, request, live)) return;
            }
            try mount.watchRequest(arena, output, access, request);
        } else {
            try respond(arena, &output.writer, request, try mount.unary(arena, io, access, request));
        }
    }

    fn followRequest(mount: Mount, arena: std.mem.Allocator, output: *std.Io.Writer, access: protocol.Access, request: wire.Request, batch: *follow.Batch) !bool {
        if (request.notification) return false;
        const service = mount.watch_service orelse return false;
        const filter = watch.Filter.decode(request.payload) catch return false;
        if (!filter.follow) return false;
        if (batch.millis == 0 or batch.millis > protocol.max_safe_integer) return error.InvalidHeartbeat;
        var opened = try service.open(mount.service.store.allocator, access, filter);
        switch (opened) {
            .fail => |fault| try watch.writeExit(arena, output, request.id, fault),
            .stream => |*stream| batch.add(.{
                .stream = stream.*,
                .allocator = mount.service.store.allocator,
                .clock = mount.service.store.clock,
                .id = request.id,
                .discard = request.discard,
                .cursor = filter.after_cursor orelse if (filter.after_sequence) |sequence| .{ .sequence = sequence } else null,
                .max_frame = @min(mount.limits.max_frame, mount.max_watch_bytes),
            }) catch |err| switch (err) {
                error.TooManyWatches => {
                    stream.deinit();
                    try watch.writeExit(arena, output, request.id, .{ .Unavailable = "concurrent watch limit" });
                },
            },
        }
        return true;
    }

    fn resumeRequest(mount: Mount, arena: std.mem.Allocator, io: std.Io, access: protocol.Access, request: wire.Request, reasoned: bool) !wire.Exit {
        const port = mount.resume_service orelse return failed(arena, .{ .Unavailable = "Resume" });
        var input = resume_run.Input.decode(request.payload) catch return died(arena);
        if (!reasoned) input.reason = null;
        return switch (try port.request(port.context, arena, io, access, input)) {
            .receipt => |value| .{ .success = if (request.discard) .null else value },
            .fail => |fault| failed(arena, fault),
        };
    }

    fn unary(mount: Mount, arena: std.mem.Allocator, io: std.Io, access: protocol.Access, request: wire.Request) !wire.Exit {
        const decision: ?approval_authority.Decision = if (std.mem.eql(u8, request.tag, "Approve")) .approved else if (std.mem.eql(u8, request.tag, "Deny")) .denied else null;
        if (decision) |value| {
            const port = mount.plan_decisions orelse return failed(arena, .{ .Unavailable = request.tag });
            const input = plan_approval.Input.decode(arena, request.payload, access.principal, value) catch |err| switch (err) {
                error.InvalidPayload => return died(arena),
                else => |host| return host,
            };
            return switch (try port.decide(port.context, arena, io, input)) {
                .receipt => |result| .{ .success = if (request.discard) .null else result },
                .fail => |fault| failed(arena, fault),
            };
        }
        if (std.mem.eql(u8, request.tag, "Plan")) {
            const port = mount.planner orelse return failed(arena, .{ .Unavailable = "Plan" });
            const input = plan_write.Input.decode(arena, request.payload) catch |err| switch (err) {
                error.InvalidPayload => return died(arena),
                error.OutOfMemory => return error.OutOfMemory,
            };
            return switch (try port.plan(port.context, arena, io, input)) {
                .card => |result| .{ .success = if (request.discard) .null else result },
                .fail => |fault| failed(arena, fault),
            };
        }
        if (std.mem.eql(u8, request.tag, "Pause")) {
            const service = mount.pause_service orelse return failed(arena, .{ .Unavailable = "Pause" });
            const input = pause_run.Input.decode(request.payload) catch return died(arena);
            return switch (try service.request(service.context, arena, io, access, input)) {
                .receipt => |value| .{ .success = if (request.discard) .null else value },
                .fail => |fault| failed(arena, fault),
            };
        }
        if (std.mem.eql(u8, request.tag, "Resume"))
            return mount.resumeRequest(arena, io, access, request, true);
        if (std.mem.eql(u8, request.tag, "Run")) {
            const fields = rpc_json.object(request.payload) catch return died(arena);
            const tag = rpc_json.field(fields, "_tag") catch return died(arena);
            if (std.mem.eql(u8, tag, "Resume"))
                return mount.resumeRequest(arena, io, access, request, false);
            if (std.mem.eql(u8, tag, "Retry")) {
                const port = mount.retry_service orelse return failed(arena, .{ .Unavailable = "Retry" });
                const input = launch.RetryInput.decode(fields) catch return died(arena);
                return switch (try port.retry(port.context, arena, io, access, input)) {
                    .receipt => |result| .{ .success = if (request.discard) .null else result },
                    .fail => |fault| failed(arena, fault),
                };
            }
            if (!std.mem.eql(u8, tag, "Plan")) return died(arena);
            const port = mount.run_admission orelse return failed(arena, .{ .Unavailable = "Run" });
            const input = launch.Input.decode(arena, fields) catch |err| switch (err) {
                error.InvalidPayload => return died(arena),
                error.OutOfMemory => return error.OutOfMemory,
            };
            return switch (try port.launch(port.context, arena, io, access.principal, input)) {
                .receipt => |result| .{ .success = if (request.discard) .null else result },
                .fail => |fault| failed(arena, fault),
            };
        }
        if (std.mem.eql(u8, request.tag, "Signal")) {
            const service = mount.signal_service orelse return failed(arena, .{ .Unavailable = "Signal" });
            const input = signal.Input.decode(request.payload) catch return died(arena);
            return switch (try service.submit(service.context, arena, io, access, input)) {
                .receipt => |result| .{ .success = if (request.discard) .null else result },
                .fail => |fault| failed(arena, fault),
            };
        }
        if (std.mem.eql(u8, request.tag, "Steer")) {
            const service = mount.steer_service orelse return failed(arena, .{ .Unavailable = "Steer" });
            const input = steer.Input.decode(arena, request.payload) catch |err| switch (err) {
                error.InvalidPayload => return died(arena),
                error.OutOfMemory => return error.OutOfMemory,
            };
            return switch (try service.admit(service.context, arena, io, access, input)) {
                .receipt => |result| .{ .success = if (request.discard) .null else result },
                .fail => |fault| failed(arena, fault),
            };
        }
        if (std.mem.eql(u8, request.tag, "Cancel")) {
            const service = mount.cancel_service orelse return failed(arena, .{ .Unavailable = "Cancel" });
            const input = cancel.Request.decode(request.payload) catch return died(arena);
            return switch (try service.request(service.context, arena, io, access, input)) {
                .receipt => |value| .{ .success = if (request.discard) .null else try value.encode(arena, input) },
                .fail => |fault| failed(arena, fault),
            };
        }
        if (!std.mem.eql(u8, request.tag, "List")) {
            if (mount.flows) |flows| {
                const principal: rpc_service.Principal = .{ .id = access.principal.actor.id, .kind = access.principal.actor.kind };
                const result = flows.rpcRequest(arena, io, principal, request) catch |err| switch (err) {
                    error.Unauthorized => return failed(arena, .{ .Unauthorized = {} }),
                    error.InvalidPayload => return failed(arena, .{ .InvalidInput = "invalid flow proxy request" }),
                    error.OutOfMemory, error.Canceled => |host| return host,
                    else => return died(arena),
                };
                return flowExit(arena, result);
            }
            return died(arena);
        }
        if (request.payload == .object) {
            const fields = request.payload.object;
            if (fields.get("_tag")) |tag| {
                if (tag == .string) {
                    const domain: ?(anyerror!protocol.DomainPage) = if (std.mem.eql(u8, tag.string, "flows"))
                        flow_list.list(arena, io, access, mount.flow_source, fields)
                    else if (std.mem.eql(u8, tag.string, "executions"))
                        execution_list.list(arena, io, access, mount.service, mount.execution_source, fields)
                    else if (std.mem.eql(u8, tag.string, "plans"))
                        plan_list.list(arena, io, access, mount.plan_source, fields)
                    else if (std.meta.stringToEnum(trigger_list.Kind, tag.string)) |kind|
                        trigger_list.list(arena, io, access, mount.trigger_store, mount.service.catalog, kind, fields)
                    else
                        null;
                    if (domain) |response| {
                        const result = response catch |err| switch (err) {
                            error.InvalidPayload => return died(arena),
                            else => return err,
                        };
                        return switch (result) {
                            .page => |page| .{ .success = if (request.discard) .null else page },
                            .fail => |fault| failed(arena, fault),
                        };
                    }
                }
            }
        }
        const list = protocol.List.decode(request.payload) catch return died(arena);
        switch (try mount.service.list(arena, io, access, list)) {
            .fail => |fault| return failed(arena, fault),
            .ok => |page| return .{ .success = if (request.discard) .null else try protocol.objectFrom(arena, page) },
        }
    }

    fn watchRequest(mount: Mount, arena: std.mem.Allocator, output: *std.Io.Writer.Allocating, access: protocol.Access, request: wire.Request) !void {
        if (request.notification) return;
        const service = mount.watch_service orelse return watch.writeExit(arena, &output.writer, request.id, .{ .Unavailable = "watch" });
        const filter = watch.Filter.decode(request.payload) catch return respond(arena, &output.writer, request, try died(arena));
        if (filter.follow) return watch.writeExit(arena, &output.writer, request.id, .{ .Unavailable = "live watch over buffered HTTP" });
        const opened = try service.open(mount.service.store.allocator, access, filter);
        if (opened == .fail) return watch.writeExit(arena, &output.writer, request.id, opened.fail);
        var stream = opened.stream;
        defer stream.deinit();
        while (true) {
            switch (try stream.next(.none)) {
                .event => |event| {
                    if (request.discard) continue;
                    var frame_arena: std.heap.ArenaAllocator = .init(mount.service.store.allocator);
                    defer frame_arena.deinit();
                    var frame: std.Io.Writer.Allocating = .init(frame_arena.allocator());
                    defer frame.deinit();
                    try watch.writeEvent(frame_arena.allocator(), &frame.writer, request.id, event);
                    if (frame.written().len > mount.max_watch_bytes -| output.written().len)
                        return watch.writeExit(arena, &output.writer, request.id, .{ .Unavailable = "watch response limit" });
                    try output.writer.writeAll(frame.written());
                },
                .done => return watch.writeExit(arena, &output.writer, request.id, null),
                .fail => |fault| return watch.writeExit(arena, &output.writer, request.id, fault),
                .timeout => return watch.writeExit(arena, &output.writer, request.id, .{ .Unavailable = "finite watch timed out" }),
            }
        }
    }
};

fn respond(arena: std.mem.Allocator, writer: *std.Io.Writer, request: wire.Request, exit: wire.Exit) !void {
    if (!request.notification) try wire.writeServer(arena, writer, .{ .exit = .{ .id = request.id, .exit = exit } });
}

fn failed(arena: std.mem.Allocator, failure: protocol.ControlError) !wire.Exit {
    const reasons = try arena.alloc(wire.Failure, 1);
    reasons[0] = .{ .fail = try failure.encode(arena) };
    return .{ .failure = reasons };
}

fn flowExit(arena: std.mem.Allocator, completion: rpc_service.Completion) !wire.Exit {
    const cause: wire.Failure = switch (completion) {
        .success => |value| return .{ .success = value },
        .failure => |value| .{ .fail = value },
        .defect => |value| .{ .die = value },
    };
    return .{ .failure = try arena.dupe(wire.Failure, &.{cause}) };
}
fn died(arena: std.mem.Allocator) !wire.Exit {
    const reasons = try arena.alloc(wire.Failure, 1);
    reasons[0] = .{ .die = try defect(arena) };
    return .{ .failure = reasons };
}
fn defect(arena: std.mem.Allocator) !wire.Json {
    return protocol.objectFrom(arena, .{ .name = "Error", .message = "Something went wrong on our side. Not your fault." });
}

const Frames = struct {
    allocator: std.mem.Allocator,
    limits: wire.Limits,
    values: std.ArrayList(wire.OwnedClient) = .empty,

    fn accept(context: ?*anyopaque, line: []const u8) !void {
        const frames: *Frames = @ptrCast(@alignCast(context.?));
        const parsed = try wire.decodeClient(frames.allocator, line, frames.limits);
        errdefer parsed.deinit();
        try frames.values.append(frames.allocator, parsed);
    }
    fn deinit(frames: *Frames) void {
        for (frames.values.items) |parsed| parsed.deinit();
        frames.values.deinit(frames.allocator);
    }
};

test {
    _ = protocol;
    _ = auth;
    _ = @import("control/sql_catalog.zig");
    _ = @import("control/watch_global_conformance.zig");
    _ = flow_list;
    _ = execution_list;
    _ = approval_authority;
    _ = credential_cipher;
    _ = markdown_registry;
    _ = @import("control/plan_card.zig");
    _ = watch;
}

test "control gateway hides foreign actor kinds, serves observed status, and redacts private wait state" {
    const Fixture = struct {
        input: []const u8 = "",
        output: [4096]u8 = undefined,
        length: usize = 0,

        fn source(context: ?*anyopaque, _: std.Io, buffer: []u8) gateway.BodyError!usize {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            const count = @min(fixture.input.len, buffer.len);
            @memcpy(buffer[0..count], fixture.input[0..count]);
            fixture.input = fixture.input[count..];
            return count;
        }
        fn send(context: ?*anyopaque, _: std.Io, reply: gateway.Reply) !void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            try std.testing.expectEqual(.ok, reply.status);
            try std.testing.expectEqualStrings(framing.content_type, reply.content_type.?);
            if (reply.body.len > fixture.output.len) return error.UnexpectedReply;
            @memcpy(fixture.output[0..reply.body.len], reply.body);
            fixture.length = reply.body.len;
        }
        fn now(_: ?*anyopaque, _: std.Io) i64 {
            return 50;
        }
        fn find(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, id: []const u8, _: ?protocol.Launcher) read.CatalogError!?read.Entry {
            if (!std.mem.eql(u8, id, "mine")) return null;
            return .{ .key = .{ .source = 0, .sequence = 1, .createdAt = 50, .runId = "mine" }, .launched_by = .{ .id = "owner", .kind = "user" } };
        }
        fn scan(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, query: read.Query) read.CatalogError!read.Page {
            const row: read.Entry = .{ .key = .{ .source = 0, .sequence = 1, .createdAt = 50, .runId = "mine" }, .launched_by = .{ .id = "owner", .kind = "user" } };
            if (query.launcher) |launcher| if (!launcher.admits(row.launched_by)) return .{ .entries = &.{}, .has_more = false };
            if (query.after) |key| if (key.compare(row.key, query.order) != .lt) return .{ .entries = &.{}, .has_more = false };
            return .{ .entries = &.{row}, .has_more = false };
        }
        fn admit(_: *const anyopaque, scratch: std.mem.Allocator, _: std.Io, principal: protocol.Principal, input: launch.Input) launch.Error!launch.Result {
            if (!std.mem.eql(u8, principal.actor.id, "owner") or !std.mem.eql(u8, input.plan_id, "fixture"))
                return .{ .fail = .{ .Unauthorized = {} } };
            const receipt = protocol.objectFrom(scratch, .{ ._tag = "Accepted", .receiptId = input.key, .runId = "run-fixture" }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .{ .fail = .{ .PersistenceError = "run" } },
            };
            return .{ .receipt = receipt };
        }
        fn decide(_: *const anyopaque, scratch: std.mem.Allocator, _: std.Io, input: plan_approval.Input) plan_approval.Error!plan_approval.Result {
            if (!std.mem.eql(u8, input.request.principal.actor.id, "owner") or input.request.decision != .approved)
                return .{ .fail = .{ .Unauthorized = {} } };
            const receipt = protocol.objectFrom(scratch, .{ ._tag = "Accepted", .receiptId = input.key }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidPayload,
            };
            return .{ .receipt = receipt };
        }
    };
    const engine_store = @import("engine_store.zig");
    const journal = @import("journal.zig");
    const run_store = @import("run_store.zig");
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var directory = std.testing.tmpDir(.{});
    defer directory.cleanup();
    const backend: engine_store.FileStore = .{ .directory = directory.dir, .digest = .standard };
    const clock: run_store.Clock = .{ .context = null, .now_ms = Fixture.now };
    const store: run_store.RunStore = .{ .allocator = allocator, .io = io, .backend = backend.service(), .digest = .standard, .clock = clock };
    try store.create("mine", "{\"flowName\":\"review\",\"planDigest\":\"plan\",\"payload\":\"private-fixture-payload\"}");
    const owner: run_store.OwnerId = .{ .host_id = "fixture-host", .pid = 1, .nonce = "private-fixture-owner" };
    try std.testing.expectEqual(.activated, try store.claimAndOwn("mine", .{}, owner, 50, null));
    try std.testing.expectEqual(.transitioned, try store.parkOwned("mine", owner, null, .cancel_absent, .{
        .reason = "approval",
        .token = "private-fixture-token",
        .request = "private-fixture-request",
    }));
    var auth_service = try BearerAuthenticator.init("credential-fixture", .{ .id = "owner", .kind = "user" }, false, .standard, clock);
    var fixture: Fixture = .{};
    var history = journal.MemoryStore.init(allocator);
    defer history.deinit();
    const catalog: read.Catalog = .{ .context = &fixture, .find = Fixture.find, .scan = Fixture.scan };
    const events: journal.Journal = .{ .io = io, .store = history.store(), .redactor = .structural, .digest = .standard };
    _ = try events.emitDurableUnfenced(allocator, .{ .run_id = "mine", .source_id = "fixture", .event_type = "control.run.parked", .payload = .null });
    var mount: Mount = .{
        .service = .{ .store = store, .catalog = catalog },
        .authenticator = auth_service.service(),
        .watch_service = .{ .source = events, .catalog = catalog },
        .plan_decisions = .{ .context = &fixture, .decide = Fixture.decide },
        .run_admission = .{ .context = &fixture, .launch = Fixture.admit },
    };
    const server = (try gateway.Gateway.init(.{}, .{
        .workspace_hash = "fixture",
        .gateway_id = "control-fixture",
        .protocol_version = "1",
        .version = "1.0.0",
    }, mount.mounts())).ready;
    const listener: gateway.Listener = .{ .context = &fixture, .send = Fixture.send };
    const input = "{\"_tag\":\"Request\",\"id\":\"q\",\"tag\":\"List\",\"headers\":[[\"Authorization\",\"Bearer credential-fixture\"]],\"payload\":{\"_tag\":\"runs\",\"filters\":{\"runId\":\"mine\",\"status\":\"waiting-approval\"}}}\n";
    var request: gateway.Request = .{
        .method = .POST,
        .target = "/rpc",
        .host = "localhost",
        .body = .{ .context = &fixture, .read = Fixture.source },
    };
    fixture.input = input;
    try server.handle(allocator, io, request, listener);
    const visible = fixture.output[0..fixture.length];
    try std.testing.expect(std.mem.indexOf(u8, visible, "private-fixture") == null);
    var decoded = try wire.decodeServer(allocator, std.mem.trimEnd(u8, visible, "\n"), .{});
    defer decoded.deinit();
    const included = decoded.value.exit.exit.success.object.get("items").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), included.len);
    try std.testing.expectEqualStrings("waiting-approval", included[0].object.get("status").?.string);
    try std.testing.expectEqualStrings("review", included[0].object.get("flowId").?.string);
    try std.testing.expectEqualStrings("approval", included[0].object.get("waitingReason").?.string);
    try std.testing.expect(included[0].object.get("parentRunId") == null);

    auth_service.actor.kind = "service";
    fixture.input = input;
    try server.handle(allocator, io, request, listener);
    try std.testing.expect(std.mem.indexOf(u8, fixture.output[0..fixture.length], "\"items\":[]") != null);
    const hidden = try allocator.dupe(u8, fixture.output[0..fixture.length]);
    defer allocator.free(hidden);
    fixture.input = "{\"_tag\":\"Request\",\"id\":\"q\",\"tag\":\"List\",\"headers\":[[\"Authorization\",\"Bearer credential-fixture\"]],\"payload\":{\"_tag\":\"runs\",\"filters\":{\"runId\":\"missing\",\"status\":\"waiting-approval\"}}}\n";
    try server.handle(allocator, io, request, listener);
    try std.testing.expectEqualSlices(u8, hidden, fixture.output[0..fixture.length]);

    request.authorization = "Bearer conflicting-fixture";
    fixture.input = input;
    try server.handle(allocator, io, request, listener);
    try std.testing.expect(std.mem.indexOf(u8, fixture.output[0..fixture.length], "/control/Unauthorized") != null);
    try std.testing.expect(std.mem.indexOf(u8, fixture.output[0..fixture.length], "credential-fixture") == null);
    try std.testing.expect(std.mem.indexOf(u8, fixture.output[0..fixture.length], "conflicting-fixture") == null);

    request.authorization = "Bearer credential-fixture";
    const watch_input = "{\"_tag\":\"Request\",\"id\":\"w\",\"tag\":\"Watch\",\"headers\":[],\"payload\":{\"runId\":\"mine\",\"follow\":false}}\n";
    fixture.input = watch_input;
    try server.handle(allocator, io, request, listener);
    const refused = fixture.output[0..fixture.length];
    try std.testing.expect(std.mem.indexOf(u8, refused, "/control/RunNotFound") != null);
    try std.testing.expect(std.mem.indexOf(u8, refused, "\"_tag\":\"Chunk\"") == null);

    auth_service.actor.kind = "user";
    fixture.input = watch_input;
    try server.handle(allocator, io, request, listener);
    var lines = std.mem.tokenizeScalar(u8, fixture.output[0..fixture.length], '\n');
    var event = try wire.decodeServer(allocator, lines.next().?, .{});
    defer event.deinit();
    var exit = try wire.decodeServer(allocator, lines.next().?, .{});
    defer exit.deinit();
    try std.testing.expect(event.value == .chunk);
    try std.testing.expect(exit.value.exit.exit == .success);
    try std.testing.expect(lines.next() == null);

    fixture.input = "{\"_tag\":\"Request\",\"id\":\"ok\",\"tag\":\"Approve\",\"headers\":[],\"payload\":" ++
        "{\"target\":{\"_tag\":\"Plan\",\"planId\":\"fixture\",\"digest\":\"fixture-digest\",\"envelope\":{\"capabilities\":[],\"flows\":[],\"budget\":{}}}," ++
        "\"scope\":\"once\",\"idempotencyKey\":\"fixture-decision\",\"principal\":{\"id\":\"forged-fixture\",\"kind\":\"operator\",\"stampedAt\":0}}}\n";
    try server.handle(allocator, io, request, listener);
    var decision = try wire.decodeServer(allocator, std.mem.trimEnd(u8, fixture.output[0..fixture.length], "\n"), .{});
    defer decision.deinit();
    const receipt = decision.value.exit.exit.success.object;
    try std.testing.expectEqualStrings("Accepted", receipt.get("_tag").?.string);
    try std.testing.expectEqualStrings("fixture-decision", receipt.get("receiptId").?.string);

    fixture.input = "{\"_tag\":\"Request\",\"id\":\"launch\",\"tag\":\"Run\",\"headers\":[],\"payload\":" ++
        "{\"_tag\":\"Plan\",\"planId\":\"fixture\",\"envelope\":{\"capabilities\":[],\"flows\":[],\"budget\":{}}," ++
        "\"digest\":\"fixture-digest\",\"idempotencyKey\":\"fixture-run\",\"principal\":{\"id\":\"forged-fixture\",\"kind\":\"operator\",\"stampedAt\":0}}}\n";
    try server.handle(allocator, io, request, listener);
    var admitted = try wire.decodeServer(allocator, std.mem.trimEnd(u8, fixture.output[0..fixture.length], "\n"), .{});
    defer admitted.deinit();
    try std.testing.expectEqualStrings("run-fixture", admitted.value.exit.exit.success.object.get("runId").?.string);

    const builtin = @import("builtin");
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return;
    var composition = server;
    composition.options.port = 0;
    composition.options.heartbeat_millis = 15;
    var native = (try gateway.http.Server.listen(io, composition, .{ .request_timeout = .fromSeconds(5) })).ready;
    defer native.close(io);
    for ([_]bool{ false, true }) |all| {
        var serving = try io.concurrent(gateway.http.Server.serveOne, .{ &native, allocator, io });
        defer _ = serving.cancel(io) catch |err| switch (err) {
            error.Canceled, error.WriteFailed => {},
            else => std.debug.panic("native Watch fixture ended with {s}", .{@errorName(err)}),
        };
        var client: std.http.Client = .{ .allocator = allocator, .io = io };
        defer client.deinit();
        const url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/rpc", .{native.address().getPort()});
        defer allocator.free(url);
        var live = try client.request(.POST, try std.Uri.parse(url), .{
            .keep_alive = false,
            .extra_headers = &.{.{ .name = "authorization", .value = "Bearer credential-fixture" }},
        });
        defer live.deinit();
        var live_input = "{\"_tag\":\"Request\",\"id\":\"watch-http\",\"tag\":\"Watch\",\"headers\":[],\"payload\":{\"runId\":\"mine\"}}\n".*;
        var global_input = "{\"_tag\":\"Request\",\"id\":\"watch-http\",\"tag\":\"Watch\",\"headers\":[],\"payload\":{}}\n".*;
        try live.sendBodyComplete(if (all) &global_input else &live_input);
        var response = try live.receiveHead(&.{});
        try std.testing.expectEqual(.ok, response.head.status);
        try std.testing.expectEqualStrings(framing.content_type, response.head.content_type.?);
        var read_buffer: [4096]u8 = undefined;
        const incoming = response.reader(&read_buffer);
        const event_line = try incoming.takeDelimiterInclusive('\n');
        const delivered = try wire.decodeServer(allocator, event_line[0 .. event_line.len - 1], .{});
        defer delivered.deinit();
        const loaded = delivered.value.chunk.values[0].object;
        try std.testing.expectEqualStrings("control.run.parked", loaded.get("kind").?.string);
        const heartbeat_line = try incoming.takeDelimiterInclusive('\n');
        const heartbeat = try wire.decodeServer(allocator, heartbeat_line[0 .. heartbeat_line.len - 1], .{});
        defer heartbeat.deinit();
        const beat = heartbeat.value.chunk.values[0].object;
        try std.testing.expectEqualStrings("control.gateway.heartbeat", beat.get("kind").?.string);
        try std.testing.expectEqual(@as(i64, 50), beat.get("occurredAt").?.integer);
        try std.testing.expect(beat.get("payload").? == .null);
        try std.testing.expectEqual(loaded.get("sequence").?.integer, beat.get("sequence").?.integer);
        if (all) {
            try std.testing.expect(beat.get("runId") == null);
            try std.testing.expect(beat.get("cursor") == null);
            continue;
        }
        try std.testing.expectEqualStrings("mine", beat.get("runId").?.string);
        try std.testing.expectEqual(loaded.get("cursor").?.object.get("sequence").?.integer, beat.get("cursor").?.object.get("sequence").?.integer);
    }
    {
        var serving = try io.concurrent(gateway.http.Server.serveOne, .{ &native, allocator, io });
        defer serving.cancel(io) catch |err| switch (err) {
            error.Canceled, error.WriteFailed => {},
            else => std.debug.panic("native batch Watch fixture ended with {s}", .{@errorName(err)}),
        };
        var client: std.http.Client = .{ .allocator = allocator, .io = io };
        defer client.deinit();
        const url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/rpc", .{native.address().getPort()});
        defer allocator.free(url);
        var live = try client.request(.POST, try std.Uri.parse(url), .{
            .keep_alive = false,
            .extra_headers = &.{.{ .name = "authorization", .value = "Bearer credential-fixture" }},
        });
        defer live.deinit();
        var batch_input = ("{\"_tag\":\"Request\",\"id\":\"aborted\",\"tag\":\"Watch\",\"headers\":[],\"payload\":{\"runId\":\"mine\"}}\n" ++
            "{\"_tag\":\"Interrupt\",\"requestId\":\"aborted\"}\n" ++
            "{\"_tag\":\"Request\",\"id\":\"global\",\"tag\":\"Watch\",\"headers\":[],\"payload\":{}}\n" ++
            "{\"_tag\":\"Request\",\"id\":\"one\",\"tag\":\"Watch\",\"headers\":[],\"payload\":{\"runId\":\"mine\"}}\n" ++
            "{\"_tag\":\"Request\",\"id\":\"list\",\"tag\":\"List\",\"headers\":[],\"payload\":{\"_tag\":\"runs\",\"filters\":{\"runId\":\"mine\"}}}\n" ++
            "{\"_tag\":\"Ping\"}\n").*;
        try live.sendBodyComplete(&batch_input);
        var response = try live.receiveHead(&.{});
        try std.testing.expectEqual(.ok, response.head.status);
        var buffer: [4096]u8 = undefined;
        const incoming = response.reader(&buffer);
        for ([_][]const u8{ "aborted", "list" }) |id| {
            const line = try incoming.takeDelimiterInclusive('\n');
            const result = try wire.decodeServer(allocator, line[0 .. line.len - 1], .{});
            defer result.deinit();
            try std.testing.expectEqualStrings(id, result.value.exit.id.text);
            if (std.mem.eql(u8, id, "aborted")) {
                try std.testing.expect(result.value.exit.exit.failure[0] == .interrupt);
            } else {
                try std.testing.expectEqualStrings("mine", result.value.exit.exit.success.object.get("items").?.array.items[0].object.get("runId").?.string);
            }
        }
        const pong_line = try incoming.takeDelimiterInclusive('\n');
        const pong = try wire.decodeServer(allocator, pong_line[0 .. pong_line.len - 1], .{});
        defer pong.deinit();
        try std.testing.expectEqual(.pong, pong.value);

        var global_ready = false;
        var named_ready = false;
        for (0..24) |_| {
            const line = try incoming.takeDelimiterInclusive('\n');
            const result = try wire.decodeServer(allocator, line[0 .. line.len - 1], .{});
            defer result.deinit();
            const chunk = result.value.chunk;
            const named = chunk.id.eql(.{ .text = "one" });
            try std.testing.expect(named or chunk.id.eql(.{ .text = "global" }));
            if (std.mem.eql(u8, chunk.values[0].object.get("kind").?.string, "control.gateway.heartbeat")) continue;
            try std.testing.expectEqualStrings("mine", chunk.values[0].object.get("runId").?.string);
            if (named) named_ready = true else global_ready = true;
            if (named_ready and global_ready) break;
        }
        try std.testing.expect(named_ready and global_ready);
    }
    try std.testing.expectEqual(@as(u16, 0), history.subscribers);
}
