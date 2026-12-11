const std = @import("std");
const capability = @import("../capability.zig");
const rpc = @import("../rpc/service.zig");
const wire = @import("../rpc/wire.zig");
const registry = @import("registry.zig");
const proxy = @import("server.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

fn accepts(_: Json) error{InvalidPayload}!void {}

test "FlowProxy addresses retain UTF-16 path and Effect RPC handler identities" {
    const allocator = std.testing.allocator;
    const a: registry.Flow = .{ .tag = "A/🧪", .payload = accepts, .success = accepts, .failure = accepts };
    const b: registry.Flow = .{ .tag = "a/🧪", .payload = accepts, .success = accepts, .failure = accepts };
    var group = try registry.Group.init(allocator, &.{ a, b }, "prefix/");
    defer group.deinit();
    const upper = group.httpEndpoint("/flow-0041002fd83eddea/resume").?;
    try std.testing.expectEqualStrings("prefix/A/🧪Resume", upper.rpc_tag);
    try std.testing.expectEqualStrings("effect/rpc/Rpc/prefix/A/🧪Resume", upper.rpc_key);
    try std.testing.expectEqual(upper, group.rpcEndpoint(upper.rpc_tag).?);
    try std.testing.expectEqualStrings("prefix/a/🧪Interrupt", group.httpEndpoint("/flow-0061002fd83eddea/interrupt").?.rpc_tag);
    var collision = a;
    collision.tag = "A/🧪Resume";
    try std.testing.expectError(error.FlowProxyCollision, registry.Group.init(allocator, &.{ a, collision }, "prefix/"));
    collision.tag = "bad\xed\xa0\x80";
    try std.testing.expectError(error.InvalidFlowTag, registry.Group.init(allocator, &.{collision}, ""));
}

const Fixture = struct {
    authority: *const capability.CapabilitySet,
    calls: usize = 0,
    wakes: usize = 0,
    observed: ?proxy.Fault = null,
    die: bool = false,
    reply: ?proxy.Fault = null,

    fn get(context: ?*anyopaque) *@This() {
        return @ptrCast(@alignCast(context.?));
    }

    fn authorize(_: ?*anyopaque, _: Allocator, _: Io, _: wire.Request) rpc.Error!rpc.Principal {
        return .{ .id = "tenant" };
    }

    fn ceiling(context: ?*anyopaque, _: Io, principal: rpc.Principal) Io.Cancelable!?*const capability.CapabilitySet {
        return if (std.mem.eql(u8, principal.id, "tenant")) get(context).authority else null;
    }

    fn scope(_: ?*anyopaque, allocator: Allocator, _: Io, request: proxy.ScopeRequest) (Allocator.Error || Io.Cancelable)!?[]const u8 {
        if (std.mem.eql(u8, request.client_id, "decline")) return null;
        return try std.mem.concat(allocator, u8, &.{ request.principal.id, "/", request.client_id });
    }

    fn run(context: ?*anyopaque, _: Allocator, _: Io, request: proxy.Invocation) (Allocator.Error || Io.Cancelable || error{FlowHandlerDefect})!proxy.Outcome {
        const state = get(context);
        state.calls += 1;
        if (!std.mem.eql(u8, request.execution_id, "tenant/known") or state.die) return error.FlowHandlerDefect;
        if (request.authority.allows(.{ .action = .@"fs:read", .resource = "foreign/file" })) return error.FlowHandlerDefect;
        switch (request.scope.operation) {
            .execute, .discard => {
                if (!request.authority.allows(.{ .action = .@"fs:read", .resource = "fixture/selected" }) or
                    request.authority.allows(.{ .action = .@"fs:read", .resource = "fixture/other" })) return error.FlowHandlerDefect;
                return .{ .success = request.scope.payload.? };
            },
            .@"resume" => {
                if (request.poll != true) return error.FlowHandlerDefect;
                state.wakes += 1;
                return .{ .success = .null };
            },
            .interrupt => return .cancel_failed,
        }
    }

    fn observe(context: ?*anyopaque, _: []const u8, _: registry.Operation, fault: proxy.Fault) void {
        get(context).observed = fault;
    }

    fn send(context: ?*anyopaque, _: Io, message: wire.ServerMessage) rpc.Error!void {
        if (message != .exit or message.exit.exit != .failure or message.exit.exit.failure.len != 1) return error.UnexpectedReply;
        const cause = message.exit.exit.failure[0];
        if (cause != .die or cause.die != .object) return error.UnexpectedReply;
        const code = cause.die.object.get("code") orelse return error.UnexpectedReply;
        if (code != .string) return error.UnexpectedReply;
        const state = get(context);
        if (std.mem.eql(u8, code.string, "execution_id_required")) {
            state.reply = .scope_refused;
        } else if (std.mem.eql(u8, code.string, "flow_handler_defect")) {
            state.reply = .handler_failed;
        } else return error.UnexpectedReply;
    }
};

test "FlowProxy handlers scope all operations and intersect authority before dispatch" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const descriptor: registry.Flow = .{ .tag = "Echo", .payload = accepts, .success = accepts, .failure = accepts };
    var group = try registry.Group.init(allocator, &.{descriptor}, "proxy/");
    defer group.deinit();
    var parent = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.parsePattern("fs:read:fixture/**")});
    defer parent.deinit();
    var fixture: Fixture = .{ .authority = &parent };
    var server: proxy.Server = .{
        .group = &group,
        .access = .{ .context = &fixture, .ceiling = Fixture.ceiling, .execution_id = Fixture.scope },
        .engine = .{ .context = &fixture, .dispatch = Fixture.run },
        .observer = .{ .context = &fixture, .event = Fixture.observe },
    };
    const principal: rpc.Principal = .{ .id = "tenant" };
    const execute = try std.json.parseFromSliceLeaky(Json, arena, "{\"executionId\":\"known\",\"payload\":{\"value\":1},\"capabilityCeilings\":[[{\"action\":\"fs:read\",\"resource\":\"fixture/selected\"},{\"action\":\"fs:read\",\"resource\":\"foreign/**\"}]]}", .{});
    const base = "/flow-004500630068006f";
    const reply = try server.httpCall(arena, io, .POST, base, principal, execute);
    try std.testing.expectEqual(@as(i64, 1), reply.success.object.get("value").?.integer);
    const discard = try server.httpCall(arena, io, .POST, base ++ "/discard", principal, execute);
    try std.testing.expect(discard == .success and discard.success == .null);
    const poll = try std.json.parseFromSliceLeaky(Json, arena, "{\"executionId\":\"known\",\"poll\":true}", .{});
    try std.testing.expect((try server.httpCall(arena, io, .POST, base ++ "/resume", principal, poll)) == .success);
    try std.testing.expectEqual(@as(usize, 1), fixture.wakes);
    const cancelled = try server.httpCall(arena, io, .POST, base ++ "/interrupt", principal, poll);
    try std.testing.expectEqualStrings("cancel_request_failed", cancelled.failure.object.get("code").?.string);
    try std.testing.expectEqualStrings("tenant/known", cancelled.failure.object.get("executionId").?.string);

    try std.testing.expectError(error.UnknownRpc, server.httpCall(arena, io, .GET, base, principal, execute));
    try std.testing.expectError(error.Unauthorized, server.httpCall(arena, io, .POST, base, .{ .id = "stranger" }, execute));
    const invalid = try std.json.parseFromSliceLeaky(Json, arena, "{\"executionId\":\"known\",\"capabilityCeilings\":[false]}", .{});
    try std.testing.expectError(error.InvalidPayload, server.httpCall(arena, io, .POST, base ++ "/resume", principal, invalid));
    try std.testing.expectEqual(@as(usize, 4), fixture.calls);
    try std.testing.expect(parent.allows(.{ .action = .@"fs:read", .resource = "fixture/other" }));

    const methods = try server.makeRpcMethods(arena);
    const dispatcher: rpc.Dispatcher = .{ .methods = methods, .auth = .{ .context = null, .authorizer = Fixture.authorize } };
    try dispatcher.validate();
    const sink: rpc.Sink = .{ .context = &fixture, .send = Fixture.send };
    const declined = try std.json.parseFromSliceLeaky(Json, arena, "{\"executionId\":\"decline\"}", .{});
    var request: wire.Request = .{ .id = .{ .number = 1 }, .tag = "proxy/EchoResume", .payload = declined };
    try dispatcher.dispatch(allocator, io, request, sink);
    try std.testing.expectEqual(@as(?proxy.Fault, .scope_refused), fixture.observed);
    try std.testing.expectEqual(fixture.observed, fixture.reply);
    try std.testing.expectEqual(@as(usize, 4), fixture.calls);
    request.tag = "proxy/EchoInterrupt";
    request.payload = poll;
    request.discard = true;
    try std.testing.expectError(error.InvalidPayload, dispatcher.dispatch(allocator, io, request, sink));
    try std.testing.expectEqual(@as(usize, 4), fixture.calls);
    request.discard = false;
    fixture.die = true;
    try dispatcher.dispatch(allocator, io, request, sink);
    try std.testing.expectEqual(@as(?proxy.Fault, .handler_failed), fixture.observed);
    try std.testing.expectEqual(fixture.observed, fixture.reply);
}

test "native gateway mounts authenticated FlowProxy HTTP and NDJSON operations" {
    const gateway = @import("../gateway.zig");
    const control = @import("../control.zig");
    const storage = @import("../engine_store.zig");
    const Reception = struct {
        body: []const u8 = "",
        bytes: [4096]u8 = undefined,
        len: usize = 0,
        status: std.http.Status = .internal_server_error,

        fn find(_: *const anyopaque, _: Allocator, _: Io, _: []const u8, _: ?control.protocol.Launcher) control.read.CatalogError!?control.read.Entry {
            return null;
        }
        fn scan(_: *const anyopaque, _: Allocator, _: Io, _: control.read.Query) control.read.CatalogError!control.read.Page {
            return .{ .entries = &.{}, .has_more = false };
        }
        fn now(_: ?*anyopaque, _: Io) i64 {
            return 1;
        }
        fn authorize(context: ?*anyopaque, _: Io, request: gateway.Request, _: gateway.Route, _: gateway.route.Scope) Io.Cancelable!bool {
            const credential: *control.BearerAuthenticator = @ptrCast(@alignCast(context.?));
            return credential.verifies(request.authorization) catch false;
        }
        fn read(context: ?*anyopaque, _: Io, bytes: []u8) gateway.BodyError!usize {
            const capture: *@This() = @ptrCast(@alignCast(context.?));
            const count = @min(bytes.len, capture.body.len);
            @memcpy(bytes[0..count], capture.body[0..count]);
            capture.body = capture.body[count..];
            return count;
        }
        fn send(context: ?*anyopaque, _: Io, response: gateway.Reply) !void {
            const capture: *@This() = @ptrCast(@alignCast(context.?));
            if (response.body.len > capture.bytes.len) return error.ResponseTooLarge;
            capture.status = response.status;
            capture.len = response.body.len;
            @memcpy(capture.bytes[0..capture.len], response.body);
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const files: storage.FileStore = .{ .directory = temporary.dir, .digest = .standard };
    const clock: @import("../run_store.zig").Clock = .{ .context = null, .now_ms = Reception.now };
    var auth = try control.BearerAuthenticator.init("proxy-fixture", .{ .id = "tenant", .kind = "test" }, true, .standard, clock);
    var capture: Reception = .{};
    const descriptor: registry.Flow = .{ .tag = "Echo", .payload = accepts, .success = accepts, .failure = accepts };
    var group = try registry.Group.init(allocator, &.{descriptor}, "proxy/");
    defer group.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.parsePattern("fs:read:fixture/**")});
    defer ceiling.deinit();
    var fixture: Fixture = .{ .authority = &ceiling };
    var flows: proxy.Server = .{
        .group = &group,
        .access = .{ .context = &fixture, .ceiling = Fixture.ceiling, .execution_id = Fixture.scope },
        .engine = .{ .context = &fixture, .dispatch = Fixture.run },
    };
    var mount: control.Mount = .{
        .service = .{
            .store = .{ .allocator = allocator, .io = io, .backend = files.service(), .digest = .standard, .clock = clock },
            .catalog = .{ .context = &capture, .find = Reception.find, .scan = Reception.scan },
        },
        .authenticator = auth.service(),
        .flows = &flows,
    };
    const health: gateway.Health = .{ .workspace_hash = "fixture", .gateway_id = "proxy-fixture", .protocol_version = "1", .version = "1" };
    try std.testing.expect((try gateway.Gateway.init(.{}, health, mount.mounts())) == .refused);
    const server = (try gateway.Gateway.init(.{ .authorizer = .{ .context = &auth, .accept = Reception.authorize } }, health, mount.mounts())).ready;
    const sink: gateway.Listener = .{ .context = &capture, .send = Reception.send };
    var request: gateway.Request = .{
        .method = .POST,
        .target = "/flow-004500630068006f",
        .host = "127.0.0.1",
        .body = .{ .context = &capture, .read = Reception.read },
    };
    const input = "{\"executionId\":\"known\",\"payload\":{\"value\":1},\"capabilityCeilings\":[[{\"action\":\"fs:read\",\"resource\":\"fixture/selected\"}]]}";
    capture.body = input;
    try server.handle(allocator, io, request, sink);
    try std.testing.expectEqual(.unauthorized, capture.status);
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    try std.testing.expectEqualStrings(input, capture.body);
    request.authorization = "Bearer proxy-fixture";
    try server.handle(allocator, io, request, sink);
    try std.testing.expectEqual(.ok, capture.status);
    try std.testing.expectEqualStrings("{\"value\":1}", capture.bytes[0..capture.len]);

    request.target = "/rpc";
    capture.body = "{\"_tag\":\"Request\",\"id\":\"flow-1\",\"tag\":\"proxy/Echo\",\"payload\":" ++ input ++ ",\"headers\":[]}\n";
    try server.handle(allocator, io, request, sink);
    try std.testing.expectEqual(.ok, capture.status);
    const response = try wire.decodeServer(allocator, std.mem.trimEnd(u8, capture.bytes[0..capture.len], "\n"), .{});
    defer response.deinit();
    try std.testing.expectEqual(@as(i64, 1), response.value.exit.exit.success.object.get("value").?.integer);
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);
}
