//! Headless control RPCs over the injected gateway and durable run services.
const std = @import("std");
const gateway = @import("gateway.zig");
const wire = @import("rpc/wire.zig");
const framing = @import("rpc/ndjson.zig");

pub const protocol = @import("control/protocol.zig");
pub const auth = @import("control/auth.zig");
pub const read = @import("control/read.zig");
pub const ReadService = read.ReadService;
pub const BearerAuthenticator = auth.BearerAuthenticator;
pub const SqlCatalog = @import("control/sql_catalog.zig").SqlCatalog;
pub const testing = @import("control/conformance.zig");

pub const Mount = struct {
    service: ReadService,
    authenticator: auth.Authenticator,
    fallback: ?gateway.Mounts = null,
    limits: wire.Limits = .{},

    pub fn mounts(mount: *Mount) gateway.Mounts {
        return .{ .context = mount, .dispatch = dispatch };
    }

    fn dispatch(context: ?*anyopaque, allocator: std.mem.Allocator, io: std.Io, routed: gateway.Routed, listener: gateway.Listener) anyerror!void {
        const mount: *Mount = @ptrCast(@alignCast(context.?));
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
        if (decoded) {
            // Effect's finite HTTP transport decodes complete lines and leaves
            // an incomplete suffix held in the NDJSON frame parser.
            for (requests.values.items) |message| switch (message.value) {
                .request => |request| {
                    var call_arena: std.heap.ArenaAllocator = .init(mount.service.store.allocator);
                    defer call_arena.deinit();
                    const scratch = call_arena.allocator();
                    const exit = try mount.call(scratch, io, routed.request.authorization, request);
                    if (!request.notification) {
                        try wire.writeServer(scratch, &output.writer, .{ .exit = .{ .id = request.id, .exit = exit } });
                    }
                },
                .ping => try wire.writeServer(allocator, &output.writer, .pong),
                .ack, .interrupt, .eof => {},
            };
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => try wire.writeServer(allocator, &output.writer, .{ .defect = try defect(allocator) }),
        }
        return listener.send(listener.context, io, .{
            .status = .ok,
            .content_type = framing.content_type,
            .cache_control = "no-store",
            .body = output.written(),
        });
    }

    fn call(mount: Mount, arena: std.mem.Allocator, io: std.Io, transport: ?[]const u8, request: wire.Request) !wire.Exit {
        const credential = auth.select(transport, request.headers) catch return failed(arena, .{ .Unauthorized = {} });
        const access = mount.authenticator.authenticate(mount.authenticator.context, arena, io, .{
            .authorization = credential,
            .tag = request.tag,
            .payload = request.payload,
        }) catch |err| switch (err) {
            error.Unauthorized => return failed(arena, .{ .Unauthorized = {} }),
            error.AuthenticationFailed => return died(arena),
            else => |host| return host,
        };
        if (!std.mem.eql(u8, request.tag, "List")) {
            if (otherProcedure(request.tag)) return failed(arena, .{ .Unavailable = request.tag });
            return died(arena);
        }
        if (request.payload == .object) {
            if (request.payload.object.get("_tag")) |tag| {
                if (tag == .string and otherListKind(tag.string)) return failed(arena, .{ .Unavailable = tag.string });
            }
        }
        const list = protocol.List.decode(request.payload) catch return died(arena);
        switch (try mount.service.list(arena, io, access, list)) {
            .fail => |fault| return failed(arena, fault),
            .ok => |page| return .{ .success = if (request.discard) .null else try protocol.objectFrom(arena, page) },
        }
    }
};

fn otherProcedure(tag: []const u8) bool {
    for ([_][]const u8{ "Plan", "Run", "Approve", "Deny", "Steer", "Signal", "Cancel", "Pause", "Resume", "Watch" }) |known| {
        if (std.mem.eql(u8, tag, known)) return true;
    }
    return false;
}

fn otherListKind(kind: []const u8) bool {
    for ([_][]const u8{ "executions", "flows", "triggers", "fires", "plans" }) |other| {
        if (std.mem.eql(u8, kind, other)) return true;
    }
    return false;
}

fn failed(arena: std.mem.Allocator, failure: protocol.ControlError) !wire.Exit {
    const reasons = try arena.alloc(wire.Failure, 1);
    reasons[0] = .{ .fail = try failure.encode(arena) };
    return .{ .failure = reasons };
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
        fn scan(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, _: read.Query) read.CatalogError!read.Page {
            return .{ .entries = &.{}, .has_more = false };
        }
    };
    const engine_store = @import("engine_store.zig");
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
    var mount: Mount = .{
        .service = .{ .store = store, .catalog = .{ .context = &fixture, .find = Fixture.find, .scan = Fixture.scan } },
        .authenticator = auth_service.service(),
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
}
