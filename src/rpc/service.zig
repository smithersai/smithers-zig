//! Injected handler and client transport ports for Effect-style RPC envelopes.
const std = @import("std");
const wire = @import("wire.zig");

pub const Error = std.mem.Allocator.Error || error{
    InvalidPayload,
    UnknownRpc,
    Unauthorized,
    UnexpectedReply,
    DuplicateRpc,
    ProtocolFailed,
    Canceled,
    Disconnected,
};

pub const Principal = struct {
    id: []const u8,
    kind: ?[]const u8 = null,
};

pub const Authorizer = struct {
    context: ?*anyopaque,
    authorizer: *const fn (?*anyopaque, std.mem.Allocator, std.Io, wire.Request) Error!Principal,
};

pub const Validate = *const fn (wire.Json) error{InvalidPayload}!void;

pub const Sink = struct {
    context: ?*anyopaque,
    send: *const fn (?*anyopaque, std.Io, wire.ServerMessage) Error!void,
};

pub const Method = struct {
    tag: []const u8,
    context: ?*anyopaque,
    mode: enum { unary, streaming } = .unary,
    requires_reply: bool = false,
    payload: ?Validate = null,
    success: ?Validate = null,
    failure: ?Validate = null,
    handle: *const fn (?*anyopaque, std.mem.Allocator, std.Io, Invocation) Error!Completion,
};

pub const Completion = union(enum) { success: wire.Json, failure: wire.Json, defect: wire.Json };

pub const Invocation = struct {
    principal: Principal,
    request: wire.Request,
    stream: Stream,
};

pub const Stream = struct {
    id: wire.Id,
    sink: ?Sink,
    validator: ?Validate,
    streaming: bool,

    pub fn emit(stream: Stream, io: std.Io, values: []const wire.Json) Error!void {
        if (!stream.streaming or values.len == 0) return error.InvalidPayload;
        if (stream.validator) |validate| for (values) |value| try validate(value);
        if (stream.sink) |sink| try sink.send(sink.context, io, .{ .chunk = .{ .id = stream.id, .values = values } });
    }
};

pub const Dispatcher = struct {
    methods: []const Method,
    auth: Authorizer,

    pub fn validate(dispatcher: Dispatcher) Error!void {
        for (dispatcher.methods, 0..) |method, i| {
            if (method.tag.len == 0) return error.InvalidPayload;
            for (dispatcher.methods[0..i]) |previous| {
                if (std.mem.eql(u8, method.tag, previous.tag)) return error.DuplicateRpc;
            }
        }
    }

    /// Handles one request. The caller's transport owns connection-level
    /// framing, concurrent request lifecycle, Ack and Interrupt routing.
    pub fn dispatch(
        dispatcher: Dispatcher,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: wire.Request,
        sink: Sink,
    ) Error!void {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const principal = try dispatcher.auth.authorizer(dispatcher.auth.context, scratch, io, request);
        const method = dispatcher.find(request.tag) orelse return error.UnknownRpc;
        if (method.requires_reply and (request.discard or request.notification)) return error.InvalidPayload;
        if (method.payload) |validate_payload| try validate_payload(request.payload);
        if (request.discard and !request.notification) {
            try sink.send(sink.context, io, .{ .exit = .{ .id = request.id, .exit = .{ .success = .null } } });
        }
        const output = try method.handle(method.context, scratch, io, .{
            .principal = principal,
            .request = request,
            .stream = .{
                .id = request.id,
                .sink = if (request.notification or request.discard) null else sink,
                .validator = method.success,
                .streaming = method.mode == .streaming,
            },
        });
        if (request.notification or request.discard) return;
        switch (output) {
            .success => |result| {
                if (method.mode == .unary) {
                    if (method.success) |validate_success| try validate_success(result);
                } else if (result != .null) return error.InvalidPayload;
                try sink.send(sink.context, io, .{ .exit = .{ .id = request.id, .exit = .{ .success = result } } });
            },
            .failure => |detail| {
                if (method.failure) |validate_failure| try validate_failure(detail);
                const cause = [_]wire.Failure{.{ .fail = detail }};
                try sink.send(sink.context, io, .{
                    .exit = .{ .id = request.id, .exit = .{ .failure = &cause } },
                });
            },
            .defect => |detail| {
                const cause = [_]wire.Failure{.{ .die = detail }};
                try sink.send(sink.context, io, .{
                    .exit = .{ .id = request.id, .exit = .{ .failure = &cause } },
                });
            },
        }
    }

    fn find(dispatcher: Dispatcher, tag: []const u8) ?Method {
        for (dispatcher.methods) |method| if (std.mem.eql(u8, method.tag, tag)) return method;
        return null;
    }
};

pub const Transport = struct {
    context: ?*anyopaque,
    exchange: *const fn (?*anyopaque, std.mem.Allocator, std.Io, wire.Request) Error!wire.OwnedServer,

    pub fn call(
        transport: Transport,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: wire.Request,
    ) Error!wire.OwnedServer {
        if (request.notification) return error.InvalidPayload;
        const reply = try transport.exchange(transport.context, allocator, io, request);
        errdefer reply.deinit();
        if (reply.value != .exit or !reply.value.exit.id.eql(request.id)) return error.UnexpectedReply;
        return reply;
    }
};

test "dispatch authenticates and validates before side effects" {
    const Harness = struct {
        authenticated: usize = 0,
        handled: usize = 0,
        delivered: usize = 0,

        fn authenticate(ctx: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: wire.Request) Error!Principal {
            const harness: *@This() = @ptrCast(@alignCast(ctx.?));
            harness.authenticated += 1;
            if (request.headers.len == 0) return error.Unauthorized;
            return .{ .id = "authenticated-fixture" };
        }

        fn payload(value: wire.Json) error{InvalidPayload}!void {
            if (value != .string) return error.InvalidPayload;
        }

        fn handle(ctx: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: Invocation) Error!Completion {
            const harness: *@This() = @ptrCast(@alignCast(ctx.?));
            if (!std.mem.eql(u8, request.principal.id, "authenticated-fixture")) return error.Unauthorized;
            harness.handled += 1;
            return .{ .success = request.request.payload };
        }

        fn deliver(ctx: ?*anyopaque, _: std.Io, message: wire.ServerMessage) Error!void {
            const harness: *@This() = @ptrCast(@alignCast(ctx.?));
            if (message != .exit or !message.exit.id.eql(.{ .number = 42 })) return error.UnexpectedReply;
            harness.delivered += 1;
        }
    };
    var harness: Harness = .{};
    const methods = [_]Method{.{
        .tag = "Test",
        .context = &harness,
        .payload = Harness.payload,
        .handle = Harness.handle,
    }};
    const dispatcher: Dispatcher = .{
        .methods = &methods,
        .auth = .{ .context = &harness, .authorizer = Harness.authenticate },
    };
    const sink: Sink = .{ .context = &harness, .send = Harness.deliver };
    var request: wire.Request = .{ .id = .{ .number = 42 }, .tag = "Test", .payload = .null };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    try std.testing.expectError(error.Unauthorized, dispatcher.dispatch(allocator, io, request, sink));
    request.headers = &.{.{ "authorization", "fixture-only" }};
    try std.testing.expectError(error.InvalidPayload, dispatcher.dispatch(allocator, io, request, sink));
    try std.testing.expectEqual(@as(usize, 0), harness.handled);
    request.payload = .{ .string = "value" };
    try dispatcher.dispatch(allocator, io, request, sink);
    try std.testing.expectEqual(@as(usize, 3), harness.authenticated);
    try std.testing.expectEqual(@as(usize, 1), harness.handled);
    try std.testing.expectEqual(@as(usize, 1), harness.delivered);
}
