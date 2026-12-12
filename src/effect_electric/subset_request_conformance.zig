//! Synthetic subset admission, coalescing and guarded loopback fixtures.
const builtin = @import("builtin");
const std = @import("std");
const http = @import("http.zig");
const query = @import("query.zig");
const progressive = @import("progressive.zig");
const subset = @import("subset_request.zig");
const compiler = @import("demand_compiler.zig");
const native = @import("native_http.zig");
const on_demand = @import("on_demand.zig");
const sqlite = @import("sqlite.zig");
const tracker = @import("snapshot_tracker.zig");
const retry = @import("retry.zig");
const secret = @import("../secrets/binding.zig").Redacted;

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Text = []const u8;
const io = std.testing.io;
const gpa = std.testing.allocator;
const native_socket = builtin.os.tag == .linux or builtin.os.tag == .macos;
const shape_path = "/v1/shape";
const synthetic_body = "{\"metadata\":{\"snapshot_mark\":3,\"database_lsn\":\"42\",\"xmin\":\"2\",\"xmax\":\"4\",\"xip_list\":[]},\"data\":[]}";
const shape_params: []const query.Pair = &.{
    .{ .key = "where", .value = "\"owner\" = $1" },
    .{ .key = "table", .value = "public.items" },
    .{ .key = "params[1]", .value = "root principal" },
};

const standard = subset.Demand{
    .where = "\"id\" = $1",
    .order_by = "\"n\" DESC",
    .limit = 2,
    .offset = 3,
    .parameters = &.{
        .{ .index = 10, .value = .{ .bigint = 9_007_199_254_740_993 } },
        .{ .index = 2, .value = .{ .number = 4 } },
        .{ .index = 1, .value = .{ .string = "O'Neil +" } },
    },
};

const tail = "log=full&offset=4_7&params%5B1%5D=root+principal&subset__limit=2&subset__offset=3" ++
    "&subset__order_by=%22n%22+DESC&subset__params=%7B%221%22%3A%22O%27Neil+%2B%22%2C%222%22%3A4%2C%2210%22%3A%229007199254740993%22%7D" ++
    "&subset__where=%22id%22+%3D+%241&table=public.items&where=%22owner%22+%3D+%241";

test "Electric subset request canonical GET retains only scoped shape, offset and subset parameters" {
    const shape: subset.Shape = .{ .origin = "http://127.0.0.1:8123", .parameters = shape_params };
    const url = try subset.url(gpa, shape, .{ .offset = "4_7", .handle = "original" }, standard);
    defer subset.wipeUrl(gpa, url);
    try std.testing.expectEqualStrings(shape.origin ++ shape_path ++ "?handle=original&" ++ tail, url);
    const cold = try subset.url(gpa, shape, .{}, .{});
    defer subset.wipeUrl(gpa, cold);
    try std.testing.expectEqualStrings(shape.origin ++ shape_path ++
        "?log=full&offset=-1&params%5B1%5D=root+principal&subset__params=%7B%7D&subset__where=true+%3D+true&table=public.items&where=%22owner%22+%3D+%241", cold);
    try std.testing.expectError(error.InvalidConfiguration, subset.url(gpa, .{
        .origin = shape.origin,
        .parameters = &.{.{ .key = "cursor", .value = "cannot-rebind" }},
    }, .{}, .{}));
    try std.testing.expectError(error.InvalidDemand, subset.url(gpa, shape, .{}, .{
        .parameters = &.{ .{ .index = 1, .value = .{ .string = "a" } }, .{ .index = 1, .value = .{ .string = "b" } } },
    }));
}

test "Electric subset request guarded loopback preserves captured root state across throttling and subset 409" {
    if (!native_socket) return error.SkipZigTest;
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    const origin = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    defer gpa.free(origin);
    const endpoint = try std.mem.concat(gpa, u8, &.{ origin, shape_path });
    defer gpa.free(endpoint);
    var authority: Pin = .{ .address = listener.socket.address, .endpoint = endpoint };
    var native_client = try native.Client.init(gpa, origin, .{ .authority = .{ .context = &authority, .pin = Pin.authorize } }, .{
        .head_timeout_ms = 4_000,
        .body_idle_ms = 4_000,
    });
    defer native_client.deinit();
    var storage: Memory = .{};
    var clock: Clock = .{};
    var scheduler = try subset.Scheduler.init(gpa, io, .{
        .store = storage.port(),
        .transport = native_client.transport(),
        .clock = .{ .context = &clock, .now = Clock.now, .sleep = Clock.sleep, .random = Clock.random },
    }, .{
        .shape = .{ .origin = origin, .parameters = shape_params },
        .authorization = .{ .bytes = "Bearer synthetic" },
    });
    defer scheduler.deinit() catch |err| std.log.err("closing subset fixture: {t}", .{err});
    const replies: []const WireReply = &.{
        .{
            .target = shape_path ++ "?handle=original&" ++ tail,
            .wire = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3\r\nContent-Length: 0\r\n\r\n",
        },
        .{
            .target = shape_path ++ "?handle=original&" ++ tail,
            .wire = "HTTP/1.1 409 Conflict\r\nElectric-Handle: refreshed\r\nContent-Length: 0\r\n\r\n",
        },
        .{
            .target = shape_path ++ "?cache-buster=1000-i&expired_handle=original&handle=refreshed&" ++ tail,
            .wire = "HTTP/1.0 200 OK\r\nElectric-Handle: returned\r\nElectric-Offset: 999_0\r\nElectric-Schema: {}\r\n\r\n" ++ synthetic_body,
        },
    };
    var peer = try io.concurrent(serve, .{ io, &listener, replies });
    defer stop(io, &peer);
    const receipt = try scheduler.load(standard, .{ .request_id = "subset-fixture" });
    try peer.await(io);
    try std.testing.expectEqualDeep(progressive.SubsetReceipt{ .installed = 0 }, receipt.receipt);
    try std.testing.expect(!receipt.shared);
    try std.testing.expectEqual(@as(usize, 3), authority.calls);
    try std.testing.expectEqual(@as(usize, 1), clock.sleeps);
    try std.testing.expectEqual(@as(u32, 3000), clock.delay);
    try std.testing.expectEqual(@as(usize, 1), storage.installs);
    try std.testing.expectEqualStrings("4_7", storage.start.frontier.?.offset);
    try std.testing.expectEqualStrings("original", storage.start.frontier.?.handle);
}

test "Electric subset request shares exact demands, respects independent owners and clears a closed scope" {
    if (!native_socket) return error.SkipZigTest;
    var storage: Memory = .{};
    var gate: MockWire = .{};
    var scheduler = try subset.Scheduler.init(gpa, io, .{
        .store = storage.port(),
        .transport = .{ .context = &gate, .send = MockWire.send },
    }, .{ .shape = .{ .origin = "http://localhost:8123", .parameters = shape_params } });

    var live = true;
    defer if (live) scheduler.deinit() catch |err| std.log.err("closing subset fixture: {t}", .{err});
    const id: compiler.Expr = .{ .ref = &.{"id"} };
    const score: compiler.Expr = .{ .ref = &.{"score"} };
    const name: compiler.Expr = .{ .val = .{ .string = "a" } };
    const rank: compiler.Expr = .{ .val = .{ .number = 2 } };
    const has_id: compiler.Expr = .{ .func = .{ .name = "eq", .args = &.{ &id, &name } } };
    const has_score: compiler.Expr = .{ .func = .{ .name = "eq", .args = &.{ &score, &rank } } };
    const filter: compiler.Expr = .{ .func = .{ .name = "and", .args = &.{ &has_id, &has_score } } };
    const reordered: compiler.Expr = .{ .func = .{ .name = "and", .args = &.{ &has_score, &has_id } } };
    var left = try compiler.compile(gpa, .{ .where = &filter }, .{});
    defer left.deinit();
    var right = try compiler.compile(gpa, .{ .where = &reordered, .offset = 0 }, .{});
    defer right.deinit();
    try std.testing.expect(!http.equal(left.first.where.?, right.first.where.?));

    var first = try io.concurrent(subset.Scheduler.load, .{ &scheduler, left.first, subset.Options{ .request_id = "first" } });
    defer stop(io, &first);
    try gate.started.wait(io);
    var shared = try io.concurrent(subset.Scheduler.load, .{ &scheduler, right.first, subset.Options{ .request_id = "shared" } });
    defer stop(io, &shared);
    try waitCounts(&scheduler, 1, 2);
    var cancelled = try io.concurrent(subset.Scheduler.load, .{ &scheduler, left.first, subset.Options{ .request_id = "canceled" } });
    defer stop(io, &cancelled);
    try waitCounts(&scheduler, 1, 3);
    try std.testing.expectError(error.Canceled, cancelled.cancel(io));

    var independent = try io.concurrent(subset.Scheduler.load, .{ &scheduler, left.first, subset.Options{ .request_id = "independent", .independent = true } });
    defer stop(io, &independent);
    try waitCounts(&scheduler, 2, 2);
    gate.open.set(io);
    const receipt = try first.await(io);
    try std.testing.expect(!receipt.shared);
    try std.testing.expect((try shared.await(io)).shared);
    try std.testing.expect(!(try independent.await(io)).shared);
    try std.testing.expectEqual(@as(usize, 2), gate.calls.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 2), storage.installs);
    try std.testing.expect((try scheduler.load(left.first, .{ .request_id = "cache" })).shared);

    // A reset generation cannot reuse the completed result from its predecessor.
    storage.start.ticket.generation += 1;
    try std.testing.expect(!(try scheduler.load(left.first, .{ .request_id = "new-generation" })).shared);
    try std.testing.expect(!(try scheduler.load(left.first, .{ .request_id = "forced", .refetch = true })).shared);
    try std.testing.expectEqual(@as(usize, 4), gate.calls.load(.monotonic));

    gate.open = .unset;
    var closing = try io.concurrent(subset.Scheduler.load, .{ &scheduler, left.first, subset.Options{ .request_id = "closing", .refetch = true } });
    defer stop(io, &closing);
    try waitCounts(&scheduler, 1, 1);
    try std.testing.expectError(error.RequestsActive, scheduler.deinit());
    gate.open.set(io);
    try std.testing.expectError(error.Closed, closing.await(io));
    try std.testing.expectError(error.Closed, scheduler.load(left.first, .{ .request_id = "closed" }));
    try std.testing.expectEqual(@as(usize, 4), storage.installs);
    try scheduler.deinit();
    live = false;
}

const Memory = struct {
    start: progressive.Start = .{
        .frontier = .{ .handle = "original", .offset = "4_7", .cursor = "private-live-cursor" },
        .ticket = .{ .shape_id = "fixture/shape", .schema_version = 1, .generation = 2 },
    },
    installs: usize = 0,

    fn port(storage: *Memory) subset.Store {
        return .{ .context = storage, .capture = capture, .install = install };
    }

    fn capture(context: ?*const anyopaque, _: Allocator, _: Io) subset.Error!?progressive.Start {
        const storage: *const Memory = @ptrCast(@alignCast(context orelse return error.InvalidConfiguration));
        return storage.start;
    }

    fn install(context: ?*const anyopaque, _: Io, ticket: progressive.Ticket, snapshot: progressive.Subset) subset.Error!progressive.SubsetReceipt {
        const storage: *Memory = @ptrCast(@alignCast(@constCast(context orelse return error.InvalidConfiguration)));
        if (ticket.generation != storage.start.ticket.generation) return .stale;
        if (snapshot.metadata.snapshot_mark != 3) return error.UnreadableSubset;
        storage.installs += 1;
        return .{ .installed = snapshot.data.len };
    }
};

const Pin = struct {
    address: Io.net.IpAddress,
    endpoint: Text,
    calls: usize = 0,

    fn authorize(context: ?*anyopaque, _: Io, target: secret, _: Io.Clock.Timestamp) native.ConnectionError!?Io.net.IpAddress {
        const pin: *Pin = @ptrCast(@alignCast(context orelse return error.ProtocolError));
        if (!http.equal(target.reveal(), pin.endpoint)) return error.ProtocolError;
        pin.calls += 1;
        return pin.address;
    }
};

const Clock = struct {
    sleeps: usize = 0,
    delay: u32 = 0,

    fn now(_: ?*anyopaque, _: Io) i64 {
        return 1000;
    }
    fn random(_: ?*anyopaque, _: Io) f64 {
        return 0.5;
    }
    fn sleep(context: ?*anyopaque, runtime: Io, milliseconds: u32) Io.Cancelable!void {
        try runtime.checkCancel();
        const clock: *Clock = @ptrCast(@alignCast(context.?));
        clock.sleeps += 1;
        clock.delay = milliseconds;
    }
};

const WireReply = struct {
    target: Text,
    wire: Text,
    lead: Text = "",
    received: ?*Io.Event = null,
    hold: ?*Io.Event = null,
    disconnected: ?*Io.Event = null,
    sse_accept: bool = false,
    post: ?Text = null,
};

fn observeDisconnect(input: *Io.net.Stream.Reader, step: usize) !void {
    var meter: [1]u8 = undefined;
    const count = input.interface.readSliceShort(&meter) catch |err| {
        if (err == error.ReadFailed) {
            if (input.err) |cause| {
                // Closing with unread response bytes can reset the TCP peer.
                if (cause == error.ConnectionResetByPeer) return;
            }
        }
        std.log.warn("Electric fixture disconnect failed at reply index {d}, read={t}, socket={?}", .{ step, err, input.err });
        return err;
    };
    try std.testing.expectEqual(@as(usize, 0), count);
}

test "Electric disconnect fixture observes a peer that closes with unread response bytes" {
    if (!native_socket) return error.SkipZigTest;
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    var client_open = true;
    defer if (client_open) client.close(io);
    const witness = try listener.accept(io);
    defer witness.close(io);
    var output_buffer: [64]u8 = undefined;
    var output = witness.writer(io, &output_buffer);
    try output.interface.writeAll("unread response data");
    try output.interface.flush();
    client.close(io);
    client_open = false;
    var input_buffer: [64]u8 = undefined;
    var input = witness.reader(io, &input_buffer);
    try observeDisconnect(&input, 0);
}

fn serve(runtime: Io, listener: *Io.net.Server, replies: []const WireReply) !void {
    for (replies, 0..) |reply, step| {
        const socket = try listener.accept(runtime);
        defer socket.close(runtime);
        var read_buffer: [4096]u8 = undefined;
        var write_buffer: [512]u8 = undefined;
        var input = socket.reader(runtime, &read_buffer);
        var output = socket.writer(runtime, &write_buffer);
        var server: std.http.Server = .init(&input.interface, &output.interface);
        var request = try server.receiveHead();
        try std.testing.expectEqual(if (reply.post == null) std.http.Method.GET else .POST, request.head.method);
        try std.testing.expectEqualStrings(reply.target, request.head.target);
        var headers = request.iterateHeaders();
        var auth = false;
        var correlation = false;
        var accepts_sse = false;
        var content_type: ?Text = null;
        while (headers.next()) |field| {
            if (std.ascii.eqlIgnoreCase(field.name, "authorization")) auth = http.equal(field.value, "Bearer synthetic");
            if (std.ascii.eqlIgnoreCase(field.name, "x-request-id")) correlation = http.equal(field.value, "subset-fixture");
            if (std.ascii.eqlIgnoreCase(field.name, "accept")) accepts_sse = http.equal(field.value, "text/event-stream");
            if (std.ascii.eqlIgnoreCase(field.name, "content-type")) content_type = field.value;
        }
        try std.testing.expect(auth and correlation);
        try std.testing.expectEqual(reply.sse_accept, accepts_sse);
        if (reply.post) |planned| {
            try std.testing.expectEqualStrings("application/json", content_type orelse return error.InvalidPost);
            try std.testing.expectEqual(@as(?u64, planned.len), request.head.content_length);
            var decoder: [512]u8 = undefined;
            var actual: [512]u8 = undefined;
            const reader = request.readerExpectNone(&decoder);
            var remaining = planned;
            while (remaining.len != 0) {
                const count = @min(remaining.len, actual.len);
                try reader.readSliceAll(actual[0..count]);
                try std.testing.expectEqualSlices(u8, remaining[0..count], actual[0..count]);
                remaining = remaining[count..];
            }
        }
        if (reply.lead.len != 0) {
            try output.interface.writeAll(reply.lead);
            try output.interface.flush();
        }
        if (reply.received) |event| event.set(runtime);
        if (reply.hold) |event| try event.wait(runtime);
        if (reply.disconnected) |event| {
            try observeDisconnect(&input, step);
            event.set(runtime);
        }
        try output.interface.writeAll(reply.wire);
        try output.interface.flush();
    }
}

const MockWire = struct {
    started: Io.Event = .unset,
    open: Io.Event = .unset,
    calls: std.atomic.Value(usize) = .init(0),

    fn send(context: ?*anyopaque, allocator: Allocator, runtime: Io, request: http.Request) http.Error!http.Response {
        const gate: *MockWire = @ptrCast(@alignCast(context orelse return error.RequestFailed));
        if (std.mem.indexOf(u8, request.url.bytes, "cursor=") != null) return error.RequestFailed;
        _ = gate.calls.fetchAdd(1, .monotonic);
        gate.started.set(runtime);
        try gate.open.wait(runtime);
        const body = try allocator.create(Body);
        body.* = .{};
        return .{
            .status = 200,
            .headers = &.{.{ .name = "electric-schema", .value = "{}" }},
            .body = .{ .context = body, .read = Body.read, .finish = Body.finish },
        };
    }
};

const Body = struct {
    offset: usize = 0,

    fn read(context: ?*anyopaque, _: Io, output: []u8) http.Error!usize {
        const body: *Body = @ptrCast(@alignCast(context orelse return error.BodyFailed));
        const amount = @min(output.len, synthetic_body.len - body.offset);
        @memcpy(output[0..amount], synthetic_body[body.offset..][0..amount]);
        body.offset += amount;
        return amount;
    }

    fn finish(_: ?*anyopaque, _: Io, _: http.Finish) void {}
};

fn waitCounts(scheduler: *subset.Scheduler, count: usize, waiters: usize) !void {
    for (0..1000) |_| {
        {
            try scheduler.mutex.lock(io);
            defer scheduler.mutex.unlock(io);
            if (scheduler.flights.items.len == count and scheduler.flights.items[0].waiters == waiters) return;
        }
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestUnexpectedResult;
}

fn stop(runtime: Io, future: anytype) void {
    if (future.any_future == null) return;
    if (future.cancel(runtime)) |_| {} else |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("stopping subset fixture: {t}", .{err}),
    }
}

pub fn ingestFixture(allocator: Allocator, runtime: Io, store: subset.Store, body: Text) !?progressive.SubsetReceipt {
    if (!native_socket) return null;
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(runtime, .{});
    defer listener.deinit(runtime);
    const origin = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    defer allocator.free(origin);
    const endpoint = try std.mem.concat(allocator, u8, &.{ origin, shape_path });
    defer allocator.free(endpoint);
    var authority: Pin = .{ .address = listener.socket.address, .endpoint = endpoint };
    var native_client = try native.Client.init(allocator, origin, .{ .authority = .{ .context = &authority, .pin = Pin.authorize } }, .{
        .head_timeout_ms = 4_000,
        .body_idle_ms = 4_000,
    });
    defer native_client.deinit();
    var scheduler = try subset.Scheduler.init(allocator, runtime, .{ .store = store, .transport = native_client.transport() }, .{
        .shape = .{ .origin = origin, .parameters = shape_params },
        .authorization = .{ .bytes = "Bearer synthetic" },
    });
    defer scheduler.deinit() catch |err| std.log.err("closing subset SQLite fixture: {t}", .{err});
    const wire = try std.mem.concat(allocator, u8, &.{
        "HTTP/1.0 200 OK\r\nElectric-Handle: unrelated\r\nElectric-Offset: 99_9\r\nElectric-Schema: {}\r\n\r\n",
        body,
    });
    defer allocator.free(wire);
    const reply: WireReply = .{
        .target = shape_path ++ "?handle=fixture-shape&log=full&offset=10_1&params%5B1%5D=root+principal" ++
            "&subset__params=%7B%221%22%3A%22%7B%5C%22a%5C%22%2C%5C%22b%5C%22%7D%22%7D" ++
            "&subset__where=%22id%22+%3D+ANY%28%241%29&table=public.items&where=%22owner%22+%3D+%241",
        .wire = wire,
    };
    var peer = try runtime.concurrent(serve, .{ runtime, &listener, @as([]const WireReply, &.{reply}) });
    defer stop(runtime, &peer);
    const id: compiler.Expr = .{ .ref = &.{"id"} };
    const candidates: compiler.Expr = .{ .val = .{ .array = &.{ .{ .string = "a" }, .{ .string = "b" } } } };
    const filter: compiler.Expr = .{ .func = .{ .name = "in", .args = &.{ &id, &candidates } } };
    var compiled = try compiler.compile(allocator, .{ .where = &filter }, .{});
    defer compiled.deinit();
    const receipt = try scheduler.load(compiled.first, .{ .request_id = "subset-fixture" });
    try peer.await(runtime);
    try std.testing.expectEqual(@as(usize, 1), authority.calls);
    return receipt.receipt;
}

pub fn onDemandFixture(allocator: Allocator, runtime: Io, store: *const sqlite.Store) !void {
    if (!native_socket) return;
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(runtime, .{});
    defer listener.deinit(runtime);
    const origin = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    defer allocator.free(origin);
    const endpoint = try std.mem.concat(allocator, u8, &.{ origin, shape_path });
    defer allocator.free(endpoint);
    var authority: Pin = .{ .address = listener.socket.address, .endpoint = endpoint };
    var native_client = try native.Client.init(allocator, origin, .{ .authority = .{ .context = &authority, .pin = Pin.authorize } }, .{
        .head_timeout_ms = 4_000,
        .body_idle_ms = 4_000,
    });
    defer native_client.deinit();
    const services: on_demand.Services = .{ .store = store, .transport = native_client.transport() };
    const settings: subset.Settings = .{
        .shape = .{ .origin = origin, .parameters = shape_params },
        .authorization = .{ .bytes = "Bearer synthetic" },
    };
    var scope = on_demand.Coordinator.init(allocator, runtime, services, settings);
    defer scope.close();

    const n: compiler.Expr = .{ .ref = &.{"n"} };
    const one: compiler.Expr = .{ .val = .{ .number = 1 } };
    const current: compiler.Expr = .{ .func = .{ .name = "eq", .args = &.{ &n, &one } } };
    const after: compiler.Expr = .{ .func = .{ .name = "gt", .args = &.{ &n, &one } } };
    var plan = try compiler.compile(allocator, .{ .limit = 2, .cursor = .{ .where_current = &current, .where_from = &after } }, .{ .mode = .on_demand });
    defer plan.deinit();
    const id: tracker.Digest = @splat(8);

    const route = shape_path ++ "?log=changes_only&offset=now&params%5B1%5D=root+principal";
    const arguments = "subset__params=%7B%221%22%3A%221%22%7D";
    const end = "&table=public.items&where=%22owner%22+%3D+%241";
    const headers = "HTTP/1.0 200 OK\r\nElectric-Handle: unrelated\r\nElectric-Offset: 99_9\r\nElectric-Schema: {}\r\n\r\n";
    const first: WireReply = .{
        .target = route ++ "&" ++ arguments ++ "&subset__where=%22n%22+%3D+%241" ++ end,
        .wire = headers ++ "{\"metadata\":{\"snapshot_mark\":3,\"database_lsn\":\"42\",\"xmin\":\"2\",\"xmax\":\"4\",\"xip_list\":[]}," ++
            "\"data\":[{\"key\":\"wire/a\",\"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"a\",\"n\":1}}]}",
    };
    const second: WireReply = .{
        .target = route ++ "&subset__limit=2&" ++ arguments ++ "&subset__where=%22n%22+%3E+%241" ++ end,
        .wire = headers ++ "{\"metadata\":{\"snapshot_mark\":4,\"database_lsn\":\"43\",\"xmin\":\"3\",\"xmax\":\"5\",\"xip_list\":[]}," ++
            "\"data\":[{\"key\":\"wire/b\",\"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"b\",\"n\":2}}]}",
    };

    var received: Io.Event = .unset;
    var held: Io.Event = .unset;
    var delayed = second;
    delayed.received = &received;
    delayed.hold = &held;
    const initial = [_]WireReply{ first, delayed };
    var peer = try runtime.concurrent(serve, .{ runtime, &listener, @as([]const WireReply, &initial) });
    defer stop(runtime, &peer);
    var worker = try runtime.concurrent(on_demand.Coordinator.load, .{ &scope, &plan, id, @as(Text, "subset-fixture") });
    defer stop(runtime, &worker);
    try received.waitTimeout(runtime, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(4000) } });
    try std.testing.expectError(error.Canceled, worker.cancel(runtime));
    try std.testing.expectError(error.Canceled, peer.cancel(runtime));
    scope.close();

    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const after_cancel = try store.snapshot(arena.allocator(), runtime);
    try std.testing.expectEqual(@as(u64, 1), after_cancel.revision);
    try std.testing.expect(after_cancel.position == null);

    var reconnected = on_demand.Coordinator.init(allocator, runtime, services, settings);
    defer reconnected.close();
    var fresh = try runtime.concurrent(serve, .{ runtime, &listener, @as([]const WireReply, &.{second}) });
    defer stop(runtime, &fresh);
    const result = try reconnected.load(&plan, id, "subset-fixture");
    try fresh.await(runtime);
    try std.testing.expectEqualDeep(tracker.Outcome{ .replay = .{ .revision = 1, .rows = 1 } }, result.first);
    try std.testing.expectEqualDeep(tracker.Outcome{ .installed = .{ .revision = 2, .rows = 1 } }, result.following.?);
    const again = try reconnected.load(&plan, id, "subset-fixture");
    try std.testing.expectEqualDeep(tracker.Outcome{ .replay = .{ .revision = 2, .rows = 1 } }, again.following.?);
    try std.testing.expectEqual(@as(usize, 3), authority.calls);
    var rows = try store.loadRows(allocator, runtime);
    defer rows.deinit();
    try std.testing.expectEqual(@as(usize, 2), rows.items.len);
    try std.testing.expect(rows.snapshot.position == null);
}

const watcher = @import("watcher.zig");
const cold_route = shape_path ++ "?log=full&offset=-1&table=public.items";
const first_route = shape_path ++ "?handle=fixture-shape&log=full&offset=10_1&table=public.items";
const live_route = shape_path ++ "?cursor=resume-a&handle=fixture-shape&live=true&log=full&offset=10_1&table=public.items";
const follow_live_route = shape_path ++ "?cursor=resume-b&handle=fixture-shape&live=true&log=full&offset=10_2&table=public.items";
const first_root = "HTTP/1.0 200 OK\r\nElectric-Handle: fixture-shape\r\nElectric-Offset: 10_1\r\n" ++
    "Electric-Schema: {}\r\nElectric-Cursor: resume-a\r\n\r\n";
const second_root = "HTTP/1.0 200 OK\r\nElectric-Handle: fixture-shape\r\nElectric-Offset: 10_2\r\n" ++
    "Electric-Schema: {}\r\nElectric-Cursor: resume-b\r\n\r\n";
const failed_root = "HTTP/1.0 200 OK\r\nElectric-Handle: fixture-shape\r\nElectric-Offset: 10_9\r\n" ++
    "Electric-Schema: {}\r\nElectric-Cursor: bad\r\nContent-Length: 500\r\n\r\n";
const add_note = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"insert\",\"txids\":[41]}," ++
    "\"value\":{\"id\":\"a\",\"n\":1}}";
const edit_note = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"update\",\"txids\":[42]}," ++
    "\"value\":{\"id\":\"a\",\"n\":2}}";
const root_ready = "{\"headers\":{\"control\":\"up-to-date\"}}";
const reset_root = "HTTP/1.0 409 Conflict\r\nElectric-Handle: refreshed\r\nContent-Length: 0\r\n\r\n";
const recovery_route = shape_path ++ "?cache-buster=1000-i&expired_handle=fixture-shape&handle=refreshed&log=full&offset=-1&table=public.items";
const recovered_root = "HTTP/1.0 200 OK\r\nElectric-Handle: refreshed\r\nElectric-Offset: 30_1\r\n" ++
    "Electric-Schema: {}\r\nElectric-Cursor: resume-reset\r\n\r\n";
const resumed_recovery_route = shape_path ++ "?handle=refreshed&log=full&offset=30_1&table=public.items";
const snapshot_end = "{\"headers\":{\"control\":\"snapshot-end\",\"xmin\":\"20\",\"xmax\":\"40\",\"xip_list\":[\"31\"]}}";
const immediate: Io.Clock.Duration = .{ .clock = .awake, .raw = .zero };
const wait_bound: Io.Clock.Duration = .{ .clock = .awake, .raw = .fromMilliseconds(4000) };

pub const WatcherCase = enum { eager_initial, eager_restart, progressive, on_demand, rollback };

pub fn watcherFixture(allocator: Allocator, runtime: Io, store: *const sqlite.Store, which: WatcherCase) !void {
    if (!native_socket) return;
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(runtime, .{});
    defer listener.deinit(runtime);
    const origin = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    defer allocator.free(origin);
    const endpoint = try std.mem.concat(allocator, u8, &.{ origin, shape_path });
    defer allocator.free(endpoint);
    var authority: Pin = .{ .address = listener.socket.address, .endpoint = endpoint };
    var native_client = try native.Client.init(allocator, origin, .{ .authority = .{ .context = &authority, .pin = Pin.authorize } }, .{
        .head_timeout_ms = 4000,
        .body_idle_ms = 4000,
    });
    defer native_client.deinit();
    var clock: Clock = .{};
    var watch = try watcher.Watcher.init(allocator, runtime, .{
        .store = store,
        .transport = native_client.transport(),
        .clock = .{ .context = &clock, .now = Clock.now, .sleep = Clock.sleep, .random = Clock.random },
    }, .{
        .shape = .{
            .origin = origin,
            .parameters = &.{.{ .key = "table", .value = "public.items" }},
            .log = if (which == .on_demand) .changes_only else .full,
        },
        .authorization = .{ .bytes = "Bearer synthetic" },
        .policy = .{ .max_retries = 0 },
    });
    defer watch.deinit() catch |err| std.log.err("closing watcher fixture: {t}", .{err});

    switch (which) {
        .eager_initial => {
            const replies: []const WireReply = &.{
                .{ .target = cold_route, .wire = first_root ++ "[" ++ add_note ++ "," ++ snapshot_end ++ "," ++ root_ready ++ "]" },
                .{ .target = live_route, .wire = failed_root ++ "[" ++ edit_note ++ "," ++ root_ready ++ "]" },
            };
            var peer = try runtime.concurrent(serve, .{ runtime, &listener, replies });
            defer stop(runtime, &peer);
            var notice = try runtime.concurrent(watcher.Watcher.awaitTxId, .{ &watch, @as(u64, 41), wait_bound });
            defer stop(runtime, &notice);
            try std.testing.expect((try watch.turn("subset-fixture")) == .installed);
            try notice.await(runtime);
            try watch.awaitTxId(41, immediate);
            try watch.awaitTxId(15, immediate);
            try watch.awaitTxId(29, immediate);
            try std.testing.expectError(error.AwaitTimeout, watch.awaitTxId(31, immediate));
            try std.testing.expect((try watch.turn("subset-fixture")) == .stopped);
            try std.testing.expectError(error.SyncFailed, watch.awaitTxId(42, immediate));
            try std.testing.expect((try watch.turn("subset-fixture")) == .stopped);
            try peer.await(runtime);
            try std.testing.expectEqual(@as(usize, 2), authority.calls);
        },
        .eager_restart => {
            var arrived: Io.Event = .unset;
            var release: Io.Event = .unset;
            const replies = [_]WireReply{
                .{ .target = first_route, .wire = second_root ++ "[" ++ edit_note ++ "," ++ root_ready ++ "]", .received = &arrived, .hold = &release },
                .{ .target = first_route, .wire = second_root ++ "[" ++ edit_note ++ "," ++ root_ready ++ "]" },
                .{ .target = follow_live_route, .wire = reset_root },
                .{ .target = recovery_route, .wire = first_root ++ "[" ++ add_note ++ "]" },
                .{ .target = recovery_route, .wire = recovered_root ++ "[]" },
            };
            var peer = try runtime.concurrent(serve, .{ runtime, &listener, @as([]const WireReply, &replies) });
            defer stop(runtime, &peer);
            try std.testing.expectError(error.AwaitTimeout, watch.awaitTxId(41, immediate));
            var replaced = try runtime.concurrent(watcher.Watcher.turn, .{ &watch, @as(Text, "subset-fixture") });
            defer stop(runtime, &replaced);
            try arrived.waitTimeout(runtime, .{ .duration = wait_bound });
            try std.testing.expectError(error.Busy, watch.turn("subset-fixture"));
            const pause = try watch.pause();
            try std.testing.expectError(error.Paused, watch.turn("subset-fixture"));
            release.set(runtime);
            try std.testing.expect((try replaced.await(runtime)) == .superseded);
            try watch.unpause(pause);
            try std.testing.expectError(error.InvalidPause, watch.unpause(pause));
            try std.testing.expectError(error.AwaitTimeout, watch.awaitTxId(42, immediate));
            try std.testing.expect((try watch.turn("subset-fixture")) == .installed);
            try watch.awaitTxId(42, immediate);
            const partial = try std.json.parseFromSlice(std.json.Value, allocator, "{\"n\":2}", .{});
            defer partial.deinit();
            try watch.awaitMatch(.{ .operation = .update, .value = partial.value }, immediate);
            try std.testing.expectError(error.AwaitTimeout, watch.awaitMatch(.{ .operation = .insert, .value = partial.value }, immediate));
            try std.testing.expect((try watch.turn("subset-fixture")) == .reset);
            try std.testing.expectError(error.AwaitTimeout, watch.awaitTxId(42, immediate));
            try std.testing.expectError(error.ShapeChanged, watch.turn("subset-fixture"));
            try std.testing.expect((try watch.turn("subset-fixture")) == .installed);
            try peer.await(runtime);

            var body_started: Io.Event = .unset;
            var body_pending: Io.Event = .unset;
            const pending = WireReply{
                .target = resumed_recovery_route,
                .wire = "",
                .lead = failed_root ++ "[",
                .received = &body_started,
                .hold = &body_pending,
            };
            var streaming = try runtime.concurrent(serve, .{ runtime, &listener, @as([]const WireReply, &.{pending}) });
            defer stop(runtime, &streaming);
            var canceling = try runtime.concurrent(watcher.Watcher.turn, .{ &watch, @as(Text, "subset-fixture") });
            defer stop(runtime, &canceling);
            try body_started.waitTimeout(runtime, .{ .duration = wait_bound });
            try std.testing.expectError(error.Canceled, canceling.cancel(runtime));
            try std.testing.expectError(error.Canceled, streaming.cancel(runtime));
            try watch.reconnect();
        },
        .progressive => {
            const replies: []const WireReply = &.{
                .{ .target = cold_route, .wire = first_root ++ "[" ++ add_note ++ "]" },
                .{ .target = first_route, .wire = second_root ++ "[" ++ root_ready ++ "]" },
            };
            var peer = try runtime.concurrent(serve, .{ runtime, &listener, replies });
            defer stop(runtime, &peer);
            try std.testing.expect((try watch.turn("subset-fixture")) == .staged);
            try std.testing.expectError(error.AwaitTimeout, watch.awaitTxId(41, immediate));
            try std.testing.expect((try watch.turn("subset-fixture")) == .installed);
            try watch.awaitTxId(41, immediate);
            try peer.await(runtime);
        },
        .on_demand => {
            const unseen = "{\"key\":\"wire/uncached\",\"headers\":{\"operation\":\"update\",\"txids\":[44],\"lsn\":\"12\"}," ++
                "\"value\":{\"id\":\"uncached\",\"n\":8}}";
            const replies: []const WireReply = &.{
                .{ .target = shape_path ++ "?log=changes_only&offset=now&table=public.items", .wire = first_root ++ "[" ++ unseen ++ "," ++ root_ready ++ "]" },
            };
            var peer = try runtime.concurrent(serve, .{ runtime, &listener, replies });
            defer stop(runtime, &peer);
            try std.testing.expect((try watch.turn("subset-fixture")) == .installed);
            try std.testing.expectError(error.AwaitTimeout, watch.awaitTxId(44, immediate));
            try peer.await(runtime);
        },
        .rollback => {
            const replies: []const WireReply = &.{
                .{ .target = cold_route, .wire = first_root ++ "[" ++ add_note ++ "," ++ snapshot_end ++ "," ++ root_ready ++ "]" },
            };
            var peer = try runtime.concurrent(serve, .{ runtime, &listener, replies });
            defer stop(runtime, &peer);
            try std.testing.expectError(error.Constraint, watch.turn("subset-fixture"));
            try std.testing.expectError(error.AwaitTimeout, watch.awaitTxId(41, immediate));
            try peer.await(runtime);
        },
    }
}

const owner = @import("owner.zig");
const catchup_later_route = shape_path ++ "?handle=fixture-shape&log=full&offset=10_2&table=public.items";
const final_route = shape_path ++ "?cursor=resume-c&handle=fixture-shape&live=true&log=full&offset=10_3&table=public.items";
const late_root = "HTTP/1.0 200 OK\r\nElectric-Handle: fixture-shape\r\nElectric-Offset: 10_3\r\n" ++
    "Electric-Schema: {}\r\nElectric-Cursor: resume-c\r\n\r\n";
const settled_empty = "HTTP/1.0 204 No Content\r\nElectric-Handle: fixture-shape\r\nElectric-Offset: 10_2\r\n" ++
    "Electric-Schema: {}\r\nElectric-Cursor: resume-b\r\n\r\n";
const denied = "HTTP/1.0 403 Forbidden\r\nContent-Length: 0\r\n\r\n";

pub fn continuousWatcherFixture(allocator: Allocator, runtime: Io, store: *const sqlite.Store) !void {
    if (!native_socket) return;
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(runtime, .{});
    defer listener.deinit(runtime);
    const origin = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    defer allocator.free(origin);
    const endpoint = try std.mem.concat(allocator, u8, &.{ origin, shape_path });
    defer allocator.free(endpoint);
    var authority: Pin = .{ .address = listener.socket.address, .endpoint = endpoint };
    var native_client = try native.Client.init(allocator, origin, .{ .authority = .{ .context = &authority, .pin = Pin.authorize } }, .{
        .head_timeout_ms = 4000,
        .body_idle_ms = 4000,
    });
    defer native_client.deinit();
    var watch = try watcher.Watcher.init(allocator, runtime, .{ .store = store, .transport = native_client.transport() }, .{
        .shape = .{ .origin = origin, .parameters = &.{.{ .key = "table", .value = "public.items" }} },
        .authorization = .{ .bytes = "Bearer synthetic" },
        .policy = .{ .max_retries = 0 },
    });
    var scope = try owner.Owner.init(&watch, .{ .request_id = "subset-fixture", .poll_floor_ms = 1 });
    defer scope.deinit() catch |err| std.log.err("closing Electric owner fixture: {t}", .{err});
    var sent_live: Io.Event = .unset;
    var abandoned: Io.Event = .unset;
    var sent_final: Io.Event = .unset;
    var closed_socket: Io.Event = .unset;
    var evicted_live: Io.Event = .unset;
    var evicted_socket: Io.Event = .unset;
    const replies = [_]WireReply{
        .{ .target = cold_route, .wire = first_root ++ "[" ++ add_note ++ "," ++ root_ready ++ "]" },
        .{ .target = live_route, .wire = "", .lead = failed_root ++ "[", .received = &sent_live, .disconnected = &abandoned },
        .{ .target = first_route, .wire = settled_empty },
        .{ .target = follow_live_route, .wire = denied },
        .{ .target = catchup_later_route, .wire = late_root ++ "[" ++ edit_note ++ "," ++ root_ready ++ "]" },
        .{ .target = final_route, .wire = "", .lead = failed_root ++ "[", .received = &sent_final, .disconnected = &closed_socket },
        .{ .target = cold_route, .wire = late_root ++ "[" ++ root_ready ++ "]" },
        .{ .target = final_route, .wire = "", .lead = failed_root ++ "[", .received = &evicted_live, .disconnected = &evicted_socket },
    };
    var peer = try runtime.concurrent(serve, .{ runtime, &listener, @as([]const WireReply, &replies) });
    defer stop(runtime, &peer);
    var sync = try scope.subscribeSync();
    var applied = try scope.subscribeApplied();
    try scope.start();
    try scope.start();
    const first = try applied.next(wait_bound);
    try std.testing.expectEqual(@as(u64, 1), first.revision);
    try std.testing.expect(first.info.up_to_date);
    try std.testing.expectEqualDeep(owner.SyncEvent{ .sent = .first }, try sync.next(wait_bound));
    try std.testing.expectEqualDeep(owner.SyncEvent{ .succeeded = .first }, try sync.next(wait_bound));
    try sent_live.waitTimeout(runtime, .{ .duration = wait_bound });
    try std.testing.expectEqualDeep(first, try scope.currentApplied(immediate));
    var late_applied = try scope.subscribeApplied();
    try std.testing.expectError(error.AwaitTimeout, late_applied.next(immediate));
    try std.testing.expectEqualDeep(owner.SyncEvent{ .sent = .live }, try sync.next(wait_bound));

    const visibility = try scope.pause("visibility");
    const snapshot = try scope.pause("snapshot");
    const duplicate = try scope.pause("visibility");
    try std.testing.expectEqual(visibility.id, duplicate.id);
    try std.testing.expect(visibility.owner == duplicate.owner);
    try abandoned.waitTimeout(runtime, .{ .duration = wait_bound });
    try scope.releasePause(visibility);
    try std.testing.expectError(error.InvalidPause, scope.releasePause(visibility));
    try scope.reconnect();
    try std.testing.expectError(error.AwaitTimeout, sync.next(immediate));
    try std.testing.expectError(error.AwaitTimeout, scope.currentApplied(immediate));
    try scope.releasePause(snapshot);

    const empty = try late_applied.next(wait_bound);
    try std.testing.expectEqual(@as(u64, 2), empty.revision);
    try std.testing.expectEqual(@as(usize, 0), empty.info.changes);
    try std.testing.expectEqualDeep(owner.SyncEvent{ .sent = .catch_up }, try sync.next(wait_bound));
    try std.testing.expectEqualDeep(owner.SyncEvent{ .succeeded = .catch_up }, try sync.next(wait_bound));
    try std.testing.expectEqualDeep(owner.SyncEvent{ .sent = .live }, try sync.next(wait_bound));
    const blocked = try sync.next(wait_bound);
    try std.testing.expectEqualDeep(owner.SyncEvent{ .stopped = .{ .response = .{ .reason = .status, .status = 403 } } }, blocked);
    var after_stop = try scope.subscribeSync();
    try std.testing.expectEqualDeep(blocked, try after_stop.next(immediate));
    try std.testing.expectError(error.AwaitTimeout, scope.currentApplied(immediate));

    try scope.reconnect();
    const third = try late_applied.next(wait_bound);
    try std.testing.expectEqual(@as(u64, 3), third.revision);
    try std.testing.expectEqual(@as(usize, 1), third.info.changes);
    try watch.awaitTxId(42, immediate);
    try sent_final.waitTimeout(runtime, .{ .duration = wait_bound });
    try std.testing.expect(try scope.evict());
    try closed_socket.waitTimeout(runtime, .{ .duration = wait_bound });

    const restarted = try late_applied.next(wait_bound);
    try std.testing.expectEqual(@as(u64, 5), restarted.revision);
    try std.testing.expectEqual(@as(usize, 0), restarted.info.changes);
    try std.testing.expectError(error.AwaitTimeout, watch.awaitTxId(42, immediate));
    try std.testing.expectEqualDeep(restarted, try scope.currentApplied(immediate));
    try evicted_live.waitTimeout(runtime, .{ .duration = wait_bound });
    var joined_subscriber = try runtime.concurrent(owner.AppliedSubscription.next, .{ &late_applied, wait_bound });
    defer stop(runtime, &joined_subscriber);
    scope.close();
    try std.testing.expectError(error.Closed, joined_subscriber.await(runtime));
    try evicted_socket.waitTimeout(runtime, .{ .duration = wait_bound });
    try peer.await(runtime);
    try std.testing.expectEqual(@as(usize, replies.len), authority.calls);
}

pub fn pausedProgressiveFixture(allocator: Allocator, runtime: Io, store: *const sqlite.Store) !void {
    if (!native_socket) return;
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(runtime, .{});
    defer listener.deinit(runtime);
    const origin = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    defer allocator.free(origin);
    const endpoint = try std.mem.concat(allocator, u8, &.{ origin, shape_path });
    defer allocator.free(endpoint);
    var authority: Pin = .{ .address = listener.socket.address, .endpoint = endpoint };
    var transport = try native.Client.init(allocator, origin, .{ .authority = .{ .context = &authority, .pin = Pin.authorize } }, .{
        .head_timeout_ms = 4000,
        .body_idle_ms = 4000,
    });
    defer transport.deinit();
    const Backoff = struct {
        entered: Io.Event = .unset,
        blocked: Io.Event = .unset,
        delay: u32 = 0,

        fn sleep(context: ?*anyopaque, io_: Io, ms: u32) Io.Cancelable!void {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            if (ms == 1) return retry.Clock.standard.sleep(null, io_, ms);
            state.delay = ms;
            state.entered.set(io_);
            try state.blocked.wait(io_);
        }
    };
    var backoff: Backoff = .{};
    var watch = try watcher.Watcher.init(allocator, runtime, .{
        .store = store,
        .transport = transport.transport(),
        .clock = .{ .context = &backoff, .now = Clock.now, .sleep = Backoff.sleep, .random = Clock.random },
    }, .{
        .shape = .{ .origin = origin, .parameters = &.{.{ .key = "table", .value = "public.items" }} },
        .authorization = .{ .bytes = "Bearer synthetic" },
        .policy = .{ .max_retries = 1 },
    });
    var scope = try owner.Owner.init(&watch, .{ .request_id = "subset-fixture", .poll_floor_ms = 1 });
    defer scope.deinit() catch |err| std.log.err("closing Electric progressive owner fixture: {t}", .{err});
    var sent_live: Io.Event = .unset;
    var terminal: Io.Event = .unset;
    const replies = [_]WireReply{
        .{ .target = cold_route, .wire = first_root ++ "[" ++ add_note ++ "]" },
        .{ .target = first_route, .wire = "HTTP/1.0 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Length: 0\r\n\r\n" },
        .{ .target = first_route, .wire = second_root ++ "[" ++ root_ready ++ "]" },
        .{ .target = follow_live_route, .wire = "", .received = &sent_live, .disconnected = &terminal },
    };
    var peer = try runtime.concurrent(serve, .{ runtime, &listener, @as([]const WireReply, &replies) });
    defer stop(runtime, &peer);
    var sync = try scope.subscribeSync();
    var applied = try scope.subscribeApplied();
    try scope.start();
    try backoff.entered.waitTimeout(runtime, .{ .duration = wait_bound });
    try std.testing.expectEqual(@as(u32, 60_000), backoff.delay);
    try std.testing.expectError(error.AwaitTimeout, scope.currentApplied(immediate));
    try std.testing.expectError(error.AwaitTimeout, applied.next(immediate));
    try std.testing.expectEqualDeep(owner.SyncEvent{ .sent = .first }, try sync.next(immediate));
    try std.testing.expectEqualDeep(owner.SyncEvent{ .succeeded = .first }, try sync.next(immediate));
    try std.testing.expectEqualDeep(owner.SyncEvent{ .sent = .catch_up }, try sync.next(immediate));
    try std.testing.expectEqualDeep(owner.SyncEvent{ .failed = .{ .status = 429, .retry_after_ms = 60_000 } }, try sync.next(immediate));

    // Reconnect cancels the still-held retry delay and reuses the durably
    // staged frontier. The first installed evidence includes the earlier row.
    try scope.reconnect();
    const result = try applied.next(wait_bound);
    try std.testing.expectEqual(@as(u64, 2), result.revision);
    try std.testing.expectEqual(@as(usize, 1), result.info.changes);
    try watch.awaitTxId(41, immediate);
    try sent_live.waitTimeout(runtime, .{ .duration = wait_bound });
    scope.close();
    try terminal.waitTimeout(runtime, .{ .duration = wait_bound });
    try peer.await(runtime);
}

const sse_first = shape_path ++ "?cursor=resume-a&experimental_live_sse=true&handle=fixture-shape" ++
    "&live=true&live_sse=true&log=full&offset=10_1&table=public.items";
const sse_later = shape_path ++ "?cursor=sse-cursor&experimental_live_sse=true&handle=fixture-shape" ++
    "&live=true&live_sse=true&log=full&offset=21_0&table=public.items";
const sse_common_head = "Electric-Handle: fixture-shape\r\nElectric-Offset: 99_999\r\nElectric-Cursor: sse-cursor\r\n";
const sse_chunked = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n" ++
    "Transfer-Encoding: chunked\r\n" ++ sse_common_head ++ "\r\n";
const sse_close_delimited = "HTTP/1.0 200 OK\r\nContent-Type: text/event-stream\r\n" ++ sse_common_head ++ "\r\n";
const event_first = ": connection\r\n\r\nid: only-transport\r\ndata: " ++ edit_note ++ "\r\n\r\n" ++
    "data: {\"headers\":{\r\ndata: \"control\":\"up-to-date\",\"global_last_seen_lsn\":\"20\"}}\r\n\r\n";
const new_note = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"update\",\"txids\":[43]},\"value\":{\"id\":\"a\",\"n\":3}}";
const uncommitted_note = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"update\",\"txids\":[44]},\"value\":{\"id\":\"a\",\"n\":99}}";
const event_second = "data: " ++ new_note ++ "\n\ndata: {\"headers\":{\"control\":\"up-to-date\"," ++
    "\"global_last_seen_lsn\":\"21\"}}\n\ndata: " ++ uncommitted_note ++ "\n\n" ++
    "data: {\"headers\":{\"control\":\"up-to-date\",\"global_last_seen_lsn\":\"22\"}}\n";

fn chunk(comptime payload: Text) Text {
    return std.fmt.comptimePrint("{x}\r\n{s}\r\n", .{ payload.len, payload });
}

pub const StreamCase = enum { settlements, fallback, bounded };

pub fn eventStreamFixture(allocator: Allocator, runtime: Io, store: *const sqlite.Store, scenario: StreamCase) !void {
    if (!native_socket) return;
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(runtime, .{});
    defer listener.deinit(runtime);
    const origin = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    defer allocator.free(origin);
    const endpoint = try std.mem.concat(allocator, u8, &.{ origin, shape_path });
    defer allocator.free(endpoint);
    var authority: Pin = .{ .address = listener.socket.address, .endpoint = endpoint };
    var transport = try native.Client.init(allocator, origin, .{ .authority = .{ .context = &authority, .pin = Pin.authorize } }, .{
        .head_timeout_ms = 4000,
        .body_idle_ms = 4000,
    });
    defer transport.deinit();
    var timer: Clock = .{};
    var watch = try watcher.Watcher.init(allocator, runtime, .{
        .store = store,
        .transport = transport.transport(),
        .clock = .{ .context = &timer, .now = Clock.now, .sleep = Clock.sleep, .random = Clock.random },
    }, .{
        .shape = .{ .origin = origin, .parameters = &.{.{ .key = "table", .value = "public.items" }} },
        .authorization = .{ .bytes = "Bearer synthetic" },
        .policy = .{ .max_retries = 0 },
        .live_sse = .{ .batches = if (scenario == .bounded) 1 else 16 },
    });
    var scope = try owner.Owner.init(&watch, .{ .request_id = "subset-fixture", .poll_floor_ms = 1 });
    defer scope.deinit() catch |err| std.log.err("closing Electric SSE owner fixture: {t}", .{err});
    var connected: Io.Event = .unset;
    var continue_tail: Io.Event = .unset;
    var reconnected: Io.Event = .unset;
    var disconnect: Io.Event = .unset;
    const first: WireReply = .{ .target = cold_route, .wire = first_root ++ "[" ++ add_note ++ "," ++ root_ready ++ "]" };
    const replies: []const WireReply = switch (scenario) {
        .settlements => &.{
            first,
            .{
                .target = sse_first,
                .wire = chunk(event_second),
                .lead = sse_chunked ++ comptime chunk(event_first),
                .hold = &continue_tail,
                .received = &connected,
                .sse_accept = true,
            },
            .{ .target = sse_later, .wire = "", .received = &reconnected, .disconnected = &disconnect, .sse_accept = true },
        },
        .fallback => &.{
            first,
            .{ .target = sse_first, .wire = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n" ++
                sse_common_head ++ "\r\n[" ++ uncommitted_note ++ "," ++ root_ready ++ "]", .sse_accept = true },
            .{ .target = sse_first, .wire = sse_close_delimited ++ "data: " ++ uncommitted_note ++ "\n\n", .sse_accept = true },
            .{ .target = sse_first, .wire = sse_close_delimited ++ "data: " ++ uncommitted_note ++ "\n\n" ++
                "data: {\"headers\":{\"control\":\"up-to-date\",\"global_last_seen_lsn\":\"9\"}}\n\n", .sse_accept = true },
            .{ .target = live_route, .wire = second_root ++ "[" ++ edit_note ++ "," ++ root_ready ++ "]" },
            .{ .target = follow_live_route, .wire = "", .received = &reconnected, .disconnected = &disconnect },
        },
        .bounded => &.{
            first,
            .{ .target = sse_first, .wire = sse_close_delimited ++
                "data: {\"headers\":{\"control\":\"up-to-date\",\"global_last_seen_lsn\":\"20\"}}\n\n" ++
                "data: " ++ new_note ++ "\n\n" ++
                "data: {\"headers\":{\"control\":\"up-to-date\",\"global_last_seen_lsn\":\"21\"}}\n\n", .sse_accept = true },
            .{
                .target = shape_path ++ "?cursor=sse-cursor&experimental_live_sse=true&handle=fixture-shape" ++
                    "&live=true&live_sse=true&log=full&offset=20_0&table=public.items",
                .wire = "",
                .received = &reconnected,
                .disconnected = &disconnect,
                .sse_accept = true,
            },
        },
    };
    var peer = try runtime.concurrent(serve, .{ runtime, &listener, replies });
    defer stop(runtime, &peer);
    var applied = try scope.subscribeApplied();
    try scope.start();
    try std.testing.expectEqual(@as(u64, 1), (try applied.next(wait_bound)).revision);
    if (scenario == .settlements) {
        try connected.waitTimeout(runtime, .{ .duration = wait_bound });
        const settled = try applied.next(wait_bound);
        try std.testing.expectEqual(@as(u64, 2), settled.revision);
        try std.testing.expectEqualDeep(settled, try scope.currentApplied(immediate));
        try watch.awaitTxId(42, immediate);
        var lease: std.heap.ArenaAllocator = .init(allocator);
        defer lease.deinit();
        const durable = try store.snapshot(lease.allocator(), runtime);
        try std.testing.expectEqual(@as(u64, 2), durable.revision);
        try std.testing.expectEqualStrings("20_0", durable.position.?.offset);
        try std.testing.expectEqualStrings("sse-cursor", durable.position.?.cursor.?);
        continue_tail.set(runtime);
        try std.testing.expectEqual(@as(u64, 3), (try applied.next(wait_bound)).revision);
        try watch.awaitTxId(43, immediate);
    } else {
        try std.testing.expectEqual(@as(u64, 2), (try applied.next(wait_bound)).revision);
    }
    try reconnected.waitTimeout(runtime, .{ .duration = wait_bound });
    if (scenario == .bounded) try std.testing.expectError(error.AwaitTimeout, watch.awaitTxId(43, immediate));
    try std.testing.expectError(error.AwaitTimeout, watch.awaitTxId(44, immediate));
    try std.testing.expectError(error.AwaitTimeout, applied.next(immediate));
    scope.close();
    try disconnect.waitTimeout(runtime, .{ .duration = wait_bound });
    try peer.await(runtime);
    try std.testing.expectEqual(@as(usize, replies.len), authority.calls);
}

test "Electric subset POST preserves pinned JSON field order, bind types and URL separation" {
    const shape: subset.Shape = .{ .origin = "http://127.0.0.1:8123", .parameters = shape_params, .log = .changes_only };
    const status: subset.RequestState = .{ .offset = "4_7", .handle = "original", .cursor = "4 +" };
    const target = try subset.postUrl(gpa, shape, status);
    defer subset.wipeUrl(gpa, target);
    try std.testing.expectEqualStrings(shape.origin ++ shape_path ++ "?cursor=4+%2B&handle=original&log=changes_only&offset=4_7" ++
        "&params%5B1%5D=root+principal&table=public.items&where=%22owner%22+%3D+%241", target);
    const body = try subset.postBody(gpa, standard);
    defer subset.wipeUrl(gpa, body);
    try std.testing.expectEqualStrings("{\"where\":\"\\\"id\\\" = $1\",\"params\":{\"1\":\"O'Neil +\",\"2\":4,\"10\":\"9007199254740993\"}," ++
        "\"limit\":2,\"offset\":3,\"order_by\":\"\\\"n\\\" DESC\"}", body);

    const where_expr = try std.json.parseFromSlice(std.json.Value, gpa, "{\"type\":\"func\",\"name\":\"eq\",\"args\":[{\"type\":\"ref\",\"column\":\"id\"},{\"type\":\"val\",\"paramIndex\":1}]}", .{});
    defer where_expr.deinit();
    const order_expr = try std.json.parseFromSlice(std.json.Value, gpa, "[{\"column\":\"n\",\"direction\":\"desc\"}]", .{});
    defer order_expr.deinit();
    var structured = standard;
    structured.where_expr = where_expr.value;
    structured.order_by_expr = order_expr.value;
    const serialized = try subset.postBody(gpa, structured);
    defer subset.wipeUrl(gpa, serialized);
    try std.testing.expectEqualStrings(
        "{\"where\":\"\\\"id\\\" = $1\",\"where_expr\":{\"type\":\"func\",\"name\":\"eq\",\"args\":[{\"type\":\"ref\",\"column\":\"id\"},{\"type\":\"val\",\"paramIndex\":1}]},\"params\":{\"1\":\"O'Neil +\",\"2\":4,\"10\":\"9007199254740993\"}," ++
            "\"limit\":2,\"offset\":3,\"order_by\":\"\\\"n\\\" DESC\",\"order_by_expr\":[{\"column\":\"n\",\"direction\":\"desc\"}]}",
        serialized,
    );
}

test "Electric subset POST body permits demands that exceed the GET URL bound" {
    const large = try gpa.alloc(u8, 16 * 1024);
    defer gpa.free(large);
    @memcpy(large[0..7], "true /*");
    @memset(large[7 .. large.len - 2], '+');
    @memcpy(large[large.len - 2 ..], "*/");
    const shape: subset.Shape = .{ .origin = "http://127.0.0.1:8123", .parameters = shape_params };
    const demand: subset.Demand = .{ .where = large, .order_by = large };
    try std.testing.expectError(error.InvalidDemand, subset.url(gpa, shape, .{}, demand));
    const post = try subset.postBody(gpa, demand);
    defer subset.wipeUrl(gpa, post);
    try std.testing.expect(post.len > 32 * 1024 and post.len < http.max_subset_post_bytes);
}

const PostPolicy = struct {
    origin: Text,
    endpoint: Text,
    allowed: []const WireReply,
    approvals: usize = 0,
    denials: usize = 0,

    fn approve(context: ?*anyopaque, _: Io, intent: native.PostIntent, deadline: Io.Clock.Timestamp) native.ConnectionError!bool {
        const self: *PostPolicy = @ptrCast(@alignCast(context orelse return error.ProtocolError));
        if (!http.equal(self.endpoint, intent.endpoint.reveal()) or deadline.clock != .awake) return error.ProtocolError;
        const Sha = std.crypto.hash.sha2.Sha256;
        for (self.allowed) |reply| {
            const body = reply.post orelse continue;
            if (body.len != intent.body_bytes) continue;
            var target = Sha.init(.{});
            target.update(self.origin);
            target.update(reply.target);
            var digest: [32]u8 = undefined;
            Sha.hash(body, &digest, .{});
            if (std.mem.eql(u8, &digest, &intent.body_sha256) and std.mem.eql(u8, &target.finalResult(), &intent.url_sha256)) {
                self.approvals += 1;
                return true;
            }
        }
        self.denials += 1;
        return false;
    }
};

pub fn pairedSubsetMethods(allocator: Allocator, runtime: Io, get_store: *const sqlite.Store, post_store: *const sqlite.Store) !void {
    if (!native_socket) return;
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(runtime, .{});
    defer listener.deinit(runtime);
    const origin = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    defer allocator.free(origin);
    const endpoint = try std.mem.concat(allocator, u8, &.{ origin, shape_path });
    defer allocator.free(endpoint);
    var authority: Pin = .{ .address = listener.socket.address, .endpoint = endpoint };

    const shape_query = "&params%5B1%5D=root+principal";
    const shape_end = "&table=public.items&where=%22owner%22+%3D+%241";
    const old = "handle=fixture-shape&log=changes_only&offset=10_1" ++ shape_query;
    const post_old = shape_path ++ "?cursor=resume-a&" ++ old ++ shape_end;
    const post_new = shape_path ++ "?cache-buster=1000-i&cursor=resume-a&expired_handle=fixture-shape" ++
        "&handle=rotated&log=changes_only&offset=10_1" ++ shape_query ++ shape_end;
    const binds = "&subset__params=%7B%221%22%3A%221%22%7D";
    const post_ties = "{\"where\":\"\\\"n\\\" = $1\",\"params\":{\"1\":\"1\"}}";
    const post_later = "{\"where\":\"\\\"n\\\" > $1\",\"params\":{\"1\":\"1\"},\"limit\":2}";
    const head = "HTTP/1.0 200 OK\r\nElectric-Handle: snapshot-only\r\nElectric-Offset: 99_9\r\n" ++
        "Electric-Schema: {}\r\nElectric-Cursor: snapshot-cursor\r\n\r\n";
    const ties = head ++ "{\"metadata\":{\"snapshot_mark\":3,\"database_lsn\":\"42\",\"xmin\":\"2\",\"xmax\":\"4\",\"xip_list\":[]}," ++
        "\"data\":[{\"key\":\"wire/a\",\"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"a\",\"n\":1}}]}";
    const after = head ++ "{\"metadata\":{\"snapshot_mark\":4,\"database_lsn\":\"43\",\"xmin\":\"3\",\"xmax\":\"5\",\"xip_list\":[]}," ++
        "\"data\":[{\"key\":\"wire/b\",\"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"b\",\"n\":2}}]}";
    const replies = [_]WireReply{
        .{ .target = shape_path ++ "?" ++ old ++ binds ++ "&subset__where=%22n%22+%3D+%241" ++ shape_end, .wire = ties },
        .{ .target = shape_path ++ "?" ++ old ++ "&subset__limit=2" ++ binds ++ "&subset__where=%22n%22+%3E+%241" ++ shape_end, .wire = after },
        .{ .target = post_old, .post = post_ties, .wire = "HTTP/1.0 429 Too Many Requests\r\nRetry-After: 3\r\nContent-Length: 0\r\n\r\n" },
        .{ .target = post_old, .post = post_ties, .wire = "HTTP/1.0 409 Conflict\r\nElectric-Handle: rotated\r\nContent-Length: 0\r\n\r\n" },
        .{ .target = post_new, .post = post_ties, .wire = ties },
        .{ .target = post_old, .post = post_later, .wire = after },
    };
    var policy: PostPolicy = .{ .origin = origin, .endpoint = endpoint, .allowed = &replies };
    const pin: native.Authority = .{ .context = &authority, .pin = Pin.authorize };
    var native_get = try native.Client.init(allocator, origin, .{ .authority = pin }, .{
        .head_timeout_ms = 4_000,
        .body_idle_ms = 4_000,
    });
    defer native_get.deinit();
    var native_post = try native.Client.init(allocator, origin, .{
        .authority = pin,
        .subset_post = .{ .context = &policy, .approve = PostPolicy.approve },
    }, .{ .head_timeout_ms = 4_000, .body_idle_ms = 4_000 });
    defer native_post.deinit();
    const get = native_get.transport();
    const post = native_post.transport();
    const target = try std.mem.concat(allocator, u8, &.{ origin, post_old });
    defer allocator.free(target);
    const unadmitted: http.Request = .{
        .url = .{ .bytes = target },
        .request_id = "subset-fixture",
        .payload = .{ .subset_post = .{ .bytes = post_ties } },
    };
    try std.testing.expectError(error.RequestDenied, get.send(get.context, allocator, runtime, unadmitted));
    var wrong_body = unadmitted;
    wrong_body.payload.subset_post.bytes = "{\"where\":\"false\"}";
    try std.testing.expectError(error.RequestDenied, post.send(post.context, allocator, runtime, wrong_body));
    try std.testing.expectEqual(@as(usize, 0), authority.calls);
    try std.testing.expectEqual(@as(usize, 1), policy.denials);

    const n: compiler.Expr = .{ .ref = &.{"n"} };
    const one: compiler.Expr = .{ .val = .{ .number = 1 } };
    const current: compiler.Expr = .{ .func = .{ .name = "eq", .args = &.{ &n, &one } } };
    const next: compiler.Expr = .{ .func = .{ .name = "gt", .args = &.{ &n, &one } } };
    var plan = try compiler.compile(allocator, .{
        .limit = 2,
        .cursor = .{ .where_current = &current, .where_from = &next },
    }, .{ .mode = .on_demand });
    defer plan.deinit();
    const id: tracker.Digest = @splat(83);
    var clock: Clock = .{};
    const options: subset.Settings = .{
        .shape = .{ .origin = origin, .parameters = shape_params },
        .authorization = .{ .bytes = "Bearer synthetic" },
    };
    var direct = options;
    direct.method = .direct_post;
    var get_scope = on_demand.Coordinator.init(allocator, runtime, .{ .store = get_store, .transport = get }, options);
    defer get_scope.close();
    var post_scope = on_demand.Coordinator.init(allocator, runtime, .{
        .store = post_store,
        .transport = post,
        .clock = .{ .context = &clock, .now = Clock.now, .sleep = Clock.sleep, .random = Clock.random },
    }, direct);
    defer post_scope.close();

    var peer = try runtime.concurrent(serve, .{ runtime, &listener, @as([]const WireReply, &replies) });
    defer stop(runtime, &peer);
    const rows_get = try get_scope.load(&plan, id, "subset-fixture");
    const rows_post = try post_scope.load(&plan, id, "subset-fixture");
    try std.testing.expectEqualDeep(rows_get, rows_post);
    try std.testing.expectEqualDeep(tracker.Outcome{ .installed = .{ .revision = 2, .rows = 1 } }, rows_post.first);
    try std.testing.expectEqualDeep(tracker.Outcome{ .installed = .{ .revision = 3, .rows = 1 } }, rows_post.following.?);
    try std.testing.expectEqual(@as(usize, 1), clock.sleeps);
    try std.testing.expectEqual(@as(u32, 3000), clock.delay);
    try peer.await(runtime);
    var replay_scope = on_demand.Coordinator.init(allocator, runtime, .{ .store = post_store, .transport = get }, options);
    defer replay_scope.close();
    const replayed = try replay_scope.load(&plan, id, "subset-fixture");
    try std.testing.expectEqualDeep(tracker.Outcome{ .replay = .{ .revision = 2, .rows = 1 } }, replayed.first);
    try std.testing.expectEqualDeep(tracker.Outcome{ .replay = .{ .revision = 3, .rows = 1 } }, replayed.following.?);
    try std.testing.expectEqual(@as(usize, 6), authority.calls);
    try std.testing.expectEqual(@as(usize, 4), policy.approvals);
}
