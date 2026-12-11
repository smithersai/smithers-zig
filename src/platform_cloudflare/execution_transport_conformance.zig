const std = @import("std");
const builtin = @import("builtin");
const worker = @import("execution_transport.zig");
const execution = @import("execution_object.zig");
const wire = @import("execution_wire.zig");
const durable = @import("../engine_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Role = enum { operator, namespace, platform, denied };
const operator: Role = .operator;
const namespace: Role = .namespace;
const platform: Role = .platform;
const denied: Role = .denied;
const input = "{\"flow\":\"fixture\",\"executionId\":\"main\",\"payload\":{\"message\":\"fixture\"}}";

const Source = struct {
    bytes: []const u8,
    hits: usize = 0,
    position: usize = 0,
    chunk: usize = 7,

    fn body(source: *Source) worker.Body {
        return .{ .context = source, .read = read };
    }

    fn read(context: ?*anyopaque, io: Io, output: []u8) (Allocator.Error || Io.Cancelable || error{ReadFailed})!usize {
        try io.checkCancel();
        const source: *Source = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        source.hits += 1;
        const size = @min(output.len, source.chunk, source.bytes.len - source.position);
        @memcpy(output[0..size], source.bytes[source.position..][0..size]);
        source.position += size;
        return size;
    }
};

const Fixture = struct {
    now_ms: i64 = 100,
    admits: usize = 0,
    drives: usize = 0,
    deny_admission: bool = false,
    drive_mode: enum { ordinary, route } = .ordinary,
    cancelled: bool = false,
    authorizations: usize = 0,

    fn object(fixture: *Fixture, allocator: Allocator, io: Io, store: durable.Store, key: []const u8) execution.ExecutionObject {
        return .{
            .allocator = allocator,
            .io = io,
            .store = store,
            .digest = .standard,
            .key = key,
            .clock = .{ .context = fixture, .now_ms = now },
            .runtime = .{ .context = fixture, .drive = drive },
            .router = .{ .context = null, .start = noStart, .wake = noWake },
            .admission = .{ .context = fixture, .accept = admit },
        };
    }

    fn binding(fixture: *Fixture, object_ptr: *execution.ExecutionObject, id: []const u8) worker.Binding {
        return .{
            .object = object_ptr,
            .target = .{ .namespace = "EXECUTION", .execution_id = id },
            .authorization = fixture.authorize(),
        };
    }

    fn authorize(fixture: *Fixture) worker.Authorization {
        return .{ .context = fixture, .check = check };
    }

    fn check(context: ?*anyopaque, _: Io, target: worker.Target, action: worker.Action, proof: worker.Proof) (Allocator.Error || Io.Cancelable || error{AuthorizationUnavailable})!worker.Decision {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.AuthorizationUnavailable));
        fixture.authorizations += 1;
        const raw = proof orelse return .unauthenticated;
        if (!std.mem.eql(u8, target.namespace, "EXECUTION")) return .denied;
        const role: *const Role = @ptrCast(@alignCast(raw));
        const main = std.mem.eql(u8, target.execution_id, "main");
        const child = std.mem.eql(u8, target.execution_id, "child");
        const allowed = switch (role.*) {
            .operator => main and action != .alarm,
            .namespace => child and (action == .start or action == .wake),
            .platform => main and action == .alarm,
            .denied => false,
        };
        return if (allowed) .authorized else .denied;
    }

    fn now(context: ?*anyopaque, _: Io) i64 {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return -1));
        return fixture.now_ms;
    }

    fn admit(context: ?*anyopaque, _: Io, _: execution.Intent) (Allocator.Error || Io.Cancelable || error{AdmissionFailed})!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.AdmissionFailed));
        fixture.admits += 1;
        if (fixture.deny_admission) return error.AdmissionFailed;
    }

    fn drive(context: ?*anyopaque, _: Allocator, _: Io, request: execution.DriveRequest) execution.DriveError!execution.Drive {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.DriveFailed));
        fixture.drives += 1;
        fixture.cancelled = request.cancellation_requested;
        if (fixture.drive_mode == .route) {
            return .{
                .next = .settled,
                .starts = &.{.{ .flow = "fixture", .executionId = "child", .payload = .{ .integer = 42 } }},
                .wakes = &.{"child"},
            };
        }
        return .{ .next = .settled };
    }

    fn noStart(_: ?*anyopaque, _: Io, _: execution.Intent) execution.DriveError!void {
        return error.RouteFailed;
    }

    fn noWake(_: ?*anyopaque, _: Io, _: []const u8) execution.DriveError!void {
        return error.RouteFailed;
    }
};

test "scoped execution fetch uses the pinned start and wake wire and durable duplicate semantics" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const storage: durable.FileStore = .{ .directory = temporary.dir, .digest = .standard };
    var object = fixture.object(allocator, io, storage.service(), "object-main");
    var binding = fixture.binding(&object, "main");

    var idle = try binding.fetch(allocator, io, .{ .method = .POST, .pathname = "/wake", .proof = &operator });
    defer idle.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), idle.status);
    try std.testing.expectEqualStrings("idle", idle.body);

    var raw: Source = .{ .bytes = input };
    const initial: worker.Request = .{ .method = .POST, .pathname = "/start", .body = raw.body(), .content_length = input.len };
    var unavailable = try binding.fetch(allocator, io, initial);
    defer unavailable.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 401), unavailable.status);
    try std.testing.expectEqual(@as(usize, 0), raw.hits);
    var unauthorized = initial;
    unauthorized.proof = &denied;
    var forbidden = try binding.fetch(allocator, io, unauthorized);
    defer forbidden.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 403), forbidden.status);
    try std.testing.expectEqual(@as(usize, 0), raw.hits);
    var wrong_method = initial;
    wrong_method.method = .GET;
    var method = try binding.fetch(allocator, io, wrong_method);
    defer method.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 405), method.status);
    try std.testing.expectEqualStrings("POST", method.allow.?);
    try std.testing.expectEqual(@as(usize, 0), raw.hits);

    var accepted = initial;
    accepted.proof = &operator;
    fixture.deny_admission = true;
    var failed = try binding.fetch(allocator, io, accepted);
    defer failed.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 503), failed.status);
    try std.testing.expectEqualStrings("{\"_tag\":\"ExecutionUnavailable\"}", failed.body);
    try std.testing.expectEqual(@as(?i64, 5100), (try object.inspect()).alarm_at);
    try std.testing.expectEqual(@as(usize, 1), fixture.admits);

    var reopened = fixture.object(allocator, io, storage.service(), "object-main");
    binding.object = &reopened;
    fixture.deny_admission = false;
    fixture.now_ms = 200;
    raw = .{ .bytes = "{\"origin\":{\"door\":\"cli\",\"actor\":\"agent\"},\"payload\":{\"message\":\"fixture\"},\"executionId\":\"main\",\"flow\":\"fixture\",\"requestedAtMs\":111,\"ignored\":true}" };
    accepted.content_length = raw.bytes.len;
    var retry = try binding.fetch(allocator, io, accepted);
    defer retry.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), retry.status);
    try std.testing.expectEqualStrings("text/plain;charset=UTF-8", retry.content_type);
    try std.testing.expectEqualStrings("accepted", retry.body);
    try std.testing.expectEqual(@as(?i64, 200), (try reopened.inspect()).alarm_at);
    try std.testing.expectEqual(@as(usize, 2), fixture.admits);

    raw = .{ .bytes = "{\"flow\":\"fixture\",\"executionId\":\"main\",\"payload\":false}" };
    accepted.content_length = null;
    var conflict = try binding.fetch(allocator, io, accepted);
    defer conflict.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 409), conflict.status);
    try std.testing.expectEqualStrings(
        "{\"_tag\":\"@smthrs/platform-cloudflare/IntentConflict\",\"executionId\":\"main\",\"message\":\"Execution main already holds a different intent\"}",
        conflict.body,
    );
    try std.testing.expectEqual(@as(usize, 2), fixture.admits);

    // Wake ignores an optional body, as the Workerd handler does.
    var ignored: Source = .{ .bytes = "fixture" };
    fixture.now_ms = 210;
    var armed = try binding.fetch(allocator, io, .{ .method = .POST, .pathname = "/wake", .proof = &operator, .body = ignored.body() });
    defer armed.deinit(allocator);
    try std.testing.expectEqualStrings("armed", armed.body);
    try std.testing.expectEqual(@as(usize, 0), ignored.hits);
    try std.testing.expectEqual(@as(?i64, 210), (try reopened.inspect()).alarm_at);

    var unknown = try binding.fetch(allocator, io, .{ .method = .POST, .pathname = "/alarm", .proof = &operator });
    defer unknown.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 404), unknown.status);
    try std.testing.expectError(error.Forbidden, binding.alarm(io, &operator));
    try std.testing.expectError(error.Forbidden, binding.cancel(io, &denied));
    try binding.cancel(io, &operator);
    try binding.advance(io, &operator);
    try std.testing.expectEqual(@as(usize, 1), fixture.drives);
    try std.testing.expect(fixture.cancelled);
    var alarm = try binding.alarm(io, &platform);
    defer alarm.deinit(allocator);
    try std.testing.expect(alarm.outcome == .Settled);
    try std.testing.expectEqual(@as(usize, 1), fixture.drives);
}

test "execution request scope and body framing refuse before durable admission" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const storage: durable.FileStore = .{ .directory = temporary.dir, .digest = .standard };
    var object = fixture.object(allocator, io, storage.service(), "object-main");
    var binding = fixture.binding(&object, "main");
    for ([_]struct { raw: []const u8, status: u16 }{
        .{ .raw = "{\"flow\":\"fixture\",\"executionId\":\"child\",\"payload\":null}", .status = 403 },
        .{ .raw = "{\"flow\":\"fixture\",\"executionId\":\"main\"}", .status = 400 },
        .{ .raw = "{\"flow\":\"fixture\",\"executionId\":\"main\",\"requestedAtMs\":null,\"payload\":null}", .status = 400 },
        .{ .raw = "{\"flow\":\"fixture\",\"executionId\":\"main\",\"payload\":\"\\ud800\"}", .status = 400 },
        .{ .raw = "{\"executionId\":\"main\",\"executionId\":\"child\",\"flow\":\"fixture\",\"payload\":null}", .status = 400 },
    }) |example| {
        var raw: Source = .{ .bytes = example.raw };
        var response = try binding.fetch(allocator, io, .{ .method = .POST, .pathname = "/start", .proof = &operator, .body = raw.body() });
        defer response.deinit(allocator);
        try std.testing.expectEqual(example.status, response.status);
    }
    var declared: Source = .{ .bytes = input };
    var short_read = try binding.fetch(allocator, io, .{
        .method = .POST,
        .pathname = "/start",
        .proof = &operator,
        .body = declared.body(),
        .content_length = input.len + 1,
    });
    defer short_read.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 400), short_read.status);
    declared = .{ .bytes = input };
    var excess = try binding.fetch(allocator, io, .{
        .method = .POST,
        .pathname = "/start",
        .proof = &operator,
        .body = declared.body(),
        .content_length = 16,
    });
    defer excess.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 400), excess.status);
    try std.testing.expectEqual(@as(usize, 17), declared.position);

    binding.options.max_request_bytes = 32;
    var oversized: Source = .{ .bytes = input };
    var too_large = try binding.fetch(allocator, io, .{
        .method = .POST,
        .pathname = "/start",
        .proof = &operator,
        .body = oversized.body(),
        .content_length = input.len,
    });
    defer too_large.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 413), too_large.status);
    try std.testing.expectEqual(@as(usize, 0), oversized.hits);
    var streamed = try binding.fetch(allocator, io, .{ .method = .POST, .pathname = "/start", .proof = &operator, .body = oversized.body() });
    defer streamed.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 413), streamed.status);
    try std.testing.expectEqual(@as(usize, 33), oversized.position);
    try std.testing.expectEqual(@as(usize, 0), fixture.admits);
    try std.testing.expect(!(try object.inspect()).has_intent);
}

const Namespace = struct {
    destination: worker.Binding,
    calls: usize = 0,
    starts: usize = 0,
    wakes: usize = 0,
    redirect: bool = false,

    fn transport(fixture: *Namespace) worker.Namespace {
        return .{ .context = fixture, .send = send };
    }

    fn send(context: ?*anyopaque, allocator: Allocator, io: Io, request: worker.Outbound) (Allocator.Error || Io.Cancelable || error{RouteFailed})!u16 {
        const fixture: *Namespace = @ptrCast(@alignCast(context orelse return error.RouteFailed));
        if (request.method != .POST or request.redirect != .manual or
            !std.mem.eql(u8, request.target.namespace, fixture.destination.target.namespace) or
            !std.mem.eql(u8, request.target.execution_id, fixture.destination.target.execution_id)) return error.RouteFailed;
        fixture.calls += 1;
        if (fixture.redirect) return 307;
        if (std.mem.eql(u8, request.url, "https://object/start")) {
            fixture.starts += 1;
            if (!std.mem.eql(u8, request.content_type orelse "", "text/plain;charset=UTF-8")) return error.RouteFailed;
            const bytes = request.body orelse return error.RouteFailed;
            if (!std.mem.eql(u8, bytes, "{\"flow\":\"fixture\",\"executionId\":\"child\",\"payload\":42}"))
                return error.RouteFailed;
            var body: Source = .{ .bytes = bytes };
            var answer = try fixture.destination.fetch(allocator, io, .{
                .method = .POST,
                .pathname = "/start",
                .proof = request.proof,
                .content_length = bytes.len,
                .body = body.body(),
            });
            defer answer.deinit(allocator);
            if (!std.mem.eql(u8, answer.body, "accepted")) return error.RouteFailed;
            return answer.status;
        }
        if (std.mem.eql(u8, request.url, "https://object/wake") and request.body == null and request.content_type == null) {
            fixture.wakes += 1;
            var answer = try fixture.destination.fetch(allocator, io, .{ .method = .POST, .pathname = "/wake", .proof = request.proof });
            defer answer.deinit(allocator);
            if (!std.mem.eql(u8, answer.body, "armed")) return error.RouteFailed;
            return answer.status;
        }
        return error.RouteFailed;
    }
};

test "namespace router delivers native alarm routes through the Workerd fetch contract" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var upstream: Fixture = .{ .drive_mode = .route };
    var downstream: Fixture = .{};
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const storage: durable.FileStore = .{ .directory = temporary.dir, .digest = .standard };
    var main = upstream.object(allocator, io, storage.service(), "object-main");
    var child = downstream.object(allocator, io, storage.service(), "object-child");
    var remote: Namespace = .{ .destination = downstream.binding(&child, "child"), .redirect = true };
    const router: worker.Router = .{
        .allocator = allocator,
        .authorization = upstream.authorize(),
        .namespace = "EXECUTION",
        .transport = remote.transport(),
        .proof = &namespace,
    };
    main.router = router.service();
    const binding = upstream.binding(&main, "main");
    try binding.start(allocator, io, &operator, .{ .flow = "fixture", .executionId = "main", .payload = .null });

    var redirected = try binding.alarm(io, &platform);
    defer redirected.deinit(allocator);
    try std.testing.expectEqual(execution.Failure.route_failed, redirected.outcome.Retrying.failure);
    try std.testing.expectEqual(@as(usize, 1), remote.calls);
    try std.testing.expect(!(try child.inspect()).has_intent);

    remote.redirect = false;
    upstream.now_ms = redirected.outcome.Retrying.retryAtMs;
    var complete = try binding.alarm(io, &platform);
    defer complete.deinit(allocator);
    try std.testing.expect(complete.outcome == .Settled);
    try std.testing.expectEqual(@as(usize, 1), remote.starts);
    try std.testing.expectEqual(@as(usize, 1), remote.wakes);
    try std.testing.expectEqual(@as(usize, 3), remote.calls);
    try std.testing.expect((try child.inspect()).has_intent);
    try std.testing.expectEqual(@as(usize, 1), downstream.admits);

    const service = router.service();
    try std.testing.expectError(error.RouteFailed, service.wake(service.context, io, "unrelated"));
    try std.testing.expectEqual(@as(usize, 3), remote.calls);
}

test "the direct execution wire refuses unbounded JSON before namespace delivery" {
    const allocator = std.testing.allocator;
    const object: execution.Intent = .{ .flow = "fixture", .executionId = "main", .payload = .null };
    try std.testing.expectError(error.RequestTooLarge, wire.encode(allocator, object, .{ .max_request_bytes = 10 }));
    var nested: [125]std.json.Value = undefined;
    nested[nested.len - 1] = .null;
    var at = nested.len - 1;
    while (at > 0) : (at -= 1) {
        nested[at - 1] = .{ .array = .fromOwnedSlice(allocator, nested[at .. at + 1]) };
    }
    var deep = object;
    deep.payload = nested[0];
    try std.testing.expectError(error.RequestTooLarge, wire.encode(allocator, deep, .{}));
}
