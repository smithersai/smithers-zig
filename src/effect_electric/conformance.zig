//! Synthetic upstream and durable store fixtures for the Electric protocol.
const std = @import("std");
const electric = @import("../effect_electric.zig");
const http = electric.http;
const proxy = electric.proxy;
const retry = electric.retry;
const batch = electric.batch;
const client = electric.client;

const Allocator = std.mem.Allocator;
const Text = []const u8;

const Body = struct {
    value: Text = "",
    at: usize = 0,
    chunk: usize = 64,
    fail_after: ?usize = null,
    finishes: usize = 0,
    outcome: ?http.Finish = null,
    invalidate: ?[]u8 = null,

    fn read(ptr: ?*anyopaque, _: std.Io, output: []u8) http.Error!usize {
        const body: *Body = @ptrCast(@alignCast(ptr orelse return error.BodyFailed));
        if (body.finishes != 0) return error.BodyFailed;
        if (body.fail_after) |point| if (body.at >= point) return error.BodyFailed;
        const amount = @min(body.chunk, output.len, body.value.len - body.at);
        @memcpy(output[0..amount], body.value[body.at..][0..amount]);
        body.at += amount;
        return amount;
    }

    fn finish(ptr: ?*anyopaque, _: std.Io, outcome: http.Finish) void {
        const body: *Body = @ptrCast(@alignCast(ptr orelse return));
        body.finishes += 1;
        body.outcome = outcome;
        if (body.invalidate) |value| @memset(value, 'x');
    }

    fn stream(body: *Body) http.Stream {
        return .{ .context = body, .read = read, .finish = finish };
    }
};

test "retry waits double to the cap, jitter afterward and respect a bounded Retry-After minimum" {
    const policy = retry.default_policy;
    try std.testing.expectEqual(@as(?u32, 800), policy.delay(0, 0, .{}));
    try std.testing.expectEqual(@as(?u32, 2000), policy.delay(1, 0.5, .{}));
    try std.testing.expectEqual(@as(?u32, 12_000), policy.delay(15, 1, .{}));
    try std.testing.expectEqual(@as(?u32, 5000), policy.delay(0, 1, .{ .status = 503, .retry_after_ms = 5000 }));
    const finite: retry.Policy = .{ .max_retries = 1 };
    try std.testing.expect(finite.delay(1, 1, .{}) == null);
    const now = 1_793_613_600_000;
    try std.testing.expectEqual(@as(?u32, 5000), retry.retryAfter(" 5 ", now));
    try std.testing.expectEqual(@as(?u32, 30_000), retry.retryAfter("Mon, 02 Nov 2026 10:00:30 GMT", now));
    try std.testing.expectEqual(@as(?u32, 0), retry.retryAfter("Mon, 02 Nov 2026 09:59:00 GMT", now));
    try std.testing.expectEqual(@as(?u32, 60_000), retry.retryAfter("99999999999999999999", now));
    for ([_]Text{ "", "-1", "1.5", "1e2", "5s", "soon" }) |malformed| try std.testing.expect(retry.retryAfter(malformed, now) == null);
}

test "Electric batch validation refuses incomplete messages and admits control and event variants" {
    const gpa = std.testing.allocator;
    const body =
        \\[{"key":"one","value":{"id":"one"},"headers":{"operation":"insert","lsn":"10","txids":[1]}},
        \\{"headers":{"control":"snapshot-end","xmin":"20","xmax":"25","xip_list":["21"]}},
        \\{"headers":{"event":"move-out","patterns":[{"pos":0,"value":"tag"}]}},
        \\{"headers":{"control":"up-to-date","global_last_seen_lsn":"34"}}]
    ;
    var parsed = try batch.parse(gpa, body, 4096);
    defer parsed.deinit();
    try std.testing.expectEqual(@as(usize, 1), parsed.info.changes);
    try std.testing.expect(parsed.info.snapshot_end and parsed.info.up_to_date);
    try std.testing.expectEqual(@as(usize, 4), parsed.messages().len);
    for ([_]Text{
        "[{}",
        "[{}]",
        "[{\"headers\":{\"operation\":\"insert\"},\"value\":{}}]",
        "[{\"key\":\"k\",\"value\":{},\"headers\":{\"operation\":\"insert\",\"txids\":[-1]}}]",
        "[{\"headers\":{\"control\":\"snapshot-end\",\"xmin\":\"1\",\"xmax\":\"2\"}}]",
        "[{\"headers\":{\"event\":\"move-in\",\"patterns\":[{\"pos\":\"0\",\"value\":\"x\"}]}}]",
    }) |invalid| try std.testing.expectError(error.Unreadable, batch.parse(gpa, invalid, 4096));
}

const ProxyFixture = struct {
    upstream: Body = .{},
    status: u16 = 200,
    calls: usize = 0,
    calls_resolve: usize = 0,
    validation: usize = 0,
    seen: usize = 0,
    access: bool = true,
    replay: bool = false,
    use_body: bool = true,
    refuse_shape: bool = false,
    expected_url: ?Text = null,
    require_bearer: bool = false,

    fn from(ctx: ?*anyopaque) *@This() {
        return @ptrCast(@alignCast(ctx orelse unreachable));
    }

    fn shape(ctx: ?*anyopaque, _: Allocator, _: std.Io, _: proxy.Incoming) proxy.Error!proxy.Decision {
        const fixture = from(ctx);
        fixture.calls_resolve += 1;
        if (fixture.refuse_shape) return .{ .refused = .{ .status = .unauthorized } };
        return .{ .shape = .{
            .table = "items",
            .where = "\"position\" > $1",
            .params = &.{.{ .key = "1", .value = "0 & 1" }},
            .columns = &.{ "id", "position" },
        } };
    }

    fn secret(_: ?*anyopaque, allocator: Allocator, _: std.Io) proxy.Error!?[]u8 {
        return try allocator.dupe(u8, "synthetic-shape-credential");
    }

    fn send(ctx: ?*anyopaque, _: Allocator, _: std.Io, request: http.Request) http.Error!http.Response {
        const fixture = from(ctx);
        fixture.calls += 1;
        if (request.redirect != .manual or request.tracing != .redacted or !http.equal(request.request_id, "trusted-request"))
            return error.RequestFailed;
        if (fixture.expected_url) |url| if (!http.equal(url, request.url.bytes)) return error.RequestFailed;
        if (fixture.require_bearer) {
            const token = request.authorization orelse return error.RequestFailed;
            if (!http.equal(token.bytes, "Bearer synthetic-shape-credential") or
                std.mem.find(u8, request.url.bytes, "secret=") != null) return error.RequestFailed;
        }
        return .{
            .status = fixture.status,
            .headers = &.{
                .{ .name = "electric-handle", .value = "opaque-handle" },
                .{ .name = "electric-offset", .value = "11_0" },
                .{ .name = "content-length", .value = "9999" },
                .{ .name = "ETag", .value = "cached" },
                .{ .name = "Access-Control-Allow-Origin", .value = "*" },
            },
            .body = if (fixture.use_body) fixture.upstream.stream() else null,
        };
    }

    fn snapshot(ctx: ?*anyopaque, _: Allocator, _: std.Io) proxy.Error!?proxy.Authority {
        const fixture = from(ctx);
        fixture.validation += 1;
        if (fixture.use_body and fixture.upstream.outcome != .complete) return error.AccessFailed;
        if (!fixture.access) return null;
        return .{ .context = fixture, .allows = allow, .retry_if_denied = retryDenied };
    }

    fn allow(ctx: ?*anyopaque, row: batch.Json) bool {
        from(ctx).seen += 1;
        return http.equal(batch.string(row, "owner") orelse "", "me");
    }

    fn retryDenied(ctx: ?*anyopaque, _: batch.Json) bool {
        return from(ctx).replay;
    }

    fn service(fixture: *@This(), guarded: bool) proxy.Proxy {
        return .{
            .io = std.testing.io,
            .url = "https://upstream.fixture/ignored/configuration",
            .resolver = .{ .context = fixture, .shape = shape },
            .transport = .{ .context = fixture, .send = send },
            .guard = if (guarded) .{ .context = fixture, .key_columns = &.{"id"}, .snapshot = snapshot } else null,
        };
    }
};

test "proxy forwards canonical first protocol values and keeps host shape and credential authority" {
    const expected = "https://upstream.fixture/v1/shape?cache-buster=b+c&columns=id%2Cposition&cursor=7&handle=h-1&live=true" ++
        "&offset=0_0&params%5B1%5D=0+%26+1&source_id=fixture-id&table=items&where=%22position%22+%3E+%241";
    var fixture: ProxyFixture = .{ .expected_url = expected, .require_bearer = true, .upstream = .{ .value = "stream" } };
    var server = fixture.service(false);
    server.credentials = .{ .context = null, .load = ProxyFixture.secret };
    server.secret_as = .bearer;
    server.source_id = "fixture-id";
    const target = "/shape?live=true&table=untrusted&offset=0_0&cursor=7&handle=h-1&offset=-1" ++
        "&replica=full&subset__where=extra&secret=unsupplied&cache-buster=b%20c";
    var answer = try server.handle(std.testing.allocator, .{ .method = .GET, .target = target, .request_id = "trusted-request" });
    defer answer.deinit();
    try std.testing.expectEqual(@as(u16, 200), answer.status);
    try std.testing.expectEqualStrings("private, no-store", http.header(answer.headers, "cache-control").?);
    try std.testing.expectEqualStrings("opaque-handle", http.header(answer.headers, "electric-handle").?);
    try std.testing.expect(http.header(answer.headers, "etag") == null);
    try std.testing.expect(http.header(answer.headers, "content-length") == null);
    try std.testing.expect(http.header(answer.headers, "access-control-allow-origin") == null);
    var received: [24]u8 = undefined;
    const count = try answer.read(&received);
    try std.testing.expectEqualStrings("stream", received[0..count]);
    try std.testing.expectEqual(@as(usize, 0), try answer.read(&received));
    try std.testing.expectEqual(http.Finish.complete, fixture.upstream.outcome.?);
}

test "guard checks a current snapshot after buffering, strips old values, and returns key-only deletes" {
    var fixture: ProxyFixture = .{ .upstream = .{ .value =
        \\[{"key":"one","headers":{"operation":"update"},"value":{"id":"one","owner":"me","text":"café"},
        \\"old_value":{"id":"old","private":"hidden"}},
        \\{"headers":{"operation":"delete"},"value":{"id":"two","secret":"hidden"}},
        \\{"headers":{"operation":"insert"},"value":{"id":"three","owner":"else"}},
        \\{"headers":{"control":"up-to-date"}}]
    , .chunk = 5 } };
    var server = fixture.service(true);
    server.cache = .public;
    const context: proxy.Incoming = .{ .method = .GET, .target = "/shape?offset=0_0", .request_id = "trusted-request" };
    var answer = try server.handle(std.testing.allocator, context);
    defer answer.deinit();
    try std.testing.expectEqual(@as(u16, 200), answer.status);
    try std.testing.expectEqual(@as(usize, 1), fixture.validation);
    try std.testing.expectEqual(@as(usize, 2), fixture.seen);
    try std.testing.expectEqualStrings("private, no-store", http.header(answer.headers, "cache-control").?);
    const payload = answer.body.buffered.bytes;
    try std.testing.expect(std.mem.find(u8, payload, "\"secret\"") == null);
    try std.testing.expect(std.mem.find(u8, payload, "old_value") == null);
    try std.testing.expect(std.mem.find(u8, payload, "café") != null);
    try std.testing.expect(std.mem.find(u8, payload, "\"id\":\"three\"") == null);
    try std.testing.expect(std.mem.find(u8, payload, "\"id\":\"two\"") != null);
    try std.testing.expectEqualStrings("11_0", http.header(answer.headers, "electric-offset").?);
}

test "proxy closes redirect and overlarge bodies and withholds cursors on access failure and denied replay" {
    const alloc = std.testing.allocator;
    const context: proxy.Incoming = .{ .method = .GET, .target = "/shape?live=true", .request_id = "trusted-request" };
    var fixture: ProxyFixture = .{ .status = 302 };
    var server = fixture.service(false);
    var redirect = try server.handle(alloc, context);
    defer redirect.deinit();
    try std.testing.expectEqual(@as(u16, 503), redirect.status);
    try std.testing.expectEqual(http.Finish.canceled, fixture.upstream.outcome.?);
    try std.testing.expect(http.header(redirect.headers, "electric-offset") == null);

    fixture.status = 200;
    fixture.upstream = .{ .value = "[{\"value\":{\"id\":1}}]" };
    server = fixture.service(true);
    server.max_guarded_body_bytes = 8;
    var enormous = try server.handle(alloc, context);
    defer enormous.deinit();
    try std.testing.expectEqual(@as(u16, 502), enormous.status);
    try std.testing.expectEqual(proxy.RefusalReason.guarded_body_too_large, enormous.reason.?);
    try std.testing.expectEqual(@as(usize, 0), fixture.validation);
    try std.testing.expectEqual(http.Finish.canceled, fixture.upstream.outcome.?);

    fixture.upstream = .{ .value = "[{\"value\":{\"id\":1}}]" };
    fixture.replay = true;
    server.max_guarded_body_bytes = 4096;
    var replay = try server.handle(alloc, context);
    defer replay.deinit();
    try std.testing.expectEqual(@as(u16, 503), replay.status);
    try std.testing.expectEqual(proxy.RefusalReason.replay_required, replay.reason.?);
    try std.testing.expect(http.header(replay.headers, "electric-offset") == null);

    fixture.status = 204;
    fixture.use_body = false;
    fixture.access = false;
    var idle = try server.handle(alloc, context);
    defer idle.deinit();
    try std.testing.expectEqual(@as(u16, 503), idle.status);
    try std.testing.expectEqual(proxy.RefusalReason.validate_superseded, idle.reason.?);
    try std.testing.expect(http.header(idle.headers, "electric-handle") == null);

    const called = fixture.calls;
    var sse = try server.handle(alloc, .{ .method = .GET, .target = "/?live_sse=", .request_id = context.request_id });
    defer sse.deinit();
    try std.testing.expectEqual(@as(u16, 503), sse.status);
    try std.testing.expectEqual(called, fixture.calls);
    fixture.refuse_shape = true;
    var auth = try server.handle(alloc, context);
    defer auth.deinit();
    try std.testing.expectEqual(@as(u16, 401), auth.status);
    try std.testing.expectEqual(called, fixture.calls);
}

const ClientFixture = struct {
    const Frame = struct {
        status: u16 = 200,
        body: Body,
        headers: []const http.Header,
        no_body: bool = false,
        supersede: bool = false,
    };
    const recorded_req = struct { offset: [24]u8, len: usize, phase: client.Phase };
    frames: []Frame,
    stored_offset: [24]u8 = undefined,
    offset_len: usize = 0,
    revision: u64 = 0,
    turns: [20]recorded_req = undefined,
    attempts: usize = 0,
    rows: usize = 0,
    stored_calls: usize = 0,
    delays: [6]u32 = @splat(0),
    wait_count: usize = 0,
    events: [24]std.meta.Tag(client.Event) = undefined,
    event_count: usize = 0,

    fn self(ctx: ?*anyopaque) *@This() {
        return @ptrCast(@alignCast(ctx orelse unreachable));
    }

    fn source(ctx: ?*anyopaque, _: Allocator, _: std.Io, request: client.Poll) http.Error!http.Response {
        const fixture = self(ctx);
        if (fixture.attempts >= fixture.frames.len or request.offset.len > 24) return error.RequestFailed;
        if (request.priority != (if (request.phase == .live) @as(@FieldType(client.Poll, "priority"), .low) else .normal))
            return error.RequestFailed;
        const turn = &fixture.turns[fixture.attempts];
        turn.len = request.offset.len;
        turn.phase = request.phase;
        @memcpy(turn.offset[0..turn.len], request.offset);
        const frame = &fixture.frames[fixture.attempts];
        fixture.attempts += 1;
        if (frame.supersede) fixture.revision += 1;
        return .{ .status = frame.status, .headers = frame.headers, .body = if (frame.no_body) null else frame.body.stream() };
    }

    fn load(ctx: ?*anyopaque, allocator: Allocator, _: std.Io) client.Error!client.Snapshot {
        const fixture = self(ctx);
        return .{
            .revision = fixture.revision,
            .position = if (fixture.offset_len > 0) .{
                .handle = "test-shape",
                .offset = try allocator.dupe(u8, fixture.stored_offset[0..fixture.offset_len]),
                .cursor = "cursor-fixture",
            } else null,
        };
    }

    fn commit(ctx: ?*anyopaque, _: std.Io, expected: u64, update: client.Update) client.Error!bool {
        const fixture = self(ctx);
        if (fixture.revision != expected) return false;
        switch (update) {
            .reset => {
                fixture.rows = 0;
                fixture.offset_len = 0;
            },
            .apply => |apply| {
                const offset = apply.position.offset;
                if (offset.len > fixture.stored_offset.len) return error.SyncFailed;
                fixture.rows += apply.info.changes;
                fixture.offset_len = offset.len;
                @memcpy(fixture.stored_offset[0..offset.len], offset);
            },
        }
        fixture.stored_calls += 1;
        fixture.revision += 1;
        return true;
    }

    fn now(_: ?*anyopaque, _: std.Io) i64 {
        return 1_793_613_600_000;
    }

    fn random(_: ?*anyopaque, _: std.Io) f64 {
        return 0.5;
    }

    fn sleep(ctx: ?*anyopaque, _: std.Io, millis: u32) std.Io.Cancelable!void {
        const fixture = self(ctx);
        if (fixture.wait_count >= fixture.delays.len) return error.Canceled;
        fixture.delays[fixture.wait_count] = millis;
        fixture.wait_count += 1;
    }

    fn publish(ctx: ?*anyopaque, event: client.Event) void {
        const fixture = self(ctx);
        if (fixture.event_count >= fixture.events.len) return;
        fixture.events[fixture.event_count] = event;
        fixture.event_count += 1;
    }

    fn driver(fixture: *@This()) client.Driver {
        return .{
            .io = std.testing.io,
            .transport = .{ .context = fixture, .request = source },
            .store = .{ .context = fixture, .load = load, .commit = commit },
            .clock = .{ .context = fixture, .now = now, .random = random, .sleep = sleep },
            .policy = .{ .max_retries = 3 },
            .observer = .{ .context = fixture, .publish = publish },
        };
    }
};

const first_headers: []const http.Header = &.{
    .{ .name = "electric-handle", .value = "test-shape" },
    .{ .name = "electric-offset", .value = "1_0" },
    .{ .name = "electric-schema", .value = "{}" },
};
const second_headers: []const http.Header = &.{
    .{ .name = "electric-handle", .value = "test-shape" },
    .{ .name = "electric-offset", .value = "2_0" },
    .{ .name = "electric-cursor", .value = "cursor" },
};
const insert =
    \\[{"key":"a","headers":{"operation":"insert"},"value":{"id":"a"}},{"headers":{"control":"up-to-date"}}]
;

test "client retries broken bodies and Retry-After responses before publishing the same cursor once" {
    var frames = [_]ClientFixture.Frame{
        .{ .status = 503, .headers = &.{.{ .name = "retry-after", .value = "5" }}, .body = .{ .value = "refused" } },
        .{ .headers = first_headers, .body = .{ .value = insert, .chunk = 8, .fail_after = 8 } },
        .{ .headers = first_headers, .body = .{ .value = insert } },
        .{ .headers = second_headers, .body = .{ .value = "[]" } },
    };
    var fixture: ClientFixture = .{ .frames = &frames };
    const driver = fixture.driver();
    const allocator = std.testing.allocator;
    const first = try driver.turn(allocator, false);
    try std.testing.expectEqual(@as(usize, 1), first.applied.changes);
    try std.testing.expectEqualStrings("1_0", fixture.stored_offset[0..fixture.offset_len]);
    try std.testing.expectEqual(@as(usize, 1), fixture.stored_calls);
    try std.testing.expectEqualSlices(u32, &.{ 5000, 2000 }, fixture.delays[0..fixture.wait_count]);
    for (fixture.turns[0..3]) |turn| try std.testing.expectEqualStrings("-1", turn.offset[0..turn.len]);
    try std.testing.expectEqual(http.Finish.canceled, frames[0].body.outcome.?);
    try std.testing.expectEqual(http.Finish.canceled, frames[1].body.outcome.?);
    const live = try driver.turn(allocator, true);
    try std.testing.expectEqual(@as(usize, 0), live.applied.changes);
    try std.testing.expectEqual(client.Phase.live, fixture.turns[3].phase);
    try std.testing.expectEqualStrings("1_0", fixture.turns[3].offset[0..fixture.turns[3].len]);
    try std.testing.expectEqualStrings("2_0", fixture.stored_offset[0..fixture.offset_len]);
}

test "unreadable and forbidden batches retain the resume point, must-refetch resets, and a late apply loses the race" {
    var frames = [_]ClientFixture.Frame{
        .{ .headers = first_headers, .body = .{ .value = insert } },
        .{ .headers = second_headers, .body = .{ .value = "[{\"incomplete\":" } },
        .{ .status = 403, .headers = &.{}, .body = .{ .value = "forbidden" } },
        .{ .status = 409, .headers = &.{}, .body = .{ .value = "[{\"headers\":{\"control\":\"must-refetch\"}}]" } },
        .{ .headers = first_headers, .body = .{ .value = insert }, .supersede = true },
    };
    var fixture: ClientFixture = .{ .frames = &frames };
    const driver = fixture.driver();
    const allocator = std.testing.allocator;
    _ = try driver.turn(allocator, false);
    const unreadable = try driver.turn(allocator, true);
    try std.testing.expectEqual(.unreadable, unreadable.stopped.reason);
    const forbidden = try driver.turn(allocator, true);
    try std.testing.expectEqual(@as(?u16, 403), forbidden.stopped.status);
    try std.testing.expectEqualStrings("1_0", fixture.stored_offset[0..fixture.offset_len]);
    try std.testing.expectEqual(@as(usize, 1), fixture.rows);
    try std.testing.expectEqual(@as(usize, 0), fixture.wait_count);

    try std.testing.expect((try driver.turn(allocator, true)) == .reset);
    try std.testing.expectEqual(@as(usize, 0), fixture.rows);
    try std.testing.expect((try driver.turn(allocator, true)) == .superseded);
    try std.testing.expectEqualStrings("-1", fixture.turns[4].offset[0..fixture.turns[4].len]);
    try std.testing.expectEqual(@as(usize, 2), fixture.stored_calls);
}

test "cursor bytes survive upstream release and a superseded retry makes no further request" {
    var offset = "7_0".*;
    const headers: []const http.Header = &.{
        .{ .name = "electric-handle", .value = "test-shape" },
        .{ .name = "electric-offset", .value = &offset },
        .{ .name = "electric-schema", .value = "{}" },
    };
    var frames = [_]ClientFixture.Frame{
        .{ .headers = headers, .body = .{ .value = insert, .invalidate = &offset } },
        .{ .status = 503, .headers = &.{}, .body = .{}, .supersede = true },
    };
    var fixture: ClientFixture = .{ .frames = &frames };
    const driver = fixture.driver();
    const gpa = std.testing.allocator;
    try std.testing.expect((try driver.turn(gpa, false)) == .applied);
    try std.testing.expectEqualStrings("xxx", &offset);
    try std.testing.expectEqualStrings("7_0", fixture.stored_offset[0..fixture.offset_len]);
    try std.testing.expect((try driver.turn(gpa, true)) == .superseded);
    try std.testing.expectEqual(@as(usize, 2), fixture.attempts);
    try std.testing.expectEqual(@as(usize, 1), fixture.stored_calls);
}

test "Electric subset POST is refused by the guarded shape proxy before forwarding" {
    const allocator = std.testing.allocator;
    var fixture: ProxyFixture = .{};
    const proxy_service = fixture.service(false);
    var answer = try proxy_service.handle(allocator, .{
        .method = .POST,
        .target = "/shape?offset=now&log=changes_only",
        .request_id = "trusted-request",
    });
    defer answer.deinit();
    try std.testing.expectEqual(@as(u16, 405), answer.status);
    try std.testing.expectEqualStrings("GET", http.header(answer.headers, "allow").?);
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
}
