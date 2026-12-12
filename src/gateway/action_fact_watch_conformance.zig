//! Disposable Control archives and the authenticating projection mount.
const std = @import("std");
const gateway = @import("../gateway.zig");
const journal = @import("../journal.zig");
const control = @import("../control.zig");
const wire = @import("../rpc/wire.zig");
const subscription = @import("../rpc/subscription.zig");
const projection = @import("action_fact_watch.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const owner: control.protocol.Actor = .{ .id = "fixture-reader", .kind = "user" };
const run = "owned-fixture";
const other = "foreign-fixture";
const call_id = "cell-call-v1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const select: subscription.Selector = .{ .projection = .transcript, .run_id = run };
const access: control.protocol.Access = .{ .principal = .{ .actor = owner, .stamped_at = 1 } };

const Fixture = struct {
    store: journal.MemoryStore,
    authority_queries: usize = 0,

    fn source(fixture: *Fixture) journal.Journal {
        return .{ .io = io, .store = fixture.store.store(), .digest = .standard, .redactor = .structural };
    }

    fn services(fixture: *Fixture) projection.Service {
        return .{ .source = .{ .source = fixture.source(), .catalog = .{
            .context = fixture,
            .find = Fixture.find,
            .scan = Fixture.scan,
        }, .page_size = 1 } };
    }

    fn find(context: *const anyopaque, _: std.mem.Allocator, _: std.Io, id: []const u8, _: ?control.protocol.Launcher) @import("../control/read.zig").CatalogError!?@import("../control/read.zig").Entry {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context)));
        fixture.authority_queries += 1;
        const actor: control.protocol.Actor = if (std.mem.eql(u8, id, run)) owner else if (std.mem.eql(u8, id, other))
            .{ .id = "foreign-owner", .kind = "user" }
        else
            return null;
        // A careless backend returns a match even for the wrong scope. The
        // projection and Watch still independently require an exact owner.
        return .{ .key = .{ .runId = id, .source = 0, .sequence = 1, .createdAt = 1 }, .launched_by = actor };
    }

    fn scan(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, _: @import("../control/read.zig").Query) @import("../control/read.zig").CatalogError!@import("../control/read.zig").Page {
        return error.PersistenceFailed;
    }

    fn append(fixture: *Fixture, id: []const u8, kind: []const u8, text: []const u8) !void {
        const parsed = try @import("../rpc/json.zig").parse(allocator, text, .{});
        defer parsed.deinit();
        _ = try fixture.source().emitDurableUnfenced(allocator, .{
            .run_id = id,
            .source_id = "watch-receipt-fixture",
            .event_type = kind,
            .payload = parsed.value,
        });
    }

    fn native(fixture: *Fixture, id: []const u8, phase: enum { invoked, settled }, sequence: u53) !void {
        return fixture.nativeInput(id, phase == .invoked, sequence, "input");
    }

    fn nativeInput(fixture: *Fixture, id: []const u8, invoked: bool, sequence: u53, input: []const u8) !void {
        const phase = if (invoked) "invoked" else "settled";
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const payload = try projection.record(scratch, .{
            .version = 1,
            .executionId = "execution-fixture",
            .generation = 0,
            .sequence = sequence,
            .emittedAtMs = 15,
            .eventType = "flows.harness.call-fact.v1",
            .sourceSequence = 0,
            .sourceId = try std.fmt.allocPrint(scratch, "call-fact-v1:{s}:{s}", .{ call_id, phase }),
            .payload = .{
                .version = 1,
                .phase = phase,
                .callId = call_id,
                .flowName = "committed fixture",
                .input = if (invoked) @as(?[]const u8, input) else null,
                .outcome = if (!invoked) @as(?[]const u8, "success") else null,
                .value = if (!invoked) @as(?[]const u8, "result") else null,
                .identity = .{ .runId = id, .frame = 2, .cell = "cell", .ordinal = 1, .declaration = "fixture", .layers = &.{"base"} },
            },
        });
        _ = try fixture.source().emitDurableUnfenced(allocator, .{
            .run_id = id,
            .source_id = "native-watch-receipt-fixture",
            .event_type = "control.engine.event",
            .payload = payload,
        });
    }

    fn verify(_: ?*const anyopaque, _: std.mem.Allocator, io_context: std.Io, request: control.auth.Call) control.auth.AuthError!control.protocol.Access {
        try io_context.checkCancel();
        if (!std.mem.eql(u8, request.authorization orelse "", "Bearer inert-owner-token")) return error.Unauthorized;
        return access;
    }

    fn edge(_: ?*anyopaque, _: std.Io, request: gateway.Request, route: gateway.Route, scope: gateway.route.Scope) error{Canceled}!bool {
        return route == .@"/projections" and scope == .bearer_or_scoped and
            std.mem.eql(u8, request.authorization orelse "", "Bearer inert-owner-token");
    }

    fn now(_: ?*anyopaque, _: std.Io) i64 {
        return 1000;
    }
};

test "action fact watch replaces provisional transcript rows and resumes at the raw checkpoint" {
    var fixture: Fixture = .{ .store = .init(allocator) };
    defer fixture.store.deinit();
    try fixture.append(run, "control.agent.turn-opened", "{\"seat\":\"first\\r\\nignored\"}");
    try fixture.append(run, "control.agent.cell-call-started", "{\"callId\":\"" ++ call_id ++ "\",\"flowName\":\"telemetry\"}");
    const service = fixture.services();
    var stream = try service.open(allocator, access, .{ .selector = select }, true);
    defer stream.deinit();
    var initial = try stream.snapshot();
    defer initial.deinit();
    try std.testing.expectEqual(@as(usize, 2), initial.items.len);
    try std.testing.expectEqualStrings("turn opened · first", field(initial.items[0], "text"));
    try std.testing.expectEqualStrings("call telemetry", field(initial.items[1], "text"));
    try std.testing.expectEqual(@as(u64, 1), initial.cursor.position.value);

    try fixture.native(run, .invoked, 0);
    try fixture.native(run, .invoked, 1);
    try fixture.native(run, .settled, 2);
    var reset = try stream.next(.none);
    defer reset.deinit();
    try std.testing.expectEqual(@as(u64, 2), reset.reset.cursor.position.value);
    try std.testing.expectEqual(@as(usize, 2), reset.reset.items.len);
    const recorded = reset.reset.items[1];
    try std.testing.expectEqualStrings("call committed fixture", field(recorded, "text"));
    try std.testing.expectEqualStrings(call_id, field(recorded, "callId"));
    try std.testing.expectEqual(@as(i64, 1), recorded.object.get("sequence").?.integer);
    try std.testing.expectEqual(@as(i64, 15), recorded.object.get("at").?.integer);
    var duplicate = try stream.next(.none);
    defer duplicate.deinit();
    try std.testing.expectEqual(@as(usize, 0), duplicate.delta.frame.delta.values.len);
    try std.testing.expectEqual(@as(u64, 3), duplicate.delta.frame.delta.cursor.position.value);
    var settled = try stream.next(.none);
    defer settled.deinit();
    try std.testing.expectEqualStrings("  -> ok", field(settled.delta.frame.delta.values[0], "text"));

    var resumed = try service.open(allocator, access, .{ .selector = select, .after = reset.reset.cursor }, true);
    defer resumed.deinit();
    var first = try resumed.next(.none);
    defer first.deinit();
    try std.testing.expectEqual(@as(u64, 3), first.delta.frame.delta.cursor.position.value);
    try std.testing.expectEqual(@as(usize, 0), first.delta.frame.delta.values.len);
    var next = try resumed.next(.none);
    defer next.deinit();
    try std.testing.expectEqual(@as(i64, 1), next.delta.frame.delta.values[0].object.get("turn").?.integer);
}

test "action fact watch admits an exact expansion offset only on its authorized run" {
    var fixture: Fixture = .{ .store = .init(allocator) };
    defer fixture.store.deinit();
    try fixture.append(run, "flows/notifications/Promoted", "{\"boundary\":\"turn\",\"ids\":[\"one\",\"two\"]}");
    try fixture.append(run, "control.agent.resolved", "{\"text\":\"done\"}");
    try fixture.append(other, "control.agent.resolved", "{\"text\":\"foreign payload\"}");
    const service = fixture.services();
    const after: subscription.Cursor = .{ .selector = select, .position = .{ .value = 0, .offset = 1 } };
    var resumed = try service.open(allocator, access, .{ .selector = select, .after = after }, true);
    defer resumed.deinit();
    var last_delivery = try resumed.next(.none);
    defer last_delivery.deinit();
    try std.testing.expectEqual(subscription.Position{ .value = 0, .offset = 2 }, last_delivery.delta.frame.delta.cursor.position);
    try std.testing.expectEqual(@as(usize, 0), last_delivery.delta.frame.delta.values.len);
    var resolution = try resumed.next(.none);
    defer resolution.deinit();
    try std.testing.expectEqualStrings("resolved done", field(resolution.delta.frame.delta.values[0], "text"));

    const foreign: subscription.Selector = .{ .projection = .transcript, .run_id = other };
    try std.testing.expectError(error.InvalidPayload, service.open(allocator, access, .{ .selector = foreign, .after = after }, true));
    try std.testing.expectError(error.RunNotFound, service.open(allocator, access, .{ .selector = foreign }, false));
    try std.testing.expectError(error.InvalidPayload, service.open(allocator, access, .{ .selector = select, .after = .{
        .selector = select,
        .position = .{ .value = 0, .offset = 3 },
    } }, true));
    try std.testing.expectError(error.InvalidPayload, service.open(allocator, access, .{ .selector = select, .after = after }, false));
}

test "action fact watch refuses an oversized retained observation and ends that follower" {
    var fixture: Fixture = .{ .store = .init(allocator) };
    defer fixture.store.deinit();
    const service = fixture.services();
    var stream = try service.open(allocator, access, .{ .selector = select }, true);
    defer stream.deinit();
    const body: [projection.max_event_bytes]u8 = @splat('x');
    const oversized = "{\"text\":\"" ++ body ++ "\"}";
    try fixture.append(run, "control.agent.resolved", oversized);
    try std.testing.expectError(error.ResourceLimit, stream.next(.none));
    var ended = try stream.next(.none);
    defer ended.deinit();
    try std.testing.expectEqual(.done, std.meta.activeTag(ended));
    try std.testing.expectError(error.ResourceLimit, service.open(allocator, access, .{ .selector = select }, false));
}

test "action fact watch keeps a large typed receipt inside the bounded journal and projection" {
    var fixture: Fixture = .{ .store = .init(allocator) };
    defer fixture.store.deinit();
    const service = fixture.services();
    const input: [projection.max_event_bytes + 1]u8 = @splat('x');
    try fixture.nativeInput(run, true, 0, &input);
    var session = try service.open(allocator, access, .{ .selector = select }, false);
    defer session.deinit();
    var snapshot = try session.snapshot();
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("call committed fixture", field(snapshot.items[0], "text"));

    const boundary = fixture.source().max_entry_bytes;
    const bytes = try allocator.alloc(u8, boundary + 1);
    defer allocator.free(bytes);
    @memset(bytes, 'x');
    try std.testing.expectError(error.InvalidEvent, fixture.source().emitDurableUnfenced(allocator, .{
        .run_id = run,
        .source_id = "journal-boundary",
        .event_type = "control.engine.event",
        .payload = .{ .string = bytes },
    }));
    for (0..5) |index| {
        _ = try fixture.source().emitDurableUnfenced(allocator, .{
            .run_id = run,
            .source_id = "window-boundary",
            .source_seq = index,
            .event_type = "control.engine.event",
            .payload = .{ .string = bytes[0 .. 1024 * 1024] },
        });
    }
    try std.testing.expectError(error.ResourceLimit, service.open(allocator, access, .{ .selector = select }, false));
}

test "action fact watch uses the admitted projection route and authorizes every request" {
    var fixture: Fixture = .{ .store = .init(allocator) };
    defer fixture.store.deinit();
    try fixture.append(run, "control.agent.cell-call-started", "{\"callId\":\"" ++ call_id ++ "\",\"flowName\":\"telemetry\"}");
    try fixture.native(run, .invoked, 0);
    try fixture.append(other, "control.agent.resolved", "{\"text\":\"foreign payload\"}");
    var mount: projection.http.Mount = .{
        .service = fixture.services(),
        .authenticator = .{ .context = null, .authenticate = Fixture.verify },
        .clock = .{ .context = null, .now_ms = Fixture.now },
    };
    const server = (try gateway.Gateway.init(.{
        .authorizer = .{ .context = null, .accept = Fixture.edge },
    }, .{ .workspace_hash = "fixture", .gateway_id = "local", .protocol_version = "1", .version = "1" }, mount.mounts())).ready;

    const Cases = [_]struct { token: ?[]const u8, partition: []const u8, headers: []const u8 = "[]", status: std.http.Status, marker: []const u8, queries: usize }{
        .{ .token = null, .partition = run, .status = .unauthorized, .marker = "unauthorized", .queries = 0 },
        .{ .token = "Bearer inert-owner-token", .partition = other, .status = .ok, .marker = "run_not_found", .queries = 1 },
        .{ .token = "Bearer inert-owner-token", .partition = run, .headers = "[[\"authorization\",\"Bearer unrelated-token\"]]", .status = .ok, .marker = "/control/Unauthorized", .queries = 0 },
        .{ .token = "Bearer inert-owner-token", .partition = run, .status = .ok, .marker = "call committed fixture", .queries = 2 },
    };
    for (Cases) |example| {
        const bytes = try std.fmt.allocPrint(allocator, "{{\"_tag\":\"Request\",\"id\":\"1\",\"tag\":\"Projection.Snapshot\",\"headers\":{s},\"payload\":{{\"selector\":{{\"_tag\":\"transcript\",\"runId\":\"{s}\"}}}}}}\n", .{
            example.headers, example.partition,
        });
        defer allocator.free(bytes);
        var body: Capture = .{ .remaining = bytes };
        fixture.authority_queries = 0;
        try server.handle(allocator, io, .{
            .method = .POST,
            .target = "/projections",
            .host = "localhost",
            .authorization = example.token,
            .content_length = bytes.len,
            .body = .{ .context = &body, .read = Capture.read },
        }, .{ .context = &body, .send = Capture.receive });
        try std.testing.expectEqual(example.status, body.status.?);
        try std.testing.expect(std.mem.indexOf(u8, body.result[0..body.end], example.marker) != null);
        try std.testing.expect(std.mem.indexOf(u8, body.result[0..body.end], "foreign payload") == null);
        try std.testing.expectEqual(example.queries, fixture.authority_queries);
    }
}

test "action fact watch streams a reset through the same NDJSON route and closes on sink loss" {
    const FollowCapture = struct {
        fixture: *Fixture,
        count: usize = 0,

        fn stream(context: ?*anyopaque, io_context: std.Io, reply: gateway.Reply, producer: gateway.Producer) !void {
            try std.testing.expectEqual(.ok, reply.status);
            try std.testing.expectEqualStrings("application/x-ndjson", reply.content_type.?);
            try std.testing.expectError(error.FixtureDisconnected, producer.produce(producer.context, io_context, .{
                .context = context,
                .write = write,
            }));
        }

        fn write(context: ?*anyopaque, _: std.Io, line: []const u8) !void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.MissingCapture));
            const received = try wire.decodeServer(allocator, line, .{});
            defer received.deinit();
            try std.testing.expect(received.value.chunk.id.eql(.{ .text = "subscription" }));
            const frame = try subscription.Frame.decode(received.value.chunk.values[0]);
            const expected = [_]std.meta.Tag(subscription.Frame){ .snapshot_start, .row, .snapshot_end, .snapshot_start, .row, .snapshot_end };
            try std.testing.expect(state.count < expected.len);
            try std.testing.expectEqual(expected[state.count], std.meta.activeTag(frame));
            if (state.count == 1) try std.testing.expectEqualStrings("call telemetry", field(frame.row.value, "text"));
            if (state.count == 2) try state.fixture.native(run, .invoked, 0);
            if (state.count == 4) try std.testing.expectEqualStrings("call committed fixture", field(frame.row.value, "text"));
            state.count += 1;
            if (state.count == expected.len) return error.FixtureDisconnected;
        }
    };
    var fixture: Fixture = .{ .store = .init(allocator) };
    defer fixture.store.deinit();
    try fixture.append(run, "control.agent.cell-call-started", "{\"callId\":\"" ++ call_id ++ "\",\"flowName\":\"telemetry\"}");
    var mount: projection.http.Mount = .{
        .service = fixture.services(),
        .authenticator = .{ .context = null, .authenticate = Fixture.verify },
        .clock = .{ .context = null, .now_ms = Fixture.now },
    };
    const server = (try gateway.Gateway.init(.{
        .authorizer = .{ .context = null, .accept = Fixture.edge },
    }, .{ .workspace_hash = "fixture", .gateway_id = "local", .protocol_version = "1", .version = "1" }, mount.mounts())).ready;
    const bytes = "{\"_tag\":\"Request\",\"id\":\"subscription\",\"tag\":\"Projection.Subscribe\",\"headers\":[],\"payload\":{\"selector\":{\"_tag\":\"transcript\",\"runId\":\"" ++ run ++ "\"}}}\n";
    var body: Capture = .{ .remaining = bytes };
    var capture: FollowCapture = .{ .fixture = &fixture };
    try server.handle(allocator, io, .{
        .method = .POST,
        .target = "/projections",
        .host = "localhost",
        .authorization = "Bearer inert-owner-token",
        .content_length = bytes.len,
        .body = .{ .context = &body, .read = Capture.read },
    }, .{ .context = &capture, .send = Capture.unexpected, .stream = FollowCapture.stream });
    try std.testing.expectEqual(@as(usize, 6), capture.count);
}

const Capture = struct {
    remaining: []const u8,
    result: [2048]u8 = undefined,
    end: usize = 0,
    status: ?std.http.Status = null,

    fn read(context: ?*anyopaque, _: std.Io, output: []u8) gateway.BodyError!usize {
        const capture: *Capture = @ptrCast(@alignCast(context orelse return error.Unreadable));
        const count = @min(output.len, capture.remaining.len);
        @memcpy(output[0..count], capture.remaining[0..count]);
        capture.remaining = capture.remaining[count..];
        return count;
    }

    fn receive(context: ?*anyopaque, _: std.Io, response: gateway.Reply) !void {
        const capture: *Capture = @ptrCast(@alignCast(context orelse return error.MissingCapture));
        capture.status = response.status;
        if (response.body.len > capture.result.len) return error.TestBufferTooSmall;
        capture.end = response.body.len;
        @memcpy(capture.result[0..capture.end], response.body);
    }

    fn unexpected(_: ?*anyopaque, _: std.Io, _: gateway.Reply) !void {
        return error.ExpectedStreaming;
    }
};

fn field(value: wire.Json, name: []const u8) []const u8 {
    return value.object.get(name).?.string;
}
