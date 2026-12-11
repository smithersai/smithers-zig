//! Synthetic RecordingModel contracts from pinned Smithers 22e35152356d4d1a9f46e8e93a26be620af7a1a6.
const std = @import("std");
const builtin = @import("builtin");
const recording = @import("recording_model.zig");
const credentials = @import("recording_credentials.zig");
const recorded = @import("recorded_model.zig");
const route = @import("../model/route.zig");
const model_failure = @import("../model/failure.zig");
const scopes = @import("../scope.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

const request_text =
    \\{"modelId":"test:model","system":[{"type":"text","text":"test request"}],"messages":[],"tools":[],"params":{},"cacheKey":"not stored"}
;
const normal_events = [_]route.ModelEvent{
    .{ .@"text-start" = .{ .id = "answer" } },
    .{ .@"text-delta" = .{ .id = "answer", .text = "recorded answer" } },
    .{ .settle = .{ .stopReason = .stop } },
};

const Provider = struct {
    events: []const route.ModelEvent = &normal_events,
    failure: ?model_failure.ModelError = null,
    rejection: ?anyerror = null,
    swallowed_error: bool = false,
    edits_request: ?[]u8 = null,
    event_buffer: ?[]u8 = null,
    invokes: usize = 0,
    liveness: ?route.Liveness = null,

    fn service(provider: *Provider) route.Model {
        return .{ .context = provider, .provider_name = "synthetic-provider", .stream = run };
    }

    fn run(context: ?*anyopaque, _: Allocator, io_dep: Io, _: Json, sink: route.EventSink, liveness: ?route.Liveness) anyerror!?model_failure.ModelError {
        const provider: *Provider = @ptrCast(@alignCast(context.?));
        provider.invokes += 1;
        if (provider.liveness) |expected| {
            const supplied = liveness orelse return error.MissingLiveness;
            try testing.expectEqual(expected.context, supplied.context);
            try supplied.beat(supplied.context, io_dep);
        }
        if (provider.edits_request) |text| @memset(text, '_');
        for (provider.events) |event| {
            sink.receive(sink.context, event) catch |err| {
                if (!provider.swallowed_error) return err;
            };
            if (provider.event_buffer) |bytes| @memset(bytes, '_');
        }
        if (provider.rejection) |err| return err;
        return provider.failure;
    }
};

const Collector = struct {
    snapshot: ?recorded.Fixture = null,
    count: usize = 0,

    fn deinit(collector: *Collector) void {
        if (collector.snapshot) |*fixture| fixture.deinit();
        collector.snapshot = null;
    }

    fn sink(collector: *Collector) recording.Sink {
        return .{ .context = collector, .append = append };
    }

    fn append(context: ?*anyopaque, gpa: Allocator, _: Io, call: recorded.RecordedCall) anyerror!void {
        const collector: *Collector = @ptrCast(@alignCast(context.?));
        const fixture = try recorded.Fixture.init(gpa, &.{call}, .{});
        collector.deinit();
        collector.snapshot = fixture;
        collector.count += 1;
    }
};

const Receiver = struct {
    seen: usize = 0,
    stop_at: ?usize = null,

    fn sink(receiver: *Receiver) route.EventSink {
        return .{ .context = receiver, .receive = receive };
    }

    fn receive(context: ?*anyopaque, _: route.ModelEvent) anyerror!void {
        const receiver: *Receiver = @ptrCast(@alignCast(context.?));
        if (receiver.stop_at == receiver.seen) return error.ConsumerStopped;
        receiver.seen += 1;
    }
};

fn invoke(recorder: *recording.RecordingModel, request: Json, receiver: *Receiver) !?model_failure.ModelError {
    const model = recorder.service();
    return model.stream(model.context, allocator, io, request, receiver.sink(), null);
}

test "recording detaches request and reused event data and preserves provider metadata and liveness" {
    const parsed = try std.json.parseFromSlice(Json, allocator, request_text, .{ .allocate = .alloc_always });
    defer parsed.deinit();
    const system = parsed.value.object.get("system").?.array.items[0].object.get("text").?.string;
    var bytes = "before reuse".*;
    const events = [_]route.ModelEvent{
        .{ .@"text-delta" = .{ .id = "answer", .text = &bytes } },
        .{ .settle = .{ .stopReason = .stop } },
    };
    const Beat = struct {
        fn send(context: ?*anyopaque, _: Io) Io.Cancelable!void {
            const count: *usize = @ptrCast(@alignCast(context.?));
            count.* += 1;
        }
    };
    var beats: usize = 0;
    const liveness: route.Liveness = .{ .context = &beats, .beat = Beat.send };
    var provider: Provider = .{ .events = &events, .edits_request = @constCast(system), .event_buffer = &bytes, .liveness = liveness };
    var collector: Collector = .{};
    defer collector.deinit();
    var recording_model = recording.RecordingModel.init(io, provider.service(), collector.sink(), .{});
    defer recording_model.close();
    var receiver: Receiver = .{};
    const model = recording_model.service();
    try testing.expectEqualStrings("synthetic-provider", model.provider_name);
    try testing.expect((try model.stream(model.context, allocator, io, parsed.value, receiver.sink(), liveness)) == null);
    try testing.expectEqual(@as(usize, 1), beats);
    try testing.expectEqual(@as(usize, 2), receiver.seen);
    try testing.expectEqual(@as(usize, 1), collector.count);
    const item = collector.snapshot.?.calls[0];
    try testing.expectEqualStrings("before reuse", item.events[0].@"text-delta".text);
    try testing.expect(std.mem.find(u8, item.request, "test request") != null);
    try testing.expect(std.mem.find(u8, item.request, "cacheKey") == null);
}

test "recording finalizes exhaustive streams and provider failures but excludes interrupted and early consumer paths" {
    const parsed = try std.json.parseFromSlice(Json, allocator, request_text, .{});
    defer parsed.deinit();
    var provider: Provider = .{ .events = normal_events[0..2] };
    var collector: Collector = .{};
    defer collector.deinit();
    var recorder = recording.RecordingModel.init(io, provider.service(), collector.sink(), .{});
    defer recorder.close();
    var receiver: Receiver = .{};
    // Exhaustion does not depend on a final settle event being present.
    try testing.expect((try invoke(&recorder, parsed.value, &receiver)) == null);
    try testing.expectEqual(@as(usize, 1), collector.count);
    const rejection: model_failure.ModelError = .{ .code = .rate_limited, .message = "synthetic failure", .retryAfterMillis = 30 };
    provider.failure = rejection;
    receiver = .{};
    const actual = (try invoke(&recorder, parsed.value, &receiver)) orelse return error.ExpectedFailure;
    try testing.expectEqual(rejection.code, actual.code);
    try testing.expectEqual(rejection.retryAfterMillis, collector.snapshot.?.calls[0].failure.?.retryAfterMillis);
    try testing.expectEqual(@as(usize, 2), collector.snapshot.?.calls[0].events.len);
    try testing.expectEqual(@as(usize, 2), collector.count);
    provider.failure = null;
    for ([_]anyerror{ error.Canceled, error.PermissionDenied, error.SyntheticDefect }) |err| {
        provider.rejection = err;
        receiver = .{};
        try testing.expectError(err, invoke(&recorder, parsed.value, &receiver));
        try testing.expectEqual(@as(usize, 2), collector.count);
    }
    provider.rejection = null;
    provider.events = &normal_events;
    provider.swallowed_error = true;
    receiver = .{ .stop_at = 1 };
    try testing.expectError(error.ConsumerStopped, invoke(&recorder, parsed.value, &receiver));
    try testing.expectEqual(@as(usize, 1), receiver.seen);
    try testing.expectEqual(@as(usize, 2), collector.count);
}

test "credential detector recognizes pinned token shapes and permits ordinary token vocabulary" {
    const samples = [_]struct { recording.CredentialRule, []const u8 }{
        .{ .@"private-key-block", "-----BEGIN" ++ " OPENSSH " ++ "PRIVATE KEY-----" },
        .{ .@"smithers-scoped-token", "smt1." ++ "claims." ++ @as([43]u8, @splat('x')) },
        .{ .@"smithers-machine-token", "smm_" ++ @as([43]u8, @splat('x')) },
        .{ .@"url-credentials", "https://" ++ "demo:fixture@" ++ "example.invalid" },
        .{ .@"bearer-token", "Bearer " ++ "demo4321" },
        .{ .@"bearer-token", "aUtHoRiZaTiOn : " ++ "BEARER" ++ "\u{00a0}" ++ "demo" },
        .{ .jwt, "eyJ" ++ "placeholder" ++ ".claims.signature" },
        .{ .@"api-key", "sk-" ++ "fixture1234" },
        .{ .@"github-token", "gh" ++ "p_" ++ @as([20]u8, @splat('x')) },
        .{ .@"github-fine-grained-token", "github_pat_" ++ @as([20]u8, @splat('x')) },
        .{ .@"aws-access-key", "AK" ++ "IA" ++ @as([16]u8, @splat('X')) },
        .{ .@"slack-token", "xoxb-" ++ @as([12]u8, @splat('x')) },
        .{ .@"google-api-key", "AI" ++ "za" ++ @as([35]u8, @splat('x')) },
        .{ .@"gitlab-token", "glpat-" ++ @as([20]u8, @splat('x')) },
        .{ .@"npm-token", "npm_" ++ @as([36]u8, @splat('x')) },
        .{ .@"slack-webhook", "hooks.slack.com/services/" ++ "T1/B1/fixture" },
    };
    for (samples) |sample| try testing.expectEqual(sample[0], credentials.scan(sample[1]).?);
    for ([_][]const u8{ "Set maxTokens and the token field; see sk-learn docs.", "Bearer token expired.", "https://demo:[REDACTED]@example.invalid", "read URL docs", "ghp_short" }) |plain| {
        try testing.expect(credentials.scan(plain) == null);
    }
}

test "recording refuses credentials split across interleaved deltas or separated by JSON escapes" {
    const parsed = try std.json.parseFromSlice(Json, allocator, request_text, .{});
    defer parsed.deinit();
    const first = "gh";
    const second = "p_" ++ @as([9]u8, @splat('x'));
    const third = &@as([11]u8, @splat('x'));
    const text = [_]route.ModelEvent{
        .{ .@"text-delta" = .{ .id = "a", .text = first } },
        .{ .@"text-delta" = .{ .id = "b", .text = "different stream" } },
        .{ .@"text-delta" = .{ .id = "a", .text = second } },
        .{ .@"text-delta" = .{ .id = "a", .text = third } },
    };
    const thinking = [_]route.ModelEvent{
        .{ .@"thinking-delta" = .{ .id = "a", .text = first } },
        .{ .@"thinking-delta" = .{ .id = "a", .text = second } },
        .{ .@"thinking-delta" = .{ .id = "a", .text = third } },
    };
    const tool = [_]route.ModelEvent{
        .{ .@"tool-call-delta" = .{ .id = "a", .arguments = "{\"fixture\":\"value\\u000a" ++ first } },
        .{ .@"tool-call-delta" = .{ .id = "a", .arguments = second } },
        .{ .@"tool-call-delta" = .{ .id = "a", .arguments = third.* ++ "\"}" } },
    };
    const Refusal = struct {
        fn record(context: ?*anyopaque, rule: recording.CredentialRule) void {
            const found: *?recording.CredentialRule = @ptrCast(@alignCast(context.?));
            found.* = rule;
        }
    };
    var found: ?recording.CredentialRule = null;
    var provider: Provider = .{};
    var collector: Collector = .{};
    defer collector.deinit();
    var recorder = recording.RecordingModel.init(io, provider.service(), collector.sink(), .{
        .on_credential = .{ .context = &found, .receive = Refusal.record },
    });
    defer recorder.close();
    for ([_][]const route.ModelEvent{ &text, &thinking, &tool }) |events| {
        provider.events = events;
        var receiver: Receiver = .{};
        found = null;
        try testing.expectError(error.RecordingCredential, invoke(&recorder, parsed.value, &receiver));
        try testing.expectEqual(.@"github-token", found.?);
        try testing.expectEqual(events.len, receiver.seen);
    }
    // Identical IDs in different event kinds are independent streams.
    const separate = [_]route.ModelEvent{
        .{ .@"text-delta" = .{ .id = "a", .text = first } },
        .{ .@"thinking-delta" = .{ .id = "a", .text = second } },
        .{ .@"tool-call-delta" = .{ .id = "a", .arguments = third } },
    };
    provider.events = &separate;
    var receiver: Receiver = .{};
    try testing.expectEqual(@as(usize, 0), collector.count);
    _ = try invoke(&recorder, parsed.value, &receiver);
    try testing.expectEqual(@as(usize, 1), collector.count);
}

test "recording rejects a credential in an owned request or provider failure before appending" {
    const pseudo = "prefix\n" ++ "gh" ++ "p_" ++ @as([24]u8, @splat('x'));
    const request_with_value = "{\"modelId\":\"test:model\",\"system\":[{\"type\":\"text\",\"text\":\"prefix\\n" ++ "gh" ++ "p_" ++ @as([24]u8, @splat('x')) ++ "\"}],\"messages\":[],\"tools\":[],\"params\":{}}";
    const suspect = try std.json.parseFromSlice(Json, allocator, request_with_value, .{});
    defer suspect.deinit();
    const clean = try std.json.parseFromSlice(Json, allocator, request_text, .{});
    defer clean.deinit();
    var provider: Provider = .{};
    var collector: Collector = .{};
    defer collector.deinit();
    var recorder = recording.RecordingModel.init(io, provider.service(), collector.sink(), .{});
    defer recorder.close();
    var receiver: Receiver = .{};
    try testing.expectError(error.RecordingCredential, invoke(&recorder, suspect.value, &receiver));
    provider.failure = .{ .code = .unknown, .message = pseudo };
    receiver = .{};
    try testing.expectError(error.RecordingCredential, invoke(&recorder, clean.value, &receiver));
    try testing.expectEqual(@as(usize, 0), collector.count);
}

test "bounded capture stops and releases its lease on failure and closes with Scope" {
    const parsed = try std.json.parseFromSlice(Json, allocator, request_text, .{});
    defer parsed.deinit();
    var provider: Provider = .{};
    var collector: Collector = .{};
    defer collector.deinit();
    var recorder = recording.RecordingModel.init(io, provider.service(), collector.sink(), .{ .max_events = 1, .max_inflight = 1 });
    var lifetime = scopes.Scope.init(allocator, io, .sequential);
    defer {
        var report = lifetime.close(.success);
        report.deinit();
    }
    try recorder.bindScope(&lifetime);
    var receiver: Receiver = .{};
    try testing.expectError(error.RecordingLimit, invoke(&recorder, parsed.value, &receiver));
    try testing.expectEqual(@as(usize, 1), receiver.seen);
    try testing.expectEqual(@as(usize, 0), collector.count);
    provider.events = normal_events[0..1];
    _ = try invoke(&recorder, parsed.value, &receiver);
    try testing.expectEqual(@as(usize, 1), collector.count);
    var report = lifetime.close(.{ .failure = error.SyntheticExit });
    defer report.deinit();
    try testing.expectError(error.RecordingClosed, invoke(&recorder, parsed.value, &receiver));
}

test "recording feeds the scoped fixture store and persists exactly the completed synthetic call" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const parsed = try std.json.parseFromSlice(Json, allocator, request_text, .{});
    defer parsed.deinit();
    var store = try recorded.file.Store.init(allocator, io, temporary.dir, "recording.json", .{});
    var provider: Provider = .{};
    var recorder = recording.RecordingModel.init(io, provider.service(), .fileStore(&store), .{});
    var lifetime = scopes.Scope.init(allocator, io, .sequential);
    defer {
        var report = lifetime.close(.success);
        report.deinit();
    }
    try store.bindScope(&lifetime);
    try recorder.bindScope(&lifetime);
    var receiver: Receiver = .{};
    _ = try invoke(&recorder, parsed.value, &receiver);
    receiver = .{ .stop_at = 1 };
    try testing.expectError(error.ConsumerStopped, invoke(&recorder, parsed.value, &receiver));
    var report = lifetime.close(.success);
    defer report.deinit();
    var cursor: usize = 0;
    try testing.expect(report.nextFailure(&cursor) == null);
    try testing.expectError(error.FileNotFound, temporary.dir.statFile(io, "recording.json.journal", .{}));
    var snapshot = (try recorded.file.load(allocator, io, temporary.dir, "recording.json", .{})) orelse return error.MissingFixture;
    defer snapshot.deinit();
    try testing.expectEqual(@as(usize, 1), snapshot.calls.len);
    try testing.expectEqual(@as(usize, 3), snapshot.calls[0].events.len);
}

test "recording closes admissions and drains an active lease before returning" {
    const parsed = try std.json.parseFromSlice(Json, allocator, request_text, .{});
    defer parsed.deinit();
    const Blocked = struct {
        entered: Io.Event = .unset,
        allow_finish: Io.Event = .unset,

        fn stream(context: ?*anyopaque, _: Allocator, io_dep: Io, _: Json, sink: route.EventSink, _: ?route.Liveness) anyerror!?model_failure.ModelError {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.entered.set(io_dep);
            try self.allow_finish.wait(io_dep);
            try sink.receive(sink.context, .{ .settle = .{ .stopReason = .stop } });
            return null;
        }

        fn run(recorder: *recording.RecordingModel, request: Json) !void {
            var receiver: Receiver = .{};
            _ = try invoke(recorder, request, &receiver);
        }

        fn close(recorder: *recording.RecordingModel, collector: *Collector) usize {
            recorder.close();
            return collector.count;
        }
    };
    var provider: Blocked = .{};
    var collector: Collector = .{};
    defer collector.deinit();
    const live: route.Model = .{ .context = &provider, .provider_name = "blocked synthetic model", .stream = Blocked.stream };
    var recorder = recording.RecordingModel.init(io, live, collector.sink(), .{ .max_inflight = 1 });
    defer recorder.close();
    var worker = try io.concurrent(Blocked.run, .{ &recorder, parsed.value });
    defer {
        provider.allow_finish.set(io);
        _ = worker.cancel(io) catch |err| switch (err) {
            error.Canceled => {},
            else => std.log.warn("recording test lease cleanup failed with {s}", .{@errorName(err)}),
        };
    }
    try provider.entered.wait(io);
    var receiver: Receiver = .{};
    try testing.expectError(error.RecordingLimit, invoke(&recorder, parsed.value, &receiver));
    var closer = try io.concurrent(Blocked.close, .{ &recorder, &collector });
    defer {
        provider.allow_finish.set(io);
        _ = closer.await(io);
    }
    var closing = false;
    for (0..2000) |_| {
        recorder.mutex.lockUncancelable(io);
        closing = recorder.closing;
        recorder.mutex.unlock(io);
        if (closing) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expect(closing);
    try testing.expectError(error.RecordingClosed, invoke(&recorder, parsed.value, &receiver));
    provider.allow_finish.set(io);
    try worker.await(io);
    try testing.expectEqual(@as(usize, 1), closer.await(io));
}

test "recording frees captures and leases under allocator failure" {
    const parsed = try std.json.parseFromSlice(Json, allocator, request_text, .{});
    defer parsed.deinit();
    const Fault = struct {
        fn run(gpa: Allocator, request: Json) !void {
            var provider: Provider = .{};
            var collector: Collector = .{};
            defer collector.deinit();
            var recorder = recording.RecordingModel.init(io, provider.service(), collector.sink(), .{});
            defer recorder.close();
            var receiver: Receiver = .{};
            const model = recorder.service();
            _ = try model.stream(model.context, gpa, io, request, receiver.sink(), null);
            try testing.expectEqual(@as(usize, 1), collector.count);
        }
    };
    try testing.checkAllAllocationFailures(allocator, Fault.run, .{parsed.value});
}
