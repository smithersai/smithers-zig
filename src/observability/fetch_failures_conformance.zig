//! Expected lines and series come from running the pinned FetchFailures.layer
//! over a scripted fetch that gave the same answers in the same order
//! (@smthrs/observability at 22e35152356d4d1a9f46e8e93a26be620af7a1a6).
const std = @import("std");
const kernel = @import("../kernel.zig");
const failures = @import("fetch_failures.zig");
const log_failures = @import("log_failures.zig");
const metric = @import("metric.zig");
const record = @import("record.zig");
const wire = @import("wire.zig");

const testing = std.testing;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

/// Names every path by its first segment, except one below `/ignored`.
const route: failures.Route = .{ .template = template };

fn template(_: ?*anyopaque, url: std.Uri) anyerror!?[]const u8 {
    const path = url.path.percent_encoded;
    if (std.mem.startsWith(u8, path, "/ignored")) return null;
    if (std.mem.startsWith(u8, path, "/broken")) return error.RouteUnavailable;
    return "/a/:id";
}

const Lines = struct {
    output: Io.Writer.Allocating,
    failure: ?anyerror = null,

    fn init(allocator: Allocator) Lines {
        return .{ .output = .init(allocator) };
    }

    pub fn log(lines: *Lines, event: record.Log) anyerror!bool {
        const writer = &lines.output.writer;
        try writer.print("{s} {s}", .{ event.level.durable(), event.message.string });
        for (event.annotations.keys(), event.annotations.values()) |key, value| {
            try writer.print(" {s}={f}", .{ key, std.json.fmt(value, .{}) });
        }
        try writer.writeByte('\n');
        if (lines.failure) |err| return err;
        return true;
    }
};

const Step = struct { std.http.Method, []const u8, Result };
const Result = union(enum) { status: u16, redirect, rejected, canceled };

fn play(observer: *failures.FetchFailures, step: Step, caller: failures.Caller) void {
    const attempt = observer.begin(.{ .method = step[0], .url = step[1], .caller = caller });
    switch (step[2]) {
        .status => |status| attempt.answered(.{ .status = status }),
        .redirect => attempt.answered(.{ .status = 0, .opaque_redirect = true }),
        .rejected => attempt.rejected(error.ConnectionRefused),
        .canceled => attempt.rejected(error.Canceled),
    }
}

fn expectRun(remember: usize, steps: []const Step, lines: []const u8, series: []const u8) !void {
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var sink: Lines = .init(arena);
    var observer: failures.FetchFailures = .init(testing.allocator, testing.io, .{ .route = route, .remember = remember, .logger = .of(&sink) });
    defer observer.deinit();
    for (steps) |step| play(&observer, step, .{});
    try testing.expectEqualStrings(lines, sink.output.written());
    try expectSeries(arena, &observer, series);
    try testing.expect(observer.streaks.count() <= @max(1, remember));
}

fn expectSeries(arena: Allocator, observer: *failures.FetchFailures, expected: []const u8) !void {
    var output: Io.Writer.Allocating = .init(arena);
    for (try observer.points(arena)) |point| {
        for (point.labels, [_][]const u8{ "route", "method", "statusClass", "retried" }) |label, name| {
            try testing.expectEqualStrings(name, label.name);
            try output.writer.print("{s} ", .{label.value});
        }
        try output.writer.print("{d}\n", .{point.value});
    }
    try testing.expectEqualStrings(expected, output.written());
}

test "fetch failures write one line per run, per status change and per recovery like the pin" {
    const url = "http://host.invalid/a/1?q=hidden";
    try expectRun(failures.default_remember, &.{
        .{ .GET, url, .{ .status = 503 } },
        .{ .GET, url, .{ .status = 503 } },
        .{ .GET, url, .{ .status = 500 } },
        .{ .GET, url, .{ .status = 404 } },
        .{ .GET, url, .rejected },
        .{ .GET, url, .rejected },
        .{ .GET, url, .{ .status = 204 } },
        .{ .GET, url, .{ .status = 204 } },
    },
        \\Error http.request.failed route="/a/:id" method="GET" status=503 statusClass="5xx" retried=false failures=1
        \\Error http.request.failed route="/a/:id" method="GET" status=500 statusClass="5xx" retried=true failures=3
        \\Warn http.request.failed route="/a/:id" method="GET" status=404 statusClass="4xx" retried=true failures=4
        \\Warn http.request.failed route="/a/:id" method="GET" status=0 statusClass="network" retried=true failures=5
        \\Info http.request.recovered route="/a/:id" method="GET" failures=6
        \\
    ,
        \\/a/:id GET 5xx false 1
        \\/a/:id GET 5xx true 2
        \\/a/:id GET 4xx true 1
        \\/a/:id GET network true 2
        \\
    );
}

test "fetch failures keep requests apart and leave alone what the pin leaves alone" {
    const origin = "http://host.invalid";
    try expectRun(failures.default_remember, &.{
        .{ .POST, origin ++ "/a/1", .{ .status = 409 } },
        .{ .PUT, origin ++ "/a/1", .{ .status = 409 } },
        .{ .POST, origin ++ "/a/1#frag", .{ .status = 409 } },
        .{ .POST, origin ++ "/a/2", .{ .status = 409 } },
        .{ .POST, origin ++ "/ignored/1", .{ .status = 500 } },
        .{ .GET, origin ++ "/a/1", .canceled },
        .{ .GET, origin ++ "/a/1", .rejected },
        .{ .GET, origin ++ "/a/1", .canceled },
        .{ .GET, origin ++ "/a/1", .redirect },
        .{ .GET, origin ++ "/a/1", .{ .status = 0 } },
        .{ .GET, origin ++ "/a/1", .{ .status = 399 } },
        .{ .GET, origin ++ "/broken/1", .{ .status = 500 } },
    },
        \\Warn http.request.failed route="/a/:id" method="POST" status=409 statusClass="4xx" retried=false failures=1
        \\Warn http.request.failed route="/a/:id" method="PUT" status=409 statusClass="4xx" retried=false failures=1
        \\Warn http.request.failed route="/a/:id" method="POST" status=409 statusClass="4xx" retried=false failures=1
        \\Warn http.request.failed route="/a/:id" method="POST" status=409 statusClass="4xx" retried=false failures=1
        \\Warn http.request.failed route="/a/:id" method="GET" status=0 statusClass="network" retried=false failures=1
        \\Info http.request.recovered route="/a/:id" method="GET" failures=1
        \\Warn http.request.failed route="/a/:id" method="GET" status=0 statusClass="network" retried=false failures=1
        \\Info http.request.recovered route="/a/:id" method="GET" failures=1
        \\
    ,
        \\/a/:id POST 4xx false 3
        \\/a/:id PUT 4xx false 1
        \\/a/:id GET network false 2
        \\
    );
}

test "fetch failures treat spellings of one URL as one request like the pin" {
    try expectRun(failures.default_remember, &.{
        .{ .GET, "HTTP://Host.INVALID:80/a/1", .{ .status = 500 } },
        .{ .GET, "http://host.invalid/a/./1", .{ .status = 500 } },
        .{ .GET, "http://host.invalid/a/b/../1", .{ .status = 500 } },
        .{ .GET, "http://host.invalid:80/a/1", .{ .status = 200 } },
        // A relative request resolves against http://localhost without a page.
        .{ .GET, "/a/1", .{ .status = 404 } },
        .{ .GET, "http://localhost/a/1", .{ .status = 200 } },
    },
        \\Error http.request.failed route="/a/:id" method="GET" status=500 statusClass="5xx" retried=false failures=1
        \\Info http.request.recovered route="/a/:id" method="GET" failures=3
        \\Warn http.request.failed route="/a/:id" method="GET" status=404 statusClass="4xx" retried=false failures=1
        \\Info http.request.recovered route="/a/:id" method="GET" failures=1
        \\
    ,
        \\/a/:id GET 5xx false 1
        \\/a/:id GET 5xx true 2
        \\/a/:id GET 4xx false 1
        \\
    );
}

test "fetch failures offer the route every URL the pin parses and no other" {
    const Seen = struct {
        count: usize = 0,

        fn template(context: ?*anyopaque, _: std.Uri) anyerror!?[]const u8 {
            const seen: *@This() = @ptrCast(@alignCast(context.?));
            seen.count += 1;
            return "/t";
        }
    };
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    var sink: Lines = .init(scratch.allocator());
    var seen: Seen = .{};
    var observer: failures.FetchFailures = .init(testing.allocator, testing.io, .{
        .route = .{ .context = &seen, .template = Seen.template },
        .logger = .of(&sink),
    });
    defer observer.deinit();
    const parsed = [_][]const u8{
        "http://host.invalid", "file:///a/1", "custom://Host/a/1", "/a/1",                        "a/1",
        "//other.invalid/a/1", "?q",          "",                  "http://host.invalid:443/a/1", "1http://x/a/1",
    };
    for (parsed, 1..) |url, expected| {
        play(&observer, .{ .GET, url, .{ .status = 500 } }, .{});
        try testing.expectEqual(expected, seen.count);
    }
    const refused = [_][]const u8{ "http://", "https:///", "http://host.invalid:99999/a/1", "http://us er/a/1" };
    for (refused) |url| play(&observer, .{ .GET, url, .{ .status = 500 } }, .{});
    try testing.expectEqual(parsed.len, seen.count);
    // "a/1" repeats "/a/1", so nine requests failed first and one was a retry.
    try testing.expectEqualSlices(u64, &.{ 9, 1 }, observer.counts.series.values());
}

test "fetch failures forget the oldest request past the limit like the pin" {
    const first: Step = .{ .GET, "http://host.invalid/a/1", .{ .status = 500 } };
    const second: Step = .{ .GET, "http://host.invalid/a/2", .{ .status = 500 } };
    const third: Step = .{ .GET, "http://host.invalid/a/3", .{ .status = 500 } };
    const line = "Error http.request.failed route=\"/a/:id\" method=\"GET\" status=500 statusClass=\"5xx\" retried=false failures=1\n";
    try expectRun(2, &.{ first, second, first, third, second, first }, line ++ line ++ line ++ line ++ line, "/a/:id GET 5xx false 5\n/a/:id GET 5xx true 1\n");
    try expectRun(0, &.{ first, first, second, first }, line ++ line ++ line, "/a/:id GET 5xx false 3\n/a/:id GET 5xx true 1\n");
}

test "fetch failure status classes match the pin at each boundary" {
    const cases = [_]struct { failures.Answer, ?failures.StatusClass }{
        .{ .{ .status = 0 }, .network },  .{ .{ .status = 0, .opaque_redirect = true }, null },
        .{ .{ .status = 399 }, null },    .{ .{ .status = 400 }, .@"4xx" },
        .{ .{ .status = 499 }, .@"4xx" }, .{ .{ .status = 500 }, .@"5xx" },
        .{ .{ .status = 599 }, .@"5xx" },
    };
    for (cases) |case| try testing.expectEqual(case[1], failures.statusClass(case[0]));
}

test "fetch failure lines keep the caller's span and annotations and feed the log failure counter" {
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var sink: Lines = .init(arena);
    var counter: log_failures.LogFailures = try .init(testing.allocator, testing.io, .standard, .{
        .records = &.{"http.request.failed"},
        .area = "route",
        .loggers = &.{.of(&sink)},
    });
    defer counter.deinit();
    var observer: failures.FetchFailures = .init(testing.allocator, testing.io, .{ .route = route, .logger = .of(&counter) });
    defer observer.deinit();
    var caller: failures.Caller = .{ .span = .{ .trace_id = @splat(1), .span_id = @splat(2) } };
    try caller.annotations.put(arena, "request", record.str("outer"));
    try caller.annotations.put(arena, "route", record.str("shadowed"));
    for ([_]u16{ 503, 503, 200 }) |status| play(&observer, .{ .GET, "http://host.invalid/a/1", .{ .status = status } }, caller);
    try testing.expectEqualStrings(
        \\Error http.request.failed request="outer" route="/a/:id" method="GET" status=503 statusClass="5xx" retried=false failures=1
        \\Info http.request.recovered request="outer" route="/a/:id" method="GET" failures=2
        \\
    , sink.output.written());
    try testing.expectEqualStrings("shadowed", caller.annotations.get("route").?.string);
    const kept = try counter.recent(arena);
    try testing.expectEqual(@as(usize, 1), kept.len);
    try testing.expectEqualStrings("503", kept[0].code);
    try testing.expectEqualStrings("/a/:id", kept[0].area);
    try testing.expectEqualDeep(caller.span, kept[0].span);

    // Attribute order, names and descriptions are those Otlp.layer posts at the pin.
    const snapshot = try std.mem.concat(arena, metric.Point, &.{ try counter.points(arena), try observer.points(arena) });
    const posted = try wire.metrics(arena, snapshot, .{ .start_ms = 1, .now_ms = 2 });
    try testing.expectEqual(@as(usize, 2), posted.len);
    try testing.expectEqualStrings(
        \\{"name":"flows_observability_log_failures","description":"Log lines at Warn or above, by record, code and area","sum":{"dataPoints":[{"timeUnixNano":"2000000","startTimeUnixNano":"1000000","asInt":"1","attributes":[{"key":"level","value":{"stringValue":"error"}},{"key":"record","value":{"stringValue":"http.request.failed"}},{"key":"code","value":{"stringValue":"503"}},{"key":"area","value":{"stringValue":"/a/:id"}}]}],"isMonotonic":true,"aggregationTemporality":2}}
    , try std.json.Stringify.valueAlloc(arena, posted[0], .{}));
    const points = posted[1].object.get("sum").?.object.get("dataPoints").?.array.items;
    try testing.expectEqualStrings("flows_observability_http_failures", posted[1].object.get("name").?.string);
    try testing.expectEqualStrings("Failed HTTP requests, by route template, method, status class and whether they repeat a failed one", posted[1].object.get("description").?.string);
    try testing.expectEqual(@as(usize, 2), points.len);
    try testing.expectEqualStrings(
        \\[{"key":"route","value":{"stringValue":"/a/:id"}},{"key":"method","value":{"stringValue":"GET"}},{"key":"statusClass","value":{"stringValue":"5xx"}},{"key":"retried","value":{"stringValue":"true"}}]
    , try std.json.Stringify.valueAlloc(arena, points[1].object.get("attributes").?, .{}));
}

test "fetch failures count through a failing logger and return its cancellation to the task" {
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var sink: Lines = .init(arena);
    sink.failure = error.SinkFailed;
    var observer: failures.FetchFailures = .init(testing.allocator, testing.io, .{ .route = route, .logger = .of(&sink) });
    defer observer.deinit();
    play(&observer, .{ .GET, "http://host.invalid/a/1", .{ .status = 404 } }, .{});
    play(&observer, .{ .GET, "http://host.invalid/a/1", .{ .status = 200 } }, .{});
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, sink.output.written(), "\n"));
    try expectSeries(arena, &observer, "/a/:id GET 4xx false 1\n");

    const Stalled = struct {
        io: Io,
        entered: Io.Event = .unset,

        pub fn log(logger: *@This(), _: record.Log) anyerror!bool {
            logger.entered.set(logger.io);
            try Io.sleep(logger.io, .fromSeconds(60), .awake);
            return true;
        }

        fn request(io: Io, target: *failures.FetchFailures) bool {
            play(target, .{ .GET, "http://host.invalid/a/1", .{ .status = 500 } }, .{});
            io.checkCancel() catch return true;
            return false;
        }
    };
    var threaded: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(1) });
    defer threaded.deinit();
    const io = threaded.io();
    var logger: Stalled = .{ .io = io };
    var stalled: failures.FetchFailures = .init(testing.allocator, io, .{ .route = route, .logger = .of(&logger) });
    defer stalled.deinit();
    var task = try io.concurrent(Stalled.request, .{ io, &stalled });
    logger.entered.waitUncancelable(io);
    try testing.expect(task.cancel(io));
}

test "observed HTTP client returns each result unchanged and records only delivered requests" {
    const Script = struct {
        next: kernel.HostError!u16 = 200,
        resolved: usize = 0,

        fn resolveEndpoint(context: ?*anyopaque, _: Allocator, _: Io, uri: []const u8) kernel.HostError!kernel.PinnedEndpoint {
            const script: *@This() = @ptrCast(@alignCast(context.?));
            script.resolved += 1;
            if (std.mem.endsWith(u8, uri, "/denied")) return error.PermissionDenied;
            return .{ .resource = uri, .private = false, .context = context, .release = release };
        }

        fn release(_: ?*anyopaque, _: Io) void {}

        fn send(context: ?*anyopaque, allocator: Allocator, _: Io, _: kernel.PinnedEndpoint, _: kernel.HttpRequest) kernel.HostError!kernel.HttpResponse {
            const script: *@This() = @ptrCast(@alignCast(context.?));
            const status = try script.next;
            return .{ .status = @fromBackingInt(@intCast(status)), .body = try allocator.dupe(u8, "body") };
        }
    };
    const allocator = testing.allocator;
    const io = testing.io;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    var sink: Lines = .init(scratch.allocator());
    var observer: failures.FetchFailures = .init(allocator, io, .{ .route = route, .logger = .of(&sink) });
    defer observer.deinit();
    var script: Script = .{};
    var observed = observer.observe(.{ .context = &script, .resolve = Script.resolveEndpoint, .send = Script.send }, .{});
    const client = observed.client();
    try testing.expectError(error.PermissionDenied, client.resolve(client.context, allocator, io, "http://host.invalid/denied"));
    const url = "http://host.invalid/a/1";
    const endpoint = try client.resolve(client.context, allocator, io, url);
    defer endpoint.release(endpoint.context, io);
    try testing.expectEqual(@as(usize, 2), script.resolved);
    for ([_]kernel.HostError!u16{ 502, error.HostUnavailable, error.Canceled, 201 }) |next| {
        script.next = next;
        const result = client.send(client.context, allocator, io, endpoint, .{ .uri = url, .method = .DELETE, .limit = 16 });
        if (next) |status| {
            const response = try result;
            defer allocator.free(response.body);
            try testing.expectEqual(status, @as(u16, @backingInt(response.status)));
            try testing.expectEqualStrings("body", response.body);
        } else |err| try testing.expectError(err, result);
    }
    try testing.expectEqualStrings(
        \\Error http.request.failed route="/a/:id" method="DELETE" status=502 statusClass="5xx" retried=false failures=1
        \\Warn http.request.failed route="/a/:id" method="DELETE" status=0 statusClass="network" retried=true failures=2
        \\Info http.request.recovered route="/a/:id" method="DELETE" failures=2
        \\
    , sink.output.written());
}

test "fetch failures survive every failed allocation without losing the request" {
    const Quiet = struct {
        lines: usize = 0,

        pub fn log(quiet: *@This(), _: record.Log) anyerror!bool {
            quiet.lines += 1;
            return true;
        }
    };
    const steps = [_]Step{
        .{ .GET, "http://host.invalid/a/1", .{ .status = 500 } },
        .{ .GET, "http://host.invalid/a/2", .{ .status = 404 } },
        .{ .GET, "http://host.invalid/a/1", .rejected },
        .{ .GET, "http://host.invalid/a/2", .{ .status = 200 } },
    };
    var index: usize = 0;
    while (true) : (index += 1) {
        // The testing allocator reports any leak left behind by the injected failure.
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = index });
        var quiet: Quiet = .{};
        var observer: failures.FetchFailures = .init(failing.allocator(), testing.io, .{ .route = route, .remember = 1, .logger = .of(&quiet) });
        defer observer.deinit();
        for (steps) |step| play(&observer, step, .{});
        try testing.expect(observer.streaks.count() <= 1);
        if (!failing.has_induced_failure) {
            // Remembering one request leaves nothing for the last answer to recover.
            try testing.expectEqual(@as(usize, 3), quiet.lines);
            break;
        }
    }
    try testing.expect(index > 10);
}
