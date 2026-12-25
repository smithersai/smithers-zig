//! Expected values come from running the pinned LogFailures.layer over the
//! same lines (@smthrs/observability at 22e35152356d4d1a9f46e8e93a26be620af7a1a6).
const std = @import("std");
const observability = @import("../observability.zig");
const common = @import("common.zig");
const failures = @import("log_failures.zig");
const record = @import("record.zig");

const testing = std.testing;
const Json = std.json.Value;
const start_ms = 1_700_000_000_000;

const Ticks = struct {
    now: i64 = start_ms,

    fn clock(ticks: *Ticks) common.Clock {
        return .{ .context = ticks, .now_fn = read, .sleep_fn = common.Clock.standard.sleep_fn };
    }

    fn read(context: ?*anyopaque, _: std.Io) i64 {
        const ticks: *Ticks = @ptrCast(@alignCast(context.?));
        return ticks.now;
    }
};

const Ambient = struct {
    lines: usize = 0,
    failure: ?anyerror = null,

    pub fn log(ambient: *Ambient, _: record.Log) anyerror!bool {
        ambient.lines += 1;
        if (ambient.failure) |err| return err;
        return true;
    }
};

fn text(value: []const u8) Json {
    return .{ .string = value };
}

fn object(arena: std.mem.Allocator, source: []const u8) !std.json.ObjectMap {
    return (try std.json.parseFromSliceLeaky(Json, arena, source, .{})).object;
}

fn expectSeries(counter: *failures.LogFailures, expected: []const u8) !void {
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    var output: std.Io.Writer.Allocating = .init(scratch.allocator());
    for (try counter.points(scratch.allocator())) |point| {
        try testing.expectEqualStrings("flows_observability_log_failures", point.name);
        for (point.labels) |label| try output.writer.print("{s}={s} ", .{ label.name, label.value });
        try output.writer.print("{d}\n", .{point.value});
    }
    try testing.expectEqualStrings(expected, output.written());
}

test "log failures match the pinned counts and never keep an undeclared message" {
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var ticks: Ticks = .{};
    var ambient: Ambient = .{};
    var counter: failures.LogFailures = try .init(testing.allocator, testing.io, ticks.clock(), .{
        .records = &.{ "sealed", "page error" },
        .keep = 5,
        .loggers = &.{.of(&ambient)},
    });
    defer counter.deinit();
    const page = try object(arena, "{\"error.type\":\"TypeError\",\"feature\":\"app\"}");
    const span: record.SpanIdentity = .{ .trace_id = @splat(0xab), .span_id = @splat(0xcd) };
    const lines = [_]record.Log{
        .{ .level = .info, .message = text("chat ready") },
        .{ .level = .warn, .message = .null, .message_parts = &.{ text("sealed"), text("second") }, .annotations = try object(arena, "{\"code\":\"owner\",\"feature\":\"chat\"}") },
        .{ .level = .err, .message = text("page error"), .annotations = page, .span = span },
        .{ .level = .err, .message = text("page error"), .annotations = page },
        .{ .level = .fatal, .message = text("private words"), .annotations = try object(arena, "{\"feature\":\"not an identifier\",\"name\":\"someone@example.invalid\"}") },
        .{ .level = .warn, .message = try std.json.parseFromSliceLeaky(Json, arena, "[\"sealed\"]", .{}) },
        .{ .level = .warn, .message = try std.json.parseFromSliceLeaky(Json, arena, "{\"not\":\"text\"}", .{}) },
        .{ .level = .warn, .message = .null, .message_parts = &.{} },
    };
    for (lines, 0..) |line, index| {
        try testing.expectEqual(index != 0, try counter.log(line));
        ticks.now += 1;
        if (index == 2) {
            const kept = try counter.recent(testing.allocator);
            defer testing.allocator.free(kept);
            try testing.expectEqual(@as(usize, 2), kept.len);
            try testing.expectEqualDeep(failures.Entry{ .at_ms = start_ms + 1, .level = .warn, .record = "sealed", .code = "owner", .area = "chat" }, kept[0]);
            try testing.expectEqualDeep(span, kept[1].span.?);
        }
    }
    try testing.expectEqual(lines.len, ambient.lines);
    const kept = try counter.recent(testing.allocator);
    defer testing.allocator.free(kept);
    try testing.expectEqualDeep(&[_]failures.Entry{
        .{ .at_ms = start_ms + 3, .level = .@"error", .record = "page error", .code = "TypeError", .area = "app" },
        .{ .at_ms = start_ms + 4, .level = .fatal, .record = "other", .code = "none", .area = "none" },
        .{ .at_ms = start_ms + 5, .level = .warn, .record = "other", .code = "none", .area = "none" },
        .{ .at_ms = start_ms + 6, .level = .warn, .record = "other", .code = "none", .area = "none" },
        .{ .at_ms = start_ms + 7, .level = .warn, .record = "other", .code = "none", .area = "none" },
    }, kept);
    try expectSeries(&counter,
        \\level=warn record=sealed code=owner area=chat 1
        \\level=error record=page error code=TypeError area=app 2
        \\level=fatal record=other code=none area=none 1
        \\level=warn record=other code=none area=none 3
        \\
    );
}

test "log failure codes match the pinned annotation and cause rules" {
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const longest: [64]u8 = @splat('a');
    const annotated = [_]struct { []const u8, []const u8 }{
        .{ "{\"status\":503,\"errorCode\":\"sql:Connection\"}", "sql:Connection" },
        .{ "{\"errorCode\":\"has words in it\",\"outcome\":\"kept\"}", "kept" },
        .{ "{\"errorCode\":1e21}", "1e+21" },
        .{ "{\"errorCode\":-0.0}", "0" },
        .{ "{\"errorCode\":0.1}", "0.1" },
        .{ "{\"errorCode\":1e-7}", "1e-7" },
        .{ "{\"errorCode\":123456789012345680000}", "123456789012345680000" },
        .{ "{\"errorCode\":9007199254740993}", "9007199254740992" },
        .{ "{\"errorCode\":1e400,\"code\":-1e400,\"status\":7}", "7" },
        .{ "{\"errorCode\":\"\",\"code\":\"" ++ longest ++ "\"}", &longest },
        .{ "{\"errorCode\":\"a" ++ longest ++ "\",\"code\":\"\\u00e9\",\"outcome\":\"x\\n\"}", "none" },
        .{ "{\"errorCode\":true,\"code\":null,\"outcome\":[\"a\"],\"status\":{\"a\":1}}", "none" },
        .{ "{\"name\":\"a\",\"error\":\"b\",\"reason\":\"c\"}", "none" },
    };
    const caused = [_]struct { []const u8, []const u8 }{
        .{ "{\"_tag\":\"Refused\"}", "Refused" },
        .{ "{\"code\":\"too_large\",\"_tag\":\"Refused\"}", "too_large" },
        .{ "{\"code\":\"has words\",\"_tag\":\"Refused\"}", "Refused" },
        .{ "{\"code\":404}", "404" },
        .{ "{\"name\":\"Error\"}", "none" },
        .{ "{\"name\":\"Custom\"}", "Custom" },
        .{ "\"text\"", "none" },
        .{ "null", "none" },
        .{ "[\"Refused\"]", "none" },
    };
    var ticks: Ticks = .{};
    var counter: failures.LogFailures = try .init(testing.allocator, testing.io, ticks.clock(), .{});
    defer counter.deinit();
    for (annotated) |case| {
        _ = try counter.log(.{ .level = .warn, .message = .null, .annotations = try object(arena, case[0]) });
        try expectLatest(&counter, case[1]);
    }
    for (caused) |case| {
        const detail = try std.json.parseFromSliceLeaky(Json, arena, case[0], .{});
        for ([_]record.CauseReason{ .{ .fail = detail }, .{ .die = detail } }) |reason| {
            _ = try counter.log(.{ .level = .warn, .message = .null, .cause = &.{reason} });
            try expectLatest(&counter, case[1]);
        }
    }
    const second = try std.json.parseFromSliceLeaky(Json, arena, "{\"_tag\":\"Second\"}", .{});
    const mixed = [_]record.CauseReason{ .{ .interrupt = 3 }, .{ .fail = text("text") }, .{ .die = second } };
    _ = try counter.log(.{ .level = .warn, .message = .null, .cause = &mixed });
    try expectLatest(&counter, "Second");
    _ = try counter.log(.{ .level = .warn, .message = .null, .cause = &mixed, .annotations = try object(arena, "{\"code\":\"annotated\"}") });
    try expectLatest(&counter, "annotated");
    _ = try counter.log(.{ .level = .warn, .message = .null, .cause = mixed[0..1] });
    try expectLatest(&counter, "none");
}

fn expectLatest(counter: *failures.LogFailures, code: []const u8) !void {
    const kept = try counter.recent(testing.allocator);
    defer testing.allocator.free(kept);
    try testing.expectEqualStrings(code, kept[kept.len - 1].code);
}

test "log failures read the declared fields, the minimum level and a zero limit like the pin" {
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var ticks: Ticks = .{};
    var declared: failures.LogFailures = try .init(testing.allocator, testing.io, ticks.clock(), .{ .codes = &.{"kind"}, .area = "area", .keep = 0 });
    defer declared.deinit();
    _ = try declared.log(.{ .level = .err, .message = text("x"), .annotations = try object(arena, "{\"errorCode\":\"ignored\",\"kind\":\"mine\",\"area\":\"web\",\"feature\":\"f\"}") });
    try expectSeries(&declared, "level=error record=other code=mine area=web 1\n");
    const kept = try declared.recent(testing.allocator);
    defer testing.allocator.free(kept);
    try testing.expectEqual(@as(usize, 0), kept.len);

    const levels = [_]record.Level{ .warn, .err, .fatal };
    const minimums = [_]struct { record.Minimum, usize }{
        .{ .all, 3 }, .{ .{ .level = .warn }, 3 }, .{ .{ .level = .err }, 2 }, .{ .{ .level = .fatal }, 1 }, .{ .none, 0 },
    };
    for (minimums) |case| {
        var ambient: Ambient = .{};
        var counter: failures.LogFailures = try .init(testing.allocator, testing.io, ticks.clock(), .{ .minimum = case[0], .loggers = &.{.of(&ambient)} });
        defer counter.deinit();
        var counted: usize = 0;
        for (levels) |level| counted += @intFromBool(try counter.log(.{ .level = level, .message = text("w") }));
        try testing.expectEqual(case[1], counted);
        // Another logger applies its own minimum.
        try testing.expectEqual(levels.len, ambient.lines);
    }
}

test "log failures cap distinct codes and areas and keep the latest fifty lines" {
    var ticks: Ticks = .{};
    var counter: failures.LogFailures = try .init(testing.allocator, testing.io, ticks.clock(), .{ .records = &.{"w"} });
    defer counter.deinit();
    const Line = struct {
        fn write(target: *failures.LogFailures, time: *Ticks, key: []const u8, index: usize) !void {
            var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
            defer scratch.deinit();
            var annotations: std.json.ObjectMap = .empty;
            try annotations.put(scratch.allocator(), key, text(try std.fmt.allocPrint(scratch.allocator(), "v{d}", .{index})));
            _ = try target.log(.{ .level = .warn, .message = text("w"), .annotations = annotations });
            time.now += 1;
        }
    };
    for (0..202) |index| try Line.write(&counter, &ticks, "code", index);
    try Line.write(&counter, &ticks, "code", 3);
    for (0..52) |index| try Line.write(&counter, &ticks, "feature", index);
    try Line.write(&counter, &ticks, "feature", 4);

    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    try testing.expectEqual(@as(usize, 252), (try counter.points(scratch.allocator())).len);
    try testing.expectEqual(@as(u64, 2), counter.counts.count(.{ "warn", "w", "other", "none" }));
    try testing.expectEqual(@as(u64, 2), counter.counts.count(.{ "warn", "w", "none", "other" }));
    try testing.expectEqual(@as(u64, 2), counter.counts.count(.{ "warn", "w", "v3", "none" }));
    try testing.expectEqual(@as(u64, 2), counter.counts.count(.{ "warn", "w", "none", "v4" }));
    const kept = try counter.recent(testing.allocator);
    defer testing.allocator.free(kept);
    try testing.expectEqual(@as(usize, 50), kept.len);
    try testing.expectEqualDeep(failures.Entry{ .at_ms = start_ms + 206, .level = .warn, .record = "w", .code = "none", .area = "v3" }, kept[0]);
    try testing.expectEqualDeep(failures.Entry{ .at_ms = start_ms + 255, .level = .warn, .record = "w", .code = "none", .area = "v4" }, kept[49]);
}

test "log failures pass a line on to the program's structured and console loggers" {
    const Output = struct {
        written: std.Io.Writer.Allocating,
        calls: usize = 0,

        fn write(context: *anyopaque, _: std.Io, bytes: []const u8) anyerror!void {
            const output: *@This() = @ptrCast(@alignCast(context));
            try output.written.writer.writeAll(bytes);
        }

        fn call(context: *anyopaque, _: std.Io, _: observability.console.Event) anyerror!void {
            const output: *@This() = @ptrCast(@alignCast(context));
            output.calls += 1;
        }
    };
    var output: Output = .{ .written = .init(testing.allocator) };
    defer output.written.deinit();
    var ticks: Ticks = .{};
    const runtime: observability.Runtime = .{ .io = testing.io, .allocator = testing.allocator, .clock = ticks.clock(), .redactor = .structural };
    var structured: observability.Logger = .{ .runtime = runtime, .sink = .{ .context = &output, .write = Output.write } };
    var console: observability.ConsoleLogger = .{ .runtime = runtime, .sink = .{ .context = &output, .write = Output.call } };
    var counter: failures.LogFailures = try .init(testing.allocator, testing.io, ticks.clock(), .{ .loggers = &.{ .of(&structured), .of(&console) } });
    defer counter.deinit();
    try testing.expect(try counter.log(.{ .level = .warn, .message = text("private words") }));
    try testing.expectEqualStrings(
        \\{"message":"private words","level":"WARN","timestamp":"2023-11-14T22:13:20.000Z","annotations":{},"spans":{},"fiberId":"#0"}
    , output.written.written());
    try testing.expectEqual(@as(usize, 1), output.calls);
    try expectSeries(&counter, "level=warn record=other code=none area=none 1\n");
}

test "log failures count a line whose other loggers fail and keep its cancellation" {
    var ticks: Ticks = .{};
    var broken: Ambient = .{ .failure = error.SinkFailed };
    var canceled: Ambient = .{ .failure = error.Canceled };
    var last: Ambient = .{};
    var counter: failures.LogFailures = try .init(testing.allocator, testing.io, ticks.clock(), .{
        .loggers = &.{ .of(&broken), .of(&canceled), .of(&last) },
    });
    defer counter.deinit();
    try testing.expectError(error.Canceled, counter.log(.{ .level = .err, .message = text("x") }));
    canceled.failure = null;
    try testing.expectError(error.SinkFailed, counter.log(.{ .level = .err, .message = text("x") }));
    try testing.expectEqual(@as(usize, 2), last.lines);
    try expectSeries(&counter, "level=error record=other code=none area=none 2\n");
}

test "log failures release every allocation and keep counts and lines together" {
    const Case = struct {
        fn run(allocator: std.mem.Allocator, annotations: std.json.ObjectMap) !void {
            var ticks: Ticks = .{};
            var counter: failures.LogFailures = try .init(allocator, testing.io, ticks.clock(), .{ .records = &.{ "a", "b" }, .keep = 2 });
            defer counter.deinit();
            for ([_][]const u8{ "a", "b", "c" }, 1..) |message, expected| {
                _ = counter.log(.{ .level = .warn, .message = text(message), .annotations = annotations }) catch |err| {
                    var total: u64 = 0;
                    for (counter.counts.series.values()) |value| total += value;
                    try testing.expectEqual(expected - 1, total);
                    try testing.expectEqual(@min(total, 2), counter.entries.items.len);
                    return err;
                };
            }
            allocator.free(try counter.recent(allocator));
            var scratch: std.heap.ArenaAllocator = .init(allocator);
            defer scratch.deinit();
            try testing.expectEqual(@as(usize, 3), (try counter.points(scratch.allocator())).len);
        }
    };
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    const annotations = try object(scratch.allocator(), "{\"code\":\"owner\",\"feature\":\"chat\"}");
    try testing.checkAllAllocationFailures(testing.allocator, Case.run, .{annotations});
}

test "log failures stay consistent when tasks log at once" {
    const tasks = 4;
    const each = 200;
    var threaded: std.Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(tasks) });
    defer threaded.deinit();
    const io = threaded.io();
    var counter: failures.LogFailures = try .init(testing.allocator, io, .standard, .{ .keep = 8 });
    defer counter.deinit();
    const Writer = struct {
        fn run(target: *failures.LogFailures) std.Io.Cancelable!void {
            for (0..each) |_| _ = target.log(.{ .level = .err, .message = text("x") }) catch return;
        }
    };
    var group: std.Io.Group = .init;
    errdefer group.cancel(io);
    for (0..tasks) |_| try group.concurrent(io, Writer.run, .{&counter});
    try group.await(io);
    try testing.expectEqual(@as(u64, tasks * each), counter.counts.count(.{ "error", "other", "none", "none" }));
    const kept = try counter.recent(testing.allocator);
    defer testing.allocator.free(kept);
    try testing.expectEqual(@as(usize, 8), kept.len);
}
