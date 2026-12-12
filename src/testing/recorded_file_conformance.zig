//! Synthetic fixture and recovery cases verified against `FixtureStore.makeFile`
//! and `Fixture.canonicalRequestDigest` at Smithers 22e35152356d4d1a9f46e8e93a26be620af7a1a6.
const std = @import("std");
const builtin = @import("builtin");
const recorded = @import("recorded_model.zig");
const file = @import("recorded_file.zig");
const route = @import("../model/route.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;
const Io = std.Io;
const Dir = Io.Dir;
const native = builtin.os.tag == .linux or builtin.os.tag == .macos;

const request =
    \\{"modelId":"test:model","system":[],"messages":[],"tools":[{"name":"lookup","description":"fixture","parameters":{"10":"ten","2":"two","proof":true}}],"params":{"temperature":0},"cacheKey":"discarded"}
;
const key =
    \\{"messages":[],"modelId":"test:model","params":{"temperature":0},"system":[],"tools":[{"description":"fixture","name":"lookup","parameters":{"2":"two","10":"ten","proof":true}}]}
;
const simple_request =
    \\{"modelId":"test:model","system":[],"messages":[],"tools":[],"params":{}}
;
const simple_call = "{\"model\":\"test:model\",\"request\":" ++ simple_request ++ ",\"events\":[{\"type\":\"settle\",\"stopReason\":\"stop\"}]}";
const wire_fixture = "{\"calls\":[{\"model\":\"test:model\",\"request\":" ++ request ++ "," ++
    "\"events\":[{\"type\":\"text-start\",\"id\":\"out\"},{\"type\":\"text-delta\",\"id\":\"out\",\"text\":\"offline\"}," ++
    "{\"type\":\"tool-result\",\"id\":\"result\",\"output\":\"fixture\",\"isError\":false},{\"type\":\"usage\",\"inputTokens\":12,\"costUsd\":0.125}," ++
    "{\"type\":\"settle\",\"stopReason\":\"tool-calls\",\"responseId\":\"shape\",\"servedTier\":\"test\",\"sessionId\":\"s\",\"itemIds\":[\"i1\",\"i2\"]}]," ++
    "\"failure\":{\"code\":\"quota_exceeded\",\"message\":\"synthetic refusal\",\"path\":\"$/messages\",\"httpStatus\":429,\"resetAtEpochMillis\":42,\"quotaScope\":\"model\",\"retryAfterMillis\":100}}]}";

test "pinned file fixture retains exact projection and replays ordered events and typed failure" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "fixture.json", .data = wire_fixture });
    var fixture = (try file.load(allocator, io, tmp.dir, "fixture.json", .{})) orelse return error.MissingFixture;
    defer fixture.deinit();
    // The snapshot owns its bytes and remains usable after the file is gone.
    try tmp.dir.deleteFile(io, "fixture.json");
    try testing.expectEqual(@as(usize, 1), fixture.calls.len);
    try testing.expectEqualStrings(key, fixture.calls[0].request);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, request, .{});
    defer parsed.deinit();
    const found = (try fixture.find(allocator, parsed.value)) orelse return error.MissingCall;
    try testing.expectEqualStrings("fixture", found.events[2].@"tool-result".output);
    try testing.expectEqual(@as(?f64, 0.125), found.events[3].usage.costUsd);
    try testing.expectEqualStrings("i2", found.events[4].settle.itemIds.?[1]);
    const Receiver = struct {
        next: usize = 0,
        fn accept(context: ?*anyopaque, event: route.ModelEvent) anyerror!void {
            const sink: *@This() = @ptrCast(@alignCast(context.?));
            const order = [_]std.meta.Tag(route.ModelEvent){ .@"text-start", .@"text-delta", .@"tool-result", .usage, .settle };
            if (sink.next >= order.len) return error.UnexpectedEvent;
            try testing.expectEqual(order[sink.next], std.meta.activeTag(event));
            sink.next += 1;
        }
    };
    var replay = try recorded.RecordedModel.init(allocator, io, &fixture, .{});
    defer replay.close();
    var receiver: Receiver = .{};
    const service = replay.service();
    const sink: route.EventSink = .{ .context = &receiver, .receive = Receiver.accept };
    const failure = (try service.stream(service.context, allocator, io, parsed.value, sink, null)) orelse return error.MissingFailure;
    try testing.expectEqual(@as(usize, 5), receiver.next);
    try testing.expectEqual(.quota_exceeded, failure.code);
    try testing.expectEqual(@as(?u16, 429), failure.httpStatus);
    try testing.expectEqual(@as(?f64, 42), failure.resetAtEpochMillis);
    try testing.expectEqual(@as(?f64, 100), failure.retryAfterMillis);
    try testing.expectEqualStrings("$/messages", failure.path.?);
    try testing.expectError(error.UnscriptedModelError, service.stream(service.context, allocator, io, parsed.value, sink, null));
}

test "journal recovers unpublished calls, validates but skips published indexes, and ignores partial UTF-8 tails" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expect((try file.load(allocator, io, tmp.dir, "fixture.json", .{})) == null);
    const base = "{\"calls\":[" ++ simple_call ++ "]}";
    const pending = "{\"index\":0,\"call\":" ++ simple_call ++ "}\n" ++
        "{\"index\":1,\"call\":" ++ simple_call ++ "}\n" ++ "{\"index\":2,\"call\":\"\xe2\x82";
    try tmp.dir.writeFile(io, .{ .sub_path = "fixture.json", .data = base });
    try tmp.dir.writeFile(io, .{ .sub_path = "fixture.json.journal", .data = pending });
    var both = (try file.load(allocator, io, tmp.dir, "fixture.json", .{})) orelse return error.MissingFixture;
    defer both.deinit();
    try testing.expectEqual(@as(usize, 2), both.calls.len);
    try tmp.dir.deleteFile(io, "fixture.json");
    var recovered = (try file.load(allocator, io, tmp.dir, "fixture.json", .{})) orelse return error.MissingFixture;
    defer recovered.deinit();
    try testing.expectEqual(@as(usize, 2), recovered.calls.len);
    const untouched = try tmp.dir.readFileAlloc(io, "fixture.json.journal", allocator, .limited(4096));
    defer allocator.free(untouched);
    try testing.expectEqualSlices(u8, pending, untouched);
    try tmp.dir.writeFile(io, .{ .sub_path = "fixture.json.journal", .data = "{\"index\":0" });
    try testing.expect((try file.load(allocator, io, tmp.dir, "fixture.json", .{})) == null);
    try tmp.dir.writeFile(io, .{ .sub_path = "fixture.json", .data = "{\"calls\":[]}" });
    var empty = (try file.load(allocator, io, tmp.dir, "fixture.json", .{})) orelse return error.MissingFixture;
    defer empty.deinit();
    try testing.expectEqual(@as(usize, 0), empty.calls.len);
}

test "journals refuse nonconsecutive unsafe or malformed indices and invalid published entries" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const cases: []const []const u8 = &.{
        "{\"index\":1,\"call\":" ++ simple_call ++ "}\n",
        "{\"index\":0,\"call\":" ++ simple_call ++ "}\n{\"index\":0,\"call\":" ++ simple_call ++ "}\n",
        "{\"index\":9007199254740992,\"call\":" ++ simple_call ++ "}\n",
        "{\"index\":-1,\"call\":" ++ simple_call ++ "}\n",
        "{\"index\":0.5,\"call\":" ++ simple_call ++ "}\n",
        "{\"index\":\"0\",\"call\":" ++ simple_call ++ "}\n",
    };
    for (cases) |input| {
        try tmp.dir.writeFile(io, .{ .sub_path = "f.journal", .data = input });
        try testing.expectError(error.InvalidFixtureJournal, file.load(allocator, io, tmp.dir, "f", .{}));
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = "{\"calls\":[" ++ simple_call ++ "]}" });
    try tmp.dir.writeFile(io, .{ .sub_path = "f.journal", .data = "{\"index\":0,\"call\":{\"model\":\"different\",\"request\":" ++ simple_request ++ ",\"events\":[]}}\n" });
    try testing.expectError(error.InvalidFixture, file.load(allocator, io, tmp.dir, "f", .{}));
}

test "fixture decode rejects unrepresentable model events and unsuitable numbers without diagnostic payloads" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const prefix = "{\"calls\":[{\"request\":" ++ simple_request ++ ",\"model\":\"test:model\",";
    const cases = [_]struct { []const u8, anyerror }{
        .{ prefix ++ "\"events\":[{\"type\":\"settle\",\"stopReason\":\"stop\",\"timing\":{\"attempts\":1.5}}]}]}", error.UnsupportedFixtureNumber },
        .{ prefix ++ "\"events\":[{\"type\":\"retry\",\"attempt\":9007199254740992,\"code\":\"transport\",\"delayMillis\":1}]}]}", error.UnsupportedFixtureNumber },
        .{ prefix ++ "\"events\":[{\"type\":\"usage\",\"inputTokens\":\"5\"}]}]}", error.InvalidFixture },
        .{ prefix ++ "\"events\":[{\"type\":\"settle\",\"stopReason\":\"stop\",\"responseId\":null}]}]}", error.InvalidFixture },
        .{ prefix ++ "\"events\":[],\"failure\":{\"code\":\"unknown\",\"message\":\"synthetic\",\"retryAfterMillis\":1e400}}]}", error.UnsupportedFixtureNumber },
        .{ prefix ++ "\"events\":[],\"failure\":{\"code\":\"unknown\",\"message\":\"synthetic\",\"httpStatus\":42.5}}]}", error.UnsupportedFixtureNumber },
    };
    for (cases) |case| {
        try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = case[0] });
        try testing.expectError(case[1], file.load(allocator, io, tmp.dir, "f", .{}));
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = prefix ++
        "\"events\":[],\"failure\":{\"code\":\"unknown\",\"message\":\"synthetic\",\"retryAfterMillis\":3.25,\"resetAtEpochMillis\":-1.5}}]}" });
    var snapshot = (try file.load(allocator, io, tmp.dir, "f", .{})) orelse return error.MissingFixture;
    defer snapshot.deinit();
    const failure = snapshot.calls[0].failure orelse return error.MissingFailure;
    try testing.expectEqual(@as(f64, 3.25), failure.retryAfterMillis.?);
    try testing.expectEqual(@as(f64, -1.5), failure.resetAtEpochMillis.?);
}

test "pinned fixture reopens retry defaults and wire timings as detached typed events" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const prefix = "{\"calls\":[{\"request\":" ++ simple_request ++ ",\"model\":\"test:model\",";
    const bytes = prefix ++ "\"events\":[{\"type\":\"retry\",\"attempt\":2,\"code\":\"transport\"}," ++
        "{\"type\":\"settle\",\"stopReason\":\"stop\",\"timing\":{\"attempts\":2,\"closedMs\":85," ++
        "\"failedTries\":[{\"failedMs\":11,\"code\":\"transport\"}]}}]}]}";
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = bytes });
    var result = (try file.load(allocator, io, tmp.dir, "f", .{})) orelse return error.MissingFixture;
    defer result.deinit();
    try tmp.dir.deleteFile(io, "f");
    const first = result.calls[0].events;
    try testing.expectEqual(@as(f64, 0), first[0].retry.delayMillis);
    try testing.expectEqual(@as(i64, 2), first[0].retry.attempt);
    const timing = first[1].settle.timing.?;
    try testing.expectEqual(@as(f64, 85), timing.closedMs.?);
    try testing.expectEqualStrings("transport", timing.failedTries.?[0].code);
}

test "file fixtures are bounded before replay and release allocations on failure" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = wire_fixture });
    try testing.expectError(error.FixtureFileLimit, file.load(allocator, io, tmp.dir, "f", .{ .max_input_bytes = wire_fixture.len - 1 }));
    try testing.expectError(error.FixtureFileLimit, file.load(allocator, io, tmp.dir, "f", .{ .max_json_tokens = 5 }));
    try testing.expectError(error.InvalidFixture, file.load(allocator, io, tmp.dir, "f", .{ .fixture = .{ .max_events = 0 } }));
    try testing.expectError(error.InvalidFixture, file.load(allocator, io, tmp.dir, "f", .{ .fixture = .{ .max_calls = 0 } }));
    const deeply_nested = "{\"calls\":[],\"extra\":" ++ @as([129]u8, @splat('[')) ++ "null" ++ @as([129]u8, @splat(']')) ++ "}";
    try tmp.dir.writeFile(io, .{ .sub_path = "deep", .data = deeply_nested });
    try testing.expectError(error.FixtureFileLimit, file.load(allocator, io, tmp.dir, "deep", .{}));
    const Fault = struct {
        fn check(gpa: std.mem.Allocator, dir: Dir) !void {
            var fixture = (try file.load(gpa, io, dir, "f", .{})) orelse return error.MissingFixture;
            defer fixture.deinit();
            try testing.expectEqualStrings(key, fixture.calls[0].request);
        }
    };
    try testing.checkAllAllocationFailures(allocator, Fault.check, .{tmp.dir});
}

test "fixture loads refuse linked leaves and detect replacement between inspection and open" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectError(error.InvalidFixturePath, file.load(allocator, io, tmp.dir, "../fixture.json", .{}));
    try tmp.dir.writeFile(io, .{ .sub_path = "target", .data = wire_fixture });
    try tmp.dir.symLink(io, "target", "alias", .{});
    try testing.expectError(error.UnsafeFixturePath, file.load(allocator, io, tmp.dir, "alias", .{}));
    try tmp.dir.symLink(io, "target", "f.journal", .{});
    try testing.expectError(error.UnsafeFixturePath, file.load(allocator, io, tmp.dir, "f", .{}));
    try tmp.dir.hardLink("target", tmp.dir, "hard", io, .{});
    try testing.expectError(error.UnsafeFixturePath, file.load(allocator, io, tmp.dir, "hard", .{}));
    try tmp.dir.writeFile(io, .{ .sub_path = "race", .data = wire_fixture });
    const Race = struct {
        fn open(_: ?*anyopaque, io_dep: Io, directory: Dir, name: []const u8) file.OpenError!Io.File {
            Dir.rename(directory, name, directory, "retained", io_dep) catch return error.FixtureReadFailed;
            directory.writeFile(io_dep, .{ .sub_path = name, .data = "{\"calls\":[]}" }) catch return error.FixtureReadFailed;
            return (file.OpenRegular{}).open(null, io_dep, directory, name);
        }
    };
    try testing.expectError(error.FixtureChanged, file.load(allocator, io, tmp.dir, "race", .{ .open_regular = .{ .open = Race.open } }));
}
