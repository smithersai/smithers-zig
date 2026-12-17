//! Exercise the host frame parser with an inert handler and in-memory I/O.
const std = @import("std");
const smithers = @import("smithers");
const runner = smithers.codemode;
const testing = std.testing;

const Harness = struct {
    calls: u32 = 0,

    fn call(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: runner.Request) runner.ScriptFailure!std.json.Value {
        const harness: *Harness = @ptrCast(@alignCast(context orelse return error.ToolFailed));
        if (request.ordinal != harness.calls) return error.ReplayDivergence;
        harness.calls += 1;
        if (std.mem.eql(u8, request.name, "refuse")) return error.ToolDenied;
        return .{ .integer = request.ordinal };
    }
};

fn runRaw(bytes: []const u8) !void {
    const limit = 7;
    var harness: Harness = .{};
    var input: std.Io.Reader = .fixed(bytes[0..@min(bytes.len, 4096)]);
    var buffer: [2 * limit]u8 = undefined;
    var output: std.Io.Writer = .fixed(&buffer);
    if (runner.exchange(testing.allocator, testing.io, .standard, &input, &output, .{ .context = &harness, .call_fn = Harness.call }, limit)) |value| {
        var owned = value;
        defer owned.deinit();
        try testing.expectEqual(harness.calls * 2, output.buffered().len);
    } else |err| switch (err) {
        error.InvalidFrame, error.InvalidOutcome, error.ResourceLimit, error.ToolDenied => {},
        else => return err,
    }
    try testing.expect(harness.calls <= limit);
    try testing.expect(output.buffered().len <= harness.calls * 2);
    for (0..output.buffered().len / 2) |index| {
        try testing.expectEqualSlices(u8, &.{ @as(u8, @intCast(index)) + '0', '\n' }, output.buffered()[index * 2 ..][0..2]);
    }
}

const Frame = enum(u3) {
    call,
    denied,
    empty_name,
    wrong_envelope,
    duplicate_field,
    done,
    successor,
    parked,

    fn wire(frame: Frame) []const u8 {
        return switch (frame) {
            .call => "{\"call\":{\"name\":\"echo\",\"payload\":{\"safe\":true}}}\n",
            .denied => "{\"call\":{\"name\":\"refuse\"}}\n",
            .empty_name => "{\"call\":{\"name\":\"\"}}\n",
            .wrong_envelope => "[]\n",
            .duplicate_field => "{\"call\":{\"name\":\"echo\",\"name\":\"echo\"}}\n",
            .done => "{\"outcome\":{\"_tag\":\"Done\",\"value\":true}}\n",
            .successor => "{\"outcome\":{\"_tag\":\"To\",\"script\":{\"text\":\"next\",\"digest\":\"untrusted\"}}}\n",
            .parked => "{\"outcome\":{\"_tag\":\"Park\",\"reason\":{\"code\":\"event\",\"message\":\"wait\"}}}\n",
        };
    }
};

fn runTrace(bytes: []const u8) !void {
    if (bytes.len == 0) return;
    const limit: u32 = bytes[0] % 8;
    const trace = bytes[1..@min(bytes.len, 65)];
    var input: [6144]u8 = undefined;
    var serialized: std.Io.Writer = .fixed(&input);
    for (trace) |command| try serialized.writeAll(@as(Frame, @fromBackingInt(@intCast(@as(u3, @truncate(command))))).wire());

    var calls: u32 = 0;
    var written: u32 = 0;
    var expected: runner.ScriptFailure!Frame = error.InvalidOutcome;
    for (trace, 1..) |command, next| {
        const frame: Frame = @fromBackingInt(@intCast(@as(u3, @truncate(command))));
        expected = switch (frame) {
            .done, .successor, .parked => if (next == trace.len) frame else error.InvalidFrame,
            .wrong_envelope, .duplicate_field => error.InvalidFrame,
            .call, .denied, .empty_name => decision: {
                if (calls == limit) break :decision error.ResourceLimit;
                if (frame == .empty_name) break :decision error.InvalidFrame;
                calls += 1;
                if (frame == .denied) break :decision error.ToolDenied;
                written += 1;
                continue;
            },
        };
        break;
    }

    var harness: Harness = .{};
    var read: std.Io.Reader = .fixed(serialized.buffered());
    var buffer: [16]u8 = undefined;
    var output: std.Io.Writer = .fixed(&buffer);
    const actual = runner.exchange(testing.allocator, testing.io, .standard, &read, &output, .{ .context = &harness, .call_fn = Harness.call }, limit);
    if (expected) |tag| {
        var result = try actual;
        defer result.deinit();
        switch (tag) {
            .done => try testing.expectEqualDeep(runner.Outcome{ .done = .{ .bool = true } }, result.value),
            .successor => try testing.expectEqualDeep(runner.Outcome{ .to = .{
                .text = "next",
                .digest = try smithers.crypto.Digest.standard.digestText("next"),
            } }, result.value),
            .parked => try testing.expectEqualDeep(runner.Outcome{ .park = .{ .code = .event, .message = "wait" } }, result.value),
            else => return error.InvalidFixture,
        }
    } else |err| {
        if (actual) |value| {
            var result = value;
            result.deinit();
            return error.UnexpectedOutcome;
        } else |actual_error| try testing.expectEqual(err, actual_error);
    }
    try testing.expectEqual(calls, harness.calls);
    try testing.expectEqualSlices(u8, "0\n1\n2\n3\n4\n5\n6\n"[0 .. written * 2], output.buffered());
}

fn generatedTrace(_: void, smith: *testing.Smith) !void {
    if (smith.in) |seed| return runTrace(seed);
    var bytes: [65]u8 = undefined;
    try runTrace(bytes[0..smith.slice(&bytes)]);
}

fn generatedRaw(_: void, smith: *testing.Smith) !void {
    if (smith.in) |seed| return runRaw(seed);
    var bytes: [4096]u8 = undefined;
    try runRaw(bytes[0..smith.slice(&bytes)]);
}

test "Code Mode frame traces match call limits, refusal and terminal settlement" {
    try testing.fuzz({}, generatedTrace, .{ .corpus = &.{ "\x02\x00\x00\x05", "\x01\x00\x00\x07", "\x07\x01\x05", "\x02\x06\x00", "\x00\x07" } });
}

test "arbitrary Code Mode frames keep handler calls and responses bounded" {
    const valid = comptime Frame.call.wire() ++ Frame.done.wire();
    try testing.fuzz({}, generatedRaw, .{ .corpus = &.{ "", "\xff", valid, Frame.duplicate_field.wire(), "{\"outcome\":{\"_tag\":\"Done\",\"value\":[1e400]}}\n" } });
}
