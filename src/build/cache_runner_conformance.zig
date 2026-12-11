const std = @import("std");
const cache = @import("cache_runner.zig");
const exec = @import("executor.zig");
const scope = @import("../scope.zig");
const targets = @import("../targets.zig");

test "target cache distinguishes undefined and null and refuses values changed by JSON" {
    const allocator = std.testing.allocator;
    var absent = try cache.Envelope.encode(allocator, .undefined);
    defer absent.deinit();
    var explicit = try cache.Envelope.encode(allocator, .{ .value = .null });
    defer explicit.deinit();
    var read = try cache.Envelope.decode(allocator, explicit.value);
    defer read.deinit();
    try std.testing.expect(absent.output() == .undefined);
    try std.testing.expect(read.output().value == .null);
    try std.testing.expectError(error.InvalidCacheResult, cache.Envelope.decode(allocator, .null));
    try std.testing.expectError(error.InvalidCacheResult, cache.Envelope.encode(allocator, .{ .value = .{ .float = -0.0 } }));
    try std.testing.expectError(error.InvalidCacheResult, cache.Envelope.encode(allocator, .{ .value = .{ .number_string = "-0" } }));
    try std.testing.expectError(error.InvalidCacheResult, cache.Envelope.encode(allocator, .{ .value = .{ .integer = (1 << 53) + 1 } }));
}

test "target cache restores only matching successful records and publishes after scope cleanup" {
    const Fixture = struct {
        stored_key: ?exec.Key = null,
        calls: usize = 0,
        publications: usize = 0,
        shared: bool = false,
        cleaned: bool = false,
        drift: bool = false,
        mismatch: bool = false,
        bad_cleanup: bool = false,

        fn get(context: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io, _: exec.Key) cache.CacheError!?cache.Record {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.CacheReadFailed));
            const stored = fixture.stored_key orelse return null;
            var document: std.json.ObjectMap = .{};
            try document.put(allocator, "_tag", .{ .string = cache.undefined_tag });
            return .{
                .key = stored,
                .label = if (fixture.mismatch) "//app:foreign" else "//app:compile",
                .target = "ZigBuild",
                .exitOk = true,
                .output = .{ .object = document },
                .created_at_ms = 1,
            };
        }

        fn put(context: ?*anyopaque, _: std.Io, record: cache.Record, shared: bool) cache.CacheError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.CacheWriteFailed));
            if (!fixture.cleaned or !record.exitOk) return error.CacheWriteFailed;
            fixture.publications += 1;
            fixture.stored_key = record.key;
            fixture.shared = shared;
        }

        fn measure(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: exec.Invocation, phase: cache.Phase) !cache.Measurement {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.FixtureMissing));
            const input = if (fixture.drift and phase == .after) "after" else "before";
            return .{ .material = .{ .body = .{ .text = "ZigBuild" }, .inputs = .{ .text = input } }, .reusable = true };
        }

        fn build(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, lifetime: *scope.Scope, _: exec.Invocation) !cache.Served {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.FixtureMissing));
            fixture.calls += 1;
            fixture.cleaned = false;
            try lifetime.addFinalizerExit(.{ .context = fixture, .run = clean });
            return .{ .success = .{ .output = .undefined } };
        }

        fn restore(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: *scope.Scope, _: exec.Invocation, _: exec.Key, value: cache.Output) !bool {
            return value == .undefined;
        }

        fn clean(context: ?*anyopaque, _: std.Io, _: scope.Exit) !void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.FixtureMissing));
            if (fixture.bad_cleanup) return error.FixtureCleanupFailed;
            fixture.cleaned = true;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var index = try targets.PackageIndex.init(allocator, &.{.{ .path = "app", .targets = &.{.{ .name = "compile", .rule = "ZigBuild" }} }});
    defer index.deinit();
    var plan = try index.plan(allocator, &.{"//app:compile"}, .{ .platform = "linux" }, null);
    defer plan.deinit();
    var fixture: Fixture = .{};
    var cache_runner: cache.Runner = .{
        .rule = .{ .context = &fixture, .measure = Fixture.measure, .execute = Fixture.build, .restore = Fixture.restore },
        .store = .{ .context = &fixture, .get = Fixture.get, .put = Fixture.put },
        .digest = .standard,
        .clock = .monotonic,
    };
    const executor: exec.Executor = .{ .driver = cache_runner.driver(), .clock = .monotonic };
    var first = try executor.execute(allocator, io, plan, .{});
    defer first.deinit();
    try std.testing.expectEqual(.ran, first.results[0].status);
    try std.testing.expectEqual(@as(usize, 1), fixture.publications);
    try std.testing.expect(!fixture.shared);

    var second = try executor.execute(allocator, io, plan, .{});
    defer second.deinit();
    try std.testing.expectEqual(.hit, second.results[0].status);
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
    fixture.mismatch = true;
    fixture.drift = true;
    var third = try executor.execute(allocator, io, plan, .{});
    defer third.deinit();
    try std.testing.expectEqual(.ran, third.results[0].status);
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);
    try std.testing.expectEqual(@as(usize, 1), fixture.publications);

    fixture.drift = false;
    fixture.bad_cleanup = true;
    try std.testing.expectError(error.TargetCleanupFailed, executor.execute(allocator, io, plan, .{}));
    try std.testing.expectEqual(@as(usize, 1), fixture.publications);
}
