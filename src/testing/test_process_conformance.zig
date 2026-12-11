const std = @import("std");
const process = @import("test_process.zig");
const clock_api = @import("clock.zig");
const scope_api = @import("../scope.zig");
const kernel = @import("../kernel.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;

test "TestHost commands render pinned shell tokens and keep argv historically owned" {
    var clock: clock_api.TestClock = .init(io, .{});
    defer clock.close();
    const line = "thing 'two words' 'it'\\''s' '' @ok";
    var host = try process.Host.init(allocator, io, .testClock(&clock), &.{
        .{ .line = line, .stdout = "out\n", .stderr = "err\n", .exit_code = 2 },
        .{ .line = "echo hello world", .stdout = "raw shell data" },
        .{ .line = "__proto__", .stderr = "explicit own declaration" },
    }, .{});
    defer host.deinit();
    var middle = [_]u8{ 't', 'w', 'o', ' ', 'w', 'o', 'r', 'd', 's' };
    const handle = try host.spawn(.{ .argv = &.{ "thing", &middle, "it's", "", "@ok" }, .cwd = "./tmp/." });
    middle[0] = 'n';
    const invocation = try handle.invocation();
    try testing.expectEqualStrings("two words", invocation.argv[1]);
    try testing.expectEqualStrings(line, invocation.line);
    try testing.expectEqualStrings("/tmp", invocation.cwd.?);
    try testing.expectEqual(@as(u8, 2), try handle.wait());
    const out = try handle.output(.all);
    try testing.expectEqual(@as(usize, 2), out.items().len);
    try testing.expectEqualStrings("out\n", out.items()[0]);
    try testing.expectEqualStrings("err\n", out.items()[1]);

    const raw = try host.spawn(.{ .argv = &.{ "echo", "hello world" }, .shell = true, .stdout = .overlapped });
    const diff = try raw.output(.stdout);
    try testing.expectEqualStrings("raw shell data", diff.items()[0]);
    const hidden = try host.spawn(.{ .argv = &.{ "thing", "two words", "it's", "", "@ok" }, .stdout = .inherit, .stderr = .ignore });
    try testing.expectEqual(@as(usize, 0), (try hidden.output(.all)).len);
    const found = try host.spawn(.{ .argv = &.{"__proto__"} });
    try testing.expectEqual(@as(u8, 0), try found.wait());
    const explicit = try found.output(.stderr);
    try testing.expectEqualStrings("explicit own declaration", explicit.items()[0]);
    for ([_][]const u8{ "constructor", "toString", "hasOwnProperty" }) |name| {
        const missing = try host.spawn(.{ .argv = &.{name} });
        try testing.expectEqual(@as(u8, 127), try missing.wait());
        const stderr = try missing.output(.stderr);
        var buf: [128]u8 = undefined;
        const expected = try std.fmt.bufPrint(&buf, "command not found: {s}\n", .{name});
        try testing.expectEqualStrings(expected, stderr.items()[0]);
    }
}

test "TestHost environment inheritance and directory validation stay injected" {
    var clock: clock_api.TestClock = .init(io, .{});
    defer clock.close();
    var host = try process.Host.init(allocator, io, .testClock(&clock), &.{
        .{ .line = "probe" },
    }, .{
        .environment = &.{ .{ .name = "KEEP", .value = "provided" }, .{ .name = "UPDATE", .value = "before" } },
        .directory = .{ .check = struct {
            fn check(_: ?*anyopaque, _: std.Io, path: []const u8) process.Error!void {
                if (!std.mem.eql(u8, path, "X:\\fake\\path")) return error.InvalidWorkingDirectory;
            }
        }.check },
    });
    defer host.deinit();
    const overrides: []const process.EnvOverride = &.{
        .{ .name = "UPDATE", .value = "after" },
        .{ .name = "OMIT", .value = null },
        .{ .name = "__proto__", .value = "own key" },
    };
    const extended = try host.spawn(.{ .argv = &.{"probe"}, .cwd = "X:\\fake\\path", .environment = overrides, .extend_environment = true });
    const environment = try extended.invocation();
    try testing.expectEqualStrings("X:\\fake\\path", environment.cwd.?);
    try testing.expect(!environment.replace_environment);
    try testing.expectEqual(@as(usize, 2), environment.supplied_environment.?.len);
    try testing.expectEqual(@as(usize, 3), environment.environment.len);
    try testing.expectEqualStrings("KEEP", environment.environment[0].name);
    try testing.expectEqualStrings("after", environment.environment[1].value);
    try testing.expectEqualStrings("__proto__", environment.environment[2].name);
    const replaced = try host.spawn(.{ .argv = &.{"probe"}, .environment = overrides });
    const replacement = try replaced.invocation();
    try testing.expect(replacement.replace_environment);
    try testing.expectEqual(@as(usize, 2), replacement.environment.len);
    const omitted = try host.spawn(.{ .argv = &.{"probe"} });
    const inherited = try omitted.invocation();
    try testing.expectEqual(@as(?[]const process.Env, null), inherited.supplied_environment);
    try testing.expectEqualStrings("before", inherited.environment[1].value);
    try testing.expectError(error.InvalidWorkingDirectory, host.spawn(.{ .argv = &.{"probe"}, .cwd = "stat" }));
}

test "TestHost queue retains its run permit until delayed abort settles" {
    var clock: clock_api.TestClock = .init(io, .{});
    defer clock.close();
    var host = try process.Host.init(allocator, io, .testClock(&clock), &.{
        .{ .line = "slow", .delay_ms = 10, .pending = true },
        .{ .line = "fast", .delay_ms = 3, .stdout = "done" },
    }, .{});
    defer host.deinit();
    const slow = try host.spawn(.{ .argv = &.{"slow"} });
    const skipped = try host.spawn(.{ .argv = &.{"fast"} });
    const next = try host.spawn(.{ .argv = &.{"fast"} });
    try testing.expectEqual(.running, try slow.state());
    try testing.expectEqual(.queued, try next.state());
    try skipped.kill(.{});
    try testing.expectError(error.ProcessAborted, skipped.wait());
    _ = try clock.advanceToward(2);
    try host.tick();
    try slow.requestKill(.{});
    try testing.expectEqual(.aborting, try slow.state());
    try testing.expect(try slow.isRunning());
    _ = try clock.advanceToward(9);
    try host.tick();
    try testing.expectEqual(.queued, try next.state());
    _ = try clock.advanceToward(12);
    try host.tick();
    try testing.expectEqual(.running, try next.state());
    try testing.expectError(error.ProcessAborted, slow.output(.all));
    _ = try clock.advanceToward(20);
    try host.tick();
    try testing.expectEqual(@as(u8, 0), try next.wait());
    const out = try next.output(.stdout);
    try testing.expectEqualStrings("done", out.items()[0]);
}

test "TestHost queued and active deadlines and scope close stay deterministic" {
    var clock: clock_api.TestClock = .init(io, .{});
    defer clock.close();
    var host = try process.Host.init(allocator, io, .testClock(&clock), &.{
        .{ .line = "work", .delay_ms = 10 },
        .{ .line = "pending", .pending = true },
        .{ .line = "failed", .fails = true, .stderr = "synthetic provider failure" },
    }, .{});
    defer host.deinit();
    const active = try host.spawn(.{ .argv = &.{"work"}, .timeout_ms = 4 });
    const waiting = try host.spawn(.{ .argv = &.{"work"}, .timeout_ms = 2 });
    var scoped = try host.spawn(.{ .argv = &.{"pending"} });
    _ = try clock.advanceToward(5);
    try host.tick();
    try testing.expectError(error.ProcessTimedOut, waiting.wait());
    try testing.expectEqual(.aborting, try active.state());
    try testing.expectEqual(.queued, try scoped.state());
    _ = try clock.advanceToward(30);
    try host.tick();
    try testing.expectError(error.ProcessTimedOut, active.wait());
    try testing.expectEqual(.running, try scoped.state());

    var scope = scope_api.Scope.init(allocator, io, .sequential);
    errdefer {
        var report = scope.close(.success);
        report.deinit();
    }
    try scoped.bindScope(&scope);
    var report = scope.close(.{ .interrupted = 2 });
    defer report.deinit();
    var cursor: usize = 0;
    try testing.expectEqual(@as(?anyerror, null), report.nextFailure(&cursor));
    try testing.expectError(error.ProcessAborted, scoped.wait());
    try testing.expectError(error.ProcessAborted, scoped.output(.all));
    try testing.expect(!try scoped.isRunning());
    const failed = try host.spawn(.{ .argv = &.{"failed"} });
    try testing.expectError(error.ProcessExecutionFailed, failed.wait());
    try testing.expectError(error.ProcessExecutionFailed, failed.output(.stderr));
}

test "TestHost refuses unsupported process options before activity" {
    var clock: clock_api.TestClock = .init(io, .{});
    defer clock.close();
    var host = try process.Host.init(allocator, io, .testClock(&clock), &.{}, .{ .max_processes = 1 });
    defer host.deinit();
    const commands = [_]process.Command{
        .{ .argv = &.{"synthetic"}, .pipeline = true },
        .{ .argv = &.{"synthetic"}, .stream_stdin = true },
        .{ .argv = &.{"synthetic"}, .additional_fds = 1 },
        .{ .argv = &.{"synthetic"}, .named_shell = "named" },
        .{ .argv = &.{"synthetic"}, .force_kill_after_ms = 1 },
        .{ .argv = &.{"synthetic"}, .detached = true },
    };
    for (commands) |command| try testing.expectError(error.UnsupportedProcessOption, host.spawn(command));
    try testing.expectError(error.InvalidCommand, host.spawn(.{ .argv = &.{} }));
    try testing.expectError(error.InvalidEnvironment, host.spawn(.{
        .argv = &.{"synthetic"},
        .environment = &.{.{ .name = "a=b", .value = "value" }},
    }));
    const handle = try host.spawn(.{ .argv = &.{"synthetic"} });
    try testing.expectEqual(@as(process.ProcessId, 1), handle.pid);
    try testing.expectError(error.UnsupportedProcessOption, handle.kill(.{ .force_kill_after_ms = 1 }));
    try testing.expectError(error.ProcessLimit, host.spawn(.{ .argv = &.{"synthetic"} }));
    host.close();
    try testing.expectError(error.ProcessHostClosed, host.spawn(.{ .argv = &.{"synthetic"} }));
    try testing.expectEqual(@as(u8, 127), try handle.wait());
}

test "TestHost kernel process service preserves owned output and resource limits" {
    var clock: clock_api.TestClock = .init(io, .{});
    defer clock.close();
    var host = try process.Host.init(allocator, io, .testClock(&clock), &.{
        .{ .line = "fixture", .stdout = "123", .stderr = "warning", .exit_code = 9 },
    }, .{});
    defer host.deinit();
    const target: kernel.Target = .{
        .resource = "/tmp",
        .context = null,
        .release = struct {
            fn release(_: ?*anyopaque, _: std.Io) void {}
        }.release,
    };
    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();
    try env.put("UNIT", "static");
    const spawner = host.service();
    try testing.expect(!spawner.contained);
    var command: kernel.Command = .{
        .argv = &.{"fixture"},
        .environment = &env,
        .stdout_limit = 3,
        .stderr_limit = 7,
        .timeout = .{ .duration = .{ .raw = .fromMilliseconds(2), .clock = .awake } },
    };
    const result = try spawner.run(spawner.context, allocator, io, target, command);
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);
    try testing.expectEqual(@as(u8, 9), result.term.exited);
    try testing.expectEqualStrings("123", result.stdout);
    try testing.expectEqualStrings("warning", result.stderr);
    const handle: process.Handle = .{ .host = &host, .pid = 1 };
    const invocation = try handle.invocation();
    try testing.expectEqualStrings("/tmp", invocation.cwd.?);
    try testing.expectEqualStrings("static", invocation.environment[0].value);
    command.stdout_limit = 2;
    try testing.expectError(error.ResourceLimit, spawner.run(spawner.context, allocator, io, target, command));
}

test "TestHost process ownership survives injected allocation failures" {
    try testing.checkAllAllocationFailures(allocator, struct {
        fn run(owner: std.mem.Allocator) !void {
            var clock: clock_api.TestClock = .init(io, .{});
            defer clock.close();
            var host = try process.Host.init(owner, io, .testClock(&clock), &.{
                .{ .line = "fixture", .stdout = "123", .stderr = "warning" },
            }, .{ .environment = &.{.{ .name = "DEFAULT", .value = "loaded" }} });
            defer host.deinit();
            const handle = try host.spawn(.{
                .argv = &.{"fixture"},
                .cwd = "/tmp/a/..",
                .environment = &.{.{ .name = "TEST", .value = "value" }},
                .extend_environment = true,
            });
            const captured = try handle.output(.all);
            try testing.expectEqualStrings("123", captured.items()[0]);
        }
    }.run, .{});
}

test "TestHost close releases a blocked process observer and rejects new activity" {
    var clock: clock_api.TestClock = .init(io, .{});
    defer clock.close();
    var host = try process.Host.init(allocator, io, .testClock(&clock), &.{
        .{ .line = "pending", .pending = true },
    }, .{});
    defer host.deinit();
    const handle = try host.spawn(.{ .argv = &.{"pending"} });
    var ready: std.Io.Event = .unset;
    var observer = try io.concurrent(struct {
        fn wait(observed: process.Handle, signal: *std.Io.Event) process.Error!u8 {
            signal.set(io);
            return observed.wait();
        }
    }.wait, .{ handle, &ready });
    defer {
        host.close();
        _ = observer.await(io) catch |err| switch (err) {
            error.ProcessAborted => {},
            else => std.log.warn("synthetic test observer cleanup failed with {s}", .{@errorName(err)}),
        };
    }
    try ready.wait(io);
    host.close();
    try testing.expectError(error.ProcessAborted, observer.await(io));
    try testing.expectError(error.ProcessHostClosed, host.tick());
}

test "TestHost aborts the child when allocation prevents scope registration" {
    var clock: clock_api.TestClock = .init(io, .{});
    defer clock.close();
    var host = try process.Host.init(allocator, io, .testClock(&clock), &.{
        .{ .line = "pending", .pending = true },
    }, .{});
    defer host.deinit();
    var handle = try host.spawn(.{ .argv = &.{"pending"} });
    var scope = scope_api.Scope.init(std.testing.failing_allocator, io, .sequential);
    defer {
        var report = scope.close(.success);
        report.deinit();
    }
    try testing.expectError(error.OutOfMemory, handle.bindScope(&scope));
    try testing.expectError(error.ProcessAborted, handle.wait());
}
