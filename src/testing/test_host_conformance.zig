const std = @import("std");
const harness = @import("test_host.zig");
const cap = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const scope_api = @import("../scope.zig");
const clock_api = @import("clock.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;

test "TestHost composes isolated mounts, clock and seed with shared process directories" {
    const options: harness.Options = .{
        .files = &.{.{ .path = "work/input", .bytes = "seed" }},
        .commands = &.{.{ .line = "fixture", .stdout = "done", .delay_ms = 8 }},
        .clock = .{ .seed = 7 },
    };
    const first = try harness.TestHost.create(allocator, io, options);
    defer first.destroy();
    const second = try harness.TestHost.create(allocator, io, options);
    defer second.destroy();
    var a: [8]u8 = undefined;
    var b: [8]u8 = undefined;
    first.clock().random().bytes(&a);
    second.clock().random().bytes(&b);
    try testing.expectEqualSlices(u8, &a, &b);

    try first.fs.makeDirectory("/tmp/lane", false);
    const child = try first.process.spawn(.{ .argv = &.{"fixture"}, .cwd = "/tmp/lane" });
    try testing.expectEqual(.running, try child.state());
    try testing.expectError(error.InvalidWorkingDirectory, second.process.spawn(.{ .argv = &.{"fixture"}, .cwd = "/tmp/lane" }));
    try testing.expectError(error.InvalidWorkingDirectory, first.process.spawn(.{ .argv = &.{"fixture"}, .cwd = "/work/input" }));
    try testing.expectError(error.InvalidWorkingDirectory, first.process.spawn(.{ .argv = &.{"fixture"}, .cwd = "C:\\fake" }));
    try testing.expectEqual(@as(i64, 8), (try first.advanceToward(8)).time.wall_ms);
    try testing.expectEqual(@as(i64, 0), second.clock().read().wall_ms);
    try testing.expectEqual(@as(u8, 0), try child.wait());
    const output = try child.output(.all);
    try testing.expectEqualStrings("done", output.items()[0]);

    try first.fs.writeFile("/work/input", "changed", .truncate);
    const untouched = try second.fs.readFile(allocator, "/work/input", 4);
    defer allocator.free(untouched);
    try testing.expectEqualStrings("seed", untouched);
    try testing.expectEqual(@as(u8, 127), try (try second.process.spawn(.{ .argv = &.{"missing"} })).wait());
}

test "TestHost refuses HTTP and all Jujutsu operations with pinned structured receipts" {
    const host = try harness.TestHost.create(allocator, io, .{ .max_denials = 10 });
    defer host.destroy();
    const methods = [_][]const u8{ "status", "diff", "snapshot", "restore", "workspaceAdd", "workspaceForget", "root", "revert", "opRestore" };
    const commands = [_][]const u8{ "jj status", "jj diff", "jj snapshot", "jj restore", "jj workspace add", "jj workspace forget", "jj root", "jj revert", "jj op restore" };
    for (std.enums.values(kernel.JjAction), methods, commands) |action, method, command| {
        const denied = try host.rejectJj(.{ .action = action, .resource = "/tmp/synthetic", .arguments = &.{"synthetic argument"} });
        try testing.expectEqual(.not_installed, denied.code);
        try testing.expectEqualStrings("BrowserJj", denied.module);
        try testing.expectEqualStrings(method, denied.method);
        try testing.expectEqualStrings(command, denied.command);
    }
    const refusal = try host.rejectHttp(.{ .uri = "https://fixture.invalid/item", .method = .POST, .body = "synthetic body", .limit = 8 });
    try testing.expectEqual(.TransportError, refusal.reason);
    try testing.expectEqual(.HttpUnavailable, refusal.cause);
    try testing.expectEqual(.POST, refusal.method.?);
    try testing.expectEqualStrings("HTTP is unavailable on this host", refusal.message);
    _ = try host.rejectHttp(.{ .uri = "https://fixture.invalid", .method = .GET, .limit = 1 });
    var log = try host.denials(allocator);
    defer log.deinit();
    try testing.expectEqual(@as(usize, 10), log.entries.len);
    try testing.expectEqual(@as(usize, 1), log.dropped);
    try testing.expectEqualStrings("jj snapshot", log.entries[2].jujutsu.command);
    try testing.expectEqual(.request, log.entries[9].http.stage);
}

test "TestHost kernel composition preserves authority ordering, mount boundary and no-op ports" {
    const host = try harness.TestHost.create(allocator, io, .{});
    defer host.destroy();
    const rules = [_]cap.CapabilityPattern{
        try cap.parsePattern("fs:write:/tmp/doc"),
        try cap.parsePattern("fs:read:/tmp/doc"),
        try cap.parsePattern("net:get:https://fixture.invalid/items"),
        try cap.parsePattern("jj:status:/"),
    };
    var ceiling = try cap.CapabilitySet.fromPatterns(allocator, &rules);
    defer ceiling.deinit();
    const value = host.kernelHost(&ceiling, .{ .context = null, .check = struct {
        fn check(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: cap.Capability, _: std.json.Value) kernel.HostError!void {}
    }.check });
    try value.writeFile("tmp/./doc", "synthetic");
    const contents = try value.readFile("tmp/doc", 9);
    defer allocator.free(contents);
    try testing.expectEqualStrings("synthetic", contents);
    try testing.expectError(error.PermissionDenied, value.readFile("/tmp/other", 30));
    try testing.expectError(error.ProcessConfinementUnavailable, value.spawn(.{ .argv = &.{"fixture"}, .stdout_limit = 4, .stderr_limit = 4, .timeout = .none }));
    try testing.expectError(error.PermissionDenied, value.request(.{ .uri = "https://fixture.invalid/other", .method = .GET, .limit = 4 }));
    try testing.expectError(error.HostUnavailable, value.request(.{ .uri = "https://fixture.invalid/items", .method = .GET, .limit = 4 }));
    try testing.expectError(error.HostUnavailable, value.jujutsu(.{ .action = .@"jj:status", .resource = "/" }));
    var log = try host.denials(allocator);
    defer log.deinit();
    try testing.expectEqual(@as(usize, 2), log.entries.len);
    try testing.expectEqual(.resolve, log.entries[0].http.stage);
    try testing.expectEqualStrings("jj status", log.entries[1].jujutsu.command);
    try testing.expectError(error.PermissionDenied, value.fs.resolve(value.fs.context, allocator, io, "/tmp", "/tmp-peer/doc", .read));
    const path = try value.fs.resolve(value.fs.context, allocator, io, "/tmp", "/tmp/doc", .read);
    defer path.release(path.context, io);
    try testing.expectError(error.InvalidResource, value.fs.write(value.fs.context, io, path, "test"));
}

test "TestHost scope exit closes processes and filesystem and preserves borrowed clock ownership" {
    var clock: clock_api.TestClock = .init(io, .{});
    defer clock.close();
    const host = try harness.TestHost.create(allocator, io, .{
        .commands = &.{.{ .line = "pending", .pending = true }},
        .borrowed_clock = &clock,
    });
    defer host.destroy();
    var scope = scope_api.Scope.init(allocator, io, .sequential);
    errdefer {
        var report = scope.close(.success);
        report.deinit();
    }
    try host.bindScope(&scope);
    const child = try host.process.spawn(.{ .argv = &.{"pending"} });
    var report = scope.close(.{ .failure = error.TestFailure });
    defer report.deinit();
    var cursor: usize = 0;
    try testing.expectEqual(@as(?anyerror, null), report.nextFailure(&cursor));
    try testing.expectError(error.ProcessAborted, child.wait());
    try testing.expectError(error.FileSystemClosed, host.fs.exists("/tmp"));
    try testing.expectError(error.TestHostClosed, host.advanceToward(1));
    try testing.expectError(error.TestHostClosed, host.rejectJj(.{ .action = .@"jj:status", .resource = "/" }));
    _ = try clock.advanceToward(25);
    try testing.expectEqual(@as(i64, 25), clock.read().wall_ms);
}

test "TestHost allocation failures release scope and ownership without network or subprocesses" {
    try testing.checkAllAllocationFailures(allocator, struct {
        fn exercise(owner: std.mem.Allocator) !void {
            const host = try harness.TestHost.create(owner, io, .{
                .files = &.{.{ .path = "/work/f", .bytes = "file" }},
                .commands = &.{.{ .line = "fixture", .stdout = "sample" }},
            });
            defer host.destroy();
            var scope = scope_api.Scope.init(owner, io, .sequential);
            defer {
                var report = scope.close(.success);
                report.deinit();
            }
            try host.bindScope(&scope);
            _ = try host.rejectJj(.{ .action = .@"jj:status", .resource = "/" });
            var log = try host.denials(owner);
            defer log.deinit();
            try testing.expectEqual(@as(usize, 1), log.entries.len);
        }
    }.exercise, .{});
}
