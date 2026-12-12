const std = @import("std");
const builtin = @import("builtin");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const filesystem = @import("filesystem.zig");
const ledger = @import("process_ledger.zig");
const terminal = @import("terminal.zig");
const launch = @import("terminal_pty_launch.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const linux = std.os.linux;
const allocator = std.testing.allocator;
const io = std.testing.io;
const lease: terminal.Lease = @splat(0x62);
const request = @import("terminal_pty_create.zig").Request{
    .id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".*,
    .size = .{ .rows = 24, .cols = 80 },
};
const timeout: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } };

const Proof = struct {
    deny_activation: bool = false,
    deny_view: bool = false,
    deny_identity: bool = false,
    grant_checks: usize = 0,
    owner_checks: usize = 0,
    pid: ?linux.pid_t = null,

    fn grant(context: ?*anyopaque, _: Allocator, _: Io, _: capability.Capability, _: std.json.Value) kernel.HostError!void {
        const state = from(context);
        state.grant_checks += 1;
        if (state.deny_activation) return error.PermissionDenied;
    }

    fn owner(context: ?*anyopaque, _: Allocator, _: Io, value: @TypeOf(request)) terminal.Error!void {
        const state = from(context);
        if (!std.meta.eql(request, value)) return error.PermissionDenied;
        state.owner_checks += 1;
    }

    fn birth(context: ?*anyopaque, _: Allocator, _: Io, child: *const std.process.Child) ledger.Error!ledger.Birth {
        const state = from(context);
        state.pid = child.id;
        if (state.deny_identity) return error.ProcessIdentityUnavailable;
        return @splat(0x50);
    }

    fn viewer(context: ?*anyopaque, _: Io, _: terminal.SessionId, _: terminal.Identity) terminal.Error!terminal.Grant {
        return if (from(context).deny_view) .deny else .{ .write = lease };
    }

    fn from(context: ?*anyopaque) *Proof {
        return @ptrCast(@alignCast(context.?));
    }

    fn host(proof: *Proof, root: *const filesystem.LocalFileSystem, ceiling: *const capability.CapabilitySet, argv: []const []const u8) launch.Host {
        return .{
            .root = root,
            .ceiling = ceiling,
            .grants = .{ .context = proof, .check = grant },
            .program = .{ .argv = argv },
            .owner = .{ .context = proof, .check = owner },
            .birth = .{ .context = proof, .birth = birth },
            .viewer = .{ .context = proof, .check = viewer },
        };
    }
};

fn command(argv: []const []const u8) launch.Command {
    return .{ .argv = argv, .cwd = "nested", .timeout = timeout };
}

fn wait(session: *launch.Session) !std.process.Child.Term {
    const deadline: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (true) {
        if (try session.poll(io)) |term| return term;
        if (deadline.durationFromNow(io).raw.nanoseconds <= 0) return error.TestUnexpectedResult;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
}

fn drain(attachment: *terminal.Attachment, buffer: []u8) ![]u8 {
    const deadline: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    var length: usize = 0;
    while (deadline.durationFromNow(io).raw.nanoseconds > 0 and length < buffer.len) {
        if (try attachment.next(io, buffer[length..], timeout)) |event| switch (event) {
            .bytes => |bytes| length += bytes.len,
            .close => return buffer[0..length],
            .control, .pending => {},
        };
    }
    return error.TestUnexpectedResult;
}

fn assertReaped(pid: linux.pid_t) !void {
    var status: i32 = undefined;
    try std.testing.expectEqual(linux.E.CHILD, linux.errno(linux.waitpid(pid, &status, linux.W.NOHANG)));
}

test "native terminal prepares exact child custody, activates a literal argv, and drains after reaping" {
    if (comptime !launch.supported) return error.SkipZigTest;
    if (linux.geteuid() == 0) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested");
    var path: [Io.Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try filesystem.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try .init(.@"*", "**")});
    defer ceiling.deinit();
    var proof: Proof = .{};
    const argv = &.{ "/usr/bin/printf", "%s", "literal space ; $ [test]" };
    const session = try launch.prepare(allocator, io, proof.host(&root, &ceiling, argv), request, command(argv));
    defer session.deinit(io) catch unreachable;
    try std.testing.expectEqual(session.request().child.pid, proof.pid.?);
    try std.testing.expectEqual(@as(?std.process.Child.Term, null), try session.poll(io));
    try std.testing.expectEqual(@as(usize, 2), proof.grant_checks);
    try std.testing.expectEqual(@as(usize, 2), proof.owner_checks);

    var attached = try terminal.Attachment.open(allocator, io, session.driver(), session.host.viewer, session.request(), 1024);
    defer _ = attached.deinit(allocator, io);
    try std.testing.expectError(error.ResourceLimit, session.deinit(io));
    var buffer: [256]u8 = undefined;
    try std.testing.expect((try attached.next(io, &buffer, timeout)).? == .control);
    try std.testing.expect((try attached.next(io, &buffer, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(20) } })).? == .pending);
    try session.activate(io);
    try std.testing.expectError(error.InvalidResource, session.activate(io));
    try std.testing.expectEqual(@as(usize, 4), proof.grant_checks);
    try std.testing.expectEqual(@as(usize, 3), proof.owner_checks);
    try std.testing.expect((try wait(session)).success());
    try assertReaped(proof.pid.?);
    try std.testing.expectEqualStrings("literal space ; $ [test]", try drain(&attached, &buffer));
}

test "native terminal verifies bounded viewer input, reaping and replacement environment" {
    if (comptime !launch.supported) return error.SkipZigTest;
    if (linux.geteuid() == 0) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested");
    var path: [Io.Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try filesystem.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try .init(.@"*", "**")});
    defer ceiling.deinit();
    var proof: Proof = .{};
    const cat = &.{"/usr/bin/cat"};
    {
        const session = try launch.prepare(allocator, io, proof.host(&root, &ceiling, cat), request, command(cat));
        defer session.deinit(io) catch unreachable;
        var attached = try terminal.Attachment.open(allocator, io, session.driver(), session.host.viewer, session.request(), 1024);
        defer _ = attached.deinit(allocator, io);
        var buffer: [256]u8 = undefined;
        try std.testing.expect((try attached.next(io, &buffer, timeout)).? == .control);
        try session.activate(io);
        try std.testing.expectEqual(terminal.InputResult.accepted, try attached.input(allocator, io, .{ .binary = "inert fixture\n\x04" }, timeout));
        try std.testing.expect((try wait(session)).success());
        try std.testing.expectEqualStrings("inert fixture\r\ninert fixture\r\n", try drain(&attached, &buffer));
        try assertReaped(proof.pid.?);
    }
    const env = &.{"/usr/bin/env"};
    var replacement: std.process.Environ.Map = .init(allocator);
    defer replacement.deinit();
    try replacement.put("SMITHERS_FIXTURE", "only");
    var host = proof.host(&root, &ceiling, env);
    host.program.environment = &replacement;
    const session = try launch.prepare(allocator, io, host, request, command(env));
    defer session.deinit(io) catch unreachable;
    var attached = try terminal.Attachment.open(allocator, io, session.driver(), session.host.viewer, session.request(), 1024);
    defer _ = attached.deinit(allocator, io);
    try session.activate(io);
    try std.testing.expect((try wait(session)).success());
    var buffer: [256]u8 = undefined;
    try std.testing.expectEqualStrings("SMITHERS_FIXTURE=only\r\n", try drain(&attached, &buffer));
}

test "native terminal refuses changed authority or path and reaps failed identity or an abandoned gate" {
    if (comptime !launch.supported) return error.SkipZigTest;
    if (linux.geteuid() == 0) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested");
    var path: [Io.Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try filesystem.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try .init(.@"*", "**")});
    defer ceiling.deinit();
    var proof: Proof = .{};
    const argv = &.{ "/usr/bin/printf", "%s", "must stay inert" };
    const host = proof.host(&root, &ceiling, argv);
    try std.testing.expectError(error.PermissionDenied, launch.prepare(allocator, io, host, request, command(&.{ "/usr/bin/printf", "%s", "different" })));
    try std.testing.expectEqual(@as(usize, 0), proof.grant_checks);
    proof.deny_identity = true;
    try std.testing.expectError(error.ProcessIdentityUnavailable, launch.prepare(allocator, io, host, request, command(argv)));
    try assertReaped(proof.pid.?);
    proof.deny_identity = false;

    {
        const session = try launch.prepare(allocator, io, host, request, command(argv));
        defer session.deinit(io) catch unreachable;
        proof.deny_activation = true;
        try std.testing.expectError(error.PermissionDenied, session.activate(io));
        try std.testing.expectError(error.InvalidResource, session.activate(io));
        try std.testing.expect(!(try session.stop(io)).success());
        try assertReaped(proof.pid.?);
        proof.deny_activation = false;
    }
    {
        const session = try launch.prepare(allocator, io, host, request, command(argv));
        defer session.deinit(io) catch unreachable;
        try tmp.dir.rename("nested", tmp.dir, "moved", io);
        try tmp.dir.createDirPath(io, "nested");
        try std.testing.expectError(error.PermissionDenied, session.activate(io));
        try std.testing.expect(!(try session.stop(io)).success());
        try assertReaped(proof.pid.?);
    }
    const abandoned = try launch.prepare(allocator, io, host, request, command(argv));
    const pid = abandoned.request().child.pid;
    try abandoned.deinit(io);
    try assertReaped(pid);
}

test "native terminal enters the approved cwd and closes unrelated inherited descriptors" {
    if (comptime !launch.supported) return error.SkipZigTest;
    if (linux.geteuid() == 0) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested");
    var path: [Io.Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try filesystem.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try .init(.@"*", "**")});
    defer ceiling.deinit();
    var proof: Proof = .{};
    const cwd = try std.fmt.allocPrint(allocator, "{s}/nested\r\n", .{root.rootPath()});
    defer allocator.free(cwd);

    // This parent descriptor deliberately lacks CLOEXEC. The launch must
    // close it by descriptor range before the target is allowed to exec.
    const inherited = linux.fcntl(tmp.dir.handle, linux.F.DUPFD, 64);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(inherited));
    defer _ = linux.close(@intCast(inherited));

    const fixtures = [_]struct { argv: []const []const u8, output: []const u8 }{
        .{ .argv = &.{"/usr/bin/pwd"}, .output = cwd },
        .{ .argv = &.{ "/usr/bin/ls", "-1", "/proc/self/fd" }, .output = "0\r\n1\r\n2\r\n3\r\n" },
    };
    for (fixtures) |fixture| {
        const session = try launch.prepare(allocator, io, proof.host(&root, &ceiling, fixture.argv), request, command(fixture.argv));
        defer session.deinit(io) catch unreachable;
        var attached = try terminal.Attachment.open(allocator, io, session.driver(), session.host.viewer, session.request(), 1024);
        defer _ = attached.deinit(allocator, io);
        try session.activate(io);
        try std.testing.expect((try wait(session)).success());
        var buffer: [Io.Dir.max_path_bytes + 16]u8 = undefined;
        try std.testing.expectEqualStrings(fixture.output, try drain(&attached, &buffer));
    }
}

test "native terminal launch yields typed refusal on hosts without proven custody" {
    if (comptime launch.supported) return error.SkipZigTest;
    try std.testing.expectError(error.ProcessPreparationUnavailable, launch.prepare(allocator, io, undefined, request, command(&.{"/usr/bin/printf"})));
}
