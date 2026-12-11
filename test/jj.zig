const std = @import("std");
const jj = @import("smithers").jj;
const executable = @import("jj_options").path;
const Allocator = std.mem.Allocator;

const Fixture = struct {
    root: []const u8,
    environment: std.process.Environ.Map,
    cleanup_failure: ?jj.JjError = null,

    fn run(
        context: ?*anyopaque,
        allocator: Allocator,
        io: std.Io,
        cwd: []const u8,
        argv: []const []const u8,
        timeout: std.Io.Timeout,
    ) jj.JjError!std.process.RunResult {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        return std.process.run(allocator, io, .{
            .argv = argv,
            .cwd = .{ .path = cwd },
            .environ_map = &fixture.environment,
            .timeout = timeout,
            .stdout_limit = .limited(1024 * 1024),
            .stderr_limit = .limited(1024 * 1024),
        }) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            error.FileNotFound => error.NotInstalled,
            else => error.HostUnavailable,
        };
    }

    fn trust(context: ?*anyopaque, _: std.Io, cwd: []const u8) jj.JjError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        if (std.mem.eql(u8, cwd, fixture.root)) return;
        if (!std.mem.startsWith(u8, cwd, fixture.root) or cwd[fixture.root.len] != '/')
            return error.HostUnavailable;
    }

    fn acquire(_: ?*anyopaque, _: std.Io, _: []const u8) jj.JjError!jj.RepositoryMutation.Held {
        // The integration fixture has one caller and a privately owned checkout.
        return .{ .context = null, .release = release };
    }

    fn release(_: ?*anyopaque, _: std.Io) void {}

    fn prepare(_: ?*anyopaque, allocator: Allocator, _: std.Io, root: []const u8, path: []const u8) jj.JjError![]u8 {
        if (!std.mem.eql(u8, path, "lane")) return error.HostUnavailable;
        return std.fs.path.join(allocator, &.{ root, path });
    }

    fn cleanupFailed(context: ?*anyopaque, err: jj.JjError) void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.cleanup_failure = err;
    }
};

test "live Jujutsu resolves a pinned patch and restores a new lane to its captured tree" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &path);
    var fixture: Fixture = .{
        .root = path[0..len],
        .environment = .init(allocator),
    };
    defer fixture.environment.deinit();
    try fixture.environment.put("HOME", fixture.root);
    try fixture.environment.put("XDG_CONFIG_HOME", fixture.root);
    try fixture.environment.put("JJ_USER", "Smithers Zig Tests");
    try fixture.environment.put("JJ_EMAIL", "test@example.invalid");
    var cli: jj.Cli = .{
        .io = io,
        .allocator = allocator,
        .executable = executable,
        .repository = fixture.root,
        .runner = .{ .context = &fixture, .execute = Fixture.run },
        .trust = .{ .context = &fixture, .verify = Fixture.trust },
        .mutations = .{ .context = null, .acquire = Fixture.acquire },
        .workspace_host = .{ .context = &fixture, .prepare = Fixture.prepare, .cleanupFailed = Fixture.cleanupFailed },
    };
    const init = try Fixture.run(&fixture, allocator, io, fixture.root, &.{ executable, "git", "init", "--no-colocate" }, .none);
    defer allocator.free(init.stdout);
    defer allocator.free(init.stderr);
    try std.testing.expect(init.term.success());
    var before = try cli.snapshot();
    defer before.deinit(allocator);

    try tmp.dir.writeFile(io, .{ .sub_path = "with space.txt", .data = "pinned content\n" });
    const track = try Fixture.run(&fixture, allocator, io, fixture.root, &.{ executable, "file", "track", "--", "with space.txt" }, .none);
    defer allocator.free(track.stdout);
    defer allocator.free(track.stderr);
    try std.testing.expect(track.term.success());
    var after = try cli.snapshot();
    defer after.deinit(allocator);

    const patch = try cli.diff(before.commit_id, after.commit_id);
    defer allocator.free(patch);
    try std.testing.expect(std.mem.find(u8, patch, "diff --git \"a/with space.txt\" \"b/with space.txt\"\n") != null);
    try std.testing.expect(std.mem.find(u8, patch, "+pinned content\n") != null);
    try cli.workspaceAdd("-lane", "lane", after.commit_id);
    var lane = try tmp.dir.openDir(io, "lane", .{});
    defer lane.close(io);
    const read = try lane.readFileAlloc(io, "with space.txt", allocator, .limited(1000));
    defer allocator.free(read);
    try std.testing.expectEqualStrings("pinned content\n", read);
    try cli.workspaceForget("-lane");
    try std.testing.expectEqual(@as(?jj.JjError, null), fixture.cleanup_failure);

    const next = try Fixture.run(&fixture, allocator, io, fixture.root, &.{ executable, "new" }, .none);
    defer allocator.free(next.stdout);
    defer allocator.free(next.stderr);
    try std.testing.expect(next.term.success());
    var reverted = try cli.revert(after.commit_id);
    defer reverted.deinit();
    try std.testing.expectEqual(@as(usize, 1), reverted.entries.len);
    try std.testing.expectEqualStrings("with space.txt", reverted.entries[0]);
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(io, "with space.txt", .{}));
}
