//! The repository operations that fork and rewind perform.
const std = @import("std");
const jj = @import("../jj.zig");

const Allocator = std.mem.Allocator;

/// The commit and repository operation current when it was taken. Strings live
/// in the arena passed to `snapshot`.
pub const Pointer = struct { commit_id: []const u8, operation_id: ?[]const u8 = null };

pub const Workspace = struct {
    context: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        snapshot: *const fn (*anyopaque, std.Io, Allocator) jj.JjError!Pointer,
        /// Restores the working copy's tree and leaves the repository alone.
        restore: *const fn (*anyopaque, std.Io, []const u8) jj.JjError!void,
        /// Restores the whole repository. Null when the host cannot.
        restore_operation: ?*const fn (*anyopaque, std.Io, []const u8) jj.JjError!void = null,
        add: *const fn (*anyopaque, std.Io, Lane) jj.JjError!void,
        /// Drops a lane and leaves the commits made in it alone.
        forget: *const fn (*anyopaque, std.Io, []const u8) jj.JjError!void,
        /// Deletes the directory of a lane whose fork never committed. Without
        /// it the directory stays for an operator to remove.
        discard: ?*const fn (*anyopaque, std.Io, []const u8) jj.JjError!void = null,
    };

    pub const Lane = struct { name: []const u8, path: []const u8, revision: ?[]const u8 };

    /// Uses a configured jj command line. Its own `io` drives each command.
    pub fn fromJj(cli: *jj.Cli) Workspace {
        return .{ .context = cli, .vtable = &.{
            .snapshot = Host.snapshot,
            .restore = Host.restore,
            .restore_operation = Host.restoreOperation,
            .add = Host.add,
            .forget = Host.forget,
        } };
    }

    /// Goes to one side of a workspace receipt: the recorded operation for a
    /// whole-repository rewind, or the working-copy tree otherwise.
    pub fn restoreTo(workspace: Workspace, io: std.Io, change_id: []const u8, operation_id: ?[]const u8) jj.JjError!void {
        const id = operation_id orelse return workspace.vtable.restore(workspace.context, io, change_id);
        const restore_operation = workspace.vtable.restore_operation orelse return error.NotInstalled;
        return restore_operation(workspace.context, io, id);
    }
};

const Host = struct {
    fn from(context: *anyopaque) *jj.Cli {
        return @ptrCast(@alignCast(context));
    }

    fn snapshot(context: *anyopaque, _: std.Io, arena: Allocator) jj.JjError!Pointer {
        const cli = from(context);
        var current = try cli.snapshot();
        defer current.deinit(cli.allocator);
        return .{
            .commit_id = try arena.dupe(u8, current.commit_id),
            .operation_id = try arena.dupe(u8, current.operation_id),
        };
    }

    fn restore(context: *anyopaque, _: std.Io, revision: []const u8) jj.JjError!void {
        return from(context).restore(revision);
    }

    fn restoreOperation(context: *anyopaque, _: std.Io, id: []const u8) jj.JjError!void {
        return from(context).opRestore(id);
    }

    fn add(context: *anyopaque, _: std.Io, lane: Workspace.Lane) jj.JjError!void {
        return from(context).workspaceAdd(lane.name, lane.path, lane.revision);
    }

    fn forget(context: *anyopaque, _: std.Io, name: []const u8) jj.JjError!void {
        return from(context).workspaceForget(name);
    }
};

test "a jj command line serves every workspace operation" {
    const Fake = struct {
        commands: std.ArrayList(u8) = .empty,

        const Self = @This();

        fn execute(context: ?*anyopaque, allocator: Allocator, _: std.Io, directory: []const u8, argv: []const []const u8, _: std.Io.Timeout) jj.JjError!std.process.RunResult {
            const fake: *Self = @ptrCast(@alignCast(context.?));
            const last = argv[argv.len - 1];
            const answer = if (std.mem.eql(u8, last, "--version")) "jj 0.99.0" else if (std.mem.eql(u8, last, "id")) "beef" else if (std.mem.startsWith(u8, last, "commit_id")) "c0de\nkmux" else "";
            for (argv) |argument| {
                const verb = std.meta.stringToEnum(enum { restore, add, forget }, argument) orelse continue;
                try fake.commands.print(std.testing.allocator, "{s}: {t} {s}\n", .{ directory, verb, last });
            }
            const stdout = try allocator.dupe(u8, answer);
            errdefer allocator.free(stdout);
            return .{ .term = .{ .exited = 0 }, .stdout = stdout, .stderr = try allocator.dupe(u8, "") };
        }

        fn verify(_: ?*anyopaque, _: std.Io, _: []const u8) jj.JjError!void {}
        fn release(_: ?*anyopaque, _: std.Io) void {}
        fn acquire(_: ?*anyopaque, _: std.Io, _: []const u8) jj.JjError!jj.RepositoryMutation.Held {
            return .{ .context = null, .release = release };
        }
        fn prepare(_: ?*anyopaque, allocator: Allocator, _: std.Io, repository: []const u8, path: []const u8) jj.JjError![]u8 {
            return std.fmt.allocPrint(allocator, "{s}/{s}", .{ repository, path });
        }
        fn cleanupFailed(_: ?*anyopaque, _: jj.JjError) void {}
    };
    var fake: Fake = .{};
    defer fake.commands.deinit(std.testing.allocator);
    var cli: jj.Cli = .{
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .executable = "/jj",
        .repository = "/repo",
        .runner = .{ .context = &fake, .execute = Fake.execute },
        .mutations = .{ .context = null, .acquire = Fake.acquire },
        .trust = .{ .context = null, .verify = Fake.verify },
        .workspace_host = .{ .context = null, .prepare = Fake.prepare, .cleanupFailed = Fake.cleanupFailed },
    };
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const workspace: Workspace = .fromJj(&cli);
    const pointer = try workspace.vtable.snapshot(workspace.context, std.testing.io, arena.allocator());
    try std.testing.expectEqualStrings("c0de", pointer.commit_id);
    try std.testing.expectEqualStrings("beef", pointer.operation_id.?);
    try workspace.restoreTo(std.testing.io, "kmux", null);
    try workspace.restoreTo(std.testing.io, "kmux", "beef");
    try workspace.vtable.add(workspace.context, std.testing.io, .{ .name = "lane", .path = "lanes/one", .revision = null });
    try workspace.vtable.forget(workspace.context, std.testing.io, "lane");
    try std.testing.expectError(error.InvalidRef, workspace.restoreTo(std.testing.io, "all()", null));
    try std.testing.expectEqualStrings("/repo: restore kmux\n/repo: restore beef\n/repo: add /repo/lanes/one\n/repo: forget lane\n", fake.commands.items);
}
