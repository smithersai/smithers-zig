// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const builtin = @import("builtin");
const directory = @import("directory.zig");
const opener = @import("workspace_open.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;
const Io = std.Io;
const Dir = Io.Dir;
const native = builtin.os.tag == .linux or builtin.os.tag == .macos;

test "workspace open pins embedded repo and working metadata independently of later directory renames" {
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const workspace = fixture.dir;
    try workspace.createDirPath(io, ".jj/repo");
    try workspace.createDirPath(io, ".jj/working_copy");
    try workspace.writeFile(io, .{ .sub_path = ".jj/repo/sentinel", .data = "embedded" });
    try workspace.writeFile(io, .{ .sub_path = ".jj/working_copy/sentinel", .data = "working" });
    var opened = try opener.open(allocator, io, workspace, .{});
    defer opened.deinit();
    try testing.expectEqual(.embedded, opened.kind);
    try workspace.rename(".jj/repo", workspace, "old-repo", io);
    try workspace.rename(".jj/working_copy", workspace, "old-working", io);
    try workspace.createDirPath(io, ".jj/repo");
    try workspace.createDirPath(io, ".jj/working_copy");
    const repo = try directory.readRegular(allocator, io, .{}, opened.repo, "sentinel", 16);
    defer allocator.free(repo);
    try testing.expectEqualStrings("embedded", repo);
    const working = try directory.readRegular(allocator, io, .{}, opened.working_copy, "sentinel", 16);
    defer allocator.free(working);
    try testing.expectEqualStrings("working", working);
}

test "workspace open sends exact path bytes to an injected resolver and uses its approved directory" {
    const Grant = struct {
        approved: Dir,
        expected: []const u8 = "",
        workspace_inode: Io.File.INode,
        metadata_inode: Io.File.INode,
        calls: usize = 0,

        fn resolve(context: ?*anyopaque, _: std.mem.Allocator, operation_io: Io, candidate: opener.LinkedCandidate) opener.ResolverError!Dir {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.calls += 1;
            const workspace = candidate.workspace.stat(operation_io) catch return error.ReadFailed;
            const metadata = candidate.metadata.stat(operation_io) catch return error.ReadFailed;
            if (workspace.inode != self.workspace_inode or metadata.inode != self.metadata_inode or
                !std.mem.eql(u8, candidate.pointer, self.expected)) return error.LinkedRepositoryDenied;
            return self.approved.openDir(operation_io, ".", .{ .follow_symlinks = false });
        }
    };
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const workspace = fixture.dir;
    try workspace.createDirPath(io, ".jj/working_copy");
    try workspace.createDirPath(io, "approved");
    try workspace.writeFile(io, .{ .sub_path = "approved/sentinel", .data = "owned" });
    const approved = try workspace.openDir(io, "approved", .{});
    defer approved.close(io);
    const metadata = try workspace.openDir(io, ".jj", .{});
    defer metadata.close(io);
    var grant: Grant = .{
        .approved = approved,
        .workspace_inode = (try workspace.stat(io)).inode,
        .metadata_inode = (try metadata.stat(io)).inode,
    };
    const paths = [_][]const u8{
        "  ../../outside/./nothing//\n", "/an-absent-target", "",
        if (native) "raw\xff-name" else "utf8-é",
    };
    for (paths) |pointer| {
        try workspace.writeFile(io, .{ .sub_path = ".jj/repo", .data = pointer });
        grant.expected = pointer;
        var opened = try opener.open(allocator, io, workspace, .{ .linked = .{ .context = &grant, .resolve = Grant.resolve } });
        defer opened.deinit();
        try testing.expectEqual(.linked, opened.kind);
        const bytes = try directory.readRegular(allocator, io, .{}, opened.repo, "sentinel", 16);
        defer allocator.free(bytes);
        try testing.expectEqualStrings("owned", bytes);
    }
    try testing.expectEqual(paths.len, grant.calls);
}

test "workspace open rejects unsupported, denied, malformed, aliased or oversized pointer authority" {
    const Resolver = struct {
        calls: usize = 0,
        alias: bool = false,

        fn resolve(context: ?*anyopaque, _: std.mem.Allocator, _: Io, candidate: opener.LinkedCandidate) opener.ResolverError!Dir {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.calls += 1;
            return if (self.alias) candidate.metadata else error.LinkedRepositoryDenied;
        }
    };
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const workspace = fixture.dir;
    try testing.expectError(error.NoWorkspaceHere, opener.open(allocator, io, workspace, .{}));
    try workspace.createDirPath(io, ".jj");
    try testing.expectError(error.WorkingCopyDoesNotExist, opener.open(allocator, io, workspace, .{}));
    try workspace.createDirPath(io, ".jj/working_copy");
    try testing.expectError(error.RepoDoesNotExist, opener.open(allocator, io, workspace, .{}));
    try workspace.writeFile(io, .{ .sub_path = ".jj/repo", .data = "other" });
    try testing.expectError(error.LinkedRepositoryUnsupported, opener.open(allocator, io, workspace, .{}));
    var service: Resolver = .{};
    var options: opener.Options = .{ .linked = .{ .context = &service, .resolve = Resolver.resolve } };
    try testing.expectError(error.LinkedRepositoryDenied, opener.open(allocator, io, workspace, options));
    service.alias = true;
    try testing.expectError(error.LinkedResolverAliasedHandle, opener.open(allocator, io, workspace, options));
    try testing.expectEqual(@as(usize, 2), service.calls);
    options.max_pointer_bytes = 4;
    try testing.expectError(error.ObjectTooLarge, opener.open(allocator, io, workspace, options));
    options.max_pointer_bytes = opener.max_repo_pointer_bytes;
    var failing = testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, opener.open(failing.allocator(), io, workspace, options));
    try workspace.writeFile(io, .{ .sub_path = ".jj/repo", .data = "not\x00a-path" });
    try testing.expectError(error.InvalidRepoPointer, opener.open(allocator, io, workspace, options));
    if (comptime builtin.os.tag == .wasi) {
        try workspace.writeFile(io, .{ .sub_path = ".jj/repo", .data = "\xff" });
        try testing.expectError(error.InvalidRepoPointer, opener.open(allocator, io, workspace, options));
    }
    try testing.expectEqual(@as(usize, 2), service.calls);
}

test "workspace open rejects all fixed symlink components, linked files and a nonregular pointer" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const workspace = fixture.dir;
    try workspace.createDirPath(io, "outside");
    try workspace.symLink(io, "outside", ".jj", .{ .is_directory = true });
    try testing.expectError(error.SymlinkWorkspacePath, opener.open(allocator, io, workspace, .{}));
    try workspace.deleteFile(io, ".jj");
    try workspace.createDirPath(io, ".jj");
    try workspace.symLink(io, "../outside", ".jj/working_copy", .{ .is_directory = true });
    try testing.expectError(error.SymlinkWorkspacePath, opener.open(allocator, io, workspace, .{}));
    try workspace.deleteFile(io, ".jj/working_copy");
    try workspace.createDirPath(io, ".jj/working_copy");
    try workspace.symLink(io, "../outside", ".jj/repo", .{ .is_directory = true });
    try testing.expectError(error.SymlinkWorkspacePath, opener.open(allocator, io, workspace, .{}));
    try workspace.deleteFile(io, ".jj/repo");
    try workspace.writeFile(io, .{ .sub_path = "pointer", .data = "../external" });
    const metadata = try workspace.openDir(io, ".jj", .{});
    defer metadata.close(io);
    try workspace.hardLink("pointer", metadata, "repo", io, .{});
    try testing.expectError(error.UnsafePath, opener.open(allocator, io, workspace, .{}));
    try metadata.deleteFile(io, "repo");
    if (comptime builtin.os.tag == .linux) {
        const linux = std.os.linux;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mknodat(metadata.handle, "repo", linux.S.IFIFO | 0o600, 0)));
        try testing.expectError(error.UnsupportedWorkspaceLayout, opener.open(allocator, io, workspace, .{}));
    }
}

test "workspace open checks pointer identity across the resolver callback" {
    const Stale = struct {
        approved: Dir,

        fn resolve(context: ?*anyopaque, _: std.mem.Allocator, operation_io: Io, candidate: opener.LinkedCandidate) opener.ResolverError!Dir {
            const self: *const @This() = @ptrCast(@alignCast(context.?));
            candidate.metadata.writeFile(operation_io, .{ .sub_path = "repo", .data = "a different pointer" }) catch
                return error.ReadFailed;
            return self.approved.openDir(operation_io, ".", .{ .follow_symlinks = false });
        }
    };
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const workspace = fixture.dir;
    try workspace.createDirPath(io, ".jj/working_copy");
    try workspace.createDirPath(io, "approved");
    try workspace.writeFile(io, .{ .sub_path = ".jj/repo", .data = "snapshot" });
    const approved = try workspace.openDir(io, "approved", .{});
    defer approved.close(io);
    var stale: Stale = .{ .approved = approved };
    try testing.expectError(error.ObjectChanged, opener.open(allocator, io, workspace, .{
        .linked = .{ .context = &stale, .resolve = Stale.resolve },
    }));
}
