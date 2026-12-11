// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const builtin = @import("builtin");
const publication = @import("workspace_index_publish.zig");
const native_lock = @import("repo_lock.zig");
const Io = std.Io;
const Dir = Io.Dir;
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;
const native = builtin.os.tag == .linux or builtin.os.tag == .macos;

const default_row = "\x0a\x10\x0a\x07default\x12\x05../..";
const west_row = "\x0a\x0a\x0a\x04west\x12\x02..";
const canonical = default_row ++ west_row;
const unsorted = west_row ++ default_row;

fn makeStore(repo: Dir, index: []const u8) !void {
    try repo.createDirPath(io, "workspace_store");
    try repo.writeFile(io, .{ .sub_path = "workspace_store/type", .data = "simple_workspace_store" });
    try repo.writeFile(io, .{ .sub_path = "workspace_store/index", .data = index });
}

test "workspace index publication compares the exact old bytes and atomically installs a canonical index" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const repo = fixture.dir;
    try makeStore(repo, unsorted);
    try repo.writeFile(io, .{ .sub_path = "untouched", .data = "sentinel" });
    var session = try publication.Session.acquire(allocator, io, repo, .{});
    defer session.deinit();
    const observed = try session.read(allocator);
    defer allocator.free(observed);
    try testing.expectEqualStrings(unsorted, observed);
    try testing.expectError(error.WorkspaceIndexDiverged, session.compareAndSwap(allocator, canonical, default_row));
    try testing.expectEqual(.replaced, try session.compareAndSwap(allocator, observed, canonical));
    try testing.expectEqual(.reused, try session.compareAndSwap(allocator, observed, canonical));
    const result = try session.read(allocator);
    defer allocator.free(result);
    try testing.expectEqualStrings(canonical, result);
    const nearby = try repo.readFileAlloc(io, "untouched", allocator, .limited(16));
    defer allocator.free(nearby);
    try testing.expectEqualStrings("sentinel", nearby);
    try testing.expectEqual(.replaced, try session.compareAndSwap(allocator, canonical, ""));
    const empty = try session.read(allocator);
    defer allocator.free(empty);
    try testing.expectEqual(@as(usize, 0), empty.len);
}

test "workspace index publication recovers an uncertain directory sync under the native lock" {
    if (comptime !native) return error.SkipZigTest;
    const Failure = struct {
        fn sync(_: ?*anyopaque, _: Io, _: Dir) Io.File.SyncError!void {
            return error.InputOutput;
        }
    };
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const repo = fixture.dir;
    try makeStore(repo, default_row);
    try testing.expectError(error.WorkspaceIndexCommitUncertain, publication.compareAndSwap(allocator, io, repo, default_row, canonical, .{
        .sync = .{ .directory = Failure.sync },
    }));
    const store = try repo.openDir(io, "workspace_store", .{ .iterate = true });
    defer store.close(io);
    const persisted = try store.readFileAlloc(io, "index", allocator, .limited(128));
    defer allocator.free(persisted);
    try testing.expectEqualStrings(canonical, persisted);
    try testing.expectError(error.FileNotFound, store.statFile(io, "lock", .{}));
    try testing.expectEqual(.reused, try publication.compareAndSwap(allocator, io, repo, default_row, canonical, .{}));
    try testing.expectError(error.WorkspaceIndexDiverged, publication.compareAndSwap(allocator, io, repo, default_row, west_row, .{}));
    var it = store.iterate();
    var count: usize = 0;
    while (try it.next(io)) |entry| {
        try testing.expect(std.mem.eql(u8, entry.name, "index") or std.mem.eql(u8, entry.name, "type"));
        count += 1;
    }
    try testing.expectEqual(@as(usize, 2), count);
}

test "workspace index publication requires native flock ownership and canonical replacement bytes" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const repo = fixture.dir;
    try makeStore(repo, default_row);
    const store = try repo.openDir(io, "workspace_store", .{});
    defer store.close(io);
    {
        var external = try native_lock.Lock.acquire(io, store, .operation_heads, .{});
        defer external.release();
        try testing.expectError(error.RepositoryBusy, publication.compareAndSwap(allocator, io, repo, default_row, canonical, .{}));
    }
    try testing.expectError(error.NonCanonicalWorkspaceIndex, publication.compareAndSwap(allocator, io, repo, default_row, unsorted, .{}));
    try testing.expectError(error.WorkspaceAlreadyExists, publication.compareAndSwap(allocator, io, repo, default_row, default_row ++ default_row, .{}));
    try testing.expectError(error.UnexpectedEnd, publication.compareAndSwap(allocator, io, repo, default_row, "\x0a\x01", .{}));
    var session = try publication.Session.acquire(allocator, io, repo, .{});
    defer session.deinit();
    const persisted = try session.read(allocator);
    defer allocator.free(persisted);
    try testing.expectEqualStrings(default_row, persisted);
}

test "workspace index publication refuses unproven directories and linked, nonregular or oversized files" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const repo = fixture.dir;
    try makeStore(repo, default_row);
    const store = try repo.openDir(io, "workspace_store", .{});
    defer store.close(io);
    try repo.writeFile(io, .{ .sub_path = "protected", .data = default_row });
    try store.deleteFile(io, "index");
    try store.symLink(io, "../protected", "index", .{});
    try testing.expectError(error.UnsafePath, publication.compareAndSwap(allocator, io, repo, default_row, canonical, .{}));
    try store.deleteFile(io, "index");
    try repo.hardLink("protected", store, "index", io, .{});
    try testing.expectError(error.UnsafePath, publication.compareAndSwap(allocator, io, repo, default_row, canonical, .{}));
    try store.deleteFile(io, "index");
    try store.createDir(io, "index", .default_dir);
    try testing.expectError(error.NonRegularObject, publication.compareAndSwap(allocator, io, repo, default_row, canonical, .{}));
    try store.deleteDir(io, "index");
    if (comptime builtin.os.tag == .linux) {
        const linux = std.os.linux;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mknodat(store.handle, "index", linux.S.IFIFO | 0o600, 0)));
        try testing.expectError(error.NonRegularObject, publication.compareAndSwap(allocator, io, repo, default_row, canonical, .{}));
        try store.deleteFile(io, "index");
    }
    {
        const sparse = try store.createFile(io, "index", .{});
        defer sparse.close(io);
        try sparse.setLength(io, publication.max_index_bytes + 1);
    }
    try testing.expectError(error.ObjectTooLarge, publication.compareAndSwap(allocator, io, repo, default_row, canonical, .{}));
    try store.writeFile(io, .{ .sub_path = "type", .data = "other" });
    try testing.expectError(error.UnsupportedStore, publication.compareAndSwap(allocator, io, repo, default_row, canonical, .{}));
    try testing.expectError(error.FileNotFound, store.statFile(io, "lock", .{}));
    try store.deleteFile(io, "type");
    try store.symLink(io, "../protected", "type", .{});
    try testing.expectError(error.UnsafePath, publication.compareAndSwap(allocator, io, repo, default_row, canonical, .{}));
    try repo.rename("workspace_store", repo, "renamed", io);
    try repo.symLink(io, "renamed", "workspace_store", .{ .is_directory = true });
    try testing.expectError(error.UnsafePath, publication.compareAndSwap(allocator, io, repo, default_row, canonical, .{}));
    const untouched = try repo.readFileAlloc(io, "protected", allocator, .limited(128));
    defer allocator.free(untouched);
    try testing.expectEqualStrings(default_row, untouched);
}
