//! Publishes a fresh native Control database after its schema is durable.
const builtin = @import("builtin");
const std = @import("std");
const smithers = @import("smithers");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const leaf = "workspace.sqlite";

pub fn run(init: std.process.Init, output: *Io.Writer, args: []const []const u8) !u8 {
    if (args.len == 1 and std.mem.eql(u8, args[0], "--help")) {
        try output.writeAll("Usage: smithers-zig init-state --state <absolute path> --sqlite-library <absolute library>\n");
        return 0;
    }
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedBackend;
    var state_path: ?[]const u8 = null;
    var library_path: ?[]const u8 = null;
    if (args.len != 4) return error.InvalidArguments;
    for (0..2) |index| {
        const flag = args[index * 2];
        const value = args[index * 2 + 1];
        const slot = if (std.mem.eql(u8, flag, "--state")) &state_path else if (std.mem.eql(u8, flag, "--sqlite-library")) &library_path else return error.InvalidArguments;
        if (slot.* != null or !std.fs.path.isAbsolute(value) or std.mem.indexOfScalar(u8, value, 0) != null)
            return error.InvalidArguments;
        slot.* = value;
    }
    const path = state_path orelse return error.InvalidArguments;
    const library = library_path orelse return error.InvalidArguments;
    const name = std.fs.path.basename(path);
    const directory = std.fs.path.dirname(path) orelse return error.InvalidArguments;
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..") or std.mem.endsWith(u8, path, "/"))
        return error.InvalidArguments;
    try publish(init.gpa, init.io, directory, name, library);
    try output.print("Initialized {s}\n", .{path});
    return 0;
}

fn publish(allocator: Allocator, io: Io, directory: []const u8, name: []const u8, library_path: []const u8) !void {
    var library = try smithers.sqlite.Library.open(library_path);
    defer library.close();
    const parent = try Io.Dir.openDirAbsolute(io, directory, .{ .iterate = true });
    defer parent.close(io);
    if ((try parent.stat(io)).permissions.toMode() & 0o022 != 0) return error.UnsafeStateDirectory;
    var physical: [Io.Dir.max_path_bytes]u8 = undefined;
    const len = try parent.realPath(io, &physical);
    var entropy: [16]u8 = undefined;
    try io.randomSecure(&entropy);
    const staging = ".smithers-state-".* ++ std.fmt.bytesToHex(entropy, .lower);
    try parent.createDir(io, &staging, .fromMode(0o700));
    const stage = try parent.openDir(io, &staging, .{ .follow_symlinks = false });
    defer stage.close(io);
    const stage_identity = try stage.stat(io);
    defer removeStage(io, parent, stage, &staging, stage_identity.inode);
    const file = try stage.createFile(io, leaf, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    defer file.close(io);
    const file_identity = try file.stat(io);

    const path = try std.fs.path.joinZ(allocator, &.{ physical[0..len], &staging, leaf });
    defer allocator.free(path);
    try install(allocator, io, &library, path);
    const current = try stage.statFile(io, leaf, .{ .follow_symlinks = false });
    if (current.kind != .file or current.inode != file_identity.inode or current.nlink != 1) return error.StatePathChanged;
    try file.sync(io);
    try io.checkCancel();

    const previous = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(previous);
    try stage.renamePreserve(leaf, parent, name, io);
    const parent_file: Io.File = .{ .handle = parent.handle, .flags = .{ .nonblocking = false } };
    parent_file.sync(io) catch |err| {
        std.log.warn("Native state publication directory sync failed {t}", .{err});
        return error.PublicationUncertain;
    };
}

fn install(allocator: Allocator, io: Io, library: *const smithers.sqlite.Library, path: [:0]const u8) !void {
    var connection = try smithers.sqlite.Connection.open(library, io, path, .{ .create = false, .no_follow = true });
    errdefer connection.close() catch |err| std.log.warn("Native state connection close failed {t}", .{err});
    var writer: smithers.database.DurableWriter = .{
        .allocator = allocator,
        .io = io,
        .client = connection.service(),
        .observer = .{ .context = null, .event = record },
    };
    var installed = try smithers.sqlite_state.initialize(allocator, &writer);
    defer installed.deinit();
    try connection.close();
}

fn removeStage(io: Io, parent: Io.Dir, stage: Io.Dir, name: []const u8, expected: Io.File.INode) void {
    const previous = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(previous);
    for ([_][]const u8{ leaf, leaf ++ "-journal", leaf ++ "-wal", leaf ++ "-shm" }) |file| {
        stage.deleteFile(io, file) catch |err| switch (err) {
            error.FileNotFound => {},
            else => std.log.warn("Native state staging file cleanup failed {t}", .{err}),
        };
    }
    const current = parent.statFile(io, name, .{ .follow_symlinks = false }) catch |err| {
        std.log.warn("Native state staging directory check failed {t}", .{err});
        return;
    };
    if (current.kind != .directory or current.inode != expected) {
        std.log.warn("Native state staging directory changed", .{});
        return;
    }
    parent.deleteDir(io, name) catch |err| std.log.warn("Native state staging directory cleanup failed {t}", .{err});
}

fn record(_: ?*anyopaque, event: smithers.database.WriteObserver.Event, err: smithers.database.DatabaseError) void {
    std.log.warn("Native state migration {t} {t}", .{ event, err });
}
