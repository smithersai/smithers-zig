//! Validate a local SQLite database and its SQLite-owned sidecar names.
const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;
const Allocator = std.mem.Allocator;

pub const Error = Io.Cancelable || Allocator.Error || error{ InvalidOptions, MissingFile, Io };

/// The caller keeps the directory open and the file name stable through SQL access.
pub const Database = struct {
    directory: Dir,
    leaf: []const u8,
    path: [:0]u8,
    inode: Io.File.INode,

    pub fn inspect(allocator: Allocator, io: Io, directory: Dir, leaf: []const u8) Error!Database {
        if (leaf.len == 0 or std.mem.eql(u8, leaf, ".") or std.mem.eql(u8, leaf, "..") or std.mem.indexOfAny(u8, leaf, "/\x00") != null)
            return error.InvalidOptions;
        const info = directory.statFile(io, leaf, .{ .follow_symlinks = false }) catch |err| return mapError(err);
        if (info.kind != .file) return error.Io;
        const physical = directory.realPathFileAlloc(io, ".", allocator) catch |err| return mapError(err);
        defer allocator.free(physical);
        const path = try std.fs.path.joinZ(allocator, &.{ physical, leaf });
        errdefer allocator.free(path);
        const result: Database = .{ .directory = directory, .path = path, .leaf = leaf, .inode = info.inode };
        result.check(io) catch |err| switch (err) {
            error.MissingFile => return error.Io,
            else => return err,
        };
        return result;
    }

    pub fn check(source: Database, io: Io) Error!void {
        const options: Dir.StatFileOptions = .{ .follow_symlinks = false };
        const pinned = source.directory.statFile(io, source.leaf, options) catch |err| return mapError(err);
        const named = Dir.cwd().statFile(io, source.path, options) catch |err| return mapError(err);
        if (pinned.kind != .file or named.kind != .file or pinned.inode != source.inode or named.inode != source.inode)
            return error.Io;
        var buffer: [Dir.max_path_bytes]u8 = undefined;
        for ([_][]const u8{ "-journal", "-wal", "-shm" }) |suffix| {
            const name = std.fmt.bufPrint(&buffer, "{s}{s}", .{ source.leaf, suffix }) catch return error.Io;
            const ancillary = source.directory.statFile(io, name, options) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return mapError(err),
            };
            if (ancillary.kind != .file) return error.Io;
        }
    }

    pub fn deinit(source: *Database, allocator: Allocator) void {
        allocator.free(source.path);
        source.* = undefined;
    }
};

fn mapError(err: anyerror) Error {
    return switch (err) {
        error.Canceled, error.OutOfMemory => |cause| cause,
        error.FileNotFound => error.MissingFile,
        else => error.Io,
    };
}
