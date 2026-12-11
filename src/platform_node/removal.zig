//! Nonrecursive single-component removal through an open parent directory.
const std = @import("std");
const publication = @import("publication.zig");

const Io = std.Io;
const Dir = Io.Dir;

pub const Error = publication.Error || error{ NotFound, DirectoryNotEmpty };
pub const Options = struct {
    recursive: bool = false,
    force: bool = false,
};

pub const Remover = struct {
    context: ?*anyopaque,
    remove: *const fn (?*anyopaque, Io, Dir, [:0]const u8, Kind) Error!void,

    pub const Kind = enum { file, directory };
    pub const native: Remover = .{ .context = null, .remove = removeNative };
};

fn removeNative(_: ?*anyopaque, io: Io, parent: Dir, name: [:0]const u8, kind: Remover.Kind) Error!void {
    if (name.len == 0 or std.mem.findAny(u8, name, "/\x00") != null or
        std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidResource;
    const result = switch (kind) {
        .file => parent.deleteFile(io, name),
        .directory => parent.deleteDir(io, name),
    };
    return result catch |err| switch (err) {
        error.FileNotFound => error.NotFound,
        error.DirNotEmpty => error.DirectoryNotEmpty,
        error.IsDir, error.NotDir => error.PermissionDenied,
        else => publication.ioError(err),
    };
}
