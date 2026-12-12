//! Locate a local project without walking across a checkout boundary.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub fn find(allocator: Allocator, io: Io, explicit: ?[]const u8) ![]const u8 {
    const current = try Io.Dir.cwd().realPathFileAlloc(io, ".", allocator);
    if (explicit) |root| return std.fs.path.resolve(allocator, &.{ current, root });
    var path: []const u8 = current;
    while (true) {
        const candidate = try Io.Dir.cwd().openDir(io, path, .{ .follow_symlinks = false });
        defer candidate.close(io);
        if (try exists(candidate, io, ".flows")) return path;
        const repository = try exists(candidate, io, ".jj") or try exists(candidate, io, ".git");
        if (repository or try exists(candidate, io, "package.json")) {
            if (try exists(candidate, io, ".smithers/flows")) return path;
        }
        if (repository) return current;
        path = std.fs.path.dirname(path) orelse return current;
    }
}

pub fn exists(directory: Io.Dir, io: Io, name: []const u8) !bool {
    _ = directory.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return false,
        else => return err,
    };
    return true;
}
