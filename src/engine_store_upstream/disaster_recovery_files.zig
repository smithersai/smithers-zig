//! Bounded streaming and owned output directories for disaster recovery.
const std = @import("std");
const crypto = @import("../crypto.zig");
const model = @import("disaster_recovery_model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Error = model.Error;
const file_permissions: File.Permissions = if (@hasDecl(File.Permissions, "fromMode")) .fromMode(0o600) else .default_file;
const directory_permissions: Dir.Permissions = if (@hasDecl(Dir.Permissions, "fromMode")) .fromMode(0o700) else .default_dir;

pub const Location = struct { dir: Dir, name: []const u8 };
pub const Measured = struct { sha256: [64]u8, size: u64 };

pub fn readManifest(allocator: Allocator, io: Io, backup: Dir, limits: model.Limits) Error!model.Manifest {
    try limits.validate();
    const file = try openBounded(io, .{ .dir = backup, .name = model.manifest_file_name }, limits.max_file_size_bytes);
    defer file.close(io);
    var buffer: [8192]u8 = undefined;
    var read = file.readerStreaming(io, &buffer);
    const fitted = std.math.cast(usize, limits.max_file_size_bytes) orelse std.math.maxInt(usize);
    const bytes = read.interface.allocRemaining(allocator, .limited(fitted)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ReadFailed => return fromIo(read.err orelse return error.Io),
        else => return error.Io,
    };
    defer allocator.free(bytes);
    return model.Manifest.decode(allocator, bytes);
}

pub fn stream(io: Io, source: Location, limit: u64, target: ?Location) Error!Measured {
    const input = try openBounded(io, source, limit);
    defer input.close(io);
    const output = if (target) |file| try create(io, file) else null;
    defer if (output) |file| file.close(io);

    var buffer: [16384]u8 = undefined;
    var stream_buffer: [8192]u8 = undefined;
    var read = input.readerStreaming(io, &stream_buffer);
    var hash: crypto.Sha256State = .{};
    while (true) {
        try io.checkCancel();
        const length = read.interface.readSliceShort(&buffer) catch {
            return fromIo(read.err orelse return error.Io);
        };
        if (length > limit - hash.bytes) return error.Io;
        if (output) |fd| fd.writeStreamingAll(io, buffer[0..length]) catch |err| return fromIo(err);
        hash.update(buffer[0..length]) catch return error.Io;
        if (length < buffer.len) break;
    }
    if (output) |fd| fd.sync(io) catch |err| return fromIo(err);
    return .{ .sha256 = hash.finish(), .size = hash.bytes };
}

pub fn copyChecked(io: Io, source: Location, expected: []const u8, limit: u64, target: ?Location) Error!void {
    const measured = try stream(io, source, limit, target);
    if (!std.mem.eql(u8, &measured.sha256, expected)) return error.DigestMismatch;
}

pub fn write(io: Io, dir: Dir, name: []const u8, bytes: []const u8) Error!void {
    const file = try create(io, .{ .dir = dir, .name = name });
    defer file.close(io);
    file.writeStreamingAll(io, bytes) catch |err| return fromIo(err);
    file.sync(io) catch |err| return fromIo(err);
}

pub fn openDirectory(io: Io, parent: Dir, name: []const u8) Error!Dir {
    return parent.openDir(io, name, .{ .follow_symlinks = false, .iterate = true }) catch |err| return fromIo(err);
}

pub fn makeDirectory(io: Io, parent: Dir, name: []const u8) Error!Dir {
    parent.createDir(io, name, directory_permissions) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => return fromIo(err),
    };
    return openDirectory(io, parent, name);
}

pub fn syncDirectory(io: Io, dir: Dir) Error!void {
    const file: File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
    file.sync(io) catch |err| return fromIo(err);
}

fn create(io: Io, location: Location) Error!File {
    return location.dir.createFile(io, location.name, .{
        .exclusive = true,
        .permissions = file_permissions,
    }) catch |err| return fromIo(err);
}

fn openBounded(io: Io, location: Location, limit: u64) Error!File {
    const before = location.dir.statFile(io, location.name, .{ .follow_symlinks = false }) catch |err| return fromIo(err);
    if (before.kind != .file or before.size > limit) return error.Io;
    const file = location.dir.openFile(io, location.name, .{ .follow_symlinks = false, .allow_directory = false }) catch |err| return fromIo(err);
    errdefer file.close(io);
    const opened = file.stat(io) catch |err| return fromIo(err);
    if (opened.kind != .file or opened.size > limit or opened.inode != before.inode) return error.Io;
    return file;
}

pub const Target = struct {
    dir: Dir,
    created_objects: bool = false,
    snapshot: bool = false,
    marker: ?[]const u8 = null,

    const reservation = ".smithers-recovery-partial";

    /// The caller lends an exclusively owned, preopened target directory.
    /// The on-disk reservation additionally serializes cooperating writers.
    pub fn admit(io: Io, dir: Dir) Error!Target {
        const scan = try openDirectory(io, dir, ".");
        defer scan.close(io);
        var entries = scan.iterate();
        if ((entries.next(io) catch |err| return fromIo(err)) != null) return error.NotEmpty;
        const file = dir.createFile(io, reservation, .{ .exclusive = true, .permissions = file_permissions }) catch |err| switch (err) {
            error.PathAlreadyExists => return error.NotEmpty,
            else => return fromIo(err),
        };
        file.close(io);
        return .{ .dir = dir };
    }

    pub fn objects(target: *Target, io: Io) Error!Dir {
        if (!target.created_objects) {
            target.dir.createDir(io, model.objects_directory_name, directory_permissions) catch |err| return fromIo(err);
            target.created_objects = true;
        }
        return openDirectory(io, target.dir, model.objects_directory_name);
    }

    pub fn complete(target: *Target, io: Io) Error!void {
        target.dir.deleteFile(io, reservation) catch |err| return fromIo(err);
        try syncDirectory(io, target.dir);
    }

    pub fn discard(target: Target, io: Io) void {
        const previous = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(previous);
        if (target.marker) |name| cleanupFile(target.dir, io, name);
        if (target.snapshot) {
            cleanupFile(target.dir, io, model.database_file_name);
            cleanupFile(target.dir, io, model.database_file_name ++ "-journal");
            cleanupFile(target.dir, io, model.database_file_name ++ "-wal");
            cleanupFile(target.dir, io, model.database_file_name ++ "-shm");
        }
        if (target.created_objects) {
            target.dir.deleteTree(io, model.objects_directory_name) catch |err|
                std.log.err("could not remove incomplete recovery objects: {t}", .{err});
        }
        cleanupFile(target.dir, io, reservation);
    }
};

fn cleanupFile(dir: Dir, io: Io, name: []const u8) void {
    dir.deleteFile(io, name) catch |err| switch (err) {
        error.FileNotFound => {},
        else => std.log.err("could not remove incomplete recovery file: {t}", .{err}),
    };
}

pub fn fromIo(err: anyerror) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.FileNotFound => error.MissingFile,
        else => error.Io,
    };
}
