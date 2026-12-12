//! Measured dependency identity shared by registry discovery and snapshot lookup.
const std = @import("std");
const crypto = @import("../crypto.zig");
const filesystem = @import("../platform_node/filesystem.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const File = Io.File;

/// This order is part of the persisted identity in registry/internal/Lockfiles.ts.
pub const names = [_][:0]const u8{ "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "bun.lock", "bun.lockb" };
pub const default_max_file_bytes = 64 * 1024 * 1024;

pub const LockfileError = Allocator.Error || Io.Cancelable || crypto.DigestError || error{
    LockfileUnreadable,
    UnsafeLockfile,
    LockfileTooLarge,
    LockfileChanged,
    UnsupportedPlatform,
};

pub const Options = struct {
    max_file_bytes: usize = default_max_file_bytes,
    leaf_opener: filesystem.LeafOpener = .native,
};

pub const Reader = struct {
    /// Borrowed directory pinned and authorized by the caller. All reads are
    /// relative to this handle and use exactly the known leaf names above.
    root: Io.Dir,
    digest: crypto.Digest,
    options: Options = .{},

    pub fn measure(reader: Reader, allocator: Allocator, io: Io) LockfileError![64]u8 {
        var captured: [names.len]?Measurement = @splat(null);
        var pairs: [names.len][2][]const u8 = undefined;
        var entries: std.ArrayList([2][]const u8) = .initBuffer(&pairs);
        for (names, &captured) |name, *slot| {
            try io.checkCancel();
            slot.* = try reader.measureFile(allocator, io, name);
            if (slot.*) |*file| entries.appendAssumeCapacity(.{ name, &file.digest });
        }
        const bytes = try std.json.Stringify.valueAlloc(allocator, entries.items, .{});
        defer allocator.free(bytes);
        const identity = try reader.digest.digest(bytes);
        for (names, captured) |name, first| {
            const latest = try reader.stat(io, name);
            if (first) |file| {
                if (!sameFile(file.stat, latest orelse return error.LockfileChanged)) return error.LockfileChanged;
            } else if (latest != null) return error.LockfileChanged;
        }
        try io.checkCancel();
        return identity;
    }

    /// Callback compatible with the registry snapshot's injected measurement.
    /// The caller owns the Reader and passes its pointer as context.
    pub fn measurePinned(context: ?*anyopaque, allocator: Allocator, io: Io) anyerror![64]u8 {
        const reader: *const Reader = @ptrCast(@alignCast(context orelse return error.LockfileUnreadable));
        return reader.measure(allocator, io);
    }

    fn measureFile(reader: Reader, allocator: Allocator, io: Io, name: []const u8) LockfileError!?Measurement {
        const named = (try reader.stat(io, name)) orelse return null;
        if (named.kind != .file or named.nlink != 1) return error.UnsafeLockfile;
        if (named.size > reader.options.max_file_bytes) return error.LockfileTooLarge;
        const opener = reader.options.leaf_opener;
        const opened = opener.open(opener.context, io, reader.root, name, .read) catch |err| switch (err) {
            error.FileNotFound, error.SymLinkLoop, error.IsDir => return error.LockfileChanged,
            else => return fileFailure(err),
        };
        defer opened.close(io);
        const pinned = opened.stat(io) catch |err| return fileFailure(err);
        if (!sameFile(named, pinned)) return error.LockfileChanged;
        const bytes = try allocator.alloc(u8, @intCast(pinned.size));
        defer allocator.free(bytes);
        const read = opened.readPositionalAll(io, bytes, 0) catch |err| return fileFailure(err);
        if (read != bytes.len) return error.LockfileChanged;
        const result = try reader.digest.digest(bytes);
        const after = opened.stat(io) catch |err| return fileFailure(err);
        if (!sameFile(pinned, after)) return error.LockfileChanged;
        return .{ .stat = after, .digest = result };
    }

    fn stat(reader: Reader, io: Io, name: []const u8) LockfileError!?File.Stat {
        try io.checkCancel();
        return reader.root.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => null,
            else => fileFailure(err),
        };
    }
};

const Measurement = struct { stat: File.Stat, digest: [64]u8 };

fn sameFile(before: File.Stat, after: File.Stat) bool {
    return after.kind == .file and after.nlink == 1 and before.inode == after.inode and before.size == after.size and
        before.mtime.nanoseconds == after.mtime.nanoseconds and before.ctime.nanoseconds == after.ctime.nanoseconds;
}

fn fileFailure(err: anyerror) LockfileError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.Unsupported => error.UnsupportedPlatform,
        else => error.LockfileUnreadable,
    };
}

test {
    _ = @import("lockfiles_conformance.zig");
}
