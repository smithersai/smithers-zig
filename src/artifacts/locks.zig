//! Lock files under `.locks`, one for each digest, plus the gate that orders the
//! backup marker against sweep deletion. TypeScript stores take the same files.
const std = @import("std");
const contract = @import("store.zig");
const file_lease = @import("file_lease.zig");
const Io = std.Io;
const Dir = Io.Dir;

pub const directory_name = ".locks";
const private: Dir.Permissions = if (@hasDecl(Dir.Permissions, "fromMode")) .fromMode(0o700) else .default_dir;

/// The heartbeat borrows this storage from `acquire` until `release` returns.
pub const Lock = struct {
    runtime: contract.Runtime,
    objects: Dir,
    directory: Dir,
    identity: std.Io.File.INode,
    lease: file_lease.Lease,

    pub fn acquire(
        lock: *Lock,
        runtime: contract.Runtime,
        objects: Dir,
        key: []const u8,
        clock: file_lease.Clock,
    ) file_lease.Error!void {
        lock.runtime = runtime;
        lock.objects = objects;
        const observer = observe(&lock.runtime);
        lock.directory = open(runtime.io, objects) catch |err| return file_lease.refusal(observer, err);
        errdefer lock.directory.close(runtime.io);
        const stat = lock.directory.stat(runtime.io) catch |err| return file_lease.refusal(observer, err);
        lock.identity = stat.inode;
        var buffer: [96]u8 = undefined;
        const name = std.fmt.bufPrint(&buffer, "{s}.lock", .{key}) catch return error.InvalidLeaseOptions;
        try lock.lease.acquire(runtime.io, lock.directory, name, .{
            .acquire_within_ms = deadline(runtime),
            .clock = clock,
            .guard = .{ .context = lock, .check = unreplaced },
            .observer = observer,
        });
    }

    pub fn check(lock: *Lock) file_lease.Error!void {
        return lock.lease.check();
    }

    pub fn release(lock: *Lock) file_lease.Error!void {
        defer lock.directory.close(lock.runtime.io);
        return lock.lease.release();
    }

    /// The open handle keeps naming a directory that was moved away, where no
    /// other process would see its locks.
    fn unreplaced(context: ?*anyopaque, io: Io) anyerror!void {
        const lock: *const Lock = @ptrCast(@alignCast(context.?));
        const stat = try lock.objects.statFile(io, directory_name, .{ .follow_symlinks = false });
        if (stat.kind != .directory or stat.inode != lock.identity) return error.LockDirectoryReplaced;
    }
};

fn open(io: Io, objects: Dir) !Dir {
    const options: Dir.OpenOptions = .{ .follow_symlinks = false, .iterate = true };
    return objects.openDir(io, directory_name, options) catch |err| switch (err) {
        error.FileNotFound => {
            objects.createDir(io, directory_name, private) catch |failed| switch (failed) {
                error.PathAlreadyExists => {},
                else => return failed,
            };
            return objects.openDir(io, directory_name, options);
        },
        else => return err,
    };
}

/// The pinned two minutes, or less when the caller's own deadline is nearer.
fn deadline(runtime: contract.Runtime) u32 {
    const remaining = runtime.timeout.toDurationFromNow(runtime.io) orelse return file_lease.default_acquire_within_ms;
    return @intCast(std.math.clamp(remaining.raw.toMilliseconds(), 0, file_lease.default_acquire_within_ms));
}

/// The runtime must outlive every lease that reports through it.
pub fn observe(runtime: *const contract.Runtime) file_lease.Observer {
    return .{ .context = @constCast(runtime), .observe = forward };
}

fn forward(context: ?*anyopaque, event: file_lease.Observer.Event, cause: anyerror) void {
    const runtime: *const contract.Runtime = @ptrCast(@alignCast(context.?));
    runtime.report(switch (event) {
        .host_refused => .storage_failed,
        .ownership_lost => .lease_lost,
        .cleanup_failed => .cleanup_failed,
    }, cause);
}
