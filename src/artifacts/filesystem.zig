//! Filesystem CAS using retained directory descriptors, atomic publication, and native locks.
const std = @import("std");
const contract = @import("store.zig");
const Allocator = std.mem.Allocator;
const Error = contract.ArtifactStoreError;
const Dir = std.Io.Dir;
const File = std.Io.File;
const Runtime = contract.Runtime;
const Digest = contract.Digest;

pub const default_directory = ".flows/objects";

pub const Durability = enum { required, best_effort };
const file_permissions: File.Permissions = if (@hasDecl(File.Permissions, "fromMode"))
    .fromMode(0o600)
else
    .default_file;
const directory_permissions: Dir.Permissions = if (@hasDecl(Dir.Permissions, "fromMode"))
    .fromMode(0o700)
else
    .default_dir;

pub const Options = struct {
    durability: Durability = .required,
    max_blob_bytes: std.Io.Limit = .unlimited,
    file_permissions: File.Permissions = file_permissions,
    directory_permissions: Dir.Permissions = directory_permissions,
};

pub const FileStore = struct {
    root: Dir,
    options: Options,

    /// Open or create the objects directory relative to a caller-owned workspace.
    /// Each path segment is resolved on an already validated directory handle.
    pub fn open(runtime: Runtime, workspace: Dir, directory: []const u8, options: Options) Error!FileStore {
        const root = (try openRoot(runtime, workspace, directory, options)) orelse return error.Unavailable;
        return .{ .root = root, .options = options };
    }

    pub fn deinit(files: FileStore, runtime: Runtime) void {
        files.root.close(runtime.io);
    }

    pub fn store(files: *FileStore) contract.Store {
        return .{ .context = files, .vtable = &.{ .put = put, .get = get, .has = has, .find_missing = findMissing } };
    }

    fn put(
        ctx: *anyopaque,
        runtime: Runtime,
        allocator: Allocator,
        address: Digest,
        bytes: []const u8,
    ) Error!void {
        const files: *FileStore = @ptrCast(@alignCast(ctx));
        _ = try files.publishVerified(runtime, allocator, address, bytes);
    }

    /// The caller has verified address against the borrowed bytes.
    pub fn publishVerified(files: *FileStore, runtime: Runtime, allocator: Allocator, address: Digest, bytes: []const u8) Error!contract.Publication {
        if (files.options.max_blob_bytes.toInt()) |limit| {
            if (bytes.len > limit) return error.Unavailable;
        }
        const name = address.text();
        const dir = try openOrCreate(runtime, files.root, name[0..2], files.options);
        defer dir.close(runtime.io);
        const lock = try lockPublication(runtime, dir, files.options);
        defer lock.close(runtime.io);
        if (try existingMatches(runtime, allocator, dir, &name, address, files.options)) return .present;
        try publish(runtime, dir, &name, bytes, files.options);
        return .inserted;
    }

    fn get(ctx: *anyopaque, runtime: Runtime, allocator: Allocator, address: Digest) Error!contract.Read {
        const files: *FileStore = @ptrCast(@alignCast(ctx));
        return files.getBounded(runtime, allocator, address, .unlimited);
    }

    pub fn getBounded(files: FileStore, runtime: Runtime, allocator: Allocator, address: Digest, limit: std.Io.Limit) Error!contract.Read {
        const name = address.text();
        const missing: contract.Read = .{ .missing = .{ .digest = address } };
        const dir = (try openDir(runtime, files.root, name[0..2])) orelse return missing;
        defer dir.close(runtime.io);
        const file = (try openBlob(runtime, dir, &name)) orelse return missing;
        defer file.close(runtime.io);
        const used = files.options.max_blob_bytes.min(limit);
        const bytes = try readBlob(runtime, allocator, file, used);
        errdefer allocator.free(bytes);
        if (try regular(runtime, dir, &name) == null) {
            allocator.free(bytes);
            return missing;
        }
        return .{ .found = bytes };
    }

    fn has(ctx: *anyopaque, runtime: Runtime, _: Allocator, address: Digest) Error!bool {
        const files: *FileStore = @ptrCast(@alignCast(ctx));
        const name = address.text();
        const dir = (try openDir(runtime, files.root, name[0..2])) orelse return false;
        defer dir.close(runtime.io);
        return try regular(runtime, dir, &name) != null;
    }

    fn findMissing(ctx: *anyopaque, runtime: Runtime, allocator: Allocator, addresses: []const Digest) Error![]Digest {
        var result: std.ArrayList(Digest) = .empty;
        defer result.deinit(allocator);
        for (addresses) |address| {
            if (!try has(ctx, runtime, allocator, address)) try result.append(allocator, address);
        }
        return result.toOwnedSlice(allocator);
    }

    pub const SweepReceipt = union(enum) { removed: Digest, retained: Digest, missing: Digest, backup_active: Digest };

    /// The native lock remains held until this handle is released or the process exits.
    pub const BackupLease = struct {
        file: File,

        pub fn release(lease: BackupLease, runtime: Runtime) void {
            lease.file.close(runtime.io);
        }
    };

    pub fn tryBackupLease(files: FileStore, runtime: Runtime) Error!?BackupLease {
        const lock = (try lockFile(runtime, files.root, ".backup.lock", files.options, true)) orelse return null;
        return .{ .file = lock };
    }

    /// Remove a stale address while holding the same lock used by publication.
    pub fn deleteIfOlder(
        files: FileStore,
        runtime: Runtime,
        address: Digest,
        before: std.Io.Timestamp,
    ) Error!SweepReceipt {
        const name = address.text();
        const dir = (try openDir(runtime, files.root, name[0..2])) orelse return .{ .missing = address };
        defer dir.close(runtime.io);
        const lock = try lockPublication(runtime, dir, files.options);
        defer lock.close(runtime.io);
        const backup = (try files.tryBackupLease(runtime)) orelse return .{ .backup_active = address };
        defer backup.release(runtime);
        const stat = (try regular(runtime, dir, &name)) orelse return .{ .missing = address };
        if (stat.mtime.nanoseconds > before.nanoseconds) return .{ .retained = address };
        dir.deleteFile(runtime.io, &name) catch |err| switch (err) {
            error.FileNotFound => return .{ .missing = address },
            else => return contract.hostFailure(runtime, err),
        };
        try syncDir(runtime, dir, files.options.durability);
        return .{ .removed = address };
    }

    pub const SweepCandidate = struct { address: Digest, last_modified: std.Io.Timestamp, size_bytes: u64 };

    /// Inspect a workspace without creating an objects directory. Missing
    /// directories yield an empty inventory. Other host errors propagate.
    /// The caller owns the slice and retains ownership of the workspace.
    pub fn inventory(runtime: Runtime, allocator: Allocator, workspace: Dir, directory: []const u8) Error![]SweepCandidate {
        const root = (try openRoot(runtime, workspace, directory, null)) orelse return &.{};
        defer root.close(runtime.io);
        return listRoot(runtime, allocator, root);
    }

    /// Canonically addressed artifacts only. Temporary, lock and foreign names are excluded.
    pub fn list(files: FileStore, runtime: Runtime, allocator: Allocator) Error![]SweepCandidate {
        const root = (try openDir(runtime, files.root, ".")) orelse return error.Unavailable;
        defer root.close(runtime.io);
        return listRoot(runtime, allocator, root);
    }

    fn listRoot(runtime: Runtime, allocator: Allocator, root: Dir) Error![]SweepCandidate {
        var result: std.ArrayList(SweepCandidate) = .empty;
        defer result.deinit(allocator);
        var top = root.iterate();
        while (top.next(runtime.io) catch |err| return contract.hostFailure(runtime, err)) |entry| {
            if (entry.kind != .directory or !isFanout(entry.name)) continue;
            const prefix = entry.name[0..2].*;
            const dir = (try openDir(runtime, root, &prefix)) orelse continue;
            defer dir.close(runtime.io);
            var children = dir.iterate();
            while (children.next(runtime.io) catch |err| return contract.hostFailure(runtime, err)) |child| {
                if (child.kind != .file or !std.mem.startsWith(u8, child.name, &prefix)) continue;
                const address = Digest.parse(child.name) catch continue;
                const stat = (try regular(runtime, dir, child.name)) orelse continue;
                try result.append(allocator, .{
                    .address = address,
                    .last_modified = stat.mtime,
                    .size_bytes = stat.size,
                });
            }
        }
        return result.toOwnedSlice(allocator);
    }
};

/// Passing creation options opts into the writer's directory creation
/// and durability policy. Inventory only opens existing directories.
fn openRoot(runtime: Runtime, workspace: Dir, directory: []const u8, create: ?Options) Error!?Dir {
    if (!relative(directory)) return error.InvalidConfiguration;
    var current = (try openDir(runtime, workspace, ".")) orelse return error.Unavailable;
    errdefer current.close(runtime.io);
    var iterator = std.mem.splitScalar(u8, directory, '/');
    while (iterator.next()) |segment| {
        const next = if (create) |options|
            try openOrCreate(runtime, current, segment, options)
        else
            (try openDir(runtime, current, segment)) orelse {
                current.close(runtime.io);
                return null;
            };
        current.close(runtime.io);
        current = next;
    }
    return current;
}

fn relative(path: []const u8) bool {
    if (!std.unicode.utf8ValidateSlice(path)) return false;
    for (path) |c| if (c < 0x20 or c == 0x7f or c == '\\' or c == ':') return false;
    var segments = std.mem.splitScalar(u8, path, '/');
    while (segments.next()) |segment| {
        if (segment.len == 0 or std.mem.eql(u8, segment, ".") or std.mem.eql(u8, segment, "..")) return false;
    }
    return true;
}

fn isFanout(name: []const u8) bool {
    if (name.len != 2) return false;
    for (name) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

fn openDir(runtime: Runtime, dir: Dir, name: []const u8) Error!?Dir {
    return dir.openDir(runtime.io, name, .{ .follow_symlinks = false, .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => contract.hostFailure(runtime, err),
    };
}

fn openOrCreate(runtime: Runtime, parent: Dir, name: []const u8, options: Options) Error!Dir {
    if (try openDir(runtime, parent, name)) |opened| {
        errdefer opened.close(runtime.io);
        try syncDir(runtime, parent, options.durability);
        return opened;
    }
    parent.createDir(runtime.io, name, options.directory_permissions) catch |err| switch (err) {
        error.PathAlreadyExists => {}, // A concurrent creator may have won. The no-follow open still verifies it.
        else => return contract.hostFailure(runtime, err),
    };
    const opened = (try openDir(runtime, parent, name)) orelse return error.Unavailable;
    errdefer opened.close(runtime.io);
    try syncDir(runtime, parent, options.durability);
    return opened;
}

fn regular(runtime: Runtime, dir: Dir, name: []const u8) Error!?File.Stat {
    const stat = dir.statFile(runtime.io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return contract.hostFailure(runtime, err),
    };
    if (stat.kind != .file) return error.Unavailable;
    return stat;
}

fn openBlob(runtime: Runtime, dir: Dir, name: []const u8) Error!?File {
    if (try regular(runtime, dir, name) == null) return null;
    const file = dir.openFile(runtime.io, name, .{ .follow_symlinks = false, .allow_directory = false }) catch |err| {
        return switch (err) {
            error.FileNotFound => null,
            else => contract.hostFailure(runtime, err),
        };
    };
    errdefer file.close(runtime.io);
    const stat = file.stat(runtime.io) catch |err| return contract.hostFailure(runtime, err);
    if (stat.kind != .file) return error.Unavailable;
    return file;
}

fn readBlob(runtime: Runtime, allocator: Allocator, file: File, limit: std.Io.Limit) Error![]u8 {
    var buffer: [8192]u8 = undefined;
    var reader = file.readerStreaming(runtime.io, &buffer);
    return reader.interface.allocRemaining(allocator, limit) catch |err| contract.hostFailure(runtime, err);
}

fn lockFile(runtime: Runtime, dir: Dir, name: []const u8, options: Options, nonblocking: bool) Error!?File {
    const created = dir.createFile(runtime.io, name, .{
        .exclusive = true,
        .permissions = options.file_permissions,
        .lock = .exclusive,
        .lock_nonblocking = nonblocking,
    }) catch |err| switch (err) {
        error.PathAlreadyExists => null,
        error.WouldBlock => return null,
        else => return contract.hostFailure(runtime, err),
    };
    if (created) |file| return file;
    if (try regular(runtime, dir, name) == null) return error.Unavailable;
    return dir.openFile(runtime.io, name, .{
        .mode = .read_write,
        .follow_symlinks = false,
        .allow_directory = false,
        .lock = .exclusive,
        .lock_nonblocking = nonblocking,
    }) catch |err| switch (err) {
        error.WouldBlock => null,
        else => contract.hostFailure(runtime, err),
    };
}

fn lockPublication(runtime: Runtime, dir: Dir, options: Options) Error!File {
    return (try lockFile(runtime, dir, ".publish.lock", options, false)) orelse error.Unavailable;
}

fn existingMatches(
    runtime: Runtime,
    allocator: Allocator,
    dir: Dir,
    name: []const u8,
    digest: Digest,
    opts: Options,
) Error!bool {
    const existing = (try openBlob(runtime, dir, name)) orelse return false;
    defer existing.close(runtime.io);
    const identity = existing.stat(runtime.io) catch |err| return contract.hostFailure(runtime, err);
    if (opts.max_blob_bytes.toInt()) |limit| {
        if (identity.size > limit) return false;
    }
    const bytes = try readBlob(runtime, allocator, existing, opts.max_blob_bytes);
    defer allocator.free(bytes);
    const measured = try runtime.hash.hash(bytes);
    if (!digest.eql(measured)) return false;
    existing.setTimestampsNow(runtime.io) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => runtime.report(.dedupe_refresh_failed, err),
    };
    if (!try sameFile(runtime, dir, name, identity)) return false;
    try syncFile(runtime, existing, opts.durability);
    try syncDir(runtime, dir, opts.durability);
    return true;
}

fn publish(runtime: Runtime, dir: Dir, name: []const u8, bytes: []const u8, opts: Options) Error!void {
    for (0..16) |_| {
        var random: [16]u8 = undefined;
        runtime.io.random(&random);
        const hex = std.fmt.bytesToHex(random, .lower);
        var buffer: [64 + ".tmp-".len + 32]u8 = undefined;
        const temp = std.fmt.bufPrint(&buffer, "{s}.tmp-{s}", .{ name, &hex }) catch return error.InvalidConfiguration;
        const file = dir.createFile(runtime.io, temp, .{
            .exclusive = true,
            .permissions = opts.file_permissions,
        }) catch |err| switch (err) {
            error.PathAlreadyExists => continue,
            else => return contract.hostFailure(runtime, err),
        };
        defer file.close(runtime.io);
        const identity = file.stat(runtime.io) catch |err| return contract.hostFailure(runtime, err);
        errdefer removeTemp(runtime, dir, temp, identity);
        file.writeStreamingAll(runtime.io, bytes) catch |err| return contract.hostFailure(runtime, err);
        try syncFile(runtime, file, opts.durability);
        if (!try sameFile(runtime, dir, temp, identity)) return error.Unavailable;
        Dir.rename(dir, temp, dir, name, runtime.io) catch |err| return contract.hostFailure(runtime, err);
        if (!try sameFile(runtime, dir, name, identity)) return error.Unavailable;
        try syncDir(runtime, dir, opts.durability);
        return;
    }
    return error.Unavailable;
}

fn sameFile(runtime: Runtime, dir: Dir, name: []const u8, identity: File.Stat) Error!bool {
    const current = (try regular(runtime, dir, name)) orelse return false;
    return current.inode == identity.inode;
}

fn removeTemp(runtime: Runtime, dir: Dir, name: []const u8, identity: File.Stat) void {
    const matching = sameFile(runtime, dir, name, identity) catch |err| {
        runtime.report(.cleanup_failed, err);
        return;
    };
    if (!matching) return;
    dir.deleteFile(runtime.io, name) catch |err| switch (err) {
        error.FileNotFound => {},
        else => runtime.report(.cleanup_failed, err),
    };
}

fn syncDir(runtime: Runtime, dir: Dir, durability: Durability) Error!void {
    const directory: File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
    return syncFile(runtime, directory, durability);
}

fn syncFile(runtime: Runtime, file: File, durability: Durability) Error!void {
    file.sync(runtime.io) catch |err| {
        if (err == error.Canceled) return error.Canceled;
        if (durability == .required) return contract.hostFailure(runtime, err);
        runtime.report(.durability_degraded, err);
    };
}
