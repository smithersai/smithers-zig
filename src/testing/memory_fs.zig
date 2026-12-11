//! Isolated in-memory POSIX filesystem for the deterministic TestHost.
const std = @import("std");
const canonical = @import("../canonical.zig");
const kernel = @import("../kernel.zig");
const test_process = @import("test_process.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const PlatformError = Allocator.Error || Io.Cancelable || error{
    NotFound,
    AlreadyExists,
    BadResource,
    BadArgument,
    PermissionDenied,
    DirectoryNotEmpty,
    ResourceLimit,
    FileSystemClosed,
};

pub const Options = struct {
    max_entries: usize = 4096,
    max_file_bytes: usize = 8 * 1024 * 1024,
    max_total_file_bytes: usize = 32 * 1024 * 1024,
    max_path_bytes: usize = 4096,
    max_concurrent_reads: usize = 16,
};

pub const Seed = struct { path: []const u8, bytes: []const u8 };
pub const Kind = enum { file, directory };
pub const Info = struct {
    kind: Kind,
    size: usize,
    mode: u16,
    mtime_ms: i64 = 0,
    symbolic_link: bool = false,
};

pub const DirectoryListing = struct {
    allocator: Allocator,
    names: [][]const u8,

    pub fn deinit(listing: *DirectoryListing) void {
        for (listing.names) |name| listing.allocator.free(name);
        listing.allocator.free(listing.names);
        listing.* = undefined;
    }
};

pub const Unsupported = enum {
    chmod,
    chown,
    copy,
    copyFile,
    glob,
    link,
    symlink,
    readLink,
    open,
    truncate,
    sink,
    watch,
    rename,
    utimes,
    makeTempDirectory,
    makeTempDirectoryScoped,
    makeTempFile,
    makeTempFileScoped,
};

pub fn unsupported(_: Unsupported) error{PermissionDenied} {
    return error.PermissionDenied;
}

pub const WriteFlag = enum {
    truncate,
    append,
    create_exclusive,
    append_exclusive,

    pub fn parse(flag: []const u8) error{BadArgument}!WriteFlag {
        if (flag.len == 0 or flag.len > 3 or (flag[0] != 'w' and flag[0] != 'a')) return error.BadArgument;
        const exclusive = flag.len > 1 and flag[1] == 'x';
        const rest = flag[if (exclusive) @as(usize, 2) else 1..];
        if (rest.len != 0 and !std.mem.eql(u8, rest, "+")) return error.BadArgument;
        if (exclusive) return if (flag[0] == 'a') .append_exclusive else .create_exclusive;
        return if (flag[0] == 'a') .append else .truncate;
    }
};

pub const StreamOptions = struct {
    offset: usize = 0,
    bytes_to_read: usize = std.math.maxInt(usize),
    chunk_size: usize = 64 * 1024,
};

pub const ChunkSink = struct {
    context: ?*anyopaque,
    write: *const fn (?*anyopaque, Io, []const u8) anyerror!void,
};

const Blob = struct {
    allocator: Allocator,
    bytes: []u8,
    references: usize = 1,

    fn create(allocator: Allocator, before: []const u8, input: []const u8) Allocator.Error!*Blob {
        const blob = try allocator.create(Blob);
        errdefer allocator.destroy(blob);
        const bytes = try allocator.alloc(u8, before.len + input.len);
        @memcpy(bytes[0..before.len], before);
        @memcpy(bytes[before.len..], input);
        blob.* = .{ .allocator = allocator, .bytes = bytes };
        return blob;
    }

    fn retain(blob: *Blob) void {
        blob.references += 1;
    }

    fn release(blob: *Blob) void {
        blob.references -= 1;
        if (blob.references != 0) return;
        const allocator = blob.allocator;
        allocator.free(blob.bytes);
        allocator.destroy(blob);
    }
};

const Node = union(Kind) {
    file: *Blob,
    directory,

    fn release(node: Node) void {
        if (node == .file) node.file.release();
    }
};

const Nodes = std.array_hash_map.String(Node);

/// A host-owned mount with no ambient filesystem references. Hold it at a
/// stable address while adapters are borrowed. Finish concurrent callers
/// before deinitializing it.
pub const MemoryFs = struct {
    allocator: Allocator,
    io: Io,
    options: Options,
    mutex: Io.Mutex = .init,
    nodes: Nodes = .empty,
    total_file_bytes: usize = 0,
    active_reads: usize = 0,
    closed: bool = false,

    pub fn init(allocator: Allocator, io: Io, seeds: []const Seed, options: Options) PlatformError!MemoryFs {
        var fs: MemoryFs = .{ .allocator = allocator, .io = io, .options = options };
        errdefer fs.deinit();
        if (options.max_entries < 2 or options.max_path_bytes < "/tmp".len or seeds.len > options.max_entries) return error.ResourceLimit;
        try fs.addDirectory("/");
        try fs.addDirectory("/tmp");
        for (seeds) |seed| {
            try io.checkCancel();
            const path = try normalize(allocator, seed.path, options.max_path_bytes);
            defer allocator.free(path);
            try fs.makeDirectoryCanonical(parent(path), true);
            try fs.writeCanonical(path, seed.bytes, .truncate);
        }
        return fs;
    }

    pub fn close(fs: *MemoryFs) void {
        fs.mutex.lockUncancelable(fs.io);
        defer fs.mutex.unlock(fs.io);
        fs.closed = true;
    }

    pub fn deinit(fs: *MemoryFs) void {
        fs.close();
        for (fs.nodes.keys(), fs.nodes.values()) |key, node| {
            fs.allocator.free(key);
            node.release();
        }
        fs.nodes.deinit(fs.allocator);
        fs.* = undefined;
    }

    pub fn stat(fs: *MemoryFs, path: []const u8) PlatformError!Info {
        const key = try fs.normalizeKey(path);
        defer fs.allocator.free(key);
        try fs.lock();
        defer fs.mutex.unlock(fs.io);
        return switch (try fs.get(key)) {
            .file => |file| .{ .kind = .file, .size = file.bytes.len, .mode = 0o100644 },
            .directory => .{ .kind = .directory, .size = 0, .mode = 0o040755 },
        };
    }

    pub fn exists(fs: *MemoryFs, path: []const u8) PlatformError!bool {
        _ = fs.stat(path) catch |err| switch (err) {
            error.NotFound => return false,
            else => return err,
        };
        return true;
    }

    pub const Access = struct { readable: bool = false, writable: bool = false };

    pub fn access(fs: *MemoryFs, path: []const u8, requested: Access) PlatformError!void {
        const info = try fs.stat(path);
        if (requested.readable and info.mode & 0o444 == 0 or requested.writable and info.mode & 0o222 == 0) return error.PermissionDenied;
    }

    pub fn realPath(fs: *MemoryFs, allocator: Allocator, path: []const u8) PlatformError![]u8 {
        const key_path = try normalize(allocator, path, fs.options.max_path_bytes);
        errdefer allocator.free(key_path);
        try fs.lock();
        defer fs.mutex.unlock(fs.io);
        _ = try fs.get(key_path);
        return key_path;
    }

    pub fn readFile(fs: *MemoryFs, allocator: Allocator, path: []const u8, limit: usize) PlatformError![]u8 {
        const key_path = try fs.normalizeKey(path);
        defer fs.allocator.free(key_path);
        const blob = try fs.pin(key_path);
        defer fs.unpin(blob);
        if (blob.bytes.len > limit) return error.ResourceLimit;
        return allocator.dupe(u8, blob.bytes);
    }

    /// Hold a file snapshot for the stream's lifetime. The sink may replace
    /// the path during a callback, and later chunks still come from this read.
    pub fn stream(fs: *MemoryFs, path: []const u8, options: StreamOptions, sink: ChunkSink) anyerror!void {
        if (options.chunk_size == 0 or options.chunk_size > 64 * 1024 * 1024) return error.BadArgument;
        const key_path = try fs.normalizeKey(path);
        defer fs.allocator.free(key_path);
        const blob = try fs.pin(key_path);
        defer fs.unpin(blob);
        var pos = @min(options.offset, blob.bytes.len);
        const end = pos + @min(blob.bytes.len - pos, options.bytes_to_read);
        while (pos < end) {
            try fs.io.checkCancel();
            const next = pos + @min(end - pos, options.chunk_size);
            try sink.write(sink.context, fs.io, blob.bytes[pos..next]);
            pos = next;
        }
    }

    pub fn writeFile(fs: *MemoryFs, path: []const u8, bytes: []const u8, flag: WriteFlag) PlatformError!void {
        const key_path = try fs.normalizeKey(path);
        defer fs.allocator.free(key_path);
        try fs.lock();
        defer fs.mutex.unlock(fs.io);
        return fs.writeCanonical(key_path, bytes, flag);
    }

    pub fn makeDirectory(fs: *MemoryFs, path: []const u8, recursive: bool) PlatformError!void {
        const key_path = try fs.normalizeKey(path);
        defer fs.allocator.free(key_path);
        try fs.lock();
        defer fs.mutex.unlock(fs.io);
        return fs.makeDirectoryCanonical(key_path, recursive);
    }

    pub fn readDirectory(fs: *MemoryFs, allocator: Allocator, path: []const u8, recursive: bool) PlatformError!DirectoryListing {
        const key_path = try fs.normalizeKey(path);
        defer fs.allocator.free(key_path);
        try fs.lock();
        defer fs.mutex.unlock(fs.io);
        if (try fs.get(key_path) != .directory) return error.BadResource;
        var names: std.ArrayList([]const u8) = .empty;
        defer names.deinit(allocator);
        errdefer for (names.items) |name| allocator.free(name);
        for (fs.nodes.keys()) |candidate| {
            try fs.io.checkCancel();
            const relative = childPath(key_path, candidate) orelse continue;
            if (!recursive and std.mem.findScalar(u8, relative, '/') != null) continue;
            try names.ensureUnusedCapacity(allocator, 1);
            names.appendAssumeCapacity(try allocator.dupe(u8, relative));
        }
        std.mem.sort([]const u8, names.items, {}, bySegments);
        return .{ .allocator = allocator, .names = try names.toOwnedSlice(allocator) };
    }

    pub const RemoveOptions = struct { force: bool = false, recursive: bool = false };

    pub fn remove(fs: *MemoryFs, path: []const u8, options: RemoveOptions) PlatformError!void {
        const key_path = try fs.normalizeKey(path);
        defer fs.allocator.free(key_path);
        try fs.lock();
        defer fs.mutex.unlock(fs.io);
        const entry = fs.nodes.get(key_path) orelse {
            if (options.force) return;
            return error.NotFound;
        };
        if (entry == .directory and !options.recursive) {
            for (fs.nodes.keys()) |candidate| {
                if (childPath(key_path, candidate) != null) return error.DirectoryNotEmpty;
            }
        }
        var index: usize = 0;
        while (index < fs.nodes.count()) {
            const candidate = fs.nodes.keys()[index];
            if (std.mem.eql(u8, key_path, candidate) or (options.recursive and childPath(key_path, candidate) != null)) {
                const node = fs.nodes.values()[index];
                fs.nodes.swapRemoveAt(index);
                if (node == .file) fs.total_file_bytes -= node.file.bytes.len;
                fs.allocator.free(candidate);
                node.release();
            } else {
                index += 1;
            }
        }
    }

    pub fn service(fs: *MemoryFs) kernel.FileSystem {
        return .{ .context = fs, .resolve = resolveKernel, .read = readKernel, .write = writeKernel };
    }

    pub fn workingDirectory(fs: *MemoryFs) test_process.WorkingDirectory {
        return .{ .context = fs, .check = checkDirectory };
    }

    fn addDirectory(fs: *MemoryFs, path: []const u8) PlatformError!void {
        if (fs.nodes.count() == fs.options.max_entries) return error.ResourceLimit;
        const copied = try fs.allocator.dupe(u8, path);
        errdefer fs.allocator.free(copied);
        try fs.nodes.put(fs.allocator, copied, .directory);
    }

    fn makeDirectoryCanonical(fs: *MemoryFs, path: []const u8, recursive: bool) PlatformError!void {
        if (!recursive) {
            if (fs.nodes.contains(path)) return error.AlreadyExists;
            if (try fs.get(parent(path)) != .directory) return error.BadResource;
            return fs.addDirectory(path);
        }
        if (path.len == 1) return;
        var pending: std.ArrayList([]const u8) = .empty;
        defer pending.deinit(fs.allocator);
        errdefer for (pending.items) |staged| fs.allocator.free(staged);
        var index: usize = 1;
        while (index <= path.len) : (index += 1) {
            if (index < path.len and path[index] != '/') continue;
            const segment = path[0..index];
            if (fs.nodes.get(segment)) |node| {
                if (node == .directory) continue;
                return if (index == path.len) error.AlreadyExists else error.BadResource;
            }
            if (pending.items.len == fs.options.max_entries - fs.nodes.count()) return error.ResourceLimit;
            try pending.ensureUnusedCapacity(fs.allocator, 1);
            pending.appendAssumeCapacity(try fs.allocator.dupe(u8, segment));
        }
        try fs.nodes.ensureUnusedCapacity(fs.allocator, pending.items.len);
        for (pending.items) |staged| fs.nodes.putAssumeCapacity(staged, .directory);
    }

    fn writeCanonical(fs: *MemoryFs, path: []const u8, bytes: []const u8, flag: WriteFlag) PlatformError!void {
        const slot = fs.nodes.getPtr(path);
        if (slot != null and (flag == .create_exclusive or flag == .append_exclusive)) return error.AlreadyExists;
        const previous = if (slot) |entry| switch (entry.*) {
            .directory => return error.BadResource,
            .file => |file| file,
        } else null;
        if (try fs.get(parent(path)) != .directory) return error.BadResource;
        const old_len = if (previous) |blob| blob.bytes.len else 0;
        const before: []const u8 = if (flag == .append and previous != null) previous.?.bytes else "";
        const size = std.math.add(usize, before.len, bytes.len) catch return error.ResourceLimit;
        const remaining = fs.options.max_total_file_bytes - (fs.total_file_bytes - old_len);
        if (size > fs.options.max_file_bytes or size > remaining) return error.ResourceLimit;
        if (slot == null and fs.nodes.count() == fs.options.max_entries) return error.ResourceLimit;
        const blob = try Blob.create(fs.allocator, before, bytes);
        errdefer blob.release();
        if (slot) |entry| {
            entry.* = .{ .file = blob };
            previous.?.release();
        } else {
            const copied = try fs.allocator.dupe(u8, path);
            errdefer fs.allocator.free(copied);
            try fs.nodes.put(fs.allocator, copied, .{ .file = blob });
        }
        fs.total_file_bytes = fs.total_file_bytes - old_len + size;
    }

    fn pin(fs: *MemoryFs, path: []const u8) PlatformError!*Blob {
        try fs.lock();
        defer fs.mutex.unlock(fs.io);
        const entry = try fs.get(path);
        // TestHost's Browser adapter exposes a directory opened as a file as NotFound.
        if (entry != .file) return error.NotFound;
        if (fs.active_reads == fs.options.max_concurrent_reads) return error.ResourceLimit;
        entry.file.retain();
        fs.active_reads += 1;
        return entry.file;
    }

    fn unpin(fs: *MemoryFs, blob: *Blob) void {
        fs.mutex.lockUncancelable(fs.io);
        defer fs.mutex.unlock(fs.io);
        blob.release();
        fs.active_reads -= 1;
    }

    fn normalizeKey(fs: *MemoryFs, path: []const u8) PlatformError![]u8 {
        return normalize(fs.allocator, path, fs.options.max_path_bytes);
    }

    fn get(fs: *MemoryFs, path: []const u8) PlatformError!Node {
        return fs.nodes.get(path) orelse error.NotFound;
    }

    fn lock(fs: *MemoryFs) PlatformError!void {
        try fs.mutex.lock(fs.io);
        if (fs.closed) {
            fs.mutex.unlock(fs.io);
            return error.FileSystemClosed;
        }
    }

    const PinnedPath = struct { fs: *MemoryFs, allocator: Allocator, path: []u8, access: kernel.FileSystem.Access };

    fn resolveKernel(context: ?*anyopaque, allocator: Allocator, io: Io, root: []const u8, absolute: []const u8, requested: kernel.FileSystem.Access) kernel.HostError!kernel.Target {
        try io.checkCancel();
        const fs: *MemoryFs = @ptrCast(@alignCast(context.?));
        if (!std.mem.startsWith(u8, root, "/") or !std.mem.startsWith(u8, absolute, "/")) return error.InvalidResource;
        const base = normalize(allocator, root, fs.options.max_path_bytes) catch |err| return hostError(err);
        defer allocator.free(base);
        const path = normalize(allocator, absolute, fs.options.max_path_bytes) catch |err| return hostError(err);
        errdefer allocator.free(path);
        if (!std.mem.eql(u8, base, path) and childPath(base, path) == null) return error.PermissionDenied;
        const pinned = try allocator.create(PinnedPath);
        pinned.* = .{ .fs = fs, .allocator = allocator, .path = path, .access = requested };
        return .{ .resource = path, .context = pinned, .release = releaseKernelPath };
    }

    fn releaseKernelPath(context: ?*anyopaque, _: Io) void {
        const pinned: *PinnedPath = @ptrCast(@alignCast(context.?));
        pinned.allocator.free(pinned.path);
        pinned.allocator.destroy(pinned);
    }

    fn readKernel(context: ?*anyopaque, allocator: Allocator, io: Io, target: kernel.Target, limit: usize) kernel.HostError![]u8 {
        try io.checkCancel();
        const pinned = try kernelPath(context, target, .read);
        return pinned.fs.readFile(allocator, pinned.path, limit) catch |err| hostError(err);
    }

    fn writeKernel(context: ?*anyopaque, io: Io, target: kernel.Target, bytes: []const u8) kernel.HostError!void {
        try io.checkCancel();
        const pinned = try kernelPath(context, target, .write);
        return pinned.fs.writeFile(pinned.path, bytes, .truncate) catch |err| hostError(err);
    }

    fn kernelPath(context: ?*anyopaque, target: kernel.Target, requested: kernel.FileSystem.Access) kernel.HostError!*PinnedPath {
        if (target.release != &releaseKernelPath) return error.InvalidResource;
        const pinned: *PinnedPath = @ptrCast(@alignCast(target.context orelse return error.InvalidResource));
        if (context != @as(*anyopaque, @ptrCast(pinned.fs)) or pinned.access != requested or
            !std.mem.eql(u8, pinned.path, target.resource)) return error.InvalidResource;
        return pinned;
    }

    fn checkDirectory(context: ?*anyopaque, _: Io, path: []const u8) test_process.Error!void {
        const fs: *MemoryFs = @ptrCast(@alignCast(context.?));
        if (!std.mem.startsWith(u8, path, "/")) return error.InvalidWorkingDirectory;
        const info = fs.stat(path) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            error.ResourceLimit => error.ProcessLimit,
            else => error.InvalidWorkingDirectory,
        };
        if (info.kind != .directory) return error.InvalidWorkingDirectory;
    }
};

fn hostError(err: PlatformError) kernel.HostError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.PermissionDenied => error.PermissionDenied,
        error.ResourceLimit => error.ResourceLimit,
        error.FileSystemClosed => error.HostUnavailable,
        else => error.InvalidResource,
    };
}

pub fn normalize(allocator: Allocator, path: []const u8, limit: usize) PlatformError![]u8 {
    if (path.len > limit) return error.ResourceLimit;
    if (std.mem.findScalar(u8, path, 0) != null or !std.unicode.utf8ValidateSlice(path)) return error.BadArgument;
    const value = try std.fs.path.resolveAllocPosix(allocator, &.{ "/", path });
    errdefer allocator.free(value);
    if (value.len > limit) return error.ResourceLimit;
    return value;
}

fn parent(path: []const u8) []const u8 {
    const slash = std.mem.findScalarLast(u8, path, '/') orelse return "/";
    return if (slash == 0) "/" else path[0..slash];
}

fn childPath(parent_path: []const u8, candidate: []const u8) ?[]const u8 {
    if (candidate.len <= parent_path.len or !std.mem.startsWith(u8, candidate, parent_path)) return null;
    if (parent_path.len == 1) return candidate[1..];
    if (candidate[parent_path.len] != '/') return null;
    return candidate[parent_path.len + 1 ..];
}

fn bySegments(_: void, first: []const u8, second: []const u8) bool {
    var left = std.mem.splitScalar(u8, first, '/');
    var right = std.mem.splitScalar(u8, second, '/');
    while (left.next()) |a| {
        const b = right.next() orelse return false;
        if (!std.mem.eql(u8, a, b)) return canonical.utf16LessThan(a, b);
    }
    return right.next() != null;
}

test {
    _ = @import("memory_fs_conformance.zig");
}
