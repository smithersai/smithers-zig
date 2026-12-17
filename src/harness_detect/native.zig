//! Native composition of the pinned HarnessHost reads and version query.
const std = @import("std");
const builtin = @import("builtin");
const detect = @import("../harness_detect.zig");
const kernel = @import("../kernel.zig");
const platform_node = @import("../platform_node.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const LocalFileSystem = platform_node.LocalFileSystem;

pub const max_directory_entries = 4_096;
const max_probe_env_bytes = 64 * 1024;
const max_installation_links = 16;

pub const AccountReads = struct {
    context: ?*anyopaque,
    exists: *const fn (?*anyopaque, Io, []const u8) detect.HostError!bool,
    read: *const fn (?*anyopaque, Allocator, Io, []const u8, usize) detect.HostError!?[]const u8,
};

/// Explicit account file grants are independent of executable discovery roots.
/// The host retains both the roots and the granted names for this service.
pub const AccountFiles = struct {
    allocator: Allocator,
    roots: []const *LocalFileSystem,
    paths: []const []const u8,

    pub fn service(files: *AccountFiles) AccountReads {
        return .{ .context = files, .exists = exists, .read = read };
    }

    fn granted(files: *const AccountFiles, path: []const u8) bool {
        for (files.paths) |allowed| if (std.mem.eql(u8, allowed, path)) return true;
        return false;
    }

    fn exists(context: ?*anyopaque, io: Io, path: []const u8) detect.HostError!bool {
        const files: *const AccountFiles = @ptrCast(@alignCast(context orelse return error.HostUnavailable));
        if (!files.granted(path)) return false;
        const root = selectRoot(files.roots, path) catch |err| return map(err);
        const fs = root.service();
        const pinned = fs.resolve(fs.context, files.allocator, io, root.rootPath(), path, .read) catch |err| return map(err);
        defer pinned.release(pinned.context, io);
        _ = platform_node.pinnedFile(pinned) catch return false;
        return true;
    }

    fn read(context: ?*anyopaque, allocator: Allocator, io: Io, path: []const u8, limit: usize) detect.HostError!?[]const u8 {
        const files: *const AccountFiles = @ptrCast(@alignCast(context orelse return error.HostUnavailable));
        if (!files.granted(path)) return null;
        const root = selectRoot(files.roots, path) catch |err| return map(err);
        const fs = root.service();
        const pinned = fs.resolve(fs.context, allocator, io, root.rootPath(), path, .read) catch |err| return map(err);
        defer pinned.release(pinned.context, io);
        return fs.read(fs.context, allocator, io, pinned, @min(limit, detect.credential_max_bytes)) catch |err| switch (err) {
            error.ResourceLimit => null,
            else => return map(err),
        };
    }
};

/// The backend confines the child and its descendants, honors the deadline
/// through cleanup, and uses both the executable and working directory pins.
/// An isolated backend can provide a clean working directory to the guest.
/// Standard input and error are discarded. The owned result keeps stdout
/// within its limit and returns an empty stderr slice.
pub const VersionProcess = struct {
    context: ?*anyopaque,
    contained: bool,
    run: *const fn (?*anyopaque, Allocator, Io, kernel.Target, kernel.Target, kernel.Command) kernel.HostError!std.process.RunResult,
};

pub const Host = struct {
    /// Detection can allocate version requests concurrently.
    allocator: Allocator,
    /// Trusted root bindings remain alive for the duration of detection.
    roots: []const *LocalFileSystem,
    home: []const u8,
    environment: []const detect.Env,
    accounts: ?AccountReads = null,
    process: ?VersionProcess = null,
    probe_directory: ?[]const u8 = null,

    pub fn service(self: *Host) detect.HarnessHost {
        return .{
            .context = self,
            .env = self.environment,
            .home = self.home,
            .platform = nativePlatform(),
            .list_dir = listDir,
            .is_file = isFile,
            .account_is_file = accountExists,
            .read_text = accountText,
            .version = version,
        };
    }

    fn open(self: Host, allocator: Allocator, io: Io, path: []const u8) kernel.HostError!kernel.Target {
        const selected = try selectRoot(self.roots, path);
        const fs = selected.service();
        return fs.resolve(fs.context, allocator, io, selected.rootPath(), path, .read);
    }

    fn openInstallation(self: Host, allocator: Allocator, io: Io, initial: []const u8) kernel.HostError!kernel.Target {
        var current = initial;
        var owned: ?[]u8 = null;
        defer if (owned) |path| allocator.free(path);
        for (0..max_installation_links) |_| {
            if (self.open(allocator, io, current)) |opened| {
                return opened;
            } else |err| {
                if (err != error.PermissionDenied) return err;
            }
            const resolved = try self.readInstallationLink(allocator, io, current);
            if (owned) |path| allocator.free(path);
            owned = resolved;
            current = resolved;
        }
        return self.open(allocator, io, current);
    }

    /// Inspect one link name beneath an authorized, pinned parent. Its target
    /// is only a new candidate for the same containment resolver.
    fn readInstallationLink(self: Host, allocator: Allocator, io: Io, path: []const u8) kernel.HostError![]u8 {
        const parent_name = std.fs.path.dirname(path) orelse return error.PermissionDenied;
        const leaf_name = std.fs.path.basename(path);
        if (leaf_name.len == 0 or std.mem.eql(u8, leaf_name, ".") or std.mem.eql(u8, leaf_name, ".."))
            return error.PermissionDenied;
        const parent = try self.open(allocator, io, parent_name);
        defer parent.release(parent.context, io);
        const directory = try platform_node.pinnedDirectory(parent);
        const before = directory.statFile(io, leaf_name, .{ .follow_symlinks = false }) catch |err| return filesystemError(err);
        if (before.kind != .sym_link or before.nlink != 1) return error.PermissionDenied;
        var buffer: [Io.Dir.max_path_bytes]u8 = undefined;
        const size = directory.readLink(io, leaf_name, &buffer) catch |err| return filesystemError(err);
        const after = directory.statFile(io, leaf_name, .{ .follow_symlinks = false }) catch |err| return filesystemError(err);
        if (after.kind != .sym_link or after.nlink != 1 or before.inode != after.inode or before.size != after.size or
            before.mtime.nanoseconds != after.mtime.nanoseconds or before.ctime.nanoseconds != after.ctime.nanoseconds)
            return error.PermissionDenied;
        const link = buffer[0..size];
        if (!safeLinkComponents(link)) return error.PermissionDenied;
        return detect.path(allocator, nativePlatform(), &.{ parent.resource, link });
    }
};

fn selectRoot(roots: []const *LocalFileSystem, path: []const u8) kernel.HostError!*LocalFileSystem {
    if (!detect.absolute(nativePlatform(), path)) return error.InvalidResource;
    var allowed: ?*LocalFileSystem = null;
    for (roots) |root| {
        const prefix = root.rootPath();
        if (!contains(prefix, path)) continue;
        if (allowed) |existing| {
            if (existing.rootPath().len >= prefix.len) continue;
        }
        allowed = root;
    }
    return allowed orelse error.PermissionDenied;
}

fn listDir(context: ?*anyopaque, allocator: Allocator, io: Io, path: []const u8) detect.HostError![]const []const u8 {
    const self = try fromContext(context);
    const target = self.open(allocator, io, path) catch |err| return map(err);
    defer target.release(target.context, io);
    const pinned = platform_node.pinnedDirectory(target) catch |err| return map(err);
    const cursor = pinned.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false }) catch |err| return map(err);
    defer cursor.close(io);
    var entries: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (entries.items) |name| allocator.free(name);
        entries.deinit(allocator);
    }
    var iterator = cursor.iterate();
    while (iterator.next(io) catch |err| return map(err)) |entry| {
        if (entries.items.len == max_directory_entries) return error.HostUnavailable;
        const name = try allocator.dupe(u8, entry.name);
        errdefer allocator.free(name);
        try entries.append(allocator, name);
    }
    return entries.toOwnedSlice(allocator);
}

fn isFile(context: ?*anyopaque, io: Io, path: []const u8) detect.HostError!bool {
    const self = try fromContext(context);
    const target = self.openInstallation(self.allocator, io, path) catch |err| return map(err);
    defer target.release(target.context, io);
    _ = platform_node.pinnedFile(target) catch return false;
    return true;
}

fn accountExists(context: ?*anyopaque, io: Io, path: []const u8) detect.HostError!bool {
    const self = try fromContext(context);
    const accounts = self.accounts orelse return false;
    if (!detect.absolute(nativePlatform(), path)) return false;
    try io.checkCancel();
    return accounts.exists(accounts.context, io, path);
}

fn accountText(context: ?*anyopaque, allocator: Allocator, io: Io, path: []const u8, limit: usize) detect.HostError!?[]const u8 {
    const self = try fromContext(context);
    const accounts = self.accounts orelse return null;
    if (!detect.absolute(nativePlatform(), path)) return null;
    try io.checkCancel();
    const bounded = @min(limit, detect.credential_max_bytes);
    const bytes = (try accounts.read(accounts.context, allocator, io, path, bounded)) orelse return null;
    return if (bytes.len <= bounded) bytes else null;
}

fn version(
    context: ?*anyopaque,
    io: Io,
    binary: []const u8,
    _: []const detect.Env,
    timeout_ms: u32,
    output: []u8,
) detect.HostError!?usize {
    const self = try fromContext(context);
    const runner = self.process orelse return null;
    const current = self.probe_directory orelse return null;
    if (!runner.contained or timeout_ms == 0 or output.len == 0) return null;
    try io.checkCancel();
    const allowed_time = Io.Duration.fromMilliseconds(@min(timeout_ms, detect.version_timeout_ms));
    const deadline = Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .raw = allowed_time, .clock = .awake });

    var scratch: std.heap.ArenaAllocator = .init(self.allocator);
    defer scratch.deinit();
    const allocator = scratch.allocator();
    const executable = self.openInstallation(allocator, io, binary) catch |err| return map(err);
    defer executable.release(executable.context, io);
    _ = platform_node.pinnedFile(executable) catch return null;
    const cwd = self.open(allocator, io, current) catch |err| return map(err);
    defer cwd.release(cwd.context, io);
    _ = platform_node.pinnedDirectory(cwd) catch return null;

    var environment = std.process.Environ.Map.init(allocator);
    defer environment.deinit();
    // Use the environment granted when binding the service. The callback
    // cannot replace PATH or add credentials through its invocation data.
    const filtered = try detect.probeEnv(allocator, self.environment, nativePlatform());
    var env_bytes: usize = 0;
    for (filtered) |entry| {
        if (std.mem.findScalar(u8, entry.value, 0) != null) return null;
        env_bytes +|= entry.name.len +| entry.value.len +| 2;
        if (env_bytes > max_probe_env_bytes) return null;
        try environment.put(entry.name, entry.value);
    }
    const limit = @min(output.len, detect.version_max_output);
    if (elapsed(io, deadline)) return null;
    const result = runner.run(runner.context, allocator, io, executable, cwd, .{
        .argv = &.{ binary, "--version" },
        .environment = &environment,
        .stdout_limit = limit,
        .stderr_limit = 0,
        .timeout = .{ .deadline = deadline },
    }) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |failure| return failure,
        else => return null,
    };
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);
    try io.checkCancel();
    if (!result.term.success() or result.stdout.len > limit or result.stderr.len != 0 or elapsed(io, deadline)) return null;
    @memcpy(output[0..result.stdout.len], result.stdout);
    return result.stdout.len;
}

fn elapsed(io: Io, deadline: Io.Clock.Timestamp) bool {
    return Io.Clock.Timestamp.now(io, .awake).durationTo(deadline).raw.nanoseconds <= 0;
}

fn contains(root: []const u8, path: []const u8) bool {
    if (std.mem.eql(u8, path, root) or std.mem.eql(u8, root, "/")) return true;
    return path.len > root.len and std.mem.startsWith(u8, path, root) and path[root.len] == '/';
}

fn safeLinkComponents(path: []const u8) bool {
    if (path.len == 0 or path[path.len - 1] == '/' or std.mem.findScalar(u8, path, 0) != null) return false;
    const leaf = std.fs.path.basename(path);
    if (std.mem.eql(u8, leaf, ".") or std.mem.eql(u8, leaf, "..")) return false;
    var named_component = false;
    var components = std.mem.tokenizeScalar(u8, path, '/');
    while (components.next()) |part| {
        if (std.mem.eql(u8, part, ".")) continue;
        if (std.mem.eql(u8, part, "..")) {
            // Collapsing an interior ".." would skip checking the component
            // it removes, which can change meaning if that component is a link.
            if (named_component) return false;
        } else named_component = true;
    }
    return named_component;
}

fn nativePlatform() detect.Platform {
    return if (builtin.os.tag == .macos) .darwin else .posix;
}

fn fromContext(context: ?*anyopaque) detect.HostError!*const Host {
    return @ptrCast(@alignCast(context orelse return error.HostUnavailable));
}

fn map(err: anyerror) detect.HostError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.HostUnavailable,
    };
}

fn filesystemError(err: anyerror) kernel.HostError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.PermissionDenied,
    };
}
