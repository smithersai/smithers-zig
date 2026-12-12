//! Scoped execution of a host-configured, literal command from a protected installation.
const std = @import("std");
const builtin = @import("builtin");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const filesystem = @import("filesystem.zig");
const metadata = @import("metadata.zig");
const process_io = @import("process_io.zig");
const process_ledger = @import("process_ledger.zig");
const publication = @import("publication.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Env = std.process.Environ.Map;
pub const Error = process_io.Error;
pub const Port = process_io.Port;
pub const Activation = process_io.Activation;
pub const Prepared = process_io.Prepared;

const max_arguments = 128;
const max_argument_bytes = 64 * 1024;
const max_environment_entries = 128;
const max_environment_bytes = 64 * 1024;
const max_capture_bytes = 4 * 1024 * 1024;
const max_timeout_ns = 300 * std.time.ns_per_s;

const ActivationCwd = struct {
    dir: Dir,
    resource: []const u8,

    fn check(context: *const anyopaque, io: Io) Error!void {
        const cwd: *const ActivationCwd = @ptrCast(@alignCast(context));
        publication.verifyDirectory(cwd.dir, io, cwd.resource) catch |err| return publication.ioError(err);
    }
};

pub const Program = struct {
    /// Immutable host configuration for the adapter lifetime. On POSIX the
    /// executable must be outside the workspace and in a protected system path.
    argv: []const []const u8,
    environment: ?*const Env = null,
};

pub const TrustedProcess = struct {
    root: *const filesystem.LocalFileSystem,
    ceiling: *const capability.CapabilitySet,
    grants: kernel.GrantStore,
    program: Program,
    port: Port = .native,
    tracker: ?process_ledger.Tracker = null,

    /// Exposes the raw host slot. Kernel.Host.spawn requires a separate
    /// filesystem and network confinement implementation.
    pub fn service(process: *TrustedProcess) kernel.ChildProcessSpawner {
        return .{ .context = process, .contained = false, .run = dispatch };
    }

    pub fn run(process: TrustedProcess, allocator: Allocator, io: Io, command: kernel.Command) Error!std.process.RunResult {
        const name = command.cwd orelse ".";
        if (name.len == 0 or std.mem.findScalar(u8, name, 0) != null) return error.InvalidResource;
        const path = try std.fs.path.resolve(allocator, &.{ process.root.rootPath(), name });
        defer allocator.free(path);
        const cwd = try process.root.resolveForRead(allocator, io, path);
        defer cwd.release(cwd.context, io);
        var pinned = command;
        pinned.cwd = null;
        return process.runResolved(allocator, io, cwd, pinned);
    }

    fn runResolved(process: TrustedProcess, allocator: Allocator, io: Io, target: kernel.Target, command: kernel.Command) Error!std.process.RunResult {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.HostUnavailable;
        try process.validate(command);
        const executable = process.program.argv[0];
        _ = try process.root.directoryForSync(allocator, io, target);
        try process.authorize(allocator, io, .@"proc:spawn", executable);
        try process.authorize(allocator, io, .@"fs:read", target.resource);
        const cwd = try process.root.directoryForSync(allocator, io, target);

        const timeout = command.timeout.toDurationFromNow(io) orelse return error.InvalidResource;
        if (timeout.raw.nanoseconds <= 0) return error.TimedOut;
        if (timeout.raw.nanoseconds > max_timeout_ns) return error.ResourceLimit;
        const deadline: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = timeout.raw });
        const pinned = try pinExecutable(io, executable);
        defer pinned.close(io);
        var env = try copyEnvironment(allocator, process.program.environment);
        defer env.deinit();
        publication.verifyDirectory(cwd, io, target.resource) catch |err| return publication.ioError(err);
        const activation_cwd: ActivationCwd = .{ .dir = cwd, .resource = target.resource };
        return process_io.run(allocator, io, process.port, .{
            // Linux can execute the held file. Darwin uses the verified system
            // pathname, whose components are immutable to this process's UID.
            .exe = if (comptime builtin.os.tag == .linux) .{ .file = pinned } else .{ .path = .cwd() },
            .argv = process.program.argv,
            .cwd = .{ .dir = cwd },
            .environ_map = &env,
            .stdin = .ignore,
            .stdout = .pipe,
            .stderr = .pipe,
        }, command, deadline, process.tracker, .{ .context = &activation_cwd, .check = ActivationCwd.check });
    }

    pub fn validate(process: TrustedProcess, command: kernel.Command) Error!void {
        const approved = process.program.argv;
        if (approved.len == 0 or command.cwd != null or command.environment != null or command.timeout == .none)
            return error.InvalidResource;
        if (approved.len > max_arguments or command.stdout_limit > max_capture_bytes or command.stderr_limit > max_capture_bytes)
            return error.ResourceLimit;
        if (command.argv.len != approved.len) return error.PermissionDenied;
        var bytes: usize = 0;
        for (command.argv, approved) |actual, expected| {
            if (std.mem.findScalar(u8, expected, 0) != null) return error.InvalidResource;
            if (!std.mem.eql(u8, actual, expected)) return error.PermissionDenied;
            if (expected.len >= max_argument_bytes - bytes) return error.ResourceLimit;
            bytes += expected.len + 1;
        }
        try filesystem.validateAbsolute(approved[0]);
        if (std.mem.indexOf(u8, approved[0], "//") != null or std.mem.endsWith(u8, approved[0], "/")) return error.InvalidResource;
        if (filesystem.relative(process.root.rootPath(), approved[0]) != null) return error.PermissionDenied;
        if (comptime builtin.os.tag == .macos) {
            // Darwin has no portable execution by descriptor. Restrict native
            // pathname execution to the system tool directories.
            const parent = std.fs.path.dirname(approved[0]) orelse return error.InvalidResource;
            if (!std.mem.eql(u8, parent, "/usr/bin") and !std.mem.eql(u8, parent, "/bin")) return error.ProcessConfinementUnavailable;
        }
    }

    pub fn authorize(process: TrustedProcess, allocator: Allocator, io: Io, action: capability.Action, resource: []const u8) kernel.HostError!void {
        const claim = capability.Capability.init(action, resource) catch return error.InvalidResource;
        if (!process.ceiling.allows(claim)) return error.PermissionDenied;
        return process.grants.check(process.grants.context, allocator, io, claim, .null);
    }

    fn dispatch(context: ?*anyopaque, allocator: Allocator, io: Io, target: kernel.Target, command: kernel.Command) kernel.HostError!std.process.RunResult {
        const process: *const TrustedProcess = @ptrCast(@alignCast(context orelse return error.InvalidResource));
        return process.runResolved(allocator, io, target, command) catch |err| switch (err) {
            error.NotFound, error.SpawnFailed, error.CleanupFailed, error.ProcessIdentityUnavailable, error.ProcessLedgerWriteFailed => error.HostUnavailable,
            error.TimedOut => error.ResourceLimit,
            error.ProcessPreparationUnavailable => error.ProcessConfinementUnavailable,
            inline else => |host_error| host_error,
        };
    }
};

pub fn pinExecutable(io: Io, path: []const u8) Error!File {
    const uid = switch (comptime builtin.os.tag) {
        .linux => std.os.linux.geteuid(),
        .macos => std.c.geteuid(),
        else => return error.HostUnavailable,
    };
    if (uid == 0) return error.ProcessConfinementUnavailable;
    var dir = Dir.openDirAbsolute(io, "/", .{ .follow_symlinks = false }) catch |err| return publication.ioError(err);
    defer dir.close(io);
    var parts = std.mem.tokenizeScalar(u8, path, '/');
    var leaf = parts.next() orelse return error.InvalidResource;
    while (true) {
        const parent = try inspect(io, dir, ".");
        if (parent.kind != .directory or !protected(parent)) return error.PermissionDenied;
        leaf = if (parts.next()) |next| open: {
            const child = dir.openDir(io, leaf, .{ .follow_symlinks = false }) catch |err| return mapPath(err);
            dir.close(io);
            dir = child;
            break :open next;
        } else break;
    }
    const component = std.posix.toPosixPath(leaf) catch return error.ResourceLimit;
    const named = try inspect(io, dir, std.mem.sliceTo(&component, 0));
    if (named.kind != .file or !protected(named) or named.nlink != 1 or named.mode & 0o111 == 0 or named.mode & 0o6000 != 0)
        return error.PermissionDenied;
    const executable = dir.openFile(io, leaf, .{ .follow_symlinks = false, .allow_directory = false }) catch |err| return mapPath(err);
    errdefer executable.close(io);
    const held = try metadata.describeFile(io, executable);
    if (held.kind != .file or !protected(held) or held.nlink != 1 or !std.meta.eql(named.identity, held.identity) or named.mode != held.mode)
        return error.PermissionDenied;
    return executable;
}

fn protected(info: metadata.Info) bool {
    return info.uid == 0 and info.mode & 0o022 == 0;
}

fn inspect(io: Io, parent: Dir, name: [:0]const u8) Error!metadata.Info {
    const probe = metadata.Probe.native;
    return (try probe.stat(probe.context, io, parent, name)) orelse error.NotFound;
}

pub fn copyEnvironment(allocator: Allocator, source: ?*const Env) Error!Env {
    var env: Env = .init(allocator);
    errdefer env.deinit();
    if (source) |configured| {
        if (configured.count() > max_environment_entries) return error.ResourceLimit;
        var bytes: usize = 0;
        var entries = configured.iterator();
        while (entries.next()) |entry| {
            const key = entry.key_ptr.*;
            const value = entry.value_ptr.*;
            if (key.len == 0 or std.mem.findAny(u8, key, "=\x00") != null or std.mem.findScalar(u8, value, 0) != null)
                return error.InvalidResource;
            if (key.len > max_environment_bytes - bytes or value.len > max_environment_bytes - bytes - key.len)
                return error.ResourceLimit;
            bytes += key.len + value.len;
            try env.put(key, value);
        }
    }
    return env;
}

fn mapPath(err: anyerror) Error {
    return switch (err) {
        error.FileNotFound => error.NotFound,
        error.NotDir, error.IsDir, error.SymLinkLoop => error.PermissionDenied,
        else => publication.ioError(err),
    };
}
