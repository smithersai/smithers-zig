//! Operator composition for the pinned flows-backup entry point.
const std = @import("std");
const builtin = @import("builtin");
const recovery = @import("engine_store_upstream/disaster_recovery.zig");
const runs = @import("run_store_upstream.zig");
const db = @import("database.zig");
const sqlite = @import("database_sqlite.zig");
const artifacts = @import("artifacts.zig");
const crypto = @import("crypto.zig");
const calendar = @import("triggers/calendar.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const Error = recovery.Error || Io.Writer.Error || error{UnsupportedBackend};
const directory_mode: Dir.Permissions = if (@hasDecl(Dir.Permissions, "fromMode")) .fromMode(0o700) else .default_dir;

pub const help =
    \\Usage: smithers-zig flows-backup backup <database-file> <backup-directory> [objects-directory]
    \\                                       --sqlite-library <absolute library> [--max-file-size <bytes>]
    \\       smithers-zig flows-backup verify <backup-directory> [--max-file-size <bytes>]
    \\       smithers-zig flows-backup restore <backup-directory> <target-directory>
    \\                                        --sqlite-library <absolute library> [--max-file-size <bytes>]
    \\The default file limit is 512 MiB. Targets must be empty or absent.
    \\Store paths may be absolute or relative to the current directory. Symbolic links and parent traversal are refused.
    \\
;

const Command = union(enum) {
    backup: struct { database: []const u8, target: []const u8, objects: ?[]const u8 },
    verify: []const u8,
    restore: struct { backup: []const u8, target: []const u8 },
};

const Arguments = struct {
    command: Command,
    sqlite_library: ?[]const u8,
    limits: recovery.Limits,

    fn parse(args: []const []const u8) Error!Arguments {
        if (args.len == 0) return error.InvalidOptions;
        var positional: usize = 1;
        while (positional < args.len and !std.mem.startsWith(u8, args[positional], "--")) : (positional += 1) {
            if (!validPath(args[positional])) return error.InvalidOptions;
        }
        var library: ?[]const u8 = null;
        var max_bytes: ?u64 = null;
        var index = positional;
        while (index < args.len) : (index += 2) {
            if (index + 1 == args.len) return error.InvalidOptions;
            const value = args[index + 1];
            if (same(args[index], "--max-file-size")) {
                if (max_bytes != null or value.len == 0) return error.InvalidOptions;
                for (value) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidOptions;
                max_bytes = std.fmt.parseInt(u64, value, 10) catch return error.InvalidOptions;
            } else if (same(args[index], "--sqlite-library")) {
                if (library != null or !std.fs.path.isAbsolute(value) or std.mem.indexOfScalar(u8, value, 0) != null)
                    return error.InvalidOptions;
                library = value;
            } else return error.InvalidOptions;
        }
        const limits: recovery.Limits = .{ .max_file_size_bytes = max_bytes orelse recovery.default_max_file_size_bytes };
        try limits.validate();
        const command: Command = if (same(args[0], "backup") and (positional == 3 or positional == 4) and library != null)
            .{ .backup = .{ .database = args[1], .target = args[2], .objects = if (positional == 4) args[3] else null } }
        else if (same(args[0], "verify") and positional == 2 and library == null)
            .{ .verify = args[1] }
        else if (same(args[0], "restore") and positional == 3 and library != null)
            .{ .restore = .{ .backup = args[1], .target = args[2] } }
        else
            return error.InvalidOptions;
        return .{ .command = command, .sqlite_library = library, .limits = limits };
    }
};

pub const Paths = struct {
    cwd: Dir,
    /// Absolute arguments are available only when the caller supplied a root.
    absolute_root: ?Dir = null,

    fn start(paths: Paths, path: []const u8) Error!Dir {
        if (!validPath(path)) return error.InvalidOptions;
        return if (std.fs.path.isAbsolute(path)) paths.absolute_root orelse error.InvalidOptions else paths.cwd;
    }

    fn open(paths: Paths, io: Io, path: []const u8, create: bool) Error!Dir {
        const root = try paths.start(path);
        var current = root.openDir(io, ".", .{ .follow_symlinks = false, .iterate = true }) catch |err| return ioError(err);
        errdefer current.close(io);
        var search = std.mem.tokenizeScalar(u8, path, '/');
        while (search.next()) |component| {
            if (same(component, ".")) continue;
            const child = try descend(io, current, component, create);
            current.close(io);
            current = child;
        }
        return current;
    }
};

pub const Host = struct {
    paths: Paths,
    clock: runs.Clock = .real,
    random: crypto.host.SecureRandom = .system,
    observer: db.WriteObserver = .{ .context = null, .event = observe },
};

pub fn run(init: std.process.Init, output: *Io.Writer, args: []const []const u8) !u8 {
    if (args.len == 1 and same(args[0], "--help")) {
        try output.writeAll(help);
        return 0;
    }
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedBackend;
    const arguments = try Arguments.parse(args);
    const io = init.io;
    const cwd = Dir.cwd().openDir(io, ".", .{ .follow_symlinks = false, .iterate = true }) catch |err| return ioError(err);
    defer cwd.close(io);
    const root = Dir.openDirAbsolute(io, "/", .{ .follow_symlinks = false, .iterate = true }) catch |err| return ioError(err);
    defer root.close(io);
    try execute(.{ .paths = .{ .cwd = cwd, .absolute_root = root } }, init.gpa, io, output, arguments);
    return 0;
}

/// Runs under preopened operator paths. Closing either root remains the caller's responsibility.
pub fn runScoped(host: Host, allocator: Allocator, io: Io, output: *Io.Writer, args: []const []const u8) Error!void {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedBackend;
    try execute(host, allocator, io, output, try Arguments.parse(args));
}

fn execute(host: Host, allocator: Allocator, io: Io, output: *Io.Writer, arguments: Arguments) Error!void {
    const paths = host.paths;
    switch (arguments.command) {
        .backup => |configuration| {
            _ = try paths.start(configuration.target);
            var source = try DatabasePath.open(paths, allocator, io, configuration.database);
            defer source.deinit(allocator, io);
            const objects = if (configuration.objects) |name| try paths.open(io, name, false) else null;
            defer if (objects) |dir| dir.close(io);
            var library = sqlite.Library.open(arguments.sqlite_library.?) catch |err| return databaseError(err);
            defer library.close();
            var connection = sqlite.Connection.open(&library, io, source.path, .{
                .read_only = true,
                .create = false,
                .no_follow = true,
                .busy_timeout_ms = 1_000,
            }) catch |err| return databaseError(err);
            var connected = true;
            defer if (connected) connection.close() catch |err| std.log.warn("could not close backup source SQLite connection: {t}", .{err});
            try source.check(io);
            const target = try paths.open(io, configuration.target, true);
            defer target.close(io);
            var live: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = host.observer };
            var snapshot: recovery.sqlite.Snapshot = .{ .live = &live, .library = &library };
            var manifest = try recovery.backup(allocator, io, .{
                .target = target,
                .host = snapshot.service(),
                .clock = host.clock,
                .limits = arguments.limits,
                .artifacts = if (objects) |dir| .{
                    .store = .{ .root = dir, .options = .{} },
                    .runtime = artifacts.runtime(io, .standard),
                } else null,
            });
            defer manifest.deinit();
            connection.close() catch |err| return databaseError(err);
            connected = false;
            const value = manifest.value;
            try output.print("backed up {d} database bytes (sha256 {s}) and {d} artifact blobs into {s}\n", .{
                @as(u64, @intFromFloat(value.database.sizeBytes)), value.database.sha256, value.artifacts.len, configuration.target,
            });
        },
        .verify => |name| {
            const directory = try paths.open(io, name, false);
            defer directory.close(io);
            var manifest = try recovery.verify(allocator, io, directory, arguments.limits);
            defer manifest.deinit();
            const stamp = manifest.value.createdAtMs;
            // Convert with the same Date time-clip bound as the pinned script.
            if (@abs(stamp) > 8_640_000_000_000_000) return error.InvalidManifest;
            const iso = calendar.iso(allocator, @intFromFloat(stamp)) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidManifest,
            };
            defer allocator.free(iso);
            try output.print("backup verified: database sha256 {s}, {d} artifact blobs, captured at {s}\n", .{
                manifest.value.database.sha256, manifest.value.artifacts.len, iso,
            });
        },
        .restore => |configuration| {
            _ = try paths.start(configuration.target);
            const captured = try paths.open(io, configuration.backup, false);
            defer captured.close(io);
            var library = sqlite.Library.open(arguments.sqlite_library.?) catch |err| return databaseError(err);
            defer library.close();
            const target = try paths.open(io, configuration.target, true);
            defer target.close(io);
            var fence: recovery.sqlite.Restore = .{ .library = &library, .observer = host.observer, .random = host.random };
            var restored = try recovery.restoreAndFence(allocator, io, .{
                .backup = captured,
                .target = target,
                .clock = host.clock,
                .limits = arguments.limits,
            }, fence.service());
            defer restored.deinit();
            const summary = restored.fence orelse return error.Sql;
            try output.print("restored {s} into {s} and fenced it: {d} running runs suspended, {d} claims cleared\n", .{
                configuration.backup, configuration.target, summary.suspendedRuns, summary.clearedClaims,
            });
        },
    }
}

const DatabasePath = struct {
    directory: Dir,
    name: []const u8,
    path: [:0]u8,
    inode: Io.File.INode,

    fn open(paths: Paths, allocator: Allocator, io: Io, name: []const u8) Error!DatabasePath {
        _ = try paths.start(name);
        if (std.mem.endsWith(u8, name, "/")) return error.InvalidOptions;
        const leaf = std.fs.path.basename(name);
        if (leaf.len == 0 or same(leaf, ".")) return error.InvalidOptions;
        const parent = try paths.open(io, std.fs.path.dirname(name) orelse ".", false);
        errdefer parent.close(io);
        const info = parent.statFile(io, leaf, .{ .follow_symlinks = false }) catch |err| return ioError(err);
        if (info.kind != .file) return error.Io;
        const physical = parent.realPathFileAlloc(io, ".", allocator) catch |err| return ioError(err);
        defer allocator.free(physical);
        const path = try std.fs.path.joinZ(allocator, &.{ physical, leaf });
        errdefer allocator.free(path);
        const result: DatabasePath = .{ .directory = parent, .path = path, .name = leaf, .inode = info.inode };
        try result.check(io);
        return result;
    }

    fn check(source: DatabasePath, io: Io) Error!void {
        const options: Dir.StatFileOptions = .{ .follow_symlinks = false };
        const pinned = source.directory.statFile(io, source.name, options) catch |err| return ioError(err);
        const named = Dir.cwd().statFile(io, source.path, options) catch |err| return ioError(err);
        if (pinned.kind != .file or named.kind != .file or pinned.inode != source.inode or named.inode != source.inode)
            return error.Io;
        var buffer: [Dir.max_path_bytes]u8 = undefined;
        for ([_][]const u8{ "-journal", "-wal", "-shm" }) |suffix| {
            const name = std.fmt.bufPrint(&buffer, "{s}{s}", .{ source.name, suffix }) catch return error.Io;
            const ancillary = source.directory.statFile(io, name, options) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return ioError(err),
            };
            if (ancillary.kind != .file) return error.Io;
        }
    }

    fn deinit(source: *DatabasePath, allocator: Allocator, io: Io) void {
        source.directory.close(io);
        allocator.free(source.path);
        source.* = undefined;
    }
};

fn descend(io: Io, parent: Dir, name: []const u8, create: bool) Error!Dir {
    const options: Dir.OpenOptions = .{ .follow_symlinks = false, .iterate = true };
    if (parent.openDir(io, name, options)) |child| {
        return child;
    } else |err| {
        if (!create or err != error.FileNotFound) return ioError(err);
    }
    parent.createDir(io, name, directory_mode) catch |err| switch (err) {
        error.PathAlreadyExists => return parent.openDir(io, name, options) catch |failure| ioError(failure),
        else => return ioError(err),
    };
    const descriptor: Io.File = .{ .handle = parent.handle, .flags = .{ .nonblocking = false } };
    descriptor.sync(io) catch |err| return ioError(err);
    return parent.openDir(io, name, options) catch |err| ioError(err);
}

fn validPath(path: []const u8) bool {
    if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return false;
    var components = std.mem.tokenizeScalar(u8, path, '/');
    while (components.next()) |component| {
        if (same(component, "..")) return false;
    }
    return true;
}

fn ioError(err: anyerror) Error {
    return switch (err) {
        error.Canceled, error.OutOfMemory => |cause| cause,
        error.FileNotFound => error.MissingFile,
        else => error.Io,
    };
}

fn databaseError(err: db.DatabaseError) Error {
    return switch (err) {
        error.Canceled, error.OutOfMemory, error.UnsupportedBackend => |cause| cause,
        else => error.Sql,
    };
}

fn observe(_: ?*anyopaque, event: db.WriteObserver.Event, err: db.DatabaseError) void {
    std.log.warn("disaster recovery writer {t}: {t}", .{ event, err });
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
