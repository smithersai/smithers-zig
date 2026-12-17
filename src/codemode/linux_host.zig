//! Filesystem identities for the trusted Linux Code Mode host configuration.
const std = @import("std");
const builtin = @import("builtin");
const metadata = @import("../platform_node/metadata.zig");
const runner = @import("runner.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Error = runner.ScriptFailure;

pub const Paths = struct {
    zig: []const u8,
    bubblewrap: []const u8,
    timeout: []const u8,
    prlimit: []const u8,
    scratch: []const u8,
};

pub const Prerequisites = struct {
    zig: Directory,
    zig_exe: Executable,
    zig_lib: Directory,
    bubblewrap: Executable,
    timeout: Executable,
    prlimit: Executable,
    scratch: Directory,

    pub fn acquire(allocator: Allocator, io: Io, paths: Paths) Error!Prerequisites {
        try checkAbsolute(paths.zig);
        try checkAbsolute(paths.scratch);
        if (beneath(paths.zig, paths.scratch) or beneath(paths.scratch, paths.zig))
            return error.RunnerUnavailable;
        const scratch = try Directory.open(io, paths.scratch, .private);
        errdefer scratch.dir.close(io);
        const zig = try Directory.open(io, paths.zig, .trusted);
        errdefer zig.dir.close(io);
        const zig_exe_path = try std.fs.path.join(allocator, &.{ paths.zig, "zig" });
        defer allocator.free(zig_exe_path);
        const zig_exe = try Executable.open(io, zig_exe_path);
        errdefer zig_exe.file.close(io);
        const zig_lib_path = try std.fs.path.join(allocator, &.{ paths.zig, "lib" });
        defer allocator.free(zig_lib_path);
        const zig_lib = try Directory.open(io, zig_lib_path, .trusted);
        errdefer zig_lib.dir.close(io);
        const bubblewrap = try Executable.open(io, paths.bubblewrap);
        errdefer bubblewrap.file.close(io);
        const timeout = try Executable.open(io, paths.timeout);
        errdefer timeout.file.close(io);
        const prlimit = try Executable.open(io, paths.prlimit);
        errdefer prlimit.file.close(io);
        return .{ .zig = zig, .zig_exe = zig_exe, .zig_lib = zig_lib, .bubblewrap = bubblewrap, .timeout = timeout, .prlimit = prlimit, .scratch = scratch };
    }

    pub fn release(pins: Prerequisites, io: Io) void {
        Dir.closeMany(io, &.{ pins.zig.dir, pins.zig_lib.dir, pins.scratch.dir });
        File.closeMany(io, &.{ pins.zig_exe.file, pins.bubblewrap.file, pins.timeout.file, pins.prlimit.file });
    }

    pub fn verify(pins: Prerequisites, allocator: Allocator, io: Io, paths: Paths) Error!void {
        try pins.scratch.verify(io, paths.scratch);
        try pins.zig.verify(io, paths.zig);
        try pins.bubblewrap.verify(io, paths.bubblewrap);
        try pins.timeout.verify(io, paths.timeout);
        try pins.prlimit.verify(io, paths.prlimit);
        const zig = try std.fs.path.join(allocator, &.{ paths.zig, "zig" });
        defer allocator.free(zig);
        try pins.zig_exe.verify(io, zig);
        const lib = try std.fs.path.join(allocator, &.{ paths.zig, "lib" });
        defer allocator.free(lib);
        try pins.zig_lib.verify(io, lib);
    }
};

const DirectoryPolicy = enum { trusted, private };

pub const Directory = struct {
    dir: Dir,
    expected: metadata.Identity,
    policy: DirectoryPolicy,

    fn open(io: Io, path: []const u8, policy: DirectoryPolicy) Error!Directory {
        const dir = try walk(io, path);
        errdefer dir.close(io);
        return .{ .dir = dir, .expected = (try directoryInfo(io, dir, policy)).identity, .policy = policy };
    }

    pub fn verify(directory: Directory, io: Io, path: []const u8) Error!void {
        const current = try open(io, path, directory.policy);
        defer current.dir.close(io);
        if (!std.meta.eql(directory.expected, current.expected) or
            !std.meta.eql(directory.expected, (try directoryInfo(io, directory.dir, directory.policy)).identity))
            return error.RunnerUnavailable;
    }
};

pub const Executable = struct {
    file: File,
    expected: metadata.Info,

    pub fn open(io: Io, path: []const u8) Error!Executable {
        try checkAbsolute(path);
        const parent = try walk(io, std.fs.path.dirname(path) orelse return error.RunnerUnavailable);
        defer parent.close(io);
        const file = try openFile(io, parent, std.fs.path.basename(path));
        errdefer file.close(io);
        return .{ .file = file, .expected = try executableInfo(io, file) };
    }

    pub fn verify(executable: Executable, io: Io, path: []const u8) Error!void {
        const current = try open(io, path);
        defer current.file.close(io);
        if (!sameFile(executable.expected, current.expected) or
            !sameFile(executable.expected, try executableInfo(io, executable.file)))
            return error.RunnerUnavailable;
    }
};

/// An owned cell path is a single generated name under the retained scratch
/// descriptor. A moved or replaced namespace has no path-based fallback.
pub const Cell = struct {
    leaf: [:0]const u8,
    dir: Dir,
    expected: metadata.Identity,
    input: ?metadata.Identity = null,
    output: ?metadata.Identity = null,
    filter: ?metadata.Identity = null,

    pub fn create(allocator: Allocator, io: Io, scratch: Directory, root: []const u8) Error!Cell {
        for (0..8) |_| {
            var random: [16]u8 = undefined;
            io.randomSecure(&random) catch |err| return translate(err);
            const name = "cell-".* ++ std.fmt.bytesToHex(random, .lower);
            const leaf = try allocator.dupeSentinel(u8, &name, 0);
            errdefer allocator.free(leaf);
            try io.checkCancel();
            const protection = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(protection);
            try scratch.verify(io, root);
            scratch.dir.createDir(io, leaf, .fromMode(0o700)) catch |err| switch (err) {
                error.PathAlreadyExists => {
                    allocator.free(leaf);
                    continue;
                },
                else => return translate(err),
            };
            const named = try stat(io, scratch.dir, leaf) orelse return error.RunnerUnavailable;
            const dir = scratch.dir.openDir(io, leaf, .{ .follow_symlinks = false }) catch |err| return translate(err);
            errdefer dir.close(io);
            const verified = try directoryInfo(io, dir, .private);
            if (verified.identity.device != scratch.expected.device or !std.meta.eql(named.identity, verified.identity))
                return error.RunnerUnavailable;
            return .{ .leaf = leaf, .dir = dir, .expected = verified.identity };
        }
        return error.ResourceLimit;
    }

    pub fn verify(cell: Cell, io: Io, scratch: Directory, root: []const u8) Error!void {
        try scratch.verify(io, root);
        try verifyChildDirectory(io, scratch.dir, cell.leaf, cell.dir, cell.expected);
    }

    pub fn cleanup(cell: Cell, io: Io, scratch: Directory, root: []const u8) Error!void {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        try cell.verify(io, scratch, root);
        if (cell.input) |identity| try removeFlat(io, cell.dir, "input", identity);
        if (cell.output) |identity| try removeFlat(io, cell.dir, "out", identity);
        if (cell.filter) |identity| {
            const info = try stat(io, cell.dir, "seccomp") orelse return error.RunnerUnavailable;
            if (info.kind != .file or info.nlink != 1 or !std.meta.eql(info.identity, identity)) return error.RunnerUnavailable;
            cell.dir.deleteFile(io, "seccomp") catch |err| return translate(err);
        }
        try cell.verify(io, scratch, root);
        scratch.dir.deleteDir(io, cell.leaf) catch |err| return translate(err);
    }
};

/// Cleanup is limited to flat regular files on the original device. An
/// unexpected subtree, mount, alias, or replacement is left for the operator.
fn removeFlat(io: Io, parent: Dir, name: [:0]const u8, expected: metadata.Identity) Error!void {
    const dir = parent.openDir(io, name, .{ .iterate = true, .follow_symlinks = false }) catch |err| return translate(err);
    defer dir.close(io);
    try verifyChildDirectory(io, parent, name, dir, expected);
    var entries = dir.iterateAssumeFirstIteration();
    var files: usize = 0;
    while (entries.next(io) catch |err| return translate(err)) |entry| {
        files += 1;
        if (files > 64) return error.ResourceLimit;
        const buffer = std.posix.toPosixPath(entry.name) catch |err| return translate(err);
        const leaf = std.mem.sliceTo(&buffer, 0);
        const info = try stat(io, dir, leaf) orelse return error.RunnerUnavailable;
        if (info.kind != .file or info.nlink != 1 or info.identity.device != expected.device) return error.RunnerUnavailable;
        dir.deleteFile(io, leaf) catch |err| return translate(err);
    }
    try verifyChildDirectory(io, parent, name, dir, expected);
    parent.deleteDir(io, name) catch |err| return translate(err);
}

pub fn stat(io: Io, parent: Dir, name: [:0]const u8) Error!?metadata.Info {
    const probe = metadata.Probe.native;
    return probe.stat(probe.context, io, parent, name) catch |err| return translate(err);
}

pub fn openFile(io: Io, dir: Dir, name: []const u8) Error!File {
    try io.checkCancel();
    const handle = std.posix.openat(dir.handle, name, .{ .PATH = true, .NOFOLLOW = true, .CLOEXEC = true }, 0) catch |err|
        return translate(err);
    return .{ .handle = handle, .flags = .{ .nonblocking = false } };
}

pub fn verifyChildDirectory(io: Io, parent: Dir, name: [:0]const u8, child: Dir, expected: metadata.Identity) Error!void {
    const named = try stat(io, parent, name) orelse return error.RunnerUnavailable;
    if (named.kind != .directory or !std.meta.eql(named.identity, expected) or
        !std.meta.eql(expected, (try directoryInfo(io, child, .private)).identity))
        return error.RunnerUnavailable;
}

pub fn directoryInfo(io: Io, dir: Dir, policy: DirectoryPolicy) Error!metadata.Info {
    const handle: File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
    const info = metadata.describeFile(io, handle) catch |err| return translate(err);
    if (info.kind != .directory or info.nlink == 0) return error.RunnerUnavailable;
    const uid = std.os.linux.geteuid();
    switch (policy) {
        .private => if (info.uid != uid or info.mode & 0o7777 != 0o700) return error.RunnerUnavailable,
        .trusted => {
            if (info.uid != uid and info.uid != 0) return error.RunnerUnavailable;
            if (info.mode & 0o002 != 0 and (info.uid != 0 or info.mode & 0o1000 == 0)) return error.RunnerUnavailable;
        },
    }
    return info;
}

pub fn sameFile(lhs: metadata.Info, rhs: metadata.Info) bool {
    return std.meta.eql(lhs.identity, rhs.identity) and lhs.kind == rhs.kind and lhs.nlink == rhs.nlink and
        lhs.uid == rhs.uid and lhs.gid == rhs.gid and lhs.mode == rhs.mode and lhs.size == rhs.size and
        lhs.mtime_ns == rhs.mtime_ns and lhs.ctime_ns == rhs.ctime_ns;
}

fn executableInfo(io: Io, file: File) Error!metadata.Info {
    const info = metadata.describeFile(io, file) catch |err| return translate(err);
    const uid = std.os.linux.geteuid();
    if (info.kind != .file or info.nlink == 0 or info.mode & 0o111 == 0 or info.mode & 0o6022 != 0 or
        (info.uid != uid and info.uid != 0)) return error.RunnerUnavailable;
    return info;
}

fn walk(io: Io, path: []const u8) Error!Dir {
    try checkAbsolute(path);
    var dir = Dir.openDirAbsolute(io, "/", .{ .follow_symlinks = false }) catch |err| return translate(err);
    errdefer dir.close(io);
    _ = try directoryInfo(io, dir, .trusted);
    var parts = std.mem.tokenizeScalar(u8, path, '/');
    while (parts.next()) |part| {
        const child = dir.openDir(io, part, .{ .follow_symlinks = false }) catch |err| return translate(err);
        dir.close(io);
        dir = child;
        _ = try directoryInfo(io, dir, .trusted);
    }
    return dir;
}

fn checkAbsolute(path: []const u8) Error!void {
    if (!std.fs.path.isAbsolute(path) or path.len > Dir.max_path_bytes or std.mem.findScalar(u8, path, 0) != null)
        return error.RunnerUnavailable;
    if (path.len == 1) return;
    var parts = std.mem.splitScalar(u8, path[1..], '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return error.RunnerUnavailable;
    }
}

fn beneath(parent: []const u8, path: []const u8) bool {
    return std.mem.eql(u8, parent, "/") or std.mem.eql(u8, parent, path) or
        (path.len > parent.len and path[parent.len] == '/' and std.mem.startsWith(u8, path, parent));
}

fn translate(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.RunnerUnavailable,
    };
}

test "Code Mode refuses public or linked scratch and unsafe executable prerequisites" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var absolute: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &absolute);
    const root = absolute[0..length];
    try tmp.dir.createDir(io, "scratch", .fromMode(0o700));
    try tmp.dir.createDir(io, "public", .fromMode(0o755));
    const public_dir = try tmp.dir.openDir(io, "public", .{ .iterate = true, .follow_symlinks = false });
    defer public_dir.close(io);
    try public_dir.setPermissions(io, .fromMode(0o755));
    try tmp.dir.symLink(io, "scratch", "alias", .{ .is_directory = true });
    const scratch = try std.fs.path.join(allocator, &.{ root, "scratch" });
    defer allocator.free(scratch);
    const public = try std.fs.path.join(allocator, &.{ root, "public" });
    defer allocator.free(public);
    const alias = try std.fs.path.join(allocator, &.{ root, "alias" });
    defer allocator.free(alias);
    try std.testing.expectError(error.RunnerUnavailable, Directory.open(io, public, .private));
    try std.testing.expectError(error.RunnerUnavailable, Directory.open(io, alias, .private));
    const pin = try Directory.open(io, scratch, .private);
    defer pin.dir.close(io);

    const nonexecutable = try std.fs.path.join(allocator, &.{ root, "data" });
    defer allocator.free(nonexecutable);
    try tmp.dir.writeFile(io, .{ .sub_path = "data", .data = "fixture", .flags = .{ .permissions = .fromMode(0o600) } });
    try std.testing.expectError(error.RunnerUnavailable, Executable.open(io, nonexecutable));

    const executable = try std.fs.path.join(allocator, &.{ root, "executable" });
    defer allocator.free(executable);
    try tmp.dir.writeFile(io, .{ .sub_path = "executable", .data = "fixture", .flags = .{ .permissions = .fromMode(0o700) } });
    const tool = try Executable.open(io, executable);
    defer tool.file.close(io);
    try tool.verify(io, executable);
    try tmp.dir.rename("executable", tmp.dir, "parked-executable", io);
    try tmp.dir.symLink(io, "parked-executable", "executable", .{});
    try std.testing.expectError(error.RunnerUnavailable, tool.verify(io, executable));
}

test "Code Mode keeps a replacement scratch tree and a moved cell untouched" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var absolute: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &absolute);
    const root = absolute[0..length];
    try tmp.dir.createDir(io, "scratch", .fromMode(0o700));
    try tmp.dir.createDir(io, "replacement", .fromMode(0o700));
    const scratch = try std.fs.path.join(allocator, &.{ root, "scratch" });
    defer allocator.free(scratch);
    const pin = try Directory.open(io, scratch, .private);
    defer pin.dir.close(io);
    const cell = try Cell.create(allocator, io, pin, scratch);
    defer allocator.free(cell.leaf);
    defer cell.dir.close(io);
    try cell.dir.writeFile(io, .{ .sub_path = "first", .data = "owned" });
    try pin.dir.rename(cell.leaf, pin.dir, "parked", io);
    try pin.dir.symLink(io, "../replacement", cell.leaf, .{ .is_directory = true });
    try std.testing.expectError(error.RunnerUnavailable, cell.cleanup(io, pin, scratch));
    try pin.dir.access(io, "parked/first", .{});
    try tmp.dir.rename("scratch", tmp.dir, "displaced", io);
    try tmp.dir.symLink(io, "replacement", "scratch", .{ .is_directory = true });
    try std.testing.expectError(error.RunnerUnavailable, Cell.create(allocator, io, pin, scratch));
    try std.testing.expectError(error.RunnerUnavailable, cell.cleanup(io, pin, scratch));
    const replacement = try tmp.dir.openDir(io, "replacement", .{ .iterate = true, .follow_symlinks = false });
    defer replacement.close(io);
    var iter = replacement.iterateAssumeFirstIteration();
    try std.testing.expectEqual(null, try iter.next(io));
}

test "Code Mode cleanup refuses an unexpected subtree under compiler output" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "scratch", .fromMode(0o700));
    const scratch = try tmp.dir.openDir(io, "scratch", .{ .follow_symlinks = false });
    defer scratch.close(io);
    var absolute: [Dir.max_path_bytes]u8 = undefined;
    const length = try scratch.realPath(io, &absolute);
    const root = absolute[0..length];
    const pin = try Directory.open(io, root, .private);
    defer pin.dir.close(io);
    var cell = try Cell.create(allocator, io, pin, root);
    defer allocator.free(cell.leaf);
    defer cell.dir.close(io);
    try cell.dir.createDir(io, "out", .fromMode(0o700));
    const info = try stat(io, cell.dir, "out") orelse return error.TestUnexpectedResult;
    cell.output = info.identity;
    try cell.dir.createDirPath(io, "out/unexpected");
    try cell.dir.writeFile(io, .{ .sub_path = "out/unexpected/keep", .data = "fixture" });
    try std.testing.expectError(error.RunnerUnavailable, cell.cleanup(io, pin, root));
    var data: [8]u8 = undefined;
    try std.testing.expectEqualStrings("fixture", try cell.dir.readFile(io, "out/unexpected/keep", &data));
}
