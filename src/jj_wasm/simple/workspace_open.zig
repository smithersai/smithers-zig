// SPDX-License-Identifier: Apache-2.0
//! Admit the metadata directories selected by Jujutsu 1d7ce38 Workspace::load.
const std = @import("std");
const builtin = @import("builtin");
const directory = @import("directory.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const ResolverError = directory.Error || Dir.OpenError || error{ LinkedRepositoryDenied, RepoDoesNotExist };
pub const Error = ResolverError || Dir.StatFileError || File.ReadPositionalError || File.RealPathError || error{
    InvalidRepoPointer,
    LinkedRepositoryUnsupported,
    LinkedResolverAliasedHandle,
    NoWorkspaceHere,
    SymlinkWorkspacePath,
    UnsupportedWorkspaceLayout,
    WorkingCopyDoesNotExist,
};

pub const max_repo_pointer_bytes = 65_536;
pub const Kind = enum { embedded, linked };
pub const LinkedCandidate = struct {
    workspace: Dir,
    /// The pinned .jj directory is the base for a relative pointer.
    metadata: Dir,
    /// Borrows the unchanged pointer bytes for the duration of the call.
    pointer: []const u8,
};

pub const LinkedResolver = struct {
    context: ?*anyopaque = null,
    /// Grant repository authority by returning a fresh owned directory
    /// handle using the supplied I/O. Candidate handles remain borrowed.
    resolve: *const fn (?*anyopaque, Allocator, Io, LinkedCandidate) ResolverError!Dir,
};

pub const Options = struct {
    openers: directory.Openers = .{},
    linked: ?LinkedResolver = null,
    max_pointer_bytes: usize = max_repo_pointer_bytes,
};

const metadata_name = ".jj";
const working_name = "working_copy";
const repo_name = "repo";

pub const Opened = struct {
    io: Io,
    repo: Dir,
    working_copy: Dir,
    kind: Kind,

    pub fn deinit(self: *Opened) void {
        self.working_copy.close(self.io);
        self.repo.close(self.io);
        self.* = undefined;
    }
};

/// Borrow a caller-pinned workspace and return owned repository and
/// working-copy directories. Repository store-type admission belongs to
/// directory.Reader.open once the repository capability is available.
pub fn open(allocator: Allocator, io: Io, workspace: Dir, options: Options) Error!Opened {
    try io.checkCancel();
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos and builtin.os.tag != .wasi)
        return error.UnsupportedPlatform;
    const metadata_stat = try statNamed(io, workspace, metadata_name, error.NoWorkspaceHere);
    const metadata = try openDirectory(io, options.openers, workspace, metadata_name, metadata_stat);
    defer metadata.close(io);
    const working_stat = try statNamed(io, metadata, working_name, error.WorkingCopyDoesNotExist);
    const working_copy = try openDirectory(io, options.openers, metadata, working_name, working_stat);
    errdefer working_copy.close(io);
    const repo_stat = try statNamed(io, metadata, repo_name, error.RepoDoesNotExist);
    switch (repo_stat.kind) {
        .directory => {
            const repo = try openDirectory(io, options.openers, metadata, repo_name, repo_stat);
            return .{ .io = io, .repo = repo, .working_copy = working_copy, .kind = .embedded };
        },
        .file => {
            const repo = try openLinked(allocator, io, workspace, metadata, working_copy, repo_stat, options);
            return .{ .io = io, .repo = repo, .working_copy = working_copy, .kind = .linked };
        },
        else => return error.UnsupportedWorkspaceLayout,
    }
}

fn openDirectory(io: Io, openers: directory.Openers, parent: Dir, name: []const u8, named: File.Stat) Error!Dir {
    if (named.kind != .directory) return error.UnsupportedWorkspaceLayout;
    const folder = try openers.directory(openers.context, io, parent, name);
    errdefer folder.close(io);
    const pinned = try folder.stat(io);
    if (pinned.kind != .directory or pinned.inode != named.inode) return error.ObjectChanged;
    if (comptime builtin.os.tag != .wasi) {
        var path: [Dir.max_path_bytes]u8 = undefined;
        const len = try folder.realPath(io, &path);
        if (!std.mem.eql(u8, std.fs.path.basename(path[0..len]), name)) return error.UnsafePath;
    }
    const current = try statNamed(io, parent, name, error.ObjectChanged);
    if (current.kind != .directory or current.inode != pinned.inode) return error.ObjectChanged;
    return folder;
}

fn openLinked(
    allocator: Allocator,
    io: Io,
    workspace: Dir,
    metadata: Dir,
    working_copy: Dir,
    named: File.Stat,
    options: Options,
) Error!Dir {
    try checkPointerFile(named);
    const limit = @min(options.max_pointer_bytes, max_repo_pointer_bytes);
    if (named.size > limit) return error.ObjectTooLarge;
    const resolver = options.linked orelse return error.LinkedRepositoryUnsupported;
    const openers = options.openers;
    const file = try openers.leaf(openers.context, io, metadata, repo_name);
    defer file.close(io);
    const pinned = try file.stat(io);
    try checkPointerFile(pinned);
    if (!sameFile(named, pinned)) return error.ObjectChanged;
    if (comptime builtin.os.tag != .wasi) {
        var path: [Dir.max_path_bytes]u8 = undefined;
        const len = try file.realPath(io, &path);
        if (!std.mem.eql(u8, std.fs.path.basename(path[0..len]), repo_name)) return error.UnsafePath;
    }
    const bytes = try allocator.alloc(u8, @intCast(pinned.size));
    defer allocator.free(bytes);
    if (try file.readPositionalAll(io, bytes, 0) != bytes.len) return error.ObjectChanged;
    try verifyPointer(io, metadata, file, pinned);
    const pointer = try projectPointer(bytes);
    try io.checkCancel();
    const repo = try resolver.resolve(resolver.context, allocator, io, .{
        .workspace = workspace,
        .metadata = metadata,
        .pointer = pointer,
    });
    if (repo.handle == workspace.handle or repo.handle == metadata.handle or repo.handle == working_copy.handle or
        repo.handle == file.handle) return error.LinkedResolverAliasedHandle;
    errdefer repo.close(io);
    const repo_info = try repo.stat(io);
    if (repo_info.kind != .directory) return error.UnsupportedWorkspaceLayout;
    try verifyPointer(io, metadata, file, pinned);
    try io.checkCancel();
    return repo;
}

fn projectPointer(bytes: []const u8) Error![]const u8 {
    // Workspace::load uses path_from_bytes: Unix OsStr borrows raw bytes.
    // The WASI fallback admits UTF-8, also preserving its exact spelling.
    if (comptime builtin.os.tag == .wasi) {
        if (!std.unicode.utf8ValidateSlice(bytes)) return error.InvalidRepoPointer;
    }
    if (std.mem.findScalar(u8, bytes, 0) != null) return error.InvalidRepoPointer;
    return bytes;
}

fn verifyPointer(io: Io, metadata: Dir, file: File, prior: File.Stat) Error!void {
    const actual = try file.stat(io);
    try checkPointerFile(actual);
    const current = try statNamed(io, metadata, repo_name, error.ObjectChanged);
    try checkPointerFile(current);
    if (!sameFile(prior, actual) or !sameFile(actual, current)) return error.ObjectChanged;
}

fn statNamed(io: Io, parent: Dir, name: []const u8, missing: Error) Error!File.Stat {
    const stat = parent.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return missing,
        else => |other| return other,
    };
    if (stat.kind == .sym_link) return error.SymlinkWorkspacePath;
    return stat;
}

fn checkPointerFile(stat: File.Stat) Error!void {
    if (stat.kind == .sym_link) return error.SymlinkWorkspacePath;
    if (stat.kind != .file) return error.UnsupportedWorkspaceLayout;
    if (stat.nlink != 1) return error.UnsafePath;
}

fn sameFile(left: File.Stat, right: File.Stat) bool {
    return left.inode == right.inode and left.size == right.size and left.mtime.nanoseconds == right.mtime.nanoseconds and
        left.ctime.nanoseconds == right.ctime.nanoseconds;
}

test {
    _ = @import("workspace_open_conformance.zig");
}
