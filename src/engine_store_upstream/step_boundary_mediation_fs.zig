//! Regular-file changes in a disposable sandbox held exclusively by the broker.
const std = @import("std");
const fs = @import("step_boundary_native_fs.zig");
const snapshot = @import("step_boundary_tree_snapshot.zig");
const stat = @import("../jj_wasm/simple/workspace_capture/posix.zig");

const Io = std.Io;
const Dir = Io.Dir;
pub const Error = fs.Error || error{ InvalidWorkspacePath, WorkspaceChanged, MissingWorkspaceParent, WorkspaceIoFailed };

const Parent = struct {
    dir: Dir,
    owned: bool,
    basename: []const u8,

    fn close(parent: Parent, io: Io) void {
        if (parent.owned) parent.dir.close(io);
    }
};

pub const Workspace = struct {
    workspace: fs.Workspace,
    root: fs.Identity,
    depth: usize,

    /// The guarded workspace is disposable. If a write fails midway, the
    /// broker must abandon the session and decline to attest its contents.
    pub fn write(work: Workspace, io: Io, name: []const u8, bytes: []const u8, mode: u9, existed: bool) Error!void {
        if (!snapshot.validName(name)) return error.InvalidWorkspacePath;
        const parent = try work.resolveParent(io, name);
        defer parent.close(io);
        const named = try work.statNamed(io, parent.dir, parent.basename);
        if (existed != (named != null)) return error.WorkspaceChanged;
        if (named) |entry| try regular(entry, mode);
        const opener = work.workspace.opener;
        const file = if (existed)
            opener.open(opener.context, io, parent.dir, parent.basename, .write) catch |err| return hostError(err)
        else
            parent.dir.createFile(io, parent.basename, .{ .exclusive = true, .truncate = false, .permissions = .fromMode(mode) }) catch |err| return hostError(err);
        defer file.close(io);
        const opened = try work.info(io, file.handle, null);
        if (named) |prior| {
            if (!std.meta.eql(prior, opened)) return error.WorkspaceChanged;
        } else {
            file.setPermissions(io, .fromMode(mode)) catch |err| return hostError(err);
        }
        const checked = try work.info(io, file.handle, null);
        try regular(checked, mode);
        if (!sameObject(checked, (try work.statNamed(io, parent.dir, parent.basename)) orelse return error.WorkspaceChanged))
            return error.WorkspaceChanged;
        file.writePositionalAll(io, bytes, 0) catch |err| return hostError(err);
        file.setLength(io, bytes.len) catch |err| return hostError(err);
        const final = try work.info(io, file.handle, null);
        try regular(final, mode);
        if (final.size != bytes.len or !std.meta.eql(final, (try work.statNamed(io, parent.dir, parent.basename)) orelse return error.WorkspaceChanged))
            return error.WorkspaceChanged;
    }

    pub fn remove(work: Workspace, io: Io, name: []const u8, mode: u9) Error!void {
        if (!snapshot.validName(name)) return error.InvalidWorkspacePath;
        const parent = try work.resolveParent(io, name);
        defer parent.close(io);
        const named = (try work.statNamed(io, parent.dir, parent.basename)) orelse return error.WorkspaceChanged;
        try regular(named, mode);
        parent.dir.deleteFile(io, parent.basename) catch |err| return hostError(err);
        if ((try work.statNamed(io, parent.dir, parent.basename)) != null) return error.WorkspaceChanged;
    }

    fn resolveParent(work: Workspace, io: Io, name: []const u8) Error!Parent {
        var dir = work.workspace.root;
        if (!std.meta.eql(work.root, try work.workspace.identity(io))) return error.WorkspaceChanged;
        var owned = false;
        defer if (owned) dir.close(io);
        var parts = std.mem.splitScalar(u8, name, '/');
        var basename = parts.next() orelse return error.InvalidWorkspacePath;
        var depth: usize = 0;
        while (parts.next()) |part| {
            depth += 1;
            if (depth > work.depth) return error.InvalidWorkspacePath;
            const named = (try work.statNamed(io, dir, basename)) orelse return error.MissingWorkspaceParent;
            if (named.kind != .directory) return error.WorkspaceChanged;
            const child = dir.openDir(io, basename, .{ .follow_symlinks = false }) catch |err| return hostError(err);
            errdefer child.close(io);
            const opened = try work.info(io, child.handle, null);
            if (!sameObject(named, opened)) return error.WorkspaceChanged;
            if (owned) dir.close(io);
            dir = child;
            owned = true;
            basename = part;
        }
        const result: Parent = .{ .dir = dir, .owned = owned, .basename = basename };
        owned = false;
        return result;
    }

    fn statNamed(work: Workspace, io: Io, dir: Dir, name: []const u8) Error!?stat.Stat {
        const probe = work.workspace.probe;
        const found = probe.stat(probe.context, io, dir.handle, name) catch |err| switch (err) {
            error.Missing => return null,
            else => return hostError(err),
        };
        if (found.device != work.root.device or found.mount != work.root.mount or found.kind == .sym_link) return error.WorkspaceChanged;
        const parent_info = try work.info(io, dir.handle, null);
        const basename = std.posix.toPosixPath(name) catch return error.InvalidWorkspacePath;
        var scratch: [255]u8 = undefined;
        const spelling = work.workspace.spelling;
        const exact = spelling.spelling(spelling.context, io, dir, basename[0..name.len :0], .{ .device = parent_info.device, .inode = parent_info.inode }, .{ .device = found.device, .inode = found.inode }, &scratch) catch |err| return hostError(err);
        if (!std.mem.eql(u8, name, exact)) return error.WorkspaceChanged;
        return found;
    }

    fn info(work: Workspace, io: Io, file: Io.File.Handle, name: ?[]const u8) Error!stat.Stat {
        const probe = work.workspace.probe;
        const value = probe.stat(probe.context, io, file, name) catch |err| return hostError(err);
        if (value.device != work.root.device or value.mount != work.root.mount) return error.WorkspaceChanged;
        return value;
    }
};

fn sameObject(a: stat.Stat, b: stat.Stat) bool {
    return a.kind == b.kind and a.device == b.device and a.mount == b.mount and a.inode == b.inode;
}

fn regular(file: stat.Stat, mode: u9) Error!void {
    if (file.kind != .file or file.links != 1 or file.mode & 0o7777 != mode) return error.WorkspaceChanged;
}

fn hostError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.Missing, error.FileNotFound, error.PathAlreadyExists, error.NotDir, error.SymLinkLoop, error.UnsafePath => error.WorkspaceChanged,
        else => error.WorkspaceIoFailed,
    };
}
