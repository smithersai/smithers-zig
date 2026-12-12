//! Bounded, descriptor-relative reads from a preopened workspace.
const std = @import("std");
const files = @import("../plan/file_set.zig");
const stat = @import("../jj_wasm/simple/workspace_capture/posix.zig");
const platform = @import("../platform_node/filesystem.zig");
const metadata = @import("../platform_node/metadata.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
pub const Error = Allocator.Error || Io.Cancelable || error{ UnsupportedBoundary, UnsafePath, FileChanged, BoundaryLimit };

pub const Identity = struct {
    device: u64,
    mount: u64,
    inode: u64,

    fn of(info: stat.Stat) Identity {
        return .{ .device = info.device, .mount = info.mount, .inode = info.inode };
    }

    fn sameMount(identity: Identity, info: stat.Stat) bool {
        return identity.device == info.device and identity.mount == info.mount;
    }
};

pub const Workspace = struct {
    /// The caller pins this borrowed root and holds the confinement lease
    /// through every operation. The read path never uses a process cwd.
    root: Dir,
    probe: stat.Reader = .{},
    opener: platform.LeafOpener = .native,
    spelling: metadata.Probe = .native,

    pub fn identity(workspace: Workspace, io: Io) Error!Identity {
        const info = workspace.probe.stat(workspace.probe.context, io, workspace.root.handle, null) catch |err| return host(err);
        if (info.kind != .directory) return error.UnsafePath;
        return .of(info);
    }

    /// Returns null only for a genuinely absent path. The caller owns bytes.
    pub fn read(workspace: Workspace, allocator: Allocator, io: Io, root: Identity, path: []const u8, limit: usize) Error!?[]u8 {
        if (!validPath(path)) return error.UnsafePath;
        const name = (try workspace.resolve(io, root, path)) orelse return null;
        defer name.close(io);
        const located = (try workspace.named(io, name, root)) orelse return null;
        try requireRegular(located);
        if (located.size > limit) return error.BoundaryLimit;

        const opener = workspace.opener;
        const file = opener.open(opener.context, io, name.dir, name.leaf, .read) catch |err| switch (err) {
            error.FileNotFound => return error.FileChanged,
            else => return host(err),
        };
        defer file.close(io);
        const opened = workspace.probe.stat(workspace.probe.context, io, file.handle, null) catch |err| return host(err);
        try requireRegular(opened);
        if (!sameFile(located, opened)) return error.FileChanged;

        const bytes = try allocator.alloc(u8, @intCast(opened.size));
        errdefer allocator.free(bytes);
        var offset: usize = 0;
        while (offset < bytes.len) {
            try io.checkCancel();
            const read_count = file.readPositional(io, &.{bytes[offset..][0..@min(64 * 1024, bytes.len - offset)]}, offset) catch |err| return host(err);
            if (read_count == 0) return error.FileChanged;
            offset += read_count;
        }
        const finished = workspace.probe.stat(workspace.probe.context, io, file.handle, null) catch |err| return host(err);
        if (!sameFile(opened, finished)) return error.FileChanged;
        const current = (try workspace.resolve(io, root, path)) orelse return error.FileChanged;
        defer current.close(io);
        const entry = (try workspace.named(io, current, root)) orelse return error.FileChanged;
        if (!sameFile(opened, entry)) return error.FileChanged;
        return bytes;
    }

    const Name = struct {
        dir: Dir,
        info: stat.Stat,
        owned: bool,
        leaf: []const u8,

        fn close(name: Name, io: Io) void {
            if (name.owned) name.dir.close(io);
        }
    };

    fn resolve(workspace: Workspace, io: Io, root: Identity, path: []const u8) Error!?Name {
        var current = workspace.root;
        var owned = false;
        defer if (owned) current.close(io);
        var info = workspace.probe.stat(workspace.probe.context, io, current.handle, null) catch |err| return host(err);
        if (!std.meta.eql(root, Identity.of(info)) or info.kind != .directory) return error.UnsafePath;

        var parts = std.mem.splitScalar(u8, path, '/');
        var name = parts.next() orelse return error.UnsafePath;
        while (parts.next()) |next| {
            const found = (try workspace.named(io, .{ .dir = current, .info = info, .owned = owned, .leaf = name }, root)) orelse return null;
            if (found.kind != .directory) return error.UnsafePath;
            const child = current.openDir(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return error.FileChanged,
                else => return host(err),
            };
            if (owned) current.close(io);
            current = child;
            owned = true;
            info = workspace.probe.stat(workspace.probe.context, io, child.handle, null) catch |err| return host(err);
            if (info.kind != .directory or !std.meta.eql(Identity.of(found), Identity.of(info))) return error.FileChanged;
            name = next;
        }
        const result: Name = .{ .dir = current, .info = info, .owned = owned, .leaf = name };
        owned = false;
        return result;
    }

    fn named(workspace: Workspace, io: Io, name: Name, root: Identity) Error!?stat.Stat {
        const found = workspace.probe.stat(workspace.probe.context, io, name.dir.handle, name.leaf) catch |err| switch (err) {
            error.Missing => return null,
            else => return host(err),
        };
        if (!root.sameMount(found)) return error.UnsafePath;
        const spelling = workspace.spelling;
        const request = std.posix.toPosixPath(name.leaf) catch return error.UnsafePath;
        var buffer: [255]u8 = undefined;
        const exact = spelling.spelling(spelling.context, io, name.dir, request[0..name.leaf.len :0], .{ .device = name.info.device, .inode = name.info.inode }, .{ .device = found.device, .inode = found.inode }, &buffer) catch |err| return host(err);
        if (!std.mem.eql(u8, exact, name.leaf)) return error.UnsafePath;
        return found;
    }
};

pub fn validPath(path: []const u8) bool {
    if (path.len > 4096 or !files.workspaceRelative(path) or std.mem.indexOfScalar(u8, path, '\\') != null) return false;
    var previous: []const u8 = "";
    var segments = std.mem.splitScalar(u8, path, '/');
    while (segments.next()) |segment| {
        if (segment.len > 255 or std.ascii.eqlIgnoreCase(segment, ".jj") or
            std.ascii.eqlIgnoreCase(segment, ".git") or std.ascii.eqlIgnoreCase(segment, ".flows") or
            (std.ascii.eqlIgnoreCase(previous, ".smithers") and std.ascii.eqlIgnoreCase(segment, ".auth"))) return false;
        previous = segment;
    }
    return true;
}

fn requireRegular(info: stat.Stat) Error!void {
    if (info.kind != .file or info.links != 1) return error.UnsafePath;
}

fn sameFile(initial: stat.Stat, observed: stat.Stat) bool {
    return observed.kind == .file and observed.links == 1 and std.meta.eql(Identity.of(initial), Identity.of(observed)) and
        initial.size == observed.size and initial.mode == observed.mode and initial.ctime_ns == observed.ctime_ns and
        initial.mtime_ns == observed.mtime_ns;
}

fn host(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.UnsafePath, error.PermissionDenied, error.SymLinkLoop, error.NotDir, error.IsDir => error.UnsafePath,
        else => error.UnsupportedBoundary,
    };
}
