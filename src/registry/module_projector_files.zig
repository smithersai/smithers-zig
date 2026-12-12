//! Per-file read authority for detached module and import-map discovery.
const std = @import("std");
const builtin = @import("builtin");
const cap = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const files = @import("module_resolver_files.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
pub const Error = files.Error;

pub const Identity = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, Io) Error!void,
};

pub const Scope = struct {
    allocator: Allocator,
    root_label: []const u8,
    ceiling: *const cap.CapabilitySet,
    grants: kernel.GrantStore,
    backend: union(enum) {
        injected: struct { files: files.Files, identity: Identity },
        pinned: Local,
    },

    /// Duplicate the caller's already-authorized directory and record its
    /// physical identity. The caller selects the label that names this handle
    /// in the registry's capability namespace.
    pub fn open(allocator: Allocator, io: Io, root: Dir, root_label: []const u8, ceiling: *const cap.CapabilitySet, grants: kernel.GrantStore) Error!Scope {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedModuleFileSystem;
        if (!validRoot(root_label)) return error.InvalidModulePath;
        try io.checkCancel();
        const dir = root.openDir(io, ".", .{ .follow_symlinks = false }) catch |err| return fileError(err);
        errdefer dir.close(io);
        const label = try allocator.dupe(u8, root_label);
        errdefer allocator.free(label);
        const stat = dir.stat(io) catch |err| return fileError(err);
        if (stat.kind != .directory) return error.UnsafeModulePath;
        var buffer: [Dir.max_path_bytes]u8 = undefined;
        const length = dir.realPath(io, &buffer) catch |err| return fileError(err);
        if (!validRoot(buffer[0..length])) return error.UnsafeModulePath;
        const physical = try allocator.dupe(u8, buffer[0..length]);
        errdefer allocator.free(physical);
        try io.checkCancel();
        return .{
            .allocator = allocator,
            .root_label = label,
            .ceiling = ceiling,
            .grants = grants,
            .backend = .{ .pinned = .{ .io = io, .files = .{ .root = dir }, .inode = stat.inode, .physical = physical } },
        };
    }

    pub fn deinit(scope: *Scope) void {
        switch (scope.backend) {
            .pinned => |local| {
                local.files.root.close(local.io);
                scope.allocator.free(local.physical);
                scope.allocator.free(scope.root_label);
            },
            .injected => {},
        }
        scope.* = undefined;
    }

    pub fn service(scope: *Scope) files.Files {
        return .{ .context = scope, .kind = kind, .read = read };
    }

    /// Bind a production discovery source to the same physical directory and
    /// authority ports as the caller. An injected fixture cannot satisfy it.
    pub fn bindLocal(scope: *const Scope, io: Io, absolute_root: []const u8, ceiling: *const cap.CapabilitySet, grants: kernel.GrantStore) Error!void {
        if (scope.backend != .pinned or !std.mem.eql(u8, scope.root_label, absolute_root) or
            !std.mem.eql(u8, scope.backend.pinned.physical, absolute_root) or scope.ceiling != ceiling or
            scope.grants.context != grants.context or scope.grants.check != grants.check)
            return error.PermissionDenied;
        try scope.check(io);
    }

    /// Check current authority without touching the filesystem. An empty
    /// relative path names the scoped root directory itself.
    pub fn checkAuthority(scope: *const Scope, allocator: Allocator, io: Io, relative: []const u8) Error!void {
        if (!validRoot(scope.root_label) or (relative.len != 0 and !files.validRelative(relative))) return error.InvalidModulePath;
        const separator = if (scope.root_label.len == 1 or relative.len == 0) "" else "/";
        if (scope.root_label.len +| separator.len +| relative.len > Dir.max_path_bytes) return error.InvalidModulePath;
        try io.checkCancel();
        const path = try std.mem.concat(allocator, u8, &.{ scope.root_label, separator, relative });
        defer allocator.free(path);
        const claim = cap.Capability.init(.@"fs:read", path) catch return error.InvalidModulePath;
        if (!scope.ceiling.allows(claim)) return error.PermissionDenied;
        scope.grants.check(scope.grants.context, allocator, io, claim, .null) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            error.PermissionDenied, error.PermissionRequired => return error.PermissionDenied,
            else => return error.ModuleFileUnreadable,
        };
        try io.checkCancel();
    }

    fn kind(context: ?*anyopaque, io: Io, relative: []const u8) Error!files.Kind {
        const scope: *Scope = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (relative.len == 0) return error.InvalidModulePath;
        try scope.checkAuthority(scope.allocator, io, relative);
        try scope.check(io);
        const backend = scope.fileSystem();
        const found = try backend.kind(backend.context, io, relative);
        try scope.checkAuthority(scope.allocator, io, relative);
        try scope.check(io);
        return found;
    }

    fn read(context: ?*anyopaque, allocator: Allocator, io: Io, relative: []const u8, maximum: usize) Error!?[]u8 {
        const scope: *Scope = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (relative.len == 0) return error.InvalidModulePath;
        try scope.checkAuthority(allocator, io, relative);
        try scope.check(io);
        const backend = scope.fileSystem();
        const bytes = try backend.read(backend.context, allocator, io, relative, maximum);
        errdefer if (bytes) |value| allocator.free(value);
        try scope.checkAuthority(allocator, io, relative);
        try scope.check(io);
        if (bytes) |value| if (value.len > maximum) return error.ModuleFileTooLarge;
        return bytes;
    }

    fn check(scope: *const Scope, io: Io) Error!void {
        try io.checkCancel();
        switch (scope.backend) {
            .injected => |backend| try backend.identity.check(backend.identity.context, io),
            .pinned => |local| try local.check(io),
        }
    }

    fn fileSystem(scope: *Scope) files.Files {
        return switch (scope.backend) {
            .injected => |backend| backend.files,
            .pinned => |*local| local.files.files(),
        };
    }
};

const Local = struct {
    io: Io,
    files: files.Pinned,
    inode: Io.File.INode,
    physical: []u8,

    fn check(local: Local, io: Io) Error!void {
        const root = local.files.root;
        const info = root.stat(io) catch |err| return fileError(err);
        if (info.kind != .directory or info.inode != local.inode) return error.ModuleFileChanged;
        var buffer: [Dir.max_path_bytes]u8 = undefined;
        const length = root.realPath(io, &buffer) catch |err| return fileError(err);
        if (!std.mem.eql(u8, local.physical, buffer[0..length])) return error.ModuleFileChanged;
    }
};

fn validRoot(path: []const u8) bool {
    return path.len != 0 and path.len <= Dir.max_path_bytes and
        path[0] == '/' and (path.len == 1 or files.validRelative(path[1..]));
}

fn fileError(err: anyerror) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.AccessDenied, error.PermissionDenied => error.PermissionDenied,
        else => error.ModuleFileUnreadable,
    };
}

test {
    _ = @import("module_projector_files_conformance.zig");
}
