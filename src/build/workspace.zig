//! Bounded workspace measurement and deterministic Bun staging inventory.
const std = @import("std");
const crypto = @import("../crypto.zig");
const model = @import("model.zig");
const config = @import("config.zig");
const bun = @import("bun_lockfile.zig");
const manager = @import("package_manager.zig");

const Allocator = std.mem.Allocator;
const Error = model.PackageManagerError;
const FileInput = model.FileInput;

pub const FileError = Allocator.Error || std.Io.Cancelable || error{ Unreadable, NotRegular, OutsideWorkspace, FileTooLarge };
pub const ReadPolicy = enum { contained, own_path };

pub const Files = struct {
    context: ?*anyopaque,
    /// Opens a pinned bounded regular file relative to root. Null means absent.
    /// `own_path` additionally rejects symlinks in the member or patch path.
    read_regular: *const fn (?*anyopaque, Allocator, std.Io, []const u8, []const u8, usize, ReadPolicy) FileError!?[]const u8,
};

pub const Content = struct {
    lockfile: FileInput,
    npmrc: ?FileInput,
    pnpmfile: ?FileInput,
    workspace: ?FileInput,
    bunfig: ?FileInput = null,
    patches: ?[]const FileInput = null,
};

pub const Measurement = struct {
    arena: std.heap.ArenaAllocator,
    content: Content,
    members: []const []const u8 = &.{},

    pub fn deinit(measured: *Measurement) void {
        measured.arena.deinit();
        measured.* = undefined;
    }
};

pub const Staging = struct {
    arena: std.heap.ArenaAllocator,
    files: []const FileInput,

    pub fn deinit(staging: *Staging) void {
        staging.arena.deinit();
        staging.* = undefined;
    }
};

pub const Workspace = struct {
    files: Files,
    digest: crypto.Digest,
    toml: ?config.Toml = null,

    /// Reads the package manager's inputs without probing an executable or opening a store.
    pub fn measure(workspace: Workspace, allocator: Allocator, io: std.Io, service: manager.Service) Error!Measurement {
        try service.validate();
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const temporary = scratch.allocator();
        const root = service.root;
        const lock_path = service.lockfile_name;
        const lock = (try workspace.read(temporary, io, root, lock_path, model.maximum_lockfile_bytes, .contained, error.LockfileUnreadable)) orelse return error.LockfileUnreadable;
        var stored: std.heap.ArenaAllocator = .init(allocator);
        errdefer stored.deinit();
        const arena = stored.allocator();
        var members: []const []const u8 = &.{};
        var patches: ?[]const FileInput = null;
        if (service.name == .bun) {
            var inventory = try bun.parse(allocator, lock);
            defer inventory.deinit();
            const rows = try arena.alloc([]const u8, inventory.members.len);
            for (rows, inventory.members) |*row, value| row.* = try arena.dupe(u8, value);
            members = rows;
            const results = try arena.alloc(FileInput, inventory.patches.len);
            for (results, inventory.patches) |*result, path| {
                const owned_path = try arena.dupe(u8, path);
                result.* = (try workspace.fileInput(allocator, io, root, owned_path, model.maximum_lockfile_bytes, .own_path)) orelse return error.ManifestUnreadable;
            }
            patches = results;
        }
        const npmrc = try workspace.configInput(allocator, io, root, ".npmrc", model.maximum_npmrc_bytes, .npmrc);
        var hook: ?FileInput = null;
        if (service.name == .pnpm) {
            for (model.pnpmfile_names) |name| {
                hook = try workspace.fileInput(allocator, io, root, name, model.maximum_lockfile_bytes, .contained);
                if (hook != null) break;
            }
        }
        return .{
            .arena = stored,
            .members = members,
            .content = .{
                .lockfile = .{ .path = model.lockfileName(service.name), .digest = try workspace.hash(lock, error.LockfileUnreadable) },
                .npmrc = npmrc,
                .pnpmfile = hook,
                .workspace = if (service.name == .pnpm) try workspace.fileInput(allocator, io, root, "pnpm-workspace.yaml", model.maximum_lockfile_bytes, .contained) else null,
                .bunfig = if (service.name == .bun) try workspace.configInput(allocator, io, root, model.bunfig_name, model.maximum_bunfig_bytes, .bunfig) else null,
                .patches = patches,
            },
        };
    }

    pub fn verify(workspace: Workspace, allocator: Allocator, io: std.Io, service: manager.Service, expected: Content) Error!Measurement {
        var current = workspace.measure(allocator, io, service) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled, error.EnvironmentMismatch => |other| return other,
            else => return error.InputDrift,
        };
        errdefer current.deinit();
        if (!contentEqual(expected, current.content)) return error.InputDrift;
        return current;
    }

    /// Produces only the regular files Bun fetch would copy in staging order.
    /// Every listed file is hashed, including member manifests outside the store identity tuple.
    pub fn bunStaging(workspace: Workspace, allocator: Allocator, io: std.Io, service: manager.Service, expected: Content) Error!Staging {
        if (service.name != .bun) return error.Unsupported;
        var measured = try workspace.verify(allocator, io, service, expected);
        defer measured.deinit();
        var memory: std.heap.ArenaAllocator = .init(allocator);
        errdefer memory.deinit();
        const arena = memory.allocator();
        var list: std.ArrayList(FileInput) = .empty;
        const content = measured.content;
        const lock = (try workspace.fileInput(allocator, io, service.root, content.lockfile.path, model.maximum_lockfile_bytes, .contained)) orelse return error.ManifestUnreadable;
        if (!fileEqual(lock, content.lockfile)) return error.InputDrift;
        try list.append(arena, lock);
        const root = (try workspace.fileInput(allocator, io, service.root, "package.json", model.maximum_package_json_bytes, .own_path)) orelse return error.ManifestUnreadable;
        try list.append(arena, root);
        for ([_]?FileInput{ content.bunfig, content.npmrc }, [_]usize{ model.maximum_bunfig_bytes, model.maximum_npmrc_bytes }) |input, limit| {
            const value = input orelse continue;
            const file = (try workspace.configInputWithPolicy(allocator, io, service.root, value.path, limit, if (std.mem.eql(u8, value.path, model.bunfig_name)) .bunfig else .npmrc, .own_path)) orelse return error.InputDrift;
            if (!fileEqual(file, value)) return error.InputDrift;
            try list.append(arena, file);
        }
        for (measured.members) |member| {
            const path = try std.mem.concat(arena, u8, &.{ member, "/package.json" });
            const row = (try workspace.fileInput(allocator, io, service.root, path, model.maximum_package_json_bytes, .own_path)) orelse return error.ManifestUnreadable;
            try list.append(arena, row);
        }
        for (content.patches orelse &.{}) |input| {
            try list.append(arena, .{ .path = try arena.dupe(u8, input.path), .digest = input.digest });
        }
        return .{ .arena = memory, .files = list.items };
    }

    pub fn packageJson(workspace: Workspace, allocator: Allocator, io: std.Io, root: []const u8) Error!FileInput {
        return (try workspace.fileInput(allocator, io, root, "package.json", model.maximum_package_json_bytes, .contained)) orelse error.ManifestUnreadable;
    }

    fn read(workspace: Workspace, arena: Allocator, io: std.Io, root: []const u8, path: []const u8, limit: usize, policy: ReadPolicy, failure: Error) Error!?[]const u8 {
        const result = workspace.files.read_regular(workspace.files.context, arena, io, root, path, limit, policy) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |other| return other,
            else => return failure,
        };
        if (result) |bytes| if (bytes.len > limit) return failure;
        return result;
    }

    fn hash(workspace: Workspace, bytes: []const u8, failure: Error) Error!model.Digest {
        return workspace.digest.digest(bytes) catch failure;
    }

    fn fileInput(workspace: Workspace, allocator: Allocator, io: std.Io, root: []const u8, path: []const u8, limit: usize, policy: ReadPolicy) Error!?FileInput {
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const bytes = (try workspace.read(scratch.allocator(), io, root, path, limit, policy, error.ManifestUnreadable)) orelse return null;
        return .{ .path = path, .digest = try workspace.hash(bytes, error.ManifestUnreadable) };
    }

    const Configuration = enum { npmrc, bunfig };

    fn configInput(workspace: Workspace, allocator: Allocator, io: std.Io, root: []const u8, path: []const u8, limit: usize, kind: Configuration) Error!?FileInput {
        return workspace.configInputWithPolicy(allocator, io, root, path, limit, kind, .contained);
    }

    fn configInputWithPolicy(workspace: Workspace, allocator: Allocator, io: std.Io, root: []const u8, path: []const u8, limit: usize, kind: Configuration, policy: ReadPolicy) Error!?FileInput {
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const bytes = (try workspace.read(scratch.allocator(), io, root, path, limit, policy, error.ManifestUnreadable)) orelse return null;
        const text = if (std.mem.startsWith(u8, bytes, "\xef\xbb\xbf")) bytes[3..] else bytes;
        switch (kind) {
            .npmrc => try config.npmrc(allocator, text),
            .bunfig => try config.bunfig(allocator, io, workspace.toml, text),
        }
        return .{ .path = path, .digest = try workspace.hash(text, error.ManifestUnreadable) };
    }
};

pub fn fileEqual(left: FileInput, right: FileInput) bool {
    return std.mem.eql(u8, left.path, right.path) and std.mem.eql(u8, &left.digest, &right.digest);
}

fn optionalFileEqual(left: ?FileInput, right: ?FileInput) bool {
    return if (left) |value| fileEqual(value, right orelse return false) else right == null;
}

pub fn contentEqual(left: Content, right: Content) bool {
    if (!fileEqual(left.lockfile, right.lockfile) or !optionalFileEqual(left.npmrc, right.npmrc) or
        !optionalFileEqual(left.pnpmfile, right.pnpmfile) or !optionalFileEqual(left.workspace, right.workspace) or
        !optionalFileEqual(left.bunfig, right.bunfig)) return false;
    const a = left.patches orelse &.{};
    const b = right.patches orelse &.{};
    if (a.len != b.len) return false;
    for (a, b) |x, y| if (!fileEqual(x, y)) return false;
    return true;
}
