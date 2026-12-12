//! Native registry discovery through the guarded workspace filesystem.
const std = @import("std");
const cap = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const kernel = @import("../kernel.zig");
const native = @import("../platform_node.zig");
const registry = @import("../registry.zig");
const discovery = @import("discovery.zig");
const local_module = @import("local_module.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = registry.DiscoveryError;

pub const LocalDiscovery = struct {
    pub const StaticModules = local_module.StaticModules;

    filesystem: *native.LocalFileSystem,
    ceiling: *const cap.CapabilitySet,
    grants: kernel.GrantStore,
    lockfile_options: registry.lockfiles.Options = .{},
    static_modules: ?*const StaticModules = null,

    /// Attach the returned projector to the existing Markdown projector's
    /// opt-in module field. Keep the borrowed config and scope alive through discovery.
    pub fn moduleProjector(local: *LocalDiscovery, digest: crypto.Digest) ?local_module.ModuleProjector {
        return .{ .config = local.static_modules orelse return null, .ceiling = local.ceiling, .grants = local.grants, .digest = digest };
    }

    pub fn service(local: *LocalDiscovery) discovery.FileSystem {
        return .{ .context = local, .open = open, .measure_lockfiles = measureLockfiles };
    }

    pub fn bodyReader(local: *LocalDiscovery) registry.BodyReader {
        return .{ .context = local, .read = body, .lockfiles = measureLockfiles };
    }

    fn pin(local: *LocalDiscovery, allocator: Allocator, io: Io, path: []const u8) kernel.HostError!kernel.Target {
        const request = cap.Capability.init(.@"fs:read", path) catch return error.InvalidResource;
        if (!local.ceiling.allows(request)) return error.PermissionDenied;
        const target = try local.resolve(allocator, io, path);
        errdefer target.release(target.context, io);
        try local.grants.check(local.grants.context, allocator, io, request, .null);
        return target;
    }

    fn resolve(local: *LocalDiscovery, allocator: Allocator, io: Io, path: []const u8) kernel.HostError!kernel.Target {
        const fs = local.filesystem.service();
        const target = try fs.resolve(fs.context, allocator, io, local.filesystem.rootPath(), path, .read);
        errdefer target.release(target.context, io);
        if (!std.mem.eql(u8, path, target.resource)) return error.PermissionDenied;
        return target;
    }

    fn measureLockfiles(context: ?*anyopaque, allocator: Allocator, io: Io, root: []const u8, digest: crypto.Digest) registry.LockfileReadError![64]u8 {
        const local: *LocalDiscovery = @ptrCast(@alignCast(context orelse return error.LockfileScopeDenied));
        if (!validPath(root) or !inside(local.filesystem.rootPath(), root)) return error.LockfileScopeDenied;
        const target = local.pin(allocator, io, root) catch |err| return lockfileError(err);
        defer target.release(target.context, io);
        const pinned = native.pinnedDirectory(target) catch |err| return lockfileError(err);
        for (registry.lockfiles.names) |name| {
            const leaf = try std.mem.concat(allocator, u8, &.{ root, if (root.len == 1) "" else "/", name });
            defer allocator.free(leaf);
            const request = cap.Capability.init(.@"fs:read", leaf) catch return error.LockfileScopeDenied;
            if (!local.ceiling.allows(request)) return error.LockfileScopeDenied;
            local.grants.check(local.grants.context, allocator, io, request, .null) catch |err| return lockfileError(err);
        }
        const reader: registry.lockfiles.Reader = .{ .root = pinned, .digest = digest, .options = local.lockfile_options };
        const measured = try reader.measure(allocator, io);
        _ = local.filesystem.directoryForSync(allocator, io, target) catch |err| return lockfileError(err);
        return measured;
    }

    fn open(context: ?*anyopaque, allocator: Allocator, io: Io, source: registry.Source) Error!discovery.Directory {
        const local: *LocalDiscovery = @ptrCast(@alignCast(context orelse return error.InvalidRoot));
        if (!validPath(source.root)) return error.InvalidRoot;
        if (source.confinement_root) |boundary| {
            if (!validPath(boundary) or !inside(boundary, source.root)) return error.InvalidRoot;
        }
        const modules: ?*const StaticModules = if (local.static_modules) |configured|
            if (configured.selects(source)) configured else null
        else
            null;
        return local.directory(allocator, io, source.root, source, modules);
    }

    fn directory(local: *LocalDiscovery, allocator: Allocator, io: Io, path: []const u8, source: registry.Source, modules: ?*const StaticModules) Error!discovery.Directory {
        if (modules) |config| try local.authorizeDirectory(allocator, io, source, config, path);
        const opened = if (modules == null) local.pin(allocator, io, path) else local.resolve(allocator, io, path);
        const target = opened catch |err| return switch (err) {
            error.InvalidResource => error.RootMissing,
            else => classify(err),
        };
        errdefer target.release(target.context, io);
        const pinned = native.pinnedDirectory(target) catch return error.InvalidRoot;
        if (modules) |config| try local.authorizeDirectory(allocator, io, source, config, path);
        const state = try allocator.create(Directory);
        state.* = .{ .allocator = allocator, .local = local, .target = target, .dir = pinned, .source = source, .modules = modules };
        return .{ .context = state, .path = target.resource, .identity = null, .list = Directory.list, .child = Directory.child, .read = Directory.read, .close = Directory.close };
    }

    fn authorizeDirectory(local: *LocalDiscovery, allocator: Allocator, io: Io, source: registry.Source, config: *const StaticModules, path: []const u8) Error!void {
        config.authorize(allocator, io, path) catch |err| return classify(err);
        config.bind(io, source, local.ceiling, local.grants) catch |err| return classify(err);
    }

    fn body(context: ?*anyopaque, allocator: Allocator, io: Io, boundary: []const u8, source: []const u8, limit: usize) registry.RegistryError![]u8 {
        const local: *LocalDiscovery = @ptrCast(@alignCast(context orelse return error.BodyUnavailable));
        const decoded = if (std.mem.startsWith(u8, source, "file://")) try decodeFileUrl(allocator, source) else null;
        defer if (decoded) |path| allocator.free(path);
        const path = decoded orelse source;
        if (!validPath(boundary) or !validPath(path) or !inside(boundary, path)) return error.BodyUnavailable;
        const target = local.pin(allocator, io, path) catch |err| return bodyError(err);
        defer target.release(target.context, io);
        const fs = local.filesystem.service();
        return fs.read(fs.context, allocator, io, target, limit) catch |err| return bodyError(err);
    }
};

const Directory = struct {
    allocator: Allocator,
    local: *LocalDiscovery,
    target: kernel.Target,
    dir: Io.Dir,
    source: registry.Source,
    modules: ?*const LocalDiscovery.StaticModules,

    fn list(context: ?*anyopaque, allocator: Allocator, io: Io, limit: usize) Error![]const discovery.Node {
        const state: *Directory = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        var entries: std.ArrayList(discovery.Node) = .empty;
        if (state.modules) |config| {
            try state.local.authorizeDirectory(allocator, io, state.source, config, state.target.resource);
            try state.verifyPath(io);
            try state.listModules(allocator, io, config, &entries, limit);
            // Module probes can trigger grant changes. Recheck before the
            // ordinary directory enumeration as a separate operation.
            try state.local.authorizeDirectory(allocator, io, state.source, config, state.target.resource);
        }
        const separate = state.dir.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false }) catch |err| return classify(err);
        defer separate.close(io);
        var path_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
        const length = separate.realPath(io, &path_buffer) catch |err| return classify(err);
        if (!std.mem.eql(u8, state.target.resource, path_buffer[0..length])) return error.ReadFailed;
        var iterator = separate.iterate();
        var examined: usize = 0;
        while (iterator.next(io) catch |err| return classify(err)) |entry| {
            if (examined >= limit) return error.LimitExceeded;
            examined += 1;
            if (state.modules != null and local_module.isModule(entry.name)) continue;
            if (entries.items.len >= limit) return error.LimitExceeded;
            const kind: discovery.NodeKind = switch (entry.kind) {
                .directory => .directory,
                .file => .file,
                .sym_link => .outside_root,
                else => .other,
            };
            try entries.append(allocator, .{ .name = try allocator.dupe(u8, entry.name), .kind = kind });
        }
        if (state.modules) |config| try state.local.authorizeDirectory(allocator, io, state.source, config, state.target.resource);
        return entries.items;
    }

    fn listModules(state: *Directory, allocator: Allocator, io: Io, config: *const LocalDiscovery.StaticModules, entries: *std.ArrayList(discovery.Node), limit: usize) Error!void {
        const fs = config.scope.service();
        for ([_][]const u8{ "flow.ts", "flow.vibe" }) |name| {
            const path = try state.lexicalChildPath(allocator, name);
            defer allocator.free(path);
            const relative = config.relative(path) catch |err| return classify(err);
            const kind = fs.kind(fs.context, io, relative) catch |err| switch (err) {
                error.PermissionDenied => continue,
                error.UnsafeModulePath => {
                    if (entries.items.len >= limit) return error.LimitExceeded;
                    try entries.append(allocator, .{ .name = name, .kind = .outside_root });
                    continue;
                },
                else => return classify(err),
            };
            if (kind == .missing) continue;
            if (entries.items.len >= limit) return error.LimitExceeded;
            try entries.append(allocator, .{ .name = name, .kind = if (kind == .file) .file else .directory });
        }
    }

    fn child(context: ?*anyopaque, allocator: Allocator, io: Io, name: []const u8) Error!discovery.Directory {
        const state: *Directory = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        const path = try state.lexicalChildPath(allocator, name);
        defer allocator.free(path);
        if (state.modules) |config| try state.local.authorizeDirectory(allocator, io, state.source, config, path);
        try state.verifyPath(io);
        return state.local.directory(allocator, io, path, state.source, state.modules);
    }

    fn read(context: ?*anyopaque, allocator: Allocator, io: Io, name: []const u8, limit: usize) Error![]const u8 {
        const state: *Directory = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        if (state.modules) |config| {
            try state.local.authorizeDirectory(allocator, io, state.source, config, state.target.resource);
            if (local_module.isModule(name)) {
                const path = try state.lexicalChildPath(allocator, name);
                defer allocator.free(path);
                const relative = config.relative(path) catch |err| return classify(err);
                try state.verifyPath(io);
                const fs = config.scope.service();
                return (fs.read(fs.context, allocator, io, relative, limit) catch |err| switch (err) {
                    error.ModuleFileTooLarge => return error.LimitExceeded,
                    else => return classify(err),
                }) orelse error.ReadFailed;
            }
        }
        const path = try state.childPath(allocator, io, name);
        defer allocator.free(path);
        const target = state.local.pin(allocator, io, path) catch |err| return classify(err);
        defer target.release(target.context, io);
        const fs = state.local.filesystem.service();
        return fs.read(fs.context, allocator, io, target, limit) catch |err| return classify(err);
    }

    fn childPath(state: *Directory, allocator: Allocator, io: Io, name: []const u8) Error![]u8 {
        const path = try state.lexicalChildPath(allocator, name);
        errdefer allocator.free(path);
        try state.verifyPath(io);
        return path;
    }

    fn verifyPath(state: *const Directory, io: Io) Error!void {
        var buffer: [Io.Dir.max_path_bytes]u8 = undefined;
        const length = state.dir.realPath(io, &buffer) catch |err| return classify(err);
        if (!std.mem.eql(u8, state.target.resource, buffer[0..length])) return error.ReadFailed;
    }

    fn lexicalChildPath(state: *const Directory, allocator: Allocator, name: []const u8) Error![]u8 {
        if (name.len == 0 or std.mem.findAny(u8, name, "/\x00") != null or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.ReadFailed;
        const path = state.target.resource;
        return std.mem.concat(allocator, u8, &.{ path, if (path.len == 1) "" else "/", name });
    }

    fn close(context: ?*anyopaque, io: Io) void {
        const state: *Directory = @ptrCast(@alignCast(context orelse return));
        state.target.release(state.target.context, io);
        state.allocator.destroy(state);
    }
};

fn decodeFileUrl(allocator: Allocator, source: []const u8) registry.RegistryError![]const u8 {
    const encoded = source["file://".len..];
    if (encoded.len == 0 or encoded[0] != '/' or std.mem.findAny(u8, encoded, "?#") != null) return error.BodyUnavailable;
    var decoded: std.ArrayList(u8) = .empty;
    defer decoded.deinit(allocator);
    var index: usize = 0;
    while (index < encoded.len) : (index += 1) {
        const byte = encoded[index];
        if (byte != '%') {
            try decoded.append(allocator, byte);
            continue;
        }
        if (encoded.len - index < 3) return error.BodyUnavailable;
        const high = std.fmt.charToDigit(encoded[index + 1], 16) catch return error.BodyUnavailable;
        const low = std.fmt.charToDigit(encoded[index + 2], 16) catch return error.BodyUnavailable;
        const unescaped = high * 16 + low;
        if (unescaped == 0 or unescaped == '/') return error.BodyUnavailable;
        try decoded.append(allocator, unescaped);
        index += 2;
    }
    return decoded.toOwnedSlice(allocator);
}

fn validPath(path: []const u8) bool {
    if (path.len == 0 or path[0] != '/' or (path.len > 1 and path[path.len - 1] == '/') or
        !std.unicode.utf8ValidateSlice(path) or std.mem.findScalar(u8, path, 0) != null) return false;
    if (path.len == 1) return true;
    var parts = std.mem.splitScalar(u8, path[1..], '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    }
    return true;
}

fn inside(boundary: []const u8, path: []const u8) bool {
    return std.mem.eql(u8, boundary, path) or (std.mem.startsWith(u8, path, boundary) and
        (boundary.len == 1 or (path.len > boundary.len and path[boundary.len] == '/')));
}

fn classify(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.ResourceLimit => error.LimitExceeded,
        else => error.ReadFailed,
    };
}

fn lockfileError(err: kernel.HostError) registry.LockfileReadError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.PermissionDenied, error.InvalidResource => error.LockfileScopeDenied,
        else => error.LockfileUnreadable,
    };
}

fn bodyError(err: kernel.HostError) registry.RegistryError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.BodyUnavailable,
    };
}

test {
    _ = @import("local_module_conformance.zig");
}

test "local discovery uses directory and leaf grants and denies unconfined body paths" {
    const builtin = @import("builtin");
    if (builtin.os.tag != .macos and builtin.os.tag != .linux) return error.SkipZigTest;

    const Grants = struct {
        calls: usize = 0,
        deny: bool = false,

        fn check(context: ?*anyopaque, _: Allocator, _: Io, request: cap.Capability, _: std.json.Value) kernel.HostError!void {
            const grants: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            if (request.action != .@"fs:read") return error.PermissionDenied;
            grants.calls += 1;
            if (grants.deny) return error.PermissionDenied;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDirPath(io, "flows/task");
    try scratch.dir.writeFile(io, .{ .sub_path = "flows/task/flow.zig", .data = "native source" });
    try scratch.dir.writeFile(io, .{ .sub_path = "flows/task/with space", .data = "encoded name" });
    try scratch.dir.symLink(io, "../task", "flows/outside", .{});
    var buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const length = try scratch.dir.realPath(io, &buffer);
    var filesystem = try native.LocalFileSystem.init(allocator, io, buffer[0..length], .{});
    defer filesystem.deinit();
    var ceiling = try cap.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var grants: Grants = .{};
    var native_discovery: LocalDiscovery = .{ .filesystem = &filesystem, .ceiling = &ceiling, .grants = .{ .context = &grants, .check = Grants.check } };
    const source = try std.fmt.allocPrint(allocator, "{s}/flows", .{filesystem.rootPath()});
    defer allocator.free(source);
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();

    const filesystem_service = native_discovery.service();
    const root = try filesystem_service.open(filesystem_service.context, arena.allocator(), io, .{ .name = "project", .root = source });
    defer root.close(root.context, io);
    const entries = try root.list(root.context, arena.allocator(), io, 2);
    try std.testing.expectEqual(@as(usize, 2), entries.len);
    for (entries) |entry| {
        if (std.mem.eql(u8, entry.name, "outside")) try std.testing.expectEqual(discovery.NodeKind.outside_root, entry.kind);
    }
    try std.testing.expectError(error.LimitExceeded, root.list(root.context, arena.allocator(), io, 1));
    try std.testing.expectError(error.ReadFailed, root.child(root.context, arena.allocator(), io, "outside"));
    const task = try root.child(root.context, arena.allocator(), io, "task");
    defer task.close(task.context, io);
    const bytes = try task.read(task.context, arena.allocator(), io, "flow.zig", 32);
    try std.testing.expectEqualStrings("native source", bytes);
    try std.testing.expectEqual(@as(usize, 3), grants.calls);

    const reader = native_discovery.bodyReader();
    const url = try std.fmt.allocPrint(arena.allocator(), "file://{s}/task/with%20space", .{source});
    const decoded = try reader.read(reader.context, allocator, io, source, url, 32);
    defer allocator.free(decoded);
    try std.testing.expectEqualStrings("encoded name", decoded);
    const encoded_slash = try std.fmt.allocPrint(arena.allocator(), "file://{s}/task%2Fflow.zig", .{source});
    try std.testing.expectError(error.BodyUnavailable, reader.read(reader.context, allocator, io, source, encoded_slash, 32));
    try std.testing.expectEqual(@as(usize, 4), grants.calls);
    grants.deny = true;
    try std.testing.expectError(error.BodyUnavailable, reader.read(reader.context, allocator, io, source, url, 32));
    try std.testing.expectEqual(@as(usize, 5), grants.calls);
}
