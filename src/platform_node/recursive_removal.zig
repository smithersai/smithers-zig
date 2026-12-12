//! Bounded preflight and ordered removal under an attested isolated namespace.
const std = @import("std");
const builtin = @import("builtin");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const policy = @import("directory_rename.zig");
const filesystem = @import("filesystem.zig");
const metadata = @import("metadata.zig");
const mutation = @import("metadata_mutation.zig");
const publication = @import("publication.zig");
const removal = @import("removal.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const eql = std.mem.eql;

pub const Error = removal.Error || error{ InventoryChanged, RecoveryUnverified };
pub const Authority = policy.Authority;
pub const max_entries = 4096;
pub const max_depth = 64;
pub const max_path_bytes = 2 * 1024 * 1024;
pub const Options = struct {
    force: bool = false,
    entry_limit: usize = max_entries,
    depth_limit: usize = max_depth,
    path_byte_limit: usize = max_path_bytes,
};

pub const Receipt = struct {
    arena: std.heap.ArenaAllocator,
    removed: []const []const u8,
    stopped: ?Failure = null,

    pub fn deinit(receipt: *Receipt) void {
        receipt.arena.deinit();
        receipt.* = undefined;
    }
};

pub const Failure = union(enum) {
    partial: struct { path: []const u8, reason: Error },
    uncertain: Evidence,
};

/// In-process proof for one specific step. Only an acknowledged unlink can
/// be confirmed by syncing the original bound parent again.
pub const Evidence = struct {
    root: metadata.Identity,
    entry: Entry,
    acknowledged: bool,

    pub fn resource(evidence: Evidence) []const u8 {
        return evidence.entry.path;
    }
};

const Entry = struct {
    path: []const u8,
    name: [:0]const u8,
    parent: []const u8,
    parent_id: metadata.Identity,
    info: metadata.Info,
};

const Inventory = struct {
    resource: []const u8,
    entries: []const Entry,
};

const Target = struct {
    resource: []const u8,
    entry: ?Entry,
};

pub const Service = struct {
    root: *const filesystem.LocalFileSystem,
    ceiling: *const capability.CapabilitySet,
    grants: kernel.GrantStore,
    probe: metadata.Probe,
    pins: mutation.Port,
    remover: removal.Remover,
    directory_sync: publication.DirectorySync,
    observer: ?publication.Observer,

    pub fn remove(service: Service, allocator: Allocator, io: Io, authority: Authority, name: []const u8, options: Options) Error!Receipt {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.HostUnavailable;
        if (name.len == 0 or std.mem.findScalar(u8, name, 0) != null) return error.InvalidResource;
        if (name.len > capability.max_resource_length or options.entry_limit == 0 or options.entry_limit > max_entries or
            options.depth_limit > max_depth or options.path_byte_limit == 0 or options.path_byte_limit > max_path_bytes)
            return error.ResourceLimit;

        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        const root_name = service.root.rootPath();
        const path = try std.fs.path.resolve(scratch, &.{ root_name, name });
        try filesystem.validateAbsolute(path);
        const relative = filesystem.relative(root_name, path) orelse return error.PermissionDenied;
        if (relative.len == 0) return error.PermissionDenied;
        const root_id = try service.directoryIdentity(io, service.root.root);
        try service.verifyRoot(io, root_id);
        const isolation = authority.isolation;
        try isolation.check(isolation.context, allocator, io, root_name, service.root.root, root_id);

        const target = try service.locate(scratch, io, root_id, relative);
        try service.authorize(allocator, io, target.resource);
        if (target.entry) |top| {
            if (top.info.kind == .directory) try policy.authorizeRemoval(allocator, io, authority.policy, target.resource);
        }
        const original = try service.scan(scratch, io, root_id, target, options);
        if (original.entries.len != 0) for (original.entries[0 .. original.entries.len - 1]) |entry| {
            try service.authorize(allocator, io, entry.path);
        };
        try service.verifyInventory(allocator, io, root_id, relative, options, original);
        if (original.entries.len == 0 and !options.force) return error.NotFound;
        const confirmed = try scratch.alloc([]const u8, original.entries.len);

        for (original.entries, 0..) |entry, index| {
            var acknowledged = false;
            service.removeEntry(io, root_id, entry, &acknowledged) catch |err| {
                if (err == error.PublicationUncertain) return .{
                    .arena = arena,
                    .removed = confirmed[0..index],
                    .stopped = .{ .uncertain = .{ .root = root_id, .entry = entry, .acknowledged = acknowledged } },
                };
                if (index == 0) return err;
                return .{
                    .arena = arena,
                    .removed = confirmed[0..index],
                    .stopped = .{ .partial = .{ .path = entry.path, .reason = err } },
                };
            };
            confirmed[index] = entry.path;
        }
        return .{ .arena = arena, .removed = confirmed };
    }

    /// Rechecks a fresh write grant and proves absence under the original
    /// parent before and after syncing. This performs no deletion.
    pub fn recover(service: Service, allocator: Allocator, io: Io, isolation: Authority.Isolation, evidence: Evidence) Error!void {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.HostUnavailable;
        if (!evidence.acknowledged or filesystem.relative(service.root.rootPath(), evidence.entry.path) == null)
            return error.RecoveryUnverified;
        filesystem.validateAbsolute(evidence.entry.path) catch return error.RecoveryUnverified;
        filesystem.validateChild(evidence.entry.parent, evidence.entry.path) catch return error.RecoveryUnverified;
        if (!eql(u8, evidence.entry.name, std.fs.path.basename(evidence.entry.path))) return error.RecoveryUnverified;
        try service.authorize(allocator, io, evidence.entry.path);
        try isolation.check(isolation.context, allocator, io, service.root.rootPath(), service.root.root, evidence.root);
        try io.checkCancel();
        const shield = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(shield);
        const parent = service.openParent(io, evidence.root, evidence.entry) catch |err| return recoveryError(err);
        defer parent.close(io);
        if ((service.stat(io, parent, evidence.entry.name) catch |err| return recoveryError(err)) != null)
            return error.RecoveryUnverified;
        service.directory_sync.run(io, parent) catch return service.uncertain(.flush);
        service.confirmAbsent(io, evidence.root, evidence.entry) catch return service.uncertain(.validate);
    }

    fn removeEntry(service: Service, io: Io, root_id: metadata.Identity, entry: Entry, acknowledged: *bool) Error!void {
        try io.checkCancel();
        const shield = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(shield);
        const parent = try service.openParent(io, root_id, entry);
        defer parent.close(io);
        const info = (try service.stat(io, parent, entry.name)) orelse return error.InventoryChanged;
        // The directory's mtime, ctime and link count change as its children
        // are removed. rmdir still proves the expected directory is empty.
        const directory = entry.info.kind == .directory;
        if (!sameForRemoval(entry.info, info)) return error.InventoryChanged;
        const pin = try service.pins.open(service.pins.context, io, parent, entry.name);
        defer pin.close(io);
        if (!sameForRemoval(entry.info, try service.pins.stat(service.pins.context, io, pin)) or
            !sameForRemoval(entry.info, (try service.stat(io, parent, entry.name)) orelse return error.InventoryChanged))
            return error.InventoryChanged;
        try publication.verifyDirectory(parent, io, entry.parent);
        service.remover.remove(service.remover.context, io, parent, entry.name, if (directory) .directory else .file) catch |err| {
            if (err == error.PublicationUncertain or err == error.HostUnavailable) return service.uncertain(.publish);
            return err;
        };
        if (!directory or builtin.os.tag == .linux) {
            const after = service.pins.stat(service.pins.context, io, pin) catch return service.uncertain(.validate);
            if (after.nlink != 0 or !std.meta.eql(entry.info.identity, after.identity)) return service.uncertain(.validate);
        }
        service.confirmAbsent(io, root_id, entry) catch return service.uncertain(.validate);
        acknowledged.* = true;
        service.directory_sync.run(io, parent) catch return service.uncertain(.flush);
        service.confirmAbsent(io, root_id, entry) catch return service.uncertain(.validate);
    }

    fn openParent(service: Service, io: Io, root_id: metadata.Identity, entry: Entry) Error!Dir {
        try service.verifyRoot(io, root_id);
        const relative = filesystem.relative(service.root.rootPath(), entry.parent) orelse return error.PermissionDenied;
        var parent = try publication.syncable(service.root.root, io);
        errdefer parent.close(io);
        var parts = std.mem.tokenizeScalar(u8, relative, '/');
        while (parts.next()) |part| {
            const child = try openDirectory(io, parent, part);
            parent.close(io);
            parent = child;
            if ((try service.directoryIdentity(io, parent)).device != root_id.device) return error.PermissionDenied;
        }
        if (!std.meta.eql(entry.parent_id, try service.directoryIdentity(io, parent))) return error.InventoryChanged;
        return parent;
    }

    fn confirmAbsent(service: Service, io: Io, root_id: metadata.Identity, entry: Entry) Error!void {
        const parent = try service.openParent(io, root_id, entry);
        defer parent.close(io);
        if (try service.stat(io, parent, entry.name) != null) return error.InventoryChanged;
    }

    fn verifyInventory(service: Service, allocator: Allocator, io: Io, root_id: metadata.Identity, relative: []const u8, options: Options, original: Inventory) Error!void {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const target = try service.locate(arena.allocator(), io, root_id, relative);
        const fresh = try service.scan(arena.allocator(), io, root_id, target, options);
        if (!eql(u8, original.resource, fresh.resource) or original.entries.len != fresh.entries.len)
            return error.InventoryChanged;
        for (original.entries, fresh.entries) |left, right| {
            if (!eql(u8, left.path, right.path) or !std.meta.eql(left.parent_id, right.parent_id) or
                !sameVersion(left.info, right.info)) return error.InventoryChanged;
        }
    }

    fn locate(service: Service, allocator: Allocator, io: Io, root_id: metadata.Identity, relative: []const u8) Error!Target {
        try service.verifyRoot(io, root_id);
        var parent = try publication.syncable(service.root.root, io);
        defer parent.close(io);
        var names = std.mem.tokenizeScalar(u8, relative, '/');
        while (names.next()) |part| {
            const buffer = std.posix.toPosixPath(part) catch return error.ResourceLimit;
            const name = std.mem.sliceTo(&buffer, 0);
            const info = (try service.stat(io, parent, name)) orelse {
                const prefix = try filesystem.realDirectory(allocator, io, parent);
                if (filesystem.relative(service.root.rootPath(), prefix) == null) return error.PermissionDenied;
                const offset = @intFromPtr(part.ptr) - @intFromPtr(relative.ptr);
                const requested = try std.fs.path.join(allocator, &.{ prefix, relative[offset..] });
                try filesystem.validateAbsolute(requested);
                return .{ .resource = requested, .entry = null };
            };
            try admit(info, root_id);
            if (names.peek() != null) {
                if (info.kind != .directory) return error.PermissionDenied;
                const child = try service.boundDirectory(io, parent, name, info);
                parent.close(io);
                parent = child;
                continue;
            }

            const directory = try service.directoryIdentity(io, parent);
            const prefix = try filesystem.realDirectory(allocator, io, parent);
            if (filesystem.relative(service.root.rootPath(), prefix) == null) return error.PermissionDenied;
            var spelling: [Dir.max_path_bytes]u8 = undefined;
            const actual = try service.probe.spelling(service.probe.context, io, parent, name, directory, info.identity, &spelling);
            try validateLeaf(actual);
            const path = try std.fs.path.joinZ(allocator, &.{ prefix, actual });
            try filesystem.validateAbsolute(path);
            return .{ .resource = path, .entry = .{
                .path = path,
                .name = path[path.len - actual.len .. :0],
                .parent = prefix,
                .parent_id = directory,
                .info = info,
            } };
        }
        return error.InvalidResource;
    }

    fn scan(service: Service, allocator: Allocator, io: Io, root_id: metadata.Identity, target: Target, options: Options) Error!Inventory {
        const top = target.entry orelse return .{ .resource = target.resource, .entries = &.{} };
        const parent = try service.openParent(io, root_id, top);
        defer parent.close(io);
        var walk: Walker = .{ .service = service, .allocator = allocator, .io = io, .root = root_id, .options = options };
        try walk.visit(parent, top.parent, top.parent_id, top.name, top.info, 0);
        try service.verifyRoot(io, root_id);
        return .{ .resource = target.resource, .entries = try walk.entries.toOwnedSlice(allocator) };
    }

    fn boundDirectory(service: Service, io: Io, parent: Dir, name: []const u8, expected: metadata.Info) Error!Dir {
        const child = try openDirectory(io, parent, name);
        errdefer child.close(io);
        if (!std.meta.eql(expected.identity, try service.directoryIdentity(io, child))) return error.InventoryChanged;
        return child;
    }

    fn verifyRoot(service: Service, io: Io, expected: metadata.Identity) Error!void {
        const named = service.root.reopenConfiguredRoot(io) catch |err| switch (err) {
            error.InvalidResource => return error.PermissionDenied,
            else => return err,
        };
        defer named.close(io);
        if (!std.meta.eql(expected, try service.directoryIdentity(io, named)) or
            !std.meta.eql(expected, try service.directoryIdentity(io, service.root.root))) return error.PermissionDenied;
    }

    fn directoryIdentity(service: Service, io: Io, dir: Dir) Error!metadata.Identity {
        const info = (try service.stat(io, dir, ".")) orelse return error.InventoryChanged;
        if (info.kind != .directory) return error.PermissionDenied;
        return info.identity;
    }

    fn stat(service: Service, io: Io, dir: Dir, name: [:0]const u8) kernel.HostError!?metadata.Info {
        return service.probe.stat(service.probe.context, io, dir, name);
    }

    fn authorize(service: Service, allocator: Allocator, io: Io, resource: []const u8) kernel.HostError!void {
        const claim = capability.Capability.init(.@"fs:write", resource) catch return error.InvalidResource;
        if (!service.ceiling.allows(claim)) return error.PermissionDenied;
        try service.grants.check(service.grants.context, allocator, io, claim, .null);
    }

    fn uncertain(service: Service, stage: publication.Observer.Stage) Error {
        return publication.report(service.observer, stage, error.PublicationUncertain);
    }
};

const Walker = struct {
    service: Service,
    allocator: Allocator,
    io: Io,
    root: metadata.Identity,
    options: Options,
    entries: std.ArrayList(Entry) = .empty,
    admitted: usize = 1,
    path_bytes: usize = 0,

    const Child = struct {
        name: [:0]const u8,
        info: metadata.Info,

        fn less(_: void, lhs: Child, rhs: Child) bool {
            return std.mem.order(u8, lhs.name, rhs.name) == .lt;
        }
    };

    fn visit(walk: *Walker, parent: Dir, prefix: []const u8, parent_id: metadata.Identity, name: []const u8, expected: metadata.Info, depth: usize) Error!void {
        try walk.io.checkCancel();
        if (depth > walk.options.depth_limit) return error.ResourceLimit;
        try validateLeaf(name);
        const path_len = prefix.len + name.len + @as(usize, if (eql(u8, prefix, "/")) 0 else 1);
        if (path_len > walk.options.path_byte_limit - walk.path_bytes) return error.ResourceLimit;
        const path = try std.fs.path.joinZ(walk.allocator, &.{ prefix, name });
        try filesystem.validateAbsolute(path);
        walk.path_bytes += path_len;
        const leaf = path[path.len - name.len .. :0];
        const actual = (try walk.service.stat(walk.io, parent, leaf)) orelse return error.InventoryChanged;
        if (!sameVersion(expected, actual)) return error.InventoryChanged;
        if (expected.kind == .directory) {
            const dir = try walk.service.boundDirectory(walk.io, parent, leaf, expected);
            defer dir.close(walk.io);
            var entries = dir.iterateAssumeFirstIteration();
            var children: std.ArrayList(Child) = .empty;
            defer children.deinit(walk.allocator);
            while (entries.next(walk.io) catch |err| return publication.ioError(err)) |item| {
                if (eql(u8, item.name, ".") or eql(u8, item.name, "..")) continue;
                try validateLeaf(item.name);
                if (walk.admitted == walk.options.entry_limit or depth == walk.options.depth_limit) return error.ResourceLimit;
                walk.admitted += 1;
                const child = try walk.allocator.dupeSentinel(u8, item.name, 0);
                const info = (try walk.service.stat(walk.io, dir, child)) orelse return error.InventoryChanged;
                try admit(info, walk.root);
                if (item.inode != 0 and item.inode != info.identity.inode) return error.InventoryChanged;
                try children.append(walk.allocator, .{ .name = child, .info = info });
            }
            std.mem.sortUnstable(Child, children.items, {}, Child.less);
            for (children.items, 0..) |child, index| {
                if (index != 0 and eql(u8, children.items[index - 1].name, child.name)) return error.InventoryChanged;
                try walk.visit(dir, path, expected.identity, child.name, child.info, depth + 1);
            }
            const final = (try walk.service.stat(walk.io, dir, ".")) orelse return error.InventoryChanged;
            if (!sameVersion(expected, final)) return error.InventoryChanged;
        }
        const final = (try walk.service.stat(walk.io, parent, leaf)) orelse return error.InventoryChanged;
        if (!sameVersion(expected, final)) return error.InventoryChanged;
        try walk.entries.append(walk.allocator, .{ .path = path, .name = leaf, .parent = prefix, .parent_id = parent_id, .info = expected });
    }
};

fn validateLeaf(name: []const u8) Error!void {
    if (name.len == 0 or std.mem.findAny(u8, name, "/\x00") != null or eql(u8, name, ".") or eql(u8, name, ".."))
        return error.InvalidResource;
}

fn admit(info: metadata.Info, root: metadata.Identity) Error!void {
    if (info.identity.device != root.device or (info.kind != .directory and (info.kind != .file or info.nlink != 1)))
        return error.PermissionDenied;
}

fn sameVersion(left: metadata.Info, right: metadata.Info) bool {
    return left.kind == right.kind and std.meta.eql(left.identity, right.identity) and left.nlink == right.nlink and
        left.mode == right.mode and left.uid == right.uid and left.gid == right.gid and left.size == right.size and
        left.mtime_ns == right.mtime_ns and left.ctime_ns == right.ctime_ns;
}

fn sameForRemoval(left: metadata.Info, right: metadata.Info) bool {
    if (left.kind != .directory) return sameVersion(left, right);
    return right.kind == .directory and std.meta.eql(left.identity, right.identity) and
        left.mode == right.mode and left.uid == right.uid and left.gid == right.gid;
}

fn openDirectory(io: Io, parent: Dir, name: []const u8) Error!Dir {
    return parent.openDir(io, name, .{ .follow_symlinks = false, .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => error.InventoryChanged,
        error.NotDir, error.SymLinkLoop => error.PermissionDenied,
        else => publication.ioError(err),
    };
}

fn recoveryError(err: Error) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled => err,
        else => error.RecoveryUnverified,
    };
}
