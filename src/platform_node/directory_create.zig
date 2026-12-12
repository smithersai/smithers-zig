//! Descriptor-relative creation and explicit recovery of directory entries.
const std = @import("std");
const builtin = @import("builtin");
const capability = @import("../capability.zig");
const filesystem = @import("filesystem.zig");
const kernel = @import("../kernel.zig");
const metadata = @import("metadata.zig");
const publication = @import("publication.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const eql = std.mem.eql;

pub const Error = publication.Error || error{ AlreadyExists, NotFound, RecoveryUnverified };
pub const max_depth = 64;

pub const Options = struct {
    mode: u12 = 0o777,
    recursive: bool = false,
    /// Required when the request needs to create multiple missing levels.
    isolation: ?Isolation = null,
};

pub const Isolation = struct {
    context: ?*anyopaque,
    /// Attests that the held root's namespace and mount topology stay stable
    /// against other writers while publishing the planned directory chain.
    check: *const fn (?*anyopaque, Allocator, Io, []const u8, Dir, metadata.Identity) kernel.HostError!void,
};

pub const Creator = struct {
    context: ?*anyopaque,
    /// Creates only the named absent leaf. Use PublicationUncertain if the
    /// host may have created it but cannot prove the result.
    create: *const fn (?*anyopaque, Io, Dir, [:0]const u8, u12) Error!void,

    pub const native: Creator = .{ .context = null, .create = mkdir };

    fn mkdir(_: ?*anyopaque, io: Io, parent: Dir, name: [:0]const u8, mode: u12) Error!void {
        if (name.len == 0 or std.mem.findAny(u8, name, "/\x00") != null or eql(u8, name, ".") or eql(u8, name, ".."))
            return error.InvalidResource;
        return parent.createDir(io, name, .fromMode(mode)) catch |err| switch (err) {
            error.PathAlreadyExists => error.AlreadyExists,
            error.FileNotFound => error.NotFound,
            error.NotDir => error.PermissionDenied,
            error.DiskQuota, error.NoSpaceLeft, error.LinkQuotaExceeded, error.SystemResources => error.ResourceLimit,
            error.Unexpected => error.PublicationUncertain,
            else => publication.ioError(err),
        };
    }
};

pub const Report = struct {
    /// Number of newly created entries whose identity and parent sync were
    /// verified. Existing directories never contribute to this count.
    created: usize = 0,
    state: union(enum) { complete, partial: Error, uncertain: Recovery } = .complete,

    pub fn deinit(report: *Report) void {
        if (report.state == .uncertain) report.state.uncertain.arena.deinit();
        report.* = .{};
    }
};

/// In-process evidence for one uncertain step. The remaining suffix was not
/// attempted. Recovery may confirm an observed inode, never create a new one.
pub const Recovery = struct {
    arena: std.heap.ArenaAllocator,
    root: metadata.Identity,
    steps: []const Step,

    pub fn resource(evidence: *const Recovery) []const u8 {
        if (evidence.steps.len == 0) return "";
        return evidence.steps[evidence.steps.len - 1].path;
    }

    pub fn observedIdentity(evidence: *const Recovery) ?metadata.Identity {
        if (evidence.steps.len == 0) return null;
        const item = evidence.steps[evidence.steps.len - 1].info orelse return null;
        return item.identity;
    }
};

const Step = struct {
    path: []const u8,
    name: [:0]const u8,
    info: ?metadata.Info,
};

pub const Service = struct {
    root: *const filesystem.LocalFileSystem,
    ceiling: *const capability.CapabilitySet,
    grants: kernel.GrantStore,
    probe: metadata.Probe,
    creator: Creator,
    directory_sync: publication.DirectorySync,
    observer: ?publication.Observer,

    pub fn make(service: Service, allocator: Allocator, io: Io, request: []const u8, options: Options) Error!Report {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.HostUnavailable;
        if (request.len == 0 or std.mem.findScalar(u8, request, 0) != null) return error.InvalidResource;
        if (request.len > capability.max_resource_length) return error.ResourceLimit;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        var transfer = false;
        defer if (!transfer) arena.deinit();
        const scratch = arena.allocator();
        const root_name = service.root.rootPath();
        const path = try std.fs.path.resolve(scratch, &.{ root_name, request });
        try filesystem.validateAbsolute(path);
        const relative = filesystem.relative(root_name, path) orelse return error.PermissionDenied;
        const root = (try service.directoryInfo(io, service.root.root)).identity;
        try service.verifyRoot(io, root);
        const steps = try service.plan(scratch, io, root, relative);
        const count = steps.len;
        const target = if (count == 0) root_name else steps[count - 1].path;
        try service.authorize(allocator, io, target);
        if (count == 0) {
            try service.verifyRoot(io, root);
            if (!options.recursive) return error.AlreadyExists;
            return .{};
        }
        const first_absent = for (steps, 0..) |step, index| {
            if (step.info == null) break index;
        } else count;
        if (first_absent == count) {
            try service.verifyStep(io, root, steps);
            if (!options.recursive or steps[count - 1].info.?.kind != .directory) return error.AlreadyExists;
            return .{};
        }
        if (!options.recursive and first_absent != count - 1) return error.NotFound;
        if (first_absent < count - 1) {
            if (options.isolation == null) return error.PermissionDenied;
            for (steps[first_absent .. count - 1]) |step| try service.authorize(allocator, io, step.path);
        }
        if (options.isolation) |isolation| {
            try isolation.check(isolation.context, allocator, io, root_name, service.root.root, root);
        }

        var made: usize = 0;
        for (first_absent..count) |index| {
            service.publish(io, root, steps[0 .. index + 1], options.mode) catch |err| {
                if (err == error.PublicationUncertain) {
                    transfer = true;
                    return .{
                        .created = made,
                        .state = .{ .uncertain = .{ .arena = arena, .root = root, .steps = steps[0 .. index + 1] } },
                    };
                }
                if (made == 0) return err;
                return .{ .created = made, .state = .{ .partial = err } };
            };
            made += 1;
        }
        return .{ .created = made };
    }

    /// Reauthorizes and confirms the exact observed inode and its parent.
    /// This operation performs no mkdir and never adopts a replacement.
    pub fn recover(service: Service, allocator: Allocator, io: Io, evidence: *const Recovery) Error!void {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.HostUnavailable;
        if (evidence.observedIdentity() == null or filesystem.relative(service.root.rootPath(), evidence.resource()) == null)
            return error.RecoveryUnverified;
        try service.authorize(allocator, io, evidence.resource());
        const parent = try service.recoveryParent(io, evidence);
        defer parent.close(io);
        try io.checkCancel();
        const shield = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(shield);
        try service.recoveryCheck(io, evidence);
        service.directory_sync.run(io, parent) catch return service.uncertain(.flush);
        service.recoveryCheck(io, evidence) catch return service.uncertain(.validate);
    }

    fn recoveryParent(service: Service, io: Io, evidence: *const Recovery) Error!Dir {
        const steps = evidence.steps;
        const index = steps.len - 1;
        const parent = service.openParents(io, evidence.root, steps[0..index]) catch |err| return recoveryError(err);
        errdefer parent.close(io);
        service.checkEntry(io, parent, steps[index]) catch |err| return recoveryError(err);
        return parent;
    }

    fn recoveryCheck(service: Service, io: Io, evidence: *const Recovery) Error!void {
        const parent = try service.recoveryParent(io, evidence);
        parent.close(io);
    }

    fn publish(service: Service, io: Io, root: metadata.Identity, steps: []Step, mode: u12) Error!void {
        try io.checkCancel();
        const shield = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(shield);
        const index = steps.len - 1;
        const parent = try service.openParents(io, root, steps[0..index]);
        defer parent.close(io);
        const step = &steps[index];
        const parent_path = if (index == 0) service.root.rootPath() else steps[index - 1].path;
        try publication.verifyDirectory(parent, io, parent_path);
        if (try service.measure(io, parent, step.name) != null) return error.AlreadyExists;
        service.creator.create(service.creator.context, io, parent, step.name, mode) catch |err| {
            if (err == error.PublicationUncertain) return service.uncertain(.publish);
            return err;
        };
        const observed = (service.measure(io, parent, step.name) catch return service.uncertain(.validate)) orelse
            return service.uncertain(.validate);
        if (observed.kind != .directory or observed.identity.device != root.device) return service.uncertain(.validate);
        step.info = observed;
        service.directory_sync.run(io, parent) catch return service.uncertain(.flush);
        service.verifyStep(io, root, steps) catch return service.uncertain(.validate);
    }

    fn plan(service: Service, allocator: Allocator, io: Io, root: metadata.Identity, relative: []const u8) Error![]Step {
        var current = try publication.syncable(service.root.root, io);
        defer current.close(io);
        if (!std.meta.eql(root, (try service.directoryInfo(io, current)).identity)) return error.PermissionDenied;
        var steps: std.ArrayList(Step) = .empty;
        defer steps.deinit(allocator);
        var parent = service.root.rootPath();
        var existing = true;
        var names = std.mem.tokenizeScalar(u8, relative, '/');
        while (names.next()) |requested| {
            if (steps.items.len == max_depth) return error.ResourceLimit;
            const leaf = try allocator.dupeSentinel(u8, requested, 0);
            const info = if (existing) try service.measure(io, current, leaf) else null;
            var name = leaf;
            if (info) |entry| {
                if (entry.identity.device != root.device or entry.kind == .sym_link) return error.PermissionDenied;
                var buffer: [Dir.max_path_bytes]u8 = undefined;
                const parent_id = (try service.directoryInfo(io, current)).identity;
                const spelling = try service.probe.spelling(service.probe.context, io, current, leaf, parent_id, entry.identity, &buffer);
                if (spelling.len == 0 or std.mem.findAny(u8, spelling, "/\x00") != null or eql(u8, spelling, ".") or eql(u8, spelling, ".."))
                    return error.PermissionDenied;
                if (!eql(u8, spelling, requested)) name = try allocator.dupeSentinel(u8, spelling, 0);
                if (names.peek() != null) {
                    if (entry.kind != .directory) return error.PermissionDenied;
                    const child = try service.openChild(io, current, name, entry);
                    current.close(io);
                    current = child;
                }
            } else existing = false;
            const path = try std.fs.path.join(allocator, &.{ parent, name });
            try filesystem.validateAbsolute(path);
            try steps.append(allocator, .{ .path = path, .name = name, .info = info });
            parent = path;
        }
        return steps.toOwnedSlice(allocator);
    }

    fn openParents(service: Service, io: Io, root: metadata.Identity, steps: []const Step) Error!Dir {
        try service.verifyRoot(io, root);
        var current = try publication.syncable(service.root.root, io);
        errdefer current.close(io);
        if (!std.meta.eql(root, (try service.directoryInfo(io, current)).identity)) return error.PermissionDenied;
        for (steps) |step| {
            const entry = step.info orelse return error.NotFound;
            if (entry.kind != .directory or entry.identity.device != root.device) return error.PermissionDenied;
            try service.checkEntry(io, current, step);
            const child = try service.openChild(io, current, step.name, entry);
            current.close(io);
            current = child;
        }
        return current;
    }

    fn openChild(service: Service, io: Io, parent: Dir, name: [:0]const u8, expected: metadata.Info) Error!Dir {
        const child = parent.openDir(io, name, .{ .follow_symlinks = false, .iterate = true }) catch |err| switch (err) {
            error.FileNotFound, error.NotDir, error.SymLinkLoop => return error.PermissionDenied,
            else => return publication.ioError(err),
        };
        errdefer child.close(io);
        if (!sameEntry(expected, try service.directoryInfo(io, child))) return error.PermissionDenied;
        return child;
    }

    fn verifyStep(service: Service, io: Io, root: metadata.Identity, steps: []const Step) Error!void {
        const index = steps.len - 1;
        const parent = try service.openParents(io, root, steps[0..index]);
        defer parent.close(io);
        try service.checkEntry(io, parent, steps[index]);
    }

    fn checkEntry(service: Service, io: Io, parent: Dir, step: Step) Error!void {
        const expected = step.info orelse return error.PermissionDenied;
        const named = (try service.measure(io, parent, step.name)) orelse return error.PermissionDenied;
        if (!sameEntry(expected, named)) return error.PermissionDenied;
    }

    fn authorize(service: Service, allocator: Allocator, io: Io, resource: []const u8) kernel.HostError!void {
        const claim = capability.Capability.init(.@"fs:write", resource) catch return error.InvalidResource;
        if (!service.ceiling.allows(claim)) return error.PermissionDenied;
        try service.grants.check(service.grants.context, allocator, io, claim, .null);
    }

    fn measure(service: Service, io: Io, dir: Dir, name: [:0]const u8) kernel.HostError!?metadata.Info {
        return service.probe.stat(service.probe.context, io, dir, name);
    }

    fn directoryInfo(service: Service, io: Io, dir: Dir) kernel.HostError!metadata.Info {
        const info = (try service.measure(io, dir, ".")) orelse return error.PermissionDenied;
        if (info.kind != .directory) return error.PermissionDenied;
        return info;
    }

    fn verifyRoot(service: Service, io: Io, expected: metadata.Identity) Error!void {
        const named = service.root.reopenConfiguredRoot(io) catch |err| switch (err) {
            error.InvalidResource => return error.PermissionDenied,
            else => return err,
        };
        defer named.close(io);
        if (!std.meta.eql(expected, (try service.directoryInfo(io, named)).identity) or
            !std.meta.eql(expected, (try service.directoryInfo(io, service.root.root)).identity)) return error.PermissionDenied;
    }

    fn uncertain(service: Service, stage: publication.Observer.Stage) Error {
        return publication.report(service.observer, stage, error.PublicationUncertain);
    }
};

fn sameEntry(expected: metadata.Info, current: metadata.Info) bool {
    return expected.kind == current.kind and std.meta.eql(expected.identity, current.identity);
}

fn recoveryError(err: Error) Error {
    return switch (err) {
        error.Canceled, error.OutOfMemory => err,
        else => error.RecoveryUnverified,
    };
}
