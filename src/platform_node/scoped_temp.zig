//! Exclusive temporary files and directories in caller-attested isolated parents.
const std = @import("std");
const builtin = @import("builtin");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const filesystem = @import("filesystem.zig");
const guarded = @import("guarded.zig");
const metadata = @import("metadata.zig");
const publication = @import("publication.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const max_affix_bytes = 64;
const attempts = 16;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

pub const Error = kernel.HostError || error{ RandomFailed, ScopeClosed, CleanupUnverified, WriteUncertain };
pub const DirectoryError = kernel.HostError || error{ RandomFailed, ScopeClosed, CleanupUnverified, DirectoryNotEmpty };

pub const Attestation = struct {
    context: ?*anyopaque,
    /// Attests external isolation of the exact directory for the lifetime of
    /// the scope. Directory entries must be protected from uncoordinated
    /// namespace mutation during each operation, including release.
    check: *const fn (?*anyopaque, Allocator, Io, []const u8, Dir, metadata.Identity) kernel.HostError!void,
};

pub const Options = struct {
    prefix: []const u8 = ".smithers-",
    suffix: []const u8 = ".tmp",
};

pub const DirectoryOptions = struct {
    prefix: []const u8 = ".smithers-",
};

pub const Service = struct {
    host: guarded.GuardedFileSystem,
    attestation: Attestation,
    entropy: publication.Entropy = .system,

    pub const Body = struct {
        context: ?*anyopaque,
        run: *const fn (?*anyopaque, Allocator, Io, *const ScopedFile) anyerror!void,
    };

    pub const DirectoryBody = struct {
        context: ?*anyopaque,
        run: *const fn (?*anyopaque, Allocator, Io, *const ScopedDirectory) anyerror!void,
    };

    /// Finalizes the file on success, failure, or cancellation. If the body
    /// and cleanup both fail, reports the unresolved cleanup.
    pub fn withTempFile(service: Service, allocator: Allocator, io: Io, name: []const u8, options: Options, body: Body) anyerror!void {
        var scope = try service.makeTempFile(allocator, io, name, options);
        const result = if (io.checkCancel())
            body.run(body.context, allocator, io, &scope)
        else |err|
            err;
        try scope.close(io);
        return result;
    }

    /// The explicit parent needs an fs:write grant. Takes a pin before grant
    /// and attestation callbacks and rechecks it before opening a new file.
    pub fn makeTempFile(service: Service, allocator: Allocator, io: Io, name: []const u8, options: Options) Error!ScopedFile {
        if (comptime !supported) return error.HostUnavailable;
        try validateAffix(options.prefix);
        try validateAffix(options.suffix);
        var affixes: [max_affix_bytes * 2]u8 = undefined;
        const prefix = affixes[0..options.prefix.len];
        const suffix = affixes[prefix.len..][0..options.suffix.len];
        @memcpy(prefix, options.prefix);
        @memcpy(suffix, options.suffix);
        const binding = try Binding.open(service, allocator, io, name);
        errdefer binding.release(allocator, io);

        for (0..attempts) |_| {
            const candidate = try Candidate.generate(allocator, io, binding.path, service.entropy, prefix, suffix);
            errdefer allocator.free(candidate.resource);
            try io.checkCancel();
            const protection = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(protection);
            const verified = try binding.check(allocator, io);
            const file = verified.createFile(io, candidate.leaf, .{
                .read = true,
                .exclusive = true,
                .truncate = false,
                .permissions = .fromMode(0o600),
                .resolve_beneath = true,
            }) catch |err| switch (err) {
                error.PathAlreadyExists => {
                    allocator.free(candidate.resource);
                    continue;
                },
                else => return publication.ioError(err),
            };
            errdefer file.close(io);
            const info = metadata.describeFile(io, file) catch return error.CleanupUnverified;
            const active: Active = .{ .binding = binding, .resource = candidate.resource, .leaf = candidate.leaf, .file = file, .identity = info.identity };
            _ = active.check(allocator, io, false) catch |err| {
                try active.remove(allocator, io);
                return err;
            };
            return .{ .allocator = allocator, .active = active };
        }
        return error.ResourceLimit;
    }

    /// A scoped directory is finalized after success, failure, or cancellation.
    /// If the body and cleanup both fail, reports the unresolved cleanup.
    pub fn withTempDirectory(service: Service, allocator: Allocator, io: Io, name: []const u8, options: DirectoryOptions, body: DirectoryBody) anyerror!void {
        var scope = try service.makeTempDirectory(allocator, io, name, options);
        const result = if (io.checkCancel())
            body.run(body.context, allocator, io, &scope)
        else |err|
            err;
        try scope.close(io);
        return result;
    }

    /// Acquires an empty, owner-private directory under the explicit parent.
    /// The parent's isolation must span mkdir and the subsequent descriptor pin.
    pub fn makeTempDirectory(service: Service, allocator: Allocator, io: Io, name: []const u8, options: DirectoryOptions) DirectoryError!ScopedDirectory {
        if (comptime !supported) return error.HostUnavailable;
        try validateAffix(options.prefix);
        var prefix_buffer: [max_affix_bytes]u8 = undefined;
        const prefix = prefix_buffer[0..options.prefix.len];
        @memcpy(prefix, options.prefix);
        const binding = try Binding.open(service, allocator, io, name);
        errdefer binding.release(allocator, io);

        for (0..attempts) |_| {
            const candidate = try Candidate.generate(allocator, io, binding.path, service.entropy, prefix, "");
            errdefer allocator.free(candidate.resource);
            try io.checkCancel();
            const protection = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(protection);
            const verified = try binding.check(allocator, io);
            verified.createDir(io, candidate.leaf, .fromMode(0o700)) catch |err| switch (err) {
                error.PathAlreadyExists => {
                    allocator.free(candidate.resource);
                    continue;
                },
                else => return directoryError(err),
            };
            const probe = binding.host.probe;
            const created = (probe.stat(probe.context, io, verified, candidate.leaf) catch return error.CleanupUnverified) orelse
                return error.CleanupUnverified;
            if (created.kind != .directory or created.identity.device != binding.parent.device) return error.CleanupUnverified;
            const directory = verified.openDir(io, candidate.leaf, .{ .follow_symlinks = false }) catch return error.CleanupUnverified;
            errdefer directory.close(io);
            const active: ActiveDirectory = .{ .binding = binding, .candidate = candidate, .directory = directory, .identity = created.identity };
            const info = active.measure(io, verified, false) catch |err| {
                try active.remove(allocator, io);
                return err;
            };
            if (info.mode & 0o7077 != 0) {
                try active.remove(allocator, io);
                return error.PermissionDenied;
            }
            binding.verify(io) catch |err| {
                try active.remove(allocator, io);
                return err;
            };
            return .{ .allocator = allocator, .active = active };
        }
        return error.ResourceLimit;
    }
};

/// Single owner, serialized use. Call close before discarding the scope.
/// The bound host, authority, and attestation must outlive this file.
pub const ScopedFile = struct {
    allocator: Allocator,
    active: ?Active,

    /// Borrowed for the lifetime of the open scope.
    pub fn resource(scope: *const ScopedFile) Error![]const u8 {
        return (scope.active orelse return error.ScopeClosed).resource;
    }

    pub fn readAll(scope: *const ScopedFile, allocator: Allocator, io: Io, maximum: usize) Error![]u8 {
        const active = scope.active orelse return error.ScopeClosed;
        try active.binding.authorize(allocator, io, .@"fs:read", active.resource);
        const info = try active.check(allocator, io, false);
        const limit = @min(maximum, active.binding.host.root.options.max_file_bytes);
        if (info.size > limit) return error.ResourceLimit;
        const bytes = try allocator.alloc(u8, @intCast(info.size));
        errdefer allocator.free(bytes);
        const length = active.file.readPositionalAll(io, bytes, 0) catch |err| return publication.ioError(err);
        const current = try active.check(allocator, io, false);
        if (current.size > limit) return error.ResourceLimit;
        if (length != bytes.len or current.size != info.size or current.mtime_ns != info.mtime_ns or
            current.ctime_ns != info.ctime_ns) return error.PermissionDenied;
        return bytes;
    }

    /// A partial write or lost post-write proof returns WriteUncertain.
    pub fn writeAt(scope: *const ScopedFile, allocator: Allocator, io: Io, offset: u64, bytes: []const u8) Error!void {
        const active = scope.active orelse return error.ScopeClosed;
        const limit = active.binding.host.root.options.max_file_bytes;
        if (offset > limit or bytes.len > limit - offset) return error.ResourceLimit;
        try active.binding.authorize(allocator, io, .@"fs:write", active.resource);
        _ = try active.check(allocator, io, false);
        if (bytes.len == 0) return;
        try io.checkCancel();
        var written: usize = 0;
        while (written < bytes.len) {
            const count = active.file.writePositional(io, &.{bytes[written..]}, offset + written) catch return error.WriteUncertain;
            if (count == 0 or count > bytes.len - written) return error.WriteUncertain;
            written += count;
        }
        _ = active.check(allocator, io, false) catch return error.WriteUncertain;
    }

    /// Disposes the exact acquired entry, even after user grant revocation.
    /// An unverified release still closes the descriptor and frees the scope.
    pub fn close(scope: *ScopedFile, io: Io) Error!void {
        const active = scope.active orelse return;
        scope.active = null;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        defer active.file.close(io);
        defer active.binding.release(scope.allocator, io);
        defer scope.allocator.free(active.resource);
        try active.remove(scope.allocator, io);
    }
};

/// Single owner, serialized use. The host and isolation grant outlive the scope.
pub const ScopedDirectory = struct {
    allocator: Allocator,
    active: ?ActiveDirectory,

    /// Borrowed for the lifetime of this scope. Access through the guarded host
    /// still needs grants for the requested operations and resources.
    pub fn resource(scope: *const ScopedDirectory) DirectoryError![]const u8 {
        return (scope.active orelse return error.ScopeClosed).candidate.resource;
    }

    pub fn stat(scope: *const ScopedDirectory, allocator: Allocator, io: Io) DirectoryError!metadata.Info {
        const active = scope.active orelse return error.ScopeClosed;
        try active.binding.authorize(allocator, io, .@"fs:read", active.candidate.resource);
        const verified = try active.binding.check(allocator, io);
        return active.measure(io, verified, false);
    }

    /// Attempts empty-directory removal once and releases all handles. If the
    /// directory has entries, returns DirectoryNotEmpty with the tree intact.
    pub fn close(scope: *ScopedDirectory, io: Io) DirectoryError!void {
        const active = scope.active orelse return;
        scope.active = null;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        defer active.directory.close(io);
        defer active.binding.release(scope.allocator, io);
        defer scope.allocator.free(active.candidate.resource);
        try active.remove(scope.allocator, io);
    }
};

const Binding = struct {
    host: guarded.GuardedFileSystem,
    directory: Dir,
    path: []const u8,
    attestation: Attestation,
    root: metadata.Identity,
    parent: metadata.Identity,

    fn open(service: Service, allocator: Allocator, io: Io, name: []const u8) kernel.HostError!Binding {
        if (name.len == 0 or name.len > capability.max_resource_length or std.mem.indexOfScalar(u8, name, 0) != null)
            return error.InvalidResource;
        const host = service.host;
        const path = try std.fs.path.resolve(allocator, &.{ host.root.rootPath(), name });
        defer allocator.free(path);
        try filesystem.validateAbsolute(path);
        const relative = filesystem.relative(host.root.rootPath(), path) orelse return error.PermissionDenied;
        const root = try directoryIdentity(host, io, host.root.root);
        const directory = try openDirectory(host, io, relative, root.device);
        errdefer directory.close(io);
        const canonical = try filesystem.realDirectory(allocator, io, directory);
        errdefer allocator.free(canonical);
        const binding: Binding = .{
            .host = host,
            .directory = directory,
            .path = canonical,
            .attestation = service.attestation,
            .root = root,
            .parent = try directoryIdentity(host, io, directory),
        };
        try binding.verify(io);
        try binding.authorize(allocator, io, .@"fs:write", canonical);
        _ = try binding.check(allocator, io);
        return binding;
    }

    fn release(binding: Binding, allocator: Allocator, io: Io) void {
        binding.directory.close(io);
        allocator.free(binding.path);
    }

    fn authorize(binding: Binding, allocator: Allocator, io: Io, action: capability.Action, resource: []const u8) kernel.HostError!void {
        const claim = capability.Capability.init(action, resource) catch return error.InvalidResource;
        if (!binding.host.ceiling.allows(claim)) return error.PermissionDenied;
        try binding.host.grants.check(binding.host.grants.context, allocator, io, claim, .null);
    }

    fn check(binding: Binding, allocator: Allocator, io: Io) kernel.HostError!Dir {
        try binding.verify(io);
        try binding.attestation.check(binding.attestation.context, allocator, io, binding.path, binding.directory, binding.parent);
        try binding.verify(io);
        return binding.directory;
    }

    fn verify(binding: Binding, io: Io) kernel.HostError!void {
        const host = binding.host;
        const relative = filesystem.relative(host.root.rootPath(), binding.path) orelse return error.PermissionDenied;
        const root = host.root.reopenConfiguredRoot(io) catch |err| return directoryError(err);
        defer root.close(io);
        if (!std.meta.eql(binding.root, try directoryIdentity(host, io, root)) or
            !std.meta.eql(binding.root, try directoryIdentity(host, io, host.root.root))) return error.PermissionDenied;
        const named = try openDirectory(host, io, relative, binding.root.device);
        defer named.close(io);
        if (!std.meta.eql(binding.parent, try directoryIdentity(host, io, binding.directory)) or
            !std.meta.eql(binding.parent, try directoryIdentity(host, io, named))) return error.PermissionDenied;
        var buffer: [Dir.max_path_bytes]u8 = undefined;
        const length = binding.directory.realPath(io, &buffer) catch |err| return directoryError(err);
        if (!std.mem.eql(u8, binding.path, buffer[0..length])) return error.PermissionDenied;
    }
};

const Candidate = struct {
    resource: [:0]const u8,
    leaf: [:0]const u8,

    fn generate(allocator: Allocator, io: Io, parent: []const u8, entropy: publication.Entropy, prefix: []const u8, suffix: []const u8) (kernel.HostError || error{RandomFailed})!Candidate {
        var random: [16]u8 = undefined;
        try entropy.fill(entropy.context, io, &random);
        const hex = std.fmt.bytesToHex(random, .lower);
        var buffer: [max_affix_bytes * 2 + hex.len]u8 = undefined;
        const leaf = std.fmt.bufPrint(&buffer, "{s}{s}{s}", .{ prefix, &hex, suffix }) catch return error.ResourceLimit;
        const resource = try std.fs.path.joinZ(allocator, &.{ parent, leaf });
        errdefer allocator.free(resource);
        try filesystem.validateAbsolute(resource);
        return .{ .resource = resource, .leaf = resource[resource.len - leaf.len .. :0] };
    }
};

const ActiveDirectory = struct {
    binding: Binding,
    candidate: Candidate,
    directory: Dir,
    identity: metadata.Identity,

    fn describe(active: ActiveDirectory, io: Io) kernel.HostError!metadata.Info {
        const descriptor: File = .{ .handle = active.directory.handle, .flags = .{ .nonblocking = false } };
        const held = try metadata.describeFile(io, descriptor);
        if (held.kind != .directory or !std.meta.eql(active.identity, held.identity)) return error.PermissionDenied;
        return held;
    }

    fn measure(active: ActiveDirectory, io: Io, parent: Dir, allow_absent: bool) kernel.HostError!metadata.Info {
        const held = try active.describe(io);
        const probe = active.binding.host.probe;
        const named = (try probe.stat(probe.context, io, parent, active.candidate.leaf)) orelse {
            if (allow_absent and held.nlink == 0) return held;
            return error.PermissionDenied;
        };
        if (named.kind != .directory or held.nlink == 0 or !std.meta.eql(active.identity, named.identity))
            return error.PermissionDenied;
        return held;
    }

    fn remove(active: ActiveDirectory, allocator: Allocator, io: Io) DirectoryError!void {
        const parent = active.binding.check(allocator, io) catch return error.CleanupUnverified;
        const held = active.measure(io, parent, true) catch return error.CleanupUnverified;
        if (held.nlink == 0) return;
        const remover = active.binding.host.remover;
        remover.remove(remover.context, io, parent, active.candidate.leaf, .directory) catch |err| switch (err) {
            error.DirectoryNotEmpty => return error.DirectoryNotEmpty,
            else => return error.CleanupUnverified,
        };
        const after = active.describe(io) catch return error.CleanupUnverified;
        const probe = active.binding.host.probe;
        const named = probe.stat(probe.context, io, parent, active.candidate.leaf) catch return error.CleanupUnverified;
        if (named != null) return error.CleanupUnverified;
        // APFS retains the directory link count and cached path on a held
        // descriptor after rmdir. Its proof comes from successful rmdir in
        // the attested parent, verified identity, and subsequent name absence.
        if (comptime builtin.os.tag == .linux) {
            if (after.nlink != 0) return error.CleanupUnverified;
        }
    }
};

const Active = struct {
    binding: Binding,
    resource: [:0]const u8,
    leaf: [:0]const u8,
    file: File,
    identity: metadata.Identity,

    fn check(active: Active, allocator: Allocator, io: Io, allow_absent: bool) kernel.HostError!metadata.Info {
        const dir = try active.binding.check(allocator, io);
        return active.measure(io, dir, allow_absent);
    }

    fn measure(active: Active, io: Io, dir: Dir, allow_absent: bool) kernel.HostError!metadata.Info {
        const held = try metadata.describeFile(io, active.file);
        if (!std.meta.eql(active.identity, held.identity) or held.kind != .file or (!allow_absent and held.mode & 0o7077 != 0) or
            held.identity.device != active.binding.parent.device) return error.PermissionDenied;
        const probe = active.binding.host.probe;
        const named = (try probe.stat(probe.context, io, dir, active.leaf)) orelse {
            if (allow_absent and held.nlink == 0) return held;
            return error.PermissionDenied;
        };
        if (named.kind != .file or held.nlink != 1 or named.nlink != 1 or named.mode != held.mode or
            !std.meta.eql(active.identity, named.identity)) return error.PermissionDenied;
        return held;
    }

    fn remove(active: Active, allocator: Allocator, io: Io) Error!void {
        const dir = active.binding.check(allocator, io) catch return error.CleanupUnverified;
        const held = active.measure(io, dir, true) catch return error.CleanupUnverified;
        if (held.nlink == 0) return;
        dir.deleteFile(io, active.leaf) catch return error.CleanupUnverified;
        const after = metadata.describeFile(io, active.file) catch return error.CleanupUnverified;
        if (after.nlink != 0 or !std.meta.eql(active.identity, after.identity)) return error.CleanupUnverified;
    }
};

fn validateAffix(bytes: []const u8) kernel.HostError!void {
    if (bytes.len > max_affix_bytes) return error.ResourceLimit;
    for (bytes) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '.' and byte != '-' and byte != '_') return error.InvalidResource;
    }
}

fn directoryIdentity(host: guarded.GuardedFileSystem, io: Io, dir: Dir) kernel.HostError!metadata.Identity {
    const probe = host.probe;
    const info = (try probe.stat(probe.context, io, dir, ".")) orelse return error.PermissionDenied;
    if (info.kind != .directory) return error.PermissionDenied;
    return info.identity;
}

/// Open directories only, including the last component. The normal guarded
/// read resolver opens its final component as a file before checking its kind.
fn openDirectory(host: guarded.GuardedFileSystem, io: Io, name: []const u8, device: u64) kernel.HostError!Dir {
    var dir = host.root.root.openDir(io, ".", .{ .follow_symlinks = false }) catch |err| return directoryError(err);
    errdefer dir.close(io);
    var components = std.mem.tokenizeScalar(u8, name, '/');
    while (components.next()) |part| {
        const child = dir.openDir(io, part, .{ .follow_symlinks = false }) catch |err| return directoryError(err);
        dir.close(io);
        dir = child;
        if ((try directoryIdentity(host, io, dir)).device != device) return error.PermissionDenied;
    }
    return dir;
}

fn directoryError(err: anyerror) kernel.HostError {
    return switch (err) {
        error.InvalidResource, error.FileNotFound, error.NotDir => error.PermissionDenied,
        else => publication.ioError(err),
    };
}
