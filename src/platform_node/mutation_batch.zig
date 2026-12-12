//! Guarded preflight and ordered durable publication for isolated workspaces.
const std = @import("std");
const builtin = @import("builtin");
const capability = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const kernel = @import("../kernel.zig");
const filesystem = @import("filesystem.zig");
const guarded = @import("guarded.zig");
const metadata = @import("metadata.zig");
const publication = @import("publication.zig");
const volume = @import("directory_watch.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const Error = publication.Error || error{ BatchBusy, InvalidDigest };
pub const max_files = 256;
pub const max_content_bytes = 1024 * 1024;
const max_lock_wait_ms = 30_000;

pub const Base = union(enum) {
    absent,
    sha256: [64]u8,

    pub fn parse(text: []const u8) error{InvalidDigest}!Base {
        if (std.mem.eql(u8, text, "absent")) return .absent;
        return .{ .sha256 = crypto.parseDigest(text) catch return error.InvalidDigest };
    }

    pub fn matches(left: Base, right: Base) bool {
        if (left == .absent) return right == .absent;
        return right == .sha256 and std.mem.eql(u8, &left.sha256, &right.sha256);
    }
};

pub const Change = struct {
    /// Canonical UTF-8 path relative to the configured root.
    path: []const u8,
    base: Base,
    /// A null postimage removes the expected file.
    content: ?[]const u8,
};

pub const Write = struct { path: []const u8, post_digest: Base };

pub const Failure = struct {
    pub const Phase = enum { preflight, staging, publication };
    pub const Reason = union(enum) {
        stale: struct { base: Base, current: Base },
        failed: Error,
        uncertain: Error,
    };

    index: usize,
    path: []const u8,
    phase: Phase,
    reason: Reason,
};

pub const Receipt = struct {
    arena: std.heap.ArenaAllocator,
    /// Only the ordered prefix whose publication and directory sync succeeded.
    writes: []const Write,
    stopped: ?Failure,
    cleanup_error: ?Error,

    pub fn deinit(receipt: *Receipt) void {
        receipt.arena.deinit();
        receipt.* = undefined;
    }
};

pub const Service = struct {
    host: guarded.GuardedFileSystem,
    attestation: volume.Attestation,
    entropy: publication.Entropy = .system,
    lock_wait_ms: u32 = max_lock_wait_ms,
    /// Explicit policy for new files, independent of the process umask.
    create_mode: u9 = 0o600,

    /// The root inode lock spans every preimage check and publication. Other
    /// writers must honor this lock for compare-and-publish exclusion.
    pub fn commit(service: Service, allocator: Allocator, io: Io, changes: []const Change) Error!Receipt {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.HostUnavailable;
        if (changes.len == 0 or changes.len > max_files or service.lock_wait_ms > max_lock_wait_ms)
            return error.ResourceLimit;

        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        const entries = try snapshot(scratch, service.host.root.rootPath(), service.host.root.options.max_file_bytes, changes);
        const writes = try scratch.alloc(Write, entries.len);
        const root = try service.host.root.resolveForRead(allocator, io, service.host.root.rootPath());
        defer root.release(root.context, io);
        const locked = try publication.syncable(try filesystem.pinnedDirectory(root), io);
        defer locked.close(io);
        try lock(io, locked, service.lock_wait_ms);
        const expected = try service.identity(io, locked);
        var transaction: Transaction = .{
            .service = service,
            .allocator = allocator,
            .io = io,
            .root = root,
            .root_dir = locked,
            .root_id = expected,
            .entries = entries,
            .writes = writes,
        };
        try transaction.verifyRoot();
        const stopped = transaction.run();
        const cleanup_error = transaction.cleanup();
        return .{ .arena = arena, .writes = writes[0..transaction.applied], .stopped = stopped, .cleanup_error = cleanup_error };
    }

    fn identity(service: Service, io: Io, dir: Dir) Error!metadata.Identity {
        const info = (try service.host.probe.stat(service.host.probe.context, io, dir, ".")) orelse return error.PermissionDenied;
        if (info.kind != .directory) return error.PermissionDenied;
        return info.identity;
    }

    fn authorize(service: Service, allocator: Allocator, io: Io, path: []const u8) Error!void {
        for ([_]capability.Action{ .@"fs:read", .@"fs:write" }) |action| {
            const claim = capability.Capability.init(action, path) catch return error.InvalidResource;
            if (!service.host.ceiling.allows(claim)) return error.PermissionDenied;
            try service.host.grants.check(service.host.grants.context, allocator, io, claim, .null);
        }
    }
};

const Observed = struct {
    info: ?metadata.Info,
    digest: Base,
};

const Entry = struct {
    change: Change,
    path: []const u8,
    parent: ?kernel.Target = null,
    dir: ?Dir = null,
    parent_id: metadata.Identity = undefined,
    original: Observed = undefined,
    post_digest: Base = undefined,
    staged: ?publication.Staged = null,

    fn failure(entry: Entry, index: usize, phase: Failure.Phase, reason: Failure.Reason) Failure {
        return .{ .index = index, .path = entry.change.path, .phase = phase, .reason = reason };
    }
};

fn snapshot(allocator: Allocator, root: []const u8, maximum: usize, changes: []const Change) Error![]Entry {
    const entries = try allocator.alloc(Entry, changes.len);
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var bytes: usize = 0;
    for (changes, entries) |input, *entry| {
        try validatePath(input.path);
        if (input.base == .sha256) _ = try Base.parse(&input.base.sha256);
        if (seen.contains(input.path)) return error.InvalidResource;
        const copied = try allocator.dupe(u8, input.path);
        try seen.put(allocator, copied, {});
        const content = if (input.content) |data| copied_content: {
            if (data.len > maximum or data.len > max_content_bytes - bytes) return error.ResourceLimit;
            bytes += data.len;
            break :copied_content try allocator.dupe(u8, data);
        } else null;
        entry.* = .{
            .change = .{ .path = copied, .base = input.base, .content = content },
            .path = try std.fs.path.join(allocator, &.{ root, copied }),
        };
        try filesystem.validateAbsolute(entry.path);
    }
    return entries;
}

fn validatePath(path: []const u8) Error!void {
    if (path.len == 0 or path[0] == '/' or std.mem.findScalar(u8, path, 0) != null or
        !std.unicode.utf8ValidateSlice(path)) return error.InvalidResource;
    if (path.len > capability.max_resource_length) return error.ResourceLimit;
    var components = std.mem.splitScalar(u8, path, '/');
    while (components.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..") or
            std.ascii.eqlIgnoreCase(part, ".git") or std.ascii.eqlIgnoreCase(part, ".jj"))
            return error.PermissionDenied;
    }
}

fn lock(io: Io, dir: Dir, wait_ms: u32) Error!void {
    const fd: File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
    const until: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(wait_ms) });
    while (true) {
        try io.checkCancel();
        if (fd.tryLock(io, .exclusive) catch |err| return publication.ioError(err)) return;
        const remaining = until.durationFromNow(io).raw.nanoseconds;
        if (remaining <= 0) return error.BatchBusy;
        try io.sleep(.fromNanoseconds(@min(remaining, 5 * std.time.ns_per_ms)), .awake);
    }
}

const Transaction = struct {
    service: Service,
    allocator: Allocator,
    io: Io,
    root: kernel.Target,
    root_dir: Dir,
    root_id: metadata.Identity,
    entries: []Entry,
    writes: []Write,
    applied: usize = 0,

    fn run(tx: *Transaction) ?Failure {
        for (tx.entries, 0..) |*entry, index| {
            const seen = tx.preflight(entry) catch |err| return entry.failure(index, .preflight, .{ .failed = err });
            if (!seen.digest.matches(entry.change.base)) return entry.failure(index, .preflight, .{ .stale = .{
                .base = entry.change.base,
                .current = seen.digest,
            } });
            entry.original = seen;
            entry.post_digest = if (entry.change.content) |content| hashed(content) else .absent;
        }
        for (tx.entries, 0..) |*entry, index| {
            tx.stage(entry) catch |err| return entry.failure(index, .staging, .{ .failed = err });
        }
        // Refuse a known stale member before any preimage is replaced.
        for (tx.entries, 0..) |*entry, index| {
            const seen = tx.observe(entry) catch |err| return entry.failure(index, .preflight, .{ .failed = err });
            if (!seen.digest.matches(entry.change.base)) return entry.failure(index, .preflight, .{ .stale = .{
                .base = entry.change.base,
                .current = seen.digest,
            } });
            if (!sameMetadata(entry.original.info, seen.info)) return entry.failure(index, .preflight, .{ .failed = error.FileChanged });
        }
        for (tx.entries, 0..) |*entry, index| {
            tx.publish(entry) catch |err| return entry.failure(
                index,
                .publication,
                if (err == error.PublicationUncertain) .{ .uncertain = err } else .{ .failed = err },
            );
            tx.writes[index] = .{ .path = entry.change.path, .post_digest = entry.post_digest };
            tx.applied += 1;
        }
        return null;
    }

    fn preflight(tx: Transaction, entry: *Entry) Error!Observed {
        const root = tx.service.host.root;
        const parent_path = std.fs.path.dirname(entry.path) orelse return error.InvalidResource;
        try tx.verifyRoot();
        const parent = try root.resolveForRead(tx.allocator, tx.io, parent_path);
        entry.parent = parent;
        if (!std.mem.eql(u8, parent.resource, parent_path)) return error.PermissionDenied;
        const dir = try publication.syncable(try filesystem.pinnedDirectory(parent), tx.io);
        entry.dir = dir;
        entry.parent_id = try tx.service.identity(tx.io, dir);
        if (entry.parent_id.device != tx.root_id.device) return error.PermissionDenied;
        try tx.service.authorize(tx.allocator, tx.io, entry.path);
        return tx.observe(entry);
    }

    fn observe(tx: Transaction, entry: *const Entry) Error!Observed {
        try tx.verifyParent(entry);
        const dir = entry.dir orelse return error.InvalidResource;
        const leaf = std.fs.path.basename(entry.path);
        const leaf_z = std.posix.toPosixPath(leaf) catch return error.ResourceLimit;
        const probe = tx.service.host.probe;
        const named = (try probe.stat(probe.context, tx.io, dir, std.mem.sliceTo(&leaf_z, 0))) orelse
            return .{ .info = null, .digest = .absent };
        if (named.kind != .file or named.nlink != 1 or named.identity.device != tx.root_id.device or named.mode & 0o7000 != 0)
            return error.PermissionDenied;
        var spelling: [Dir.max_path_bytes]u8 = undefined;
        const actual = try probe.spelling(probe.context, tx.io, dir, std.mem.sliceTo(&leaf_z, 0), entry.parent_id, named.identity, &spelling);
        if (!std.mem.eql(u8, actual, leaf)) return error.PermissionDenied;
        const opener = tx.service.host.root.options.leaf_opener;
        const source = opener.open(opener.context, tx.io, dir, leaf, .read) catch |err| switch (err) {
            error.FileNotFound, error.IsDir => return error.FileChanged,
            else => return publication.ioError(err),
        };
        defer source.close(tx.io);
        const held = try metadata.describeFile(tx.io, source);
        if (!sameMetadata(named, held)) return error.FileChanged;
        const maximum = tx.service.host.root.options.max_file_bytes;
        if (held.size > maximum) return error.ResourceLimit;
        const digest = try hashFile(tx.io, source, maximum);
        if (!sameMetadata(held, try metadata.describeFile(tx.io, source))) return error.FileChanged;
        const current = try probe.stat(probe.context, tx.io, dir, std.mem.sliceTo(&leaf_z, 0));
        if (!sameMetadata(held, current)) return error.FileChanged;
        return .{ .info = held, .digest = digest };
    }

    fn stage(tx: Transaction, entry: *Entry) Error!void {
        const content = entry.change.content orelse return;
        try tx.verifyParent(entry);
        const dir = entry.dir orelse return error.InvalidResource;
        const leaf = std.fs.path.basename(entry.path);
        const staged = try publication.Staged.create(dir, tx.io, leaf, tx.service.entropy);
        entry.staged = staged;
        const mode = if (entry.original.info) |info| @as(u9, @truncate(info.mode)) else tx.service.create_mode;
        try staged.prepare(dir, tx.io, leaf, content, .fromMode(mode), tx.service.host.observer);
        if (entry.original.info) |info| {
            const owned = try metadata.describeFile(tx.io, staged.file);
            if (owned.uid != info.uid or owned.gid != info.gid) return error.PermissionDenied;
        }
    }

    fn publish(tx: Transaction, entry: *Entry) Error!void {
        try tx.io.checkCancel();
        try tx.service.authorize(tx.allocator, tx.io, entry.path);
        const dir = entry.dir orelse return error.InvalidResource;
        const leaf = std.fs.path.basename(entry.path);
        const prefix = tx.io.swapCancelProtection(.blocked);
        defer _ = tx.io.swapCancelProtection(prefix);
        const original = try tx.observe(entry);
        if (!sameMetadata(entry.original.info, original.info) or !entry.change.base.matches(original.digest)) return error.FileChanged;
        if (entry.staged) |*staged| {
            const content = entry.change.content orelse return error.InvalidResource;
            const mode = if (entry.original.info) |info| @as(u9, @truncate(info.mode)) else tx.service.create_mode;
            try staged.validate(dir, tx.io, content, .fromMode(mode));
            const leaf_z = std.posix.toPosixPath(leaf) catch return error.ResourceLimit;
            const temp_z = std.posix.toPosixPath(&staged.name) catch return error.ResourceLimit;
            const renamer = tx.service.host.renamer;
            renamer.move(
                renamer.context,
                tx.io,
                dir,
                std.mem.sliceTo(&temp_z, 0),
                dir,
                std.mem.sliceTo(&leaf_z, 0),
                if (original.info == null) .exclusive else .replace,
            ) catch |err| switch (err) {
                error.AlreadyExists, error.NotFound => return error.FileChanged,
                error.PermissionDenied => return error.PermissionDenied,
                else => return tx.uncertain(.publish),
            };
            staged.published = true;
            try tx.syncPublished(dir);
        } else if (original.info != null) {
            dir.deleteFile(tx.io, leaf) catch |err| switch (err) {
                error.FileNotFound => return error.FileChanged,
                error.AccessDenied, error.PermissionDenied => return error.PermissionDenied,
                else => return tx.uncertain(.publish),
            };
            try tx.syncPublished(dir);
        } else {
            try tx.service.host.directory_sync.run(tx.io, dir);
        }
        tx.confirmPublished(entry, leaf) catch return tx.uncertain(.validate);
    }

    fn confirmPublished(tx: Transaction, entry: *const Entry, leaf: []const u8) Error!void {
        try tx.verifyParent(entry);
        const dir = entry.dir orelse return error.InvalidResource;
        const leaf_z = std.posix.toPosixPath(leaf) catch return error.ResourceLimit;
        const name = std.mem.sliceTo(&leaf_z, 0);
        const probe = tx.service.host.probe;
        const named = try probe.stat(probe.context, tx.io, dir, name);
        const staged = entry.staged orelse {
            if (named != null) return error.FileChanged;
            return;
        };
        const content = entry.change.content orelse return error.InvalidResource;
        // The staged descriptor remains readable even if its final mode
        // disallows opening the published name for reading.
        const held = try metadata.describeFile(tx.io, staged.file);
        if (!sameMetadata(held, named) or !try publication.matches(staged.file, tx.io, content)) return error.FileChanged;
        if (!sameMetadata(held, try probe.stat(probe.context, tx.io, dir, name))) return error.FileChanged;
    }

    fn syncPublished(tx: Transaction, dir: Dir) Error!void {
        tx.service.host.directory_sync.run(tx.io, dir) catch return tx.uncertain(.flush);
    }

    fn uncertain(tx: Transaction, point: publication.Observer.Stage) Error {
        return publication.report(tx.service.host.observer, point, error.PublicationUncertain);
    }

    fn verifyRoot(tx: Transaction) Error!void {
        const root = tx.service.host.root;
        try tx.checkRootIdentity(root);
        try tx.service.attestation.check(tx.service.attestation.context, tx.allocator, tx.io, tx.root.resource, tx.root_dir, tx.root_id);
        try tx.checkRootIdentity(root);
    }

    fn checkRootIdentity(tx: Transaction, root: *const filesystem.LocalFileSystem) Error!void {
        _ = try root.directoryForSync(tx.allocator, tx.io, tx.root);
        const named = try root.reopenConfiguredRoot(tx.io);
        defer named.close(tx.io);
        if (!std.meta.eql(tx.root_id, try tx.service.identity(tx.io, tx.root_dir)) or
            !std.meta.eql(tx.root_id, try tx.service.identity(tx.io, named))) return error.PermissionDenied;
    }

    fn verifyParent(tx: Transaction, entry: *const Entry) Error!void {
        try tx.verifyRoot();
        const root = tx.service.host.root;
        const parent = entry.parent orelse return error.InvalidResource;
        const dir = entry.dir orelse return error.InvalidResource;
        const held = try root.directoryForSync(tx.allocator, tx.io, parent);
        try publication.verifyDirectory(dir, tx.io, parent.resource);
        if (!std.meta.eql(entry.parent_id, try tx.service.identity(tx.io, held)) or
            !std.meta.eql(entry.parent_id, try tx.service.identity(tx.io, dir))) return error.PermissionDenied;
    }

    fn cleanup(tx: Transaction) ?Error {
        const shield = tx.io.swapCancelProtection(.blocked);
        defer _ = tx.io.swapCancelProtection(shield);
        var failure: ?Error = null;
        for (tx.entries) |entry| {
            if (entry.staged) |staged| {
                if (entry.dir) |dir| {
                    if (!staged.published and staged.abort(dir, tx.io, tx.service.host.observer, error.HostUnavailable) == error.CleanupFailed)
                        failure = error.CleanupFailed;
                } else {
                    failure = error.CleanupFailed;
                }
                staged.file.close(tx.io);
            }
            if (entry.dir) |dir| dir.close(tx.io);
            if (entry.parent) |parent| parent.release(parent.context, tx.io);
        }
        return failure;
    }
};

fn sameMetadata(left: ?metadata.Info, right: ?metadata.Info) bool {
    const original = left orelse return right == null;
    const current = right orelse return false;
    return std.meta.eql(original.identity, current.identity) and original.kind == current.kind and
        original.size == current.size and original.ctime_ns == current.ctime_ns and original.mtime_ns == current.mtime_ns and
        original.mode == current.mode and original.nlink == current.nlink and original.uid == current.uid and original.gid == current.gid;
}

fn hashFile(io: Io, file: File, maximum: usize) Error!Base {
    var hash: crypto.Sha256State = .{};
    var data: [8192]u8 = undefined;
    while (true) {
        const space = data[0..@min(maximum - @as(usize, @intCast(hash.bytes)) +| 1, data.len)];
        const n = file.readPositional(io, &.{space}, hash.bytes) catch |err| return publication.ioError(err);
        if (n > maximum - hash.bytes) return error.ResourceLimit;
        if (n == 0) return .{ .sha256 = hash.finish() };
        hash.update(space[0..n]) catch return error.ResourceLimit;
    }
}

fn hashed(bytes: []const u8) Base {
    var hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &hash, .{});
    return .{ .sha256 = std.fmt.bytesToHex(hash, .lower) };
}
