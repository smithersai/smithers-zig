//! Durable admission publication for already-verified execution source closures.
const std = @import("std");
const artifact = @import("../artifacts/store.zig");
const crypto = @import("../crypto.zig");
const filesystem = @import("../platform_node/filesystem.zig");
const snapshot = @import("execution_snapshot.zig");
const model = @import("execution_snapshot_publish_model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
pub const Link = model.Link;
pub const Module = model.Module;
pub const Closure = model.Closure;
pub const Validator = model.Validator;
pub const Limits = model.Limits;
pub const Error = snapshot.Error;
pub const ExecutionSnapshotError = snapshot.ExecutionSnapshotError;

pub const Lease = struct {
    context: ?*anyopaque,
    /// The port owns the shared lease protocol. It receives the exact pinned
    /// directory and upstream `<executionDigest>.lock` name to guard.
    acquire: *const fn (?*anyopaque, Allocator, Io, Dir, []const u8) anyerror!Guard,

    pub const Guard = struct {
        context: ?*anyopaque,
        check: *const fn (?*anyopaque, Io) anyerror!void,
        release: *const fn (?*anyopaque, Io) void,
    };
};

pub const Sync = struct {
    context: ?*anyopaque = null,
    file: *const fn (?*anyopaque, Io, File) anyerror!void = syncFile,
    directory: *const fn (?*anyopaque, Io, Dir) anyerror!void = syncDirectory,
};

pub const Receipt = struct {
    execution: [64]u8,
    manifest: artifact.Digest,
    outcome: enum { published, retained, recovered },
};
pub const Result = union(enum) { ok: Receipt, failure: ExecutionSnapshotError };

pub const Publisher = struct {
    /// The host authorizes and owns these preopened directories. Supply the
    /// flows and project directories in sync order when they need durability.
    executions: Dir,
    parents_to_sync: []const Dir = &.{},
    store: artifact.Store,
    runtime: artifact.Runtime,
    digest: crypto.Digest,
    lockfiles: snapshot.Lockfiles,
    validator: Validator,
    lease: Lease,
    random: crypto.host.SecureRandom,
    sync: Sync = .{},
    leaf_opener: filesystem.LeafOpener = .native,
    limits: Limits = .{},

    /// Closure data is borrowed for detachment only. The lease, CAS writes,
    /// and publication all operate on checked copies owned by this call.
    pub fn pin(publisher: Publisher, allocator: Allocator, closure: Closure) Error!Result {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        var stage: Stage = .input;
        const receipt = publisher.publish(arena.allocator(), closure, &stage) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |precise| return precise,
            else => return .{ .failure = failure(stage, err) },
        };
        return .{ .ok = receipt };
    }

    fn publish(publisher: Publisher, arena: Allocator, closure: Closure, stage: *Stage) anyerror!Receipt {
        const io = publisher.runtime.io;
        try io.checkCancel();
        const source = try model.detach(arena, io, publisher.digest, closure, publisher.limits);
        const execution = source.execution;
        const index_name = nameWithSuffix(execution, ".json");
        const lock_name = nameWithSuffix(execution, ".lock");
        stage.* = .lease;
        const owner = try publisher.lease.acquire(publisher.lease.context, arena, io, publisher.executions, &lock_name);
        defer release(io, owner);
        try checkLease(io, owner);

        stage.* = .dependencies;
        const lockfiles = try publisher.measureLockfiles(arena);
        if (try @import("descriptor.zig").lockfileIdentity(source.descriptor.value)) |locked| {
            if (!std.mem.eql(u8, &locked.digest, &lockfiles)) return error.LockfilesChanged;
        }
        stage.* = .compilation;
        try publisher.validate(arena, source);

        stage.* = .index;
        const retained = try publisher.openIndex(arena, &index_name);
        defer if (retained) |index| index.file.close(io);
        if (retained) |index| {
            stage.* = .retained;
            const valid = try publisher.checkRetained(arena, execution, lockfiles, index.address);
            if (valid) {
                stage.* = .dependencies;
                try publisher.recheckLockfiles(arena, lockfiles);
                stage.* = .durability;
                try publisher.syncIndex(owner, &index_name, index);
                return .{ .execution = execution, .manifest = index.address, .outcome = .retained };
            }
        }

        stage.* = .wire;
        const manifest_bytes = try model.encode(arena, source, lockfiles, publisher.limits);
        const manifest: artifact.Digest = .{ .bytes = try publisher.digest.hash(manifest_bytes) };
        stage.* = .artifacts;
        for (source.modules, source.digests) |module, address| {
            try checkLease(io, owner);
            try publisher.putChecked(arena, address, module.bytes);
        }
        try checkLease(io, owner);
        try publisher.putChecked(arena, manifest, manifest_bytes);
        stage.* = .dependencies;
        try publisher.recheckLockfiles(arena, lockfiles);
        stage.* = .install;
        if (retained) |index| {
            if (index.address.eql(manifest)) {
                stage.* = .durability;
                try publisher.syncIndex(owner, &index_name, index);
                return .{ .execution = execution, .manifest = manifest, .outcome = .recovered };
            }
            // A complete verified replacement now exists in CAS. Retire only
            // the exact index whose referenced payload was collected.
            try checkLease(io, owner);
            try publisher.verifyName(&index_name, index.stat);
            try publisher.executions.deleteFile(io, &index_name);
        }

        if (try publisher.install(owner, &index_name, manifest)) {
            stage.* = .durability;
            try publisher.syncDirectories(owner);
            return .{ .execution = execution, .manifest = manifest, .outcome = if (retained == null) .published else .recovered };
        }
        stage.* = .index;
        const winner = (try publisher.openIndex(arena, &index_name)) orelse return error.IndexChanged;
        defer winner.file.close(io);
        stage.* = .retained;
        if (!try publisher.checkRetained(arena, execution, lockfiles, winner.address)) return error.ArtifactMissing;
        stage.* = .dependencies;
        try publisher.recheckLockfiles(arena, lockfiles);
        stage.* = .durability;
        try publisher.syncIndex(owner, &index_name, winner);
        return .{ .execution = execution, .manifest = winner.address, .outcome = .retained };
    }

    fn putChecked(publisher: Publisher, allocator: Allocator, address: artifact.Digest, bytes: []const u8) anyerror!void {
        const actual = try publisher.store.put(publisher.runtime, allocator, bytes);
        if (!actual.eql(address)) return error.ArtifactDigestMismatch;
    }

    fn measureLockfiles(publisher: Publisher, allocator: Allocator) anyerror![64]u8 {
        const measured = try publisher.lockfiles.measure(publisher.lockfiles.context, allocator, publisher.runtime.io);
        return crypto.parseDigest(&measured);
    }

    fn recheckLockfiles(publisher: Publisher, allocator: Allocator, expected: [64]u8) anyerror!void {
        if (!std.mem.eql(u8, &expected, &try publisher.measureLockfiles(allocator))) return error.LockfilesChanged;
    }

    fn validate(publisher: Publisher, allocator: Allocator, source: model.Verified) anyerror!void {
        const validator = publisher.validator;
        try validator.verify(validator.context, allocator, publisher.runtime.io, source.descriptor, source.entry, source.modules);
    }

    fn checkRetained(publisher: Publisher, allocator: Allocator, execution: [64]u8, lockfiles: [64]u8, address: artifact.Digest) anyerror!bool {
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const retained = model.readRetained(scratch.allocator(), publisher.store, publisher.runtime, publisher.digest, execution, lockfiles, address, publisher.limits) catch |err| switch (err) {
            error.ArtifactMissing => return false,
            else => return err,
        };
        try publisher.validate(scratch.allocator(), retained);
        return true;
    }

    fn openIndex(publisher: Publisher, allocator: Allocator, name: []const u8) anyerror!?Index {
        const io = publisher.runtime.io;
        const named = publisher.executions.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => return err,
        };
        if (named.kind != .file) return error.UnsafeIndex;
        if (named.size > publisher.limits.index_bytes) return error.SnapshotLimit;
        const opener = publisher.leaf_opener;
        const file = try opener.open(opener.context, io, publisher.executions, name, .read);
        errdefer file.close(io);
        const pinned = try file.stat(io);
        if (!sameFile(named, pinned)) return error.IndexChanged;
        const bytes = try allocator.alloc(u8, @intCast(pinned.size));
        if (try file.readPositionalAll(io, bytes, 0) != bytes.len or !sameFile(pinned, try file.stat(io)))
            return error.IndexChanged;
        const json = model.parse(allocator, bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidSnapshotIndex,
        };
        if (json != .string) return error.InvalidSnapshotIndex;
        return .{ .file = file, .stat = pinned, .address = artifact.Digest.parse(json.string) catch return error.InvalidSnapshotIndex };
    }

    fn install(publisher: Publisher, owner: Lease.Guard, name: []const u8, manifest: artifact.Digest) anyerror!bool {
        const io = publisher.runtime.io;
        const dir = publisher.executions;
        for (0..16) |_| {
            try checkLease(io, owner);
            var entropy: [16]u8 = undefined;
            try publisher.random.fill(io, &entropy);
            var temp: [".snapshot-".len + 32]u8 = undefined;
            temp[0..".snapshot-".len].* = ".snapshot-".*;
            temp[".snapshot-".len..].* = std.fmt.bytesToHex(entropy, .lower);
            const file = dir.createFile(io, &temp, .{ .exclusive = true, .permissions = private_file }) catch |err| switch (err) {
                error.PathAlreadyExists => continue,
                else => return err,
            };
            defer file.close(io);
            const initial = try file.stat(io);
            defer publisher.removeTemporary(&temp, initial.inode);
            var wire: [66]u8 = undefined;
            wire[0] = '"';
            wire[1..65].* = manifest.text();
            wire[65] = '"';
            try file.writeStreamingAll(io, &wire);
            try publisher.sync.file(publisher.sync.context, io, file);
            const ready = try file.stat(io);
            if (ready.inode != initial.inode or ready.nlink != 1 or ready.size != 66) return error.IndexChanged;
            try checkLease(io, owner);
            try publisher.verifyName(&temp, ready);
            dir.hardLink(&temp, dir, name, io, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.PathAlreadyExists => return false,
                else => return err,
            };
            try publisher.verifyName(name, ready);
            return true;
        }
        return error.TemporaryNamesExhausted;
    }

    fn verifyName(publisher: Publisher, name: []const u8, expected: File.Stat) anyerror!void {
        const named = try publisher.executions.statFile(publisher.runtime.io, name, .{ .follow_symlinks = false });
        if (!sameFile(expected, named)) return error.IndexChanged;
    }

    fn removeTemporary(publisher: Publisher, name: []const u8, inode: File.INode) void {
        const io = publisher.runtime.io;
        const cancel = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(cancel);
        const named = publisher.executions.statFile(io, name, .{ .follow_symlinks = false }) catch |err| {
            if (err != error.FileNotFound) publisher.runtime.report(.cleanup_failed, err);
            return;
        };
        if (named.kind != .file or named.inode != inode) {
            publisher.runtime.report(.cleanup_failed, error.IndexChanged);
            return;
        }
        publisher.executions.deleteFile(io, name) catch |err| {
            if (err != error.FileNotFound) publisher.runtime.report(.cleanup_failed, err);
        };
    }

    fn syncIndex(publisher: Publisher, owner: Lease.Guard, name: []const u8, index: Index) anyerror!void {
        const io = publisher.runtime.io;
        try checkLease(io, owner);
        try publisher.verifyName(name, index.stat);
        try publisher.sync.file(publisher.sync.context, io, index.file);
        try publisher.syncDirectories(owner);
    }

    fn syncDirectories(publisher: Publisher, owner: Lease.Guard) anyerror!void {
        const io = publisher.runtime.io;
        try checkLease(io, owner);
        try publisher.sync.directory(publisher.sync.context, io, publisher.executions);
        for (publisher.parents_to_sync) |parent| {
            try checkLease(io, owner);
            try publisher.sync.directory(publisher.sync.context, io, parent);
        }
        try checkLease(io, owner);
    }
};

const Index = struct { file: File, stat: File.Stat, address: artifact.Digest };
const Stage = enum { input, lease, dependencies, compilation, index, retained, wire, artifacts, install, durability };
const private_file: File.Permissions = if (@hasDecl(File.Permissions, "fromMode")) .fromMode(0o600) else .default_file;

fn syncFile(_: ?*anyopaque, io: Io, file: File) anyerror!void {
    return file.sync(io);
}

fn syncDirectory(_: ?*anyopaque, io: Io, directory: Dir) anyerror!void {
    // Linux can use O_PATH for a pinned directory that was not opened for
    // iteration. Reopen the exact inode with a sync-capable descriptor.
    const held = try directory.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false });
    defer held.close(io);
    const file: File = .{ .handle = held.handle, .flags = .{ .nonblocking = false } };
    return file.sync(io);
}

fn sameFile(before: File.Stat, after: File.Stat) bool {
    // Hard-link publication or reclaiming the private temporary can change ctime.
    return after.kind == .file and before.inode == after.inode and before.size == after.size and
        before.mtime.nanoseconds == after.mtime.nanoseconds;
}

fn nameWithSuffix(execution: [64]u8, comptime suffix: []const u8) [64 + suffix.len]u8 {
    var name: [64 + suffix.len]u8 = undefined;
    name[0..64].* = execution;
    name[64..].* = suffix[0..suffix.len].*;
    return name;
}

fn release(io: Io, owner: Lease.Guard) void {
    const cancel = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(cancel);
    owner.release(owner.context, io);
}

fn checkLease(io: Io, owner: Lease.Guard) anyerror!void {
    try io.checkCancel();
    owner.check(owner.context, io) catch |err| switch (err) {
        error.Canceled, error.OutOfMemory => |exact| return exact,
        else => return error.SnapshotLeaseLost,
    };
}

fn failure(stage: Stage, err: anyerror) ExecutionSnapshotError {
    return switch (err) {
        error.UnmeasuredExecutable => .{ .code = .unavailable, .message = "Executable source is unmeasured", .cause = err },
        error.EntryDigestChanged => .{ .code = .corrupt, .message = "Verified entry bytes changed before admission", .cause = err },
        error.HelperDigestChanged => .{ .code = .corrupt, .message = "Verified helper bytes changed before admission", .cause = err },
        error.CompilationChanged => .{ .code = .corrupt, .message = "Execution source compilation or static links differ", .cause = err },
        error.DescriptorIdentityChanged => .{ .code = .corrupt, .message = "Execution snapshot descriptor identity differs", .cause = err },
        error.LockfilesChanged => .{ .code = .lockfile_changed, .message = if (stage == .retained) "Project lockfiles changed after admission" else "Project lockfiles changed before admission", .cause = err },
        error.SnapshotLeaseLost => .{ .code = .unavailable, .message = "Execution snapshot publication lease was lost", .cause = err },
        error.InvalidSnapshotIndex => .{ .code = .corrupt, .message = "Invalid execution snapshot index", .cause = err },
        error.ArtifactMissing => .{ .code = .missing, .message = "Cannot read execution snapshot", .cause = err },
        else => switch (stage) {
            .input, .wire => .{ .code = .corrupt, .message = "Invalid verified execution closure", .cause = err },
            .compilation => .{ .code = .corrupt, .message = "Cannot verify source compilation", .cause = err },
            .lease => .{ .code = .unavailable, .message = "Cannot acquire execution snapshot publication lease", .cause = err },
            .dependencies => .{ .code = .unavailable, .message = "Cannot measure project lockfiles", .cause = err },
            .index => .{ .code = .unavailable, .message = "Cannot read execution snapshot index", .cause = err },
            .retained => .{ .code = .corrupt, .message = "Cannot verify execution snapshot closure", .cause = err },
            .artifacts => .{ .code = .unavailable, .message = "Cannot pin execution closure", .cause = err },
            .install => .{ .code = .unavailable, .message = "Cannot publish snapshot index", .cause = err },
            .durability => .{ .code = .unavailable, .message = "Cannot synchronize execution snapshot publication", .cause = err },
        },
    };
}

test {
    _ = @import("execution_snapshot_publish_conformance.zig");
}
