//! Pinned private journal, exclusive workspace lock and completion receipts.
const std = @import("std");
const builtin = @import("builtin");
const crypto = @import("../crypto.zig");
const checkout = @import("../jj_wasm/simple/checkout_apply.zig");
const fs = @import("step_boundary_native_fs.zig");
const replay = @import("step_boundary_native_replay_fs.zig");
const tickets = @import("step_boundary_copy_back_ticket.zig");

const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Allocator = std.mem.Allocator;
const Stamp = [64]u8;
pub const Error = replay.Error || tickets.Error || error{WorkspaceCommitBusy};
const lock_name = ".smithers-workspace-lock";

pub const Journal = struct {
    io: Io,
    files: replay.Files,
    root: fs.Identity,
    digest: crypto.Digest,
    lock: File,

    pub fn acquire(io: Io, files: replay.Files, digest: crypto.Digest) Error!Journal {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedBoundary;
        const root = try files.validate(io);
        const dir = files.stage_root;
        try io.checkCancel();
        const fd = std.posix.openat(dir.handle, lock_name, .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .CLOEXEC = true,
            .NOFOLLOW = true,
            .NONBLOCK = true,
            .NOCTTY = true,
        }, 0o600) catch |err| return replay.nativeError(err);
        const file: File = .{ .handle = fd, .flags = .{ .nonblocking = true } };
        errdefer file.close(io);
        const probe = files.workspace.probe;
        const before = probe.stat(probe.context, io, fd, null) catch |err| return replay.nativeError(err);
        if (before.kind != .file or before.links != 1 or before.mode & 0o7777 != 0o600 or before.device != root.device or
            before.mount != root.mount or before.size != 0) return error.UnsafePath;
        if (!(file.tryLock(io, .exclusive) catch |err| return replay.nativeError(err))) return error.WorkspaceCommitBusy;
        const current = probe.stat(probe.context, io, dir.handle, lock_name) catch |err| return replay.nativeError(err);
        if (!std.meta.eql(before, current)) return error.UnsafePath;
        return .{ .io = io, .files = files, .root = root, .digest = digest, .lock = file };
    }

    pub fn release(journal: Journal) void {
        // Leave the same inode in place so neighboring processes always lock
        // the same object. Closing it also releases it after process death.
        journal.lock.close(journal.io);
    }

    pub fn active(journal: Journal, allocator: Allocator) Error!?Stamp {
        const stage = journal.files.stage_root;
        const id = (try journal.readId(allocator, stage)) orelse return null;
        // A previous process may have renamed its intent just before dying
        // or receiving a sync failure. Confirm it before installing files.
        try journal.sync(stage);
        return id;
    }

    pub fn reserve(journal: Journal, ticket: Stamp) Error!void {
        try journal.files.publishIntent(journal.io, journal.files.stage_root, &ticket);
    }

    pub fn clear(journal: Journal, allocator: Allocator, ticket: Stamp) Error!void {
        const io = journal.io;
        const dir = journal.files.stage_root;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const current = (try journal.active(allocator)) orelse return error.RecoveryRequired;
        if (!std.mem.eql(u8, &current, &ticket)) return error.RecoveryRequired;
        dir.deleteFile(io, "intent") catch |err| return replay.nativeError(err);
        try journal.sync(dir);
    }

    /// The decoded paths borrow the ticket bytes retained in the arena.
    pub fn plan(journal: Journal, arena: Allocator, id: Stamp) Error!?tickets.Plan {
        const name = try tickets.stageName(journal.digest, .plan, id, "");
        const dir = (try journal.files.openStage(journal.io, journal.root, &name, false)) orelse return null;
        defer dir.close(journal.io);
        const bytes = (try journal.read(arena, dir, tickets.MaxBytes + 64)) orelse return null;
        errdefer arena.free(bytes);
        if (bytes.len < 64 or !std.mem.eql(u8, bytes[0..64], &(try journal.digest.digest(bytes[64..])))) return error.InvalidCopyBackTicket;
        const decoded = try tickets.Plan.decode(arena, bytes[64..]);
        errdefer arena.free(decoded.records);
        const actual = try decoded.id(journal.digest);
        if (!std.mem.eql(u8, &id, &actual) or !std.meta.eql(decoded.destination, journal.root)) return error.InvalidCopyBackTicket;
        try journal.sync(dir);
        return decoded;
    }

    pub fn save(journal: Journal, allocator: Allocator, value: tickets.Plan) Error!void {
        const name = try tickets.stageName(journal.digest, .plan, try value.id(journal.digest), "");
        const bytes = try value.encode(allocator);
        defer allocator.free(bytes);
        const checksum = try journal.digest.digest(bytes);
        const sealed = try std.mem.concat(allocator, u8, &.{ &checksum, bytes });
        defer allocator.free(sealed);
        const dir = (try journal.files.openStage(journal.io, journal.root, &name, true)) orelse return error.RecoveryRequired;
        defer dir.close(journal.io);
        try journal.files.publishIntent(journal.io, dir, sealed);
    }

    pub fn completed(journal: Journal, allocator: Allocator, id: Stamp) Error!bool {
        const name = try tickets.stageName(journal.digest, .completed, id, "");
        const dir = (try journal.files.openStage(journal.io, journal.root, &name, false)) orelse return false;
        defer dir.close(journal.io);
        const actual = (try journal.readId(allocator, dir)) orelse return false;
        if (!std.mem.eql(u8, &actual, &id)) return error.InvalidCopyBackTicket;
        try journal.sync(dir);
        return true;
    }

    pub fn complete(journal: Journal, id: Stamp) Error!void {
        const name = try tickets.stageName(journal.digest, .completed, id, "");
        const dir = (try journal.files.openStage(journal.io, journal.root, &name, true)) orelse return error.RecoveryRequired;
        defer dir.close(journal.io);
        try journal.files.publishIntent(journal.io, dir, &id);
    }

    pub fn leaf(journal: Journal, id: Stamp, path: []const u8) Error!Dir {
        const name = try tickets.stageName(journal.digest, .leaf, id, path);
        return (try journal.files.openStage(journal.io, journal.root, &name, true)) orelse error.RecoveryRequired;
    }

    fn readId(journal: Journal, allocator: Allocator, dir: Dir) Error!?Stamp {
        const bytes = (try journal.read(allocator, dir, 64)) orelse return null;
        defer allocator.free(bytes);
        return try parsedId(bytes);
    }

    fn read(journal: Journal, allocator: Allocator, dir: Dir, limit: usize) Error!?[]u8 {
        var workspace = journal.files.workspace;
        workspace.root = dir;
        const root = try workspace.identity(journal.io);
        return workspace.read(allocator, journal.io, root, "intent", limit);
    }

    fn sync(journal: Journal, dir: Dir) Error!void {
        const port: checkout.SyncDirectory = journal.files.sync;
        port.sync(port.context, journal.io, dir) catch |err| return replay.nativeError(err);
    }
};

pub fn parsedId(bytes: []const u8) Error!Stamp {
    return crypto.parseDigest(bytes) catch error.InvalidCopyBackTicket;
}
