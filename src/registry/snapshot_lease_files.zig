//! Descriptor-relative owner evidence for a Smithers execution snapshot lease.
const std = @import("std");
const crypto = @import("../crypto.zig");
const filesystem = @import("../platform_node/filesystem.zig");
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const Error = crypto.host.EntropyError || error{
    UnsafeLease,
    LeaseChanged,
    LeaseIo,
    LeaseLockUnavailable,
    MutationNameOccupied,
    RecoveryQuarantined,
};

const lock_name_len = 64 + ".lock".len;
pub const LockName = [lock_name_len]u8;
const token_limit = 96;
const private: File.Permissions = if (@hasDecl(File.Permissions, "fromMode")) .fromMode(0o600) else .default_file;

pub fn lockName(name: []const u8) error{UnsafeLease}!LockName {
    if (name.len != lock_name_len or !std.mem.eql(u8, name[64..], ".lock")) return error.UnsafeLease;
    _ = crypto.parseDigest(name[0..64]) catch return error.UnsafeLease;
    return name[0..lock_name_len].*;
}

pub const Token = struct {
    memory: [token_limit]u8 = @splat(0),
    len: usize = 0,

    pub fn text(token: *const Token) []const u8 {
        return token.memory[0..token.len];
    }

    pub fn mint(io: Io, entropy: crypto.host.SecureRandom, wall_ms: u64) Error!Token {
        var bytes: [16]u8 = undefined;
        try entropy.fill(io, &bytes);
        // Upstream treats the three segments as an opaque token, but its
        // generator never emits a first value outside the safe integer range.
        const first = std.mem.readInt(u64, bytes[0..8], .little) | (@as(u64, 1) << 63);
        const second = std.mem.readInt(u64, bytes[8..16], .little) & ((@as(u64, 1) << 53) - 1);
        var large: [13]u8 = undefined;
        var small: [13]u8 = undefined;
        var result: Token = .{};
        const rendered = std.fmt.bufPrint(&result.memory, "{s}-{s}-{d}", .{ base36(first, &large), base36(second, &small), wall_ms }) catch return error.LeaseIo;
        result.len = rendered.len;
        return result;
    }

    pub fn native(token: *const Token) bool {
        var fields = std.mem.splitScalar(u8, token.text(), '-');
        const first = fields.next() orelse return false;
        const second = fields.next() orelse return false;
        const wall = fields.next() orelse return false;
        if (fields.next() != null or first.len != 13 or second.len == 0 or second.len > 11 or wall.len == 0) return false;
        for (first) |byte| if (!std.ascii.isDigit(byte) and (byte < 'a' or byte > 'z')) return false;
        for (second) |byte| if (!std.ascii.isDigit(byte) and (byte < 'a' or byte > 'z')) return false;
        for (wall) |byte| if (!std.ascii.isDigit(byte)) return false;
        const head = std.fmt.parseInt(u64, first, 36) catch return false;
        const tail = std.fmt.parseInt(u64, second, 36) catch return false;
        _ = std.fmt.parseInt(u64, wall, 10) catch return false;
        return head >= (@as(u64, 1) << 63) and tail < (@as(u64, 1) << 53);
    }
};

fn base36(value: u64, buffer: *[13]u8) []const u8 {
    const alphabet = "0123456789abcdefghijklmnopqrstuvwxyz";
    var remaining = value;
    var position = buffer.len;
    while (true) {
        position -= 1;
        buffer[position] = alphabet[remaining % 36];
        remaining /= 36;
        if (remaining == 0) return buffer[position..];
    }
}

pub const MutationName = struct {
    bytes: [lock_name_len + ".reclaim-".len + token_limit]u8,
    len: usize,

    pub fn text(name: *const MutationName) []const u8 {
        return name.bytes[0..name.len];
    }
};

pub fn mutationName(lock: *const LockName, kind: enum { claim, stage, tombstone }, token: *const Token) Error!MutationName {
    if (!token.native()) return error.UnsafeLease;
    var result: MutationName = undefined;
    const middle = switch (kind) {
        .claim => ".reclaim-",
        .stage => ".holder-",
        .tombstone => ".stale-",
    };
    const rendered = std.fmt.bufPrint(&result.bytes, "{s}{s}{s}", .{ lock, middle, token.text() }) catch return error.LeaseIo;
    result.len = rendered.len;
    return result;
}

pub const Record = struct {
    stat: File.Stat,
    token: Token,

    pub fn same(left: *const Record, right: *const Record) bool {
        return left.stat.inode == right.stat.inode and std.mem.eql(u8, left.token.text(), right.token.text());
    }
};

pub const Seen = union(enum) { missing, busy, owner: Record };

pub const OpenOwner = struct {
    file: File,
    record: Record,
};

const Open = union(enum) { missing, busy, owner: OpenOwner };

pub fn observe(io: Io, dir: Dir, name: []const u8) Error!Seen {
    return switch (try open(io, dir, name)) {
        .missing => .missing,
        .busy => .busy,
        .owner => |opened| result: {
            opened.file.close(io);
            break :result .{ .owner = opened.record };
        },
    };
}

pub fn reopen(io: Io, dir: Dir, name: []const u8, expected: *const Record) Error!?OpenOwner {
    const opened = switch (try open(io, dir, name)) {
        .missing, .busy => return null,
        .owner => |value| value,
    };
    if (opened.record.same(expected)) return opened;
    opened.file.close(io);
    return null;
}

fn open(io: Io, dir: Dir, name: []const u8) Error!Open {
    const first = (try stat(io, dir, name)) orelse return .missing;
    if (first.kind == .directory) return .busy;
    if (first.kind != .file) return error.UnsafeLease;
    if (first.nlink != 1 or first.size == 0 or first.size > token_limit) return .busy;
    const opener = filesystem.LeafOpener.native;
    const file = opener.open(opener.context, io, dir, name, .read) catch |err| switch (err) {
        error.FileNotFound => return .missing,
        error.SymLinkLoop => return error.UnsafeLease,
        else => return fileError(err),
    };
    var transferred = false;
    defer if (!transferred) file.close(io);
    const before = file.stat(io) catch |err| return fileError(err);
    if (!sameInode(first, before) or before.size != first.size or before.nlink != 1) return .busy;
    var token: Token = .{};
    const length = file.readPositionalAll(io, token.memory[0..@intCast(before.size)], 0) catch |err| return fileError(err);
    const opened = file.stat(io) catch |err| return fileError(err);
    const named = (try stat(io, dir, name)) orelse return .missing;
    if (length != before.size or opened.size != before.size or !sameInode(before, opened) or !sameInode(opened, named) or named.nlink != 1)
        return .busy;
    token.len = length;
    transferred = true;
    return .{ .owner = .{ .file = file, .record = .{ .stat = opened, .token = token } } };
}

fn sameInode(expected: File.Stat, actual: File.Stat) bool {
    return actual.kind == .file and expected.inode == actual.inode;
}

fn stat(io: Io, dir: Dir, name: []const u8) Error!?File.Stat {
    return dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => fileError(err),
    };
}

/// Create a regular private lease leaf without opening or truncating an occupant.
pub fn create(io: Io, dir: Dir, name: []const u8) Error!?File {
    return dir.createFile(io, name, .{ .read = true, .exclusive = true, .permissions = private }) catch |err| switch (err) {
        error.PathAlreadyExists => null,
        else => fileError(err),
    };
}

pub fn record(io: Io, file: File, token: Token) Error!Record {
    const pinned = file.stat(io) catch |err| return fileError(err);
    if (pinned.kind != .file or pinned.nlink != 1 or pinned.size != token.len) return error.LeaseChanged;
    return .{ .stat = pinned, .token = token };
}

pub fn write(io: Io, file: File, token: *const Token) Error!void {
    return file.writeStreamingAll(io, token.text()) catch |err| fileError(err);
}

pub fn stamp(io: Io, file: File, milliseconds: u64) Error!void {
    const real: Io.Timestamp = .fromNanoseconds(@as(i96, milliseconds) * std.time.ns_per_ms);
    return file.setTimestamps(io, .{ .access_timestamp = .{ .new = real }, .modify_timestamp = .{ .new = real } }) catch |err| fileError(err);
}

pub fn tryLock(io: Io, file: File) Error!bool {
    return file.tryLock(io, .exclusive) catch |err| switch (err) {
        error.FileLocksUnsupported => error.LeaseLockUnavailable,
        else => fileError(err),
    };
}

/// Take the atomic name while the staged inode already has owner bytes and flock.
/// The staged name must still identify the exact owner before linking.
pub fn link(io: Io, dir: Dir, stage: []const u8, name: []const u8, expected: *const Record) Error!bool {
    if (!try matches(io, dir, stage, expected)) return error.LeaseChanged;
    dir.hardLink(stage, dir, name, io, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.PathAlreadyExists => return false,
        else => return fileError(err),
    };
    const linked = (try stat(io, dir, name)) orelse return error.LeaseChanged;
    if (!sameInode(expected.stat, linked)) return error.LeaseChanged;
    return true;
}

pub fn matches(io: Io, dir: Dir, name: []const u8, expected: *const Record) Error!bool {
    const record_seen = switch (try observe(io, dir, name)) {
        .owner => |observed| observed,
        .missing, .busy => return false,
    };
    return record_seen.same(expected);
}

/// Remove our own private staging or claim leaf after an inode check. These
/// names already require exclusive creation and are never reaped by contenders.
pub fn removePrivate(io: Io, dir: Dir, name: []const u8, expected: File.Stat) Error!void {
    const named = (try stat(io, dir, name)) orelse return;
    if (!sameInode(expected, named) or named.size != expected.size or
        named.mtime.nanoseconds != expected.mtime.nanoseconds or named.ctime.nanoseconds != expected.ctime.nanoseconds) return error.LeaseChanged;
    dir.deleteFile(io, name) catch |err| return fileError(err);
}

/// Retire an exact generation while holding its mutation claim and native
/// inode lock. A replaced name may be moved by an uncooperative writer during
/// rename; post-check the moved evidence and restore only into an empty name.
pub fn retire(io: Io, dir: Dir, lock: *const LockName, expected: *const Record, actor: *const Token) Error!bool {
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    const original = switch (try observe(io, dir, lock)) {
        .owner => |owner| owner,
        else => return false,
    };
    if (!original.same(expected) or original.stat.mtime.nanoseconds != expected.stat.mtime.nanoseconds) return false;
    const quarantine = try mutationName(lock, .tombstone, actor);
    dir.renamePreserve(lock, dir, quarantine.text(), io) catch |err| switch (err) {
        error.FileNotFound => return false,
        error.PathAlreadyExists => return error.MutationNameOccupied,
        else => return fileError(err),
    };
    const moved = observe(io, dir, quarantine.text()) catch |err| {
        try restore(io, dir, quarantine.text(), lock);
        return err;
    };
    if (moved != .owner or !moved.owner.same(expected) or moved.owner.stat.mtime.nanoseconds != expected.stat.mtime.nanoseconds) {
        try restore(io, dir, quarantine.text(), lock);
        return error.LeaseChanged;
    }
    try removePrivate(io, dir, quarantine.text(), moved.owner.stat);
    return true;
}

fn restore(io: Io, dir: Dir, from: []const u8, lock: []const u8) Error!void {
    dir.renamePreserve(from, dir, lock, io) catch |err| switch (err) {
        error.PathAlreadyExists => return error.RecoveryQuarantined,
        else => return fileError(err),
    };
}

pub fn fileError(err: anyerror) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.FileLocksUnsupported, error.Unsupported => error.LeaseLockUnavailable,
        error.SymLinkLoop => error.UnsafeLease,
        else => error.LeaseIo,
    };
}
