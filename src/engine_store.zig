//! Versioned execution-state storage. The runtime supplies encoded state and its identity.
const std = @import("std");
const builtin = @import("builtin");
const crypto = @import("crypto.zig");

pub const StoreError = std.mem.Allocator.Error || error{
    Canceled,
    CommitUncertain,
    IntegrityMismatch,
    InvalidExecutionId,
    RevisionConflict,
    RevisionOverflow,
    StateTooLarge,
    StoreUnavailable,
};

pub const Snapshot = struct {
    revision: u64,
    bytes: []const u8,
    storage: []u8,

    pub fn deinit(snapshot: *Snapshot, allocator: std.mem.Allocator) void {
        allocator.free(snapshot.storage);
        snapshot.* = undefined;
    }
};

/// `expected = null` admits a new run. Implementations compare and replace atomically.
pub const Store = struct {
    context: *const anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        load: *const fn (*const anyopaque, std.mem.Allocator, std.Io, []const u8) StoreError!?Snapshot,
        commit: *const fn (*const anyopaque, std.mem.Allocator, std.Io, []const u8, ?u64, []const u8) StoreError!u64,
    };

    pub fn load(store: Store, allocator: std.mem.Allocator, io: std.Io, id: []const u8) StoreError!?Snapshot {
        return store.vtable.load(store.context, allocator, io, id);
    }

    pub fn commit(
        store: Store,
        allocator: std.mem.Allocator,
        io: std.Io,
        id: []const u8,
        expected: ?u64,
        bytes: []const u8,
    ) StoreError!u64 {
        return store.vtable.commit(store.context, allocator, io, id, expected, bytes);
    }
};

const signature = "SMTHERS1";
const header_len = signature.len + 8 + 32;

/// The directory must be dedicated to this store and accessible only to its operator.
/// Advisory locks coordinate writers in distinct processes. Readers see a full old or new file.
pub const FileStore = struct {
    directory: std.Io.Dir,
    digest: crypto.Digest,
    max_bytes: usize = 32 * 1024 * 1024,

    const files: Store.VTable = .{ .load = load, .commit = commit };

    pub fn service(store: *const FileStore) Store {
        return .{ .context = store, .vtable = &files };
    }

    fn load(
        context: *const anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        id: []const u8,
    ) StoreError!?Snapshot {
        const store: *const FileStore = @ptrCast(@alignCast(context));
        const hash = try store.stem(id);
        return store.read(allocator, io, &(hash ++ ".snapshot".*));
    }

    fn commit(
        context: *const anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        id: []const u8,
        expected: ?u64,
        bytes: []const u8,
    ) StoreError!u64 {
        if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.StoreUnavailable;
        const store: *const FileStore = @ptrCast(@alignCast(context));
        if (bytes.len > store.max_bytes) return error.StateTooLarge;
        const hash = try store.stem(id);
        const name = hash ++ ".snapshot".*;
        const lock = store.directory.createFile(io, &(hash ++ ".lock".*), .{
            .truncate = false,
            .lock = .exclusive,
            .permissions = .fromMode(0o600),
        }) catch |err| return fromIo(err);
        defer lock.close(io);
        var current = try store.read(allocator, io, &name);
        defer if (current) |*snapshot| snapshot.deinit(allocator);
        const revision: ?u64 = if (current) |snapshot| snapshot.revision else null;
        if (revision != expected) return error.RevisionConflict;
        const next = std.math.add(u64, revision orelse 0, 1) catch return error.RevisionOverflow;
        try store.replace(io, &name, next, bytes);
        return next;
    }

    fn stem(store: *const FileStore, id: []const u8) StoreError![64]u8 {
        if (id.len == 0 or id.len > 4096 or !std.unicode.utf8ValidateSlice(id)) return error.InvalidExecutionId;
        return store.digest.digest(id) catch return error.StoreUnavailable;
    }

    fn read(
        store: *const FileStore,
        allocator: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
    ) StoreError!?Snapshot {
        // readFileAlloc fails when it reaches its limit, so allow one byte past the largest record.
        const limit = std.math.add(usize, store.max_bytes, header_len + 1) catch return error.StateTooLarge;
        const raw = store.directory.readFileAlloc(io, name, allocator, .limited(limit)) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => |other| return fromIo(other),
        };
        errdefer allocator.free(raw);
        if (raw.len < header_len or !std.mem.eql(u8, raw[0..signature.len], signature)) return error.IntegrityMismatch;
        const revision = std.mem.readInt(u64, raw[signature.len..][0..8], .big);
        if (revision == 0) return error.IntegrityMismatch;
        const bytes = raw[header_len..];
        const digest = store.digest.hash(bytes) catch return error.StoreUnavailable;
        if (!std.mem.eql(u8, raw[signature.len + 8 .. header_len], &digest)) return error.IntegrityMismatch;
        return .{ .revision = revision, .bytes = bytes, .storage = raw };
    }

    fn replace(store: *const FileStore, io: std.Io, name: []const u8, revision: u64, bytes: []const u8) StoreError!void {
        const directory = store.directory.openDir(io, ".", .{ .iterate = true }) catch |err| return fromIo(err);
        defer directory.close(io);
        var target = directory.createFileAtomic(io, name, .{
            .permissions = .fromMode(0o600),
            .replace = true,
        }) catch |err| return fromIo(err);
        defer target.deinit(io);
        var header: [header_len]u8 = undefined;
        header[0..signature.len].* = signature.*;
        std.mem.writeInt(u64, header[signature.len..][0..8], revision, .big);
        header[signature.len + 8 ..].* = store.digest.hash(bytes) catch return error.StoreUnavailable;
        var buffer: [4096]u8 = undefined;
        var writer = target.file.writerStreaming(io, &buffer);
        writer.interface.writeAll(&header) catch return error.StoreUnavailable;
        writer.interface.writeAll(bytes) catch return error.StoreUnavailable;
        writer.interface.flush() catch return error.StoreUnavailable;
        target.file.sync(io) catch |err| return fromIo(err);
        target.replace(io) catch |err| return fromIo(err);
        const handle: std.Io.File = .{ .handle = directory.handle, .flags = .{ .nonblocking = false } };
        handle.sync(io) catch return error.CommitUncertain;
    }
};

fn fromIo(err: anyerror) StoreError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.StreamTooLong => error.StateTooLarge,
        else => error.StoreUnavailable,
    };
}

test "file store reopens a committed state and rejects a stale compare-and-swap" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const store: FileStore = .{ .directory = tmp.dir, .digest = .standard };
    try std.testing.expect(try store.service().load(allocator, io, "run/a") == null);
    try std.testing.expectEqual(@as(u64, 1), try store.service().commit(allocator, io, "run/a", null, "first"));
    try std.testing.expectError(error.RevisionConflict, store.service().commit(allocator, io, "run/a", null, "second"));
    const reopened: FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var snapshot = (try reopened.service().load(allocator, io, "run/a")).?;
    defer snapshot.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 1), snapshot.revision);
    try std.testing.expectEqualStrings("first", snapshot.bytes);
    try std.testing.expectEqual(@as(u64, 2), try reopened.service().commit(allocator, io, "run/a", 1, "second"));
}

test "file store refuses to overwrite corrupt state" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const store: FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const name = (try store.stem("run")) ++ ".snapshot".*;
    try tmp.dir.writeFile(io, .{ .sub_path = &name, .data = "corrupt" });
    try std.testing.expectError(error.IntegrityMismatch, store.service().load(allocator, io, "run"));
    try std.testing.expectError(error.IntegrityMismatch, store.service().commit(allocator, io, "run", null, "first"));
}

test "file store reopens a state at its exact byte limit" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const store: FileStore = .{ .directory = tmp.dir, .digest = .standard, .max_bytes = 5 };
    const service = store.service();
    try std.testing.expectEqual(@as(u64, 1), try service.commit(allocator, io, "run", null, "four"));
    try std.testing.expectEqual(@as(u64, 2), try service.commit(allocator, io, "run", 1, "first"));
    try std.testing.expectError(error.StateTooLarge, service.commit(allocator, io, "run", 2, "second"));
    var snapshot = (try service.load(allocator, io, "run")).?;
    defer snapshot.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 2), snapshot.revision);
    try std.testing.expectEqualStrings("first", snapshot.bytes);
    try std.testing.expectEqual(@as(u64, 3), try service.commit(allocator, io, "run", 2, "third"));
    const smaller: FileStore = .{ .directory = tmp.dir, .digest = .standard, .max_bytes = 4 };
    try std.testing.expectError(error.StateTooLarge, smaller.service().load(allocator, io, "run"));
}

test "file store rejects a well-formed snapshot with a changed payload byte" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const store: FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const service = store.service();
    _ = try service.commit(allocator, io, "run", null, "first");
    const name = (try store.stem("run")) ++ ".snapshot".*;
    const raw = try tmp.dir.readFileAlloc(io, &name, allocator, .limited(1024));
    defer allocator.free(raw);
    raw[raw.len - 1] ^= 1;
    try tmp.dir.writeFile(io, .{ .sub_path = &name, .data = raw });
    try std.testing.expectError(error.IntegrityMismatch, service.load(allocator, io, "run"));
    try std.testing.expectError(error.IntegrityMismatch, service.commit(allocator, io, "run", 1, "second"));
}
