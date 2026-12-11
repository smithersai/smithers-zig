//! Bounded write coalescing for an exclusive SQLite access-handle pool.
const std = @import("std");

const Allocator = std.mem.Allocator;
pub const File = u32;
pub const Flags = u32;
pub const open_wal: Flags = 0x0008_0000;
pub const capacity = 64 * 1024;
pub const default_max_files = 64;

pub const Code = enum(c_int) {
    ok = 0,
    io_error = 10,
    misuse = 21,
    _,
};

pub const HostError = std.Io.Cancelable || error{VfsFailure};
pub const Error = HostError || Allocator.Error || error{TooManyWalFiles};

pub const Vfs = struct {
    context: ?*anyopaque,
    open: *const fn (?*anyopaque, std.Io, ?[]const u8, File, Flags, *Flags) HostError!Code,
    write: *const fn (?*anyopaque, std.Io, File, []const u8, u64) HostError!Code,
    read: *const fn (?*anyopaque, std.Io, File, []u8, u64) HostError!Code,
    sync: *const fn (?*anyopaque, std.Io, File, Flags) HostError!Code,
    size: *const fn (?*anyopaque, std.Io, File, *u64) HostError!Code,
    truncate: *const fn (?*anyopaque, std.Io, File, u64) HostError!Code,
    close: *const fn (?*anyopaque, std.Io, File) HostError!Code,
    remove: *const fn (?*anyopaque, std.Io, []const u8, bool) HostError!Code,
    dispose: *const fn (?*anyopaque, std.Io) HostError!void,
};

const Pending = struct {
    bytes: []u8,
    offset: u64 = 0,
    length: usize = 0,
    status: Code = .ok,
};

/// A connection owns this buffer exclusively. The caller serializes VFS calls.
pub const Buffer = struct {
    allocator: Allocator,
    io: std.Io,
    vfs: Vfs,
    max_files: usize,
    pending: std.AutoArrayHashMapUnmanaged(File, Pending) = .{},
    disposed: bool = false,

    pub fn init(allocator: Allocator, io: std.Io, vfs: Vfs, max_files: usize) Buffer {
        return .{ .allocator = allocator, .io = io, .vfs = vfs, .max_files = max_files };
    }

    pub fn open(buffer: *Buffer, name: ?[]const u8, file: File, flags: Flags, output: *Flags) Error!Code {
        if (buffer.disposed or buffer.pending.contains(file)) return .misuse;
        const vfs = buffer.vfs;
        if (flags & open_wal == 0) return vfs.open(vfs.context, buffer.io, name, file, flags, output);

        if (buffer.pending.count() >= buffer.max_files) return error.TooManyWalFiles;
        try buffer.pending.ensureUnusedCapacity(buffer.allocator, 1);
        const storage = try buffer.allocator.alloc(u8, capacity);
        var retained = false;
        defer if (!retained) buffer.allocator.free(storage);
        const result = try vfs.open(vfs.context, buffer.io, name, file, flags, output);
        if (result != .ok) return result;
        buffer.pending.putAssumeCapacityNoClobber(file, .{ .bytes = storage });
        retained = true;
        return .ok;
    }

    pub fn write(buffer: *Buffer, file: File, bytes: []const u8, offset: u64) Error!Code {
        if (buffer.disposed) return .misuse;
        const vfs = buffer.vfs;
        const pending = buffer.pending.getPtr(file) orelse return vfs.write(vfs.context, buffer.io, file, bytes, offset);
        if (pending.status != .ok) return pending.status;
        if (bytes.len > std.math.maxInt(u64) - offset) return .io_error;
        if (pending.length > 0 and (offset != pending.offset + pending.length or bytes.len > capacity - pending.length)) {
            const result = try buffer.drain(file);
            if (result != .ok) return result;
        }
        if (bytes.len > capacity) return buffer.writeHost(file, pending, bytes, offset);
        if (pending.length == 0) pending.offset = offset;
        @memcpy(pending.bytes[pending.length..][0..bytes.len], bytes);
        pending.length += bytes.len;
        return .ok;
    }

    fn writeHost(buffer: *Buffer, file: File, pending: *Pending, bytes: []const u8, offset: u64) Error!Code {
        pending.status = buffer.vfs.write(buffer.vfs.context, buffer.io, file, bytes, offset) catch |failure| {
            // A cancelled write may already have reached the host. Never
            // acknowledge further bytes on that handle.
            pending.status = .io_error;
            if (failure == error.Canceled) return error.Canceled;
            return .io_error;
        };
        return pending.status;
    }

    pub fn drain(buffer: *Buffer, file: File) Error!Code {
        if (buffer.disposed) return .misuse;
        const pending = buffer.pending.getPtr(file) orelse return .ok;
        if (pending.status != .ok or pending.length == 0) return pending.status;
        const stored = try buffer.writeHost(file, pending, pending.bytes[0..pending.length], pending.offset);
        if (stored == .ok) pending.length = 0;
        return stored;
    }

    pub fn read(buffer: *Buffer, file: File, bytes: []u8, offset: u64) Error!Code {
        const result = try buffer.drain(file);
        return if (result == .ok) buffer.vfs.read(buffer.vfs.context, buffer.io, file, bytes, offset) else result;
    }

    pub fn sync(buffer: *Buffer, file: File, flags: Flags) Error!Code {
        const result = try buffer.drain(file);
        return if (result == .ok) buffer.vfs.sync(buffer.vfs.context, buffer.io, file, flags) else result;
    }

    pub fn size(buffer: *Buffer, file: File, output: *u64) Error!Code {
        const result = try buffer.drain(file);
        return if (result == .ok) buffer.vfs.size(buffer.vfs.context, buffer.io, file, output) else result;
    }

    pub fn truncate(buffer: *Buffer, file: File, length: u64) Error!Code {
        const result = try buffer.drain(file);
        return if (result == .ok) buffer.vfs.truncate(buffer.vfs.context, buffer.io, file, length) else result;
    }

    pub fn close(buffer: *Buffer, file: File) Error!Code {
        if (buffer.disposed) return .misuse;
        const drained = buffer.drain(file);
        if (buffer.pending.fetchOrderedRemove(file)) |state| buffer.release(state.value.bytes);

        const protection = buffer.io.swapCancelProtection(.blocked);
        defer _ = buffer.io.swapCancelProtection(protection);
        const closed = buffer.vfs.close(buffer.vfs.context, buffer.io, file);
        const result = try drained;
        return if (result == .ok) closed else result;
    }

    pub fn remove(buffer: *Buffer, path: []const u8, sync_directory: bool) Error!Code {
        if (buffer.disposed) return .misuse;
        for (buffer.pending.keys()) |file| {
            const result = try buffer.drain(file);
            if (result != .ok) return result;
        }
        return buffer.vfs.remove(buffer.vfs.context, buffer.io, path, sync_directory);
    }

    /// SQLite closes healthy handles before disposal. Disposal after a crash
    /// discards the unsynced tail and cannot write it into a replacement pool.
    pub fn dispose(buffer: *Buffer) Error!void {
        if (buffer.disposed) return;
        buffer.disposed = true;
        for (buffer.pending.values()) |pending| buffer.release(pending.bytes);
        buffer.pending.deinit(buffer.allocator);
        const protection = buffer.io.swapCancelProtection(.blocked);
        defer _ = buffer.io.swapCancelProtection(protection);
        return buffer.vfs.dispose(buffer.vfs.context, buffer.io);
    }

    fn release(buffer: *Buffer, bytes: []u8) void {
        std.crypto.secureZero(u8, bytes);
        buffer.allocator.free(bytes);
    }
};
