//! A memory store owns its blobs and returns defensive copies.
const std = @import("std");
const contract = @import("store.zig");
const Allocator = std.mem.Allocator;
const Error = contract.ArtifactStoreError;

pub const MemoryStore = struct {
    allocator: Allocator,
    mutex: std.Io.Mutex = .init,
    blobs: std.AutoHashMapUnmanaged(contract.Digest, []u8) = .empty,

    pub fn init(allocator: Allocator) MemoryStore {
        return .{ .allocator = allocator };
    }

    pub fn deinit(memory: *MemoryStore) void {
        var values = memory.blobs.valueIterator();
        while (values.next()) |bytes| memory.allocator.free(bytes.*);
        memory.blobs.deinit(memory.allocator);
    }

    pub fn store(memory: *MemoryStore) contract.Store {
        return .{
            .context = memory,
            .vtable = &.{ .put = put, .get = get, .has = has, .find_missing = findMissing },
            .local = true,
        };
    }

    fn put(
        ctx: *anyopaque,
        runtime: contract.Runtime,
        _: Allocator,
        address: contract.Digest,
        bytes: []const u8,
    ) Error!void {
        const memory: *MemoryStore = @ptrCast(@alignCast(ctx));
        _ = try memory.publishVerified(runtime, address, bytes);
        runtime.count(.put);
    }

    /// The caller has verified address against the borrowed bytes.
    pub fn publishVerified(memory: *MemoryStore, runtime: contract.Runtime, address: contract.Digest, bytes: []const u8) Error!contract.Publication {
        try memory.mutex.lock(runtime.io);
        defer memory.mutex.unlock(runtime.io);
        if (memory.blobs.contains(address)) return .present;
        const copy = try memory.allocator.dupe(u8, bytes);
        errdefer memory.allocator.free(copy);
        try memory.blobs.putNoClobber(memory.allocator, address, copy);
        return .inserted;
    }

    fn get(
        ctx: *anyopaque,
        runtime: contract.Runtime,
        allocator: Allocator,
        address: contract.Digest,
    ) Error!contract.Read {
        const memory: *MemoryStore = @ptrCast(@alignCast(ctx));
        return memory.getBounded(runtime, allocator, address, .unlimited);
    }

    pub fn getBounded(memory: *MemoryStore, runtime: contract.Runtime, allocator: Allocator, address: contract.Digest, limit: std.Io.Limit) Error!contract.Read {
        try memory.mutex.lock(runtime.io);
        defer memory.mutex.unlock(runtime.io);
        const bytes = memory.blobs.get(address) orelse return .{ .missing = .{ .digest = address } };
        if (limit.toInt()) |max| if (bytes.len > max) return error.Unavailable;
        return .{ .found = try allocator.dupe(u8, bytes) };
    }

    fn has(ctx: *anyopaque, runtime: contract.Runtime, _: Allocator, address: contract.Digest) Error!bool {
        const memory: *MemoryStore = @ptrCast(@alignCast(ctx));
        try memory.mutex.lock(runtime.io);
        defer memory.mutex.unlock(runtime.io);
        return memory.blobs.contains(address);
    }

    fn findMissing(
        ctx: *anyopaque,
        runtime: contract.Runtime,
        allocator: Allocator,
        addresses: []const contract.Digest,
    ) Error![]contract.Digest {
        const memory: *MemoryStore = @ptrCast(@alignCast(ctx));
        try memory.mutex.lock(runtime.io);
        defer memory.mutex.unlock(runtime.io);
        var missing: std.ArrayList(contract.Digest) = .empty;
        defer missing.deinit(allocator);
        for (addresses) |address| {
            if (!memory.blobs.contains(address)) try missing.append(allocator, address);
        }
        return missing.toOwnedSlice(allocator);
    }
};
