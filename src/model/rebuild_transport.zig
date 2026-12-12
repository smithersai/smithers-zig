//! Shared, replaceable model transport with generation-fenced observations.
const std = @import("std");
const route = @import("route.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const rebuild_after = 3;

pub const Client = struct {
    transport: route.Transport,
    context: ?*anyopaque = null,
    /// Omit for a borrowed client. The host owns the factory and its context.
    destroy: ?*const fn (?*anyopaque, Io) void = null,
};

pub const Factory = struct {
    context: ?*anyopaque,
    /// Builds a fresh client. A replaced client's in-flight responses remain
    /// usable until their callers close them.
    replace: *const fn (?*anyopaque, Allocator, Io, u64) route.RuntimeError!Client,
};

const Generation = struct {
    id: u64,
    client: Client,
    references: usize = 0,
    retired: bool = false,
};

const Selection = union(enum) { lease: *Generation, replace: u64 };

pub const Snapshot = struct {
    generation: ?u64,
    failures: usize,
    rebuilding: bool,
    active: usize,
};

/// A deployment owns this value and its injected I/O for the lifetime of
/// every transport handle. Close admission and join calls before freeing it.
/// Concurrent callers require a thread-safe allocator and client services.
pub const Pool = struct {
    allocator: Allocator,
    io: Io,
    factory: Factory,
    mutex: Io.Mutex = .init,
    changed: Io.Condition = .init,
    current: ?*Generation,
    failures: usize = 0,
    active: usize = 0,
    rebuilding: bool = false,
    closed: bool = false,

    /// On success the pool owns the initial client's lifecycle callback.
    pub fn init(allocator: Allocator, io: Io, initial: Client, factory: Factory) Allocator.Error!Pool {
        const generation = try allocator.create(Generation);
        generation.* = .{ .id = 0, .client = initial };
        return .{ .allocator = allocator, .io = io, .factory = factory, .current = generation };
    }

    /// The owning scope calls deinit once. It joins outstanding response
    /// leases and a replacement already in progress.
    pub fn deinit(pool: *Pool) void {
        const io = pool.io;
        pool.mutex.lockUncancelable(io);
        pool.closed = true;
        pool.changed.broadcast(io);
        while (pool.active != 0) pool.changed.waitUncancelable(io, &pool.mutex);
        const remaining = pool.current;
        pool.current = null;
        pool.mutex.unlock(io);
        if (remaining) |generation| pool.destroy(generation);
    }

    pub fn service(pool: *Pool) route.Transport {
        return .{ .context = pool, .send = send };
    }

    pub fn snapshot(pool: *Pool) Snapshot {
        pool.mutex.lockUncancelable(pool.io);
        defer pool.mutex.unlock(pool.io);
        return .{
            .generation = if (pool.current) |generation| generation.id else null,
            .failures = pool.failures,
            .rebuilding = pool.rebuilding,
            .active = pool.active,
        };
    }

    fn send(pointer: ?*anyopaque, io: Io, request: route.Request, timeout: Io.Timeout) route.RuntimeError!route.Response {
        const pool: *Pool = @ptrCast(@alignCast(pointer.?));
        if (pool.io.userdata != io.userdata or pool.io.vtable != io.vtable) return error.Transport;
        try pool.enter();
        errdefer pool.leave();
        const generation = try pool.acquire();
        errdefer pool.release(generation);
        // Reserve all host-side tracking before the transport can send.
        const handle = try pool.allocator.create(Handle);
        errdefer pool.allocator.destroy(handle);
        const transport = generation.client.transport;
        const response = transport.send(transport.context, io, request, timeout) catch |err| {
            pool.observe(generation, err);
            return err;
        };
        pool.observe(generation, null);
        handle.* = .{ .pool = pool, .generation = generation, .response = response };
        return .{ .context = handle, .status = response.status, .headers = response.headers, .read = Handle.read, .close = Handle.close };
    }

    fn enter(pool: *Pool) route.RuntimeError!void {
        try pool.mutex.lock(pool.io);
        defer pool.mutex.unlock(pool.io);
        if (pool.closed) return error.Transport;
        if (pool.active == std.math.maxInt(usize)) return error.Transport;
        pool.active += 1;
    }

    fn leave(pool: *Pool) void {
        pool.mutex.lockUncancelable(pool.io);
        defer pool.mutex.unlock(pool.io);
        pool.active -= 1;
        if (pool.active == 0) pool.changed.broadcast(pool.io);
    }

    fn acquire(pool: *Pool) route.RuntimeError!*Generation {
        const selected = try pool.select();
        return switch (selected) {
            .lease => |generation| generation,
            .replace => |id| pool.replace(id),
        };
    }

    fn select(pool: *Pool) route.RuntimeError!Selection {
        const io = pool.io;
        try pool.mutex.lock(io);
        defer pool.mutex.unlock(io);
        while (pool.rebuilding and !pool.closed) try pool.changed.wait(io, &pool.mutex);
        if (pool.closed) return error.Transport;
        const generation = pool.current orelse return error.Transport;
        if (pool.failures >= rebuild_after) {
            if (generation.id == std.math.maxInt(u64)) return error.Transport;
            pool.rebuilding = true;
            return .{ .replace = generation.id };
        }
        generation.references += 1;
        return .{ .lease = generation };
    }

    fn replace(pool: *Pool, id: u64) route.RuntimeError!*Generation {
        const allocator = pool.allocator;
        const io = pool.io;
        errdefer pool.replacementFailed();
        const next = try allocator.create(Generation);
        errdefer allocator.destroy(next);
        const client = try pool.factory.replace(pool.factory.context, allocator, io, id);
        errdefer if (client.destroy) |destroy_fn| destroy_fn(client.context, io);
        try io.checkCancel();
        next.* = .{ .id = id + 1, .client = client, .references = 1 };
        const retired = try pool.publish(next);
        if (retired) |generation| pool.destroy(generation);
        return next;
    }

    fn publish(pool: *Pool, next: *Generation) route.RuntimeError!?*Generation {
        const io = pool.io;
        try pool.mutex.lock(io);
        defer pool.mutex.unlock(io);
        if (pool.closed) return error.Transport;
        const previous = pool.current orelse return error.Transport;
        previous.retired = true;
        pool.current = next;
        pool.failures = 0;
        pool.rebuilding = false;
        pool.changed.broadcast(io);
        return if (previous.references == 0) previous else null;
    }

    fn replacementFailed(pool: *Pool) void {
        pool.mutex.lockUncancelable(pool.io);
        defer pool.mutex.unlock(pool.io);
        pool.rebuilding = false;
        pool.changed.broadcast(pool.io);
    }

    fn observe(pool: *Pool, generation: *Generation, err: ?route.RuntimeError) void {
        // Fiber interruption in Effect bypasses the typed error callback.
        const failed = if (err) |cause| switch (cause) {
            error.Canceled => return,
            error.Transport, error.CallTimeout => true,
            else => false,
        } else false;
        pool.mutex.lockUncancelable(pool.io);
        defer pool.mutex.unlock(pool.io);
        if (pool.current != generation) return;
        pool.failures = if (failed) pool.failures +| 1 else 0;
    }

    fn release(pool: *Pool, generation: *Generation) void {
        pool.mutex.lockUncancelable(pool.io);
        generation.references -= 1;
        const retire = generation.retired and generation.references == 0;
        pool.mutex.unlock(pool.io);
        if (retire) pool.destroy(generation);
    }

    fn destroy(pool: *Pool, generation: *Generation) void {
        if (generation.client.destroy) |destroy_fn| destroy_fn(generation.client.context, pool.io);
        pool.allocator.destroy(generation);
    }
};

const Handle = struct {
    pool: *Pool,
    generation: *Generation,
    response: route.Response,

    fn read(pointer: ?*anyopaque, io: Io, bytes: []u8, timeout: Io.Timeout) route.RuntimeError!usize {
        const handle: *const Handle = @ptrCast(@alignCast(pointer.?));
        return handle.response.read(handle.response.context, io, bytes, timeout);
    }

    fn close(pointer: ?*anyopaque, io: Io) void {
        const handle: *Handle = @ptrCast(@alignCast(pointer.?));
        const pool = handle.pool;
        const generation = handle.generation;
        handle.response.close(handle.response.context, io);
        pool.allocator.destroy(handle);
        pool.release(generation);
        pool.leave();
    }
};

test {
    _ = @import("rebuild_transport_conformance.zig");
}
