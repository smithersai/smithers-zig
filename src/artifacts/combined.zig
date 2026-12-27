//! Local-first reads and opportunistic propagation to the shared tier.
const std = @import("std");
const contract = @import("store.zig");

const Error = contract.ArtifactStoreError;
const Allocator = std.mem.Allocator;
const Runtime = contract.Runtime;
const Digest = contract.Digest;

pub const Options = struct {
    local: contract.Store,
    remote: contract.Store,
    upload_timeout_ms: i64 = 60_000,
    write_back_timeout_ms: i64 = 60_000,
    download_policy: ?contract.DownloadPolicy = null,
};

/// One put that waits for another put's upload of the same bytes.
const Waiter = struct {
    next: ?*Waiter,
    settled: std.Io.Event = .unset,
    result: ?Error!void = null,
};

/// An upload in flight, held on the uploading put's stack.
const Upload = struct {
    address: Digest,
    next: ?*Upload,
    waiters: ?*Waiter = null,
};

pub const CombinedStore = struct {
    options: Options,
    mutex: std.Io.Mutex = .init,
    uploads: ?*Upload = null,

    pub fn init(options: Options) Error!CombinedStore {
        if (options.upload_timeout_ms <= 0 or options.write_back_timeout_ms <= 0) return error.InvalidConfiguration;
        return .{ .options = options };
    }

    pub fn store(combined: *CombinedStore) contract.Store {
        return .{
            .context = combined,
            .vtable = &.{ .put = put, .get = get, .has = has, .find_missing = findMissing },
            .download_policy = combined.policy(),
        };
    }

    fn policy(combined: CombinedStore) contract.DownloadPolicy {
        return combined.options.download_policy orelse combined.options.remote.download_policy orelse .all;
    }

    fn put(ctx: *anyopaque, runtime: Runtime, allocator: Allocator, address: Digest, bytes: []const u8) Error!void {
        const combined: *CombinedStore = @ptrCast(@alignCast(ctx));
        const local = combined.options.local;
        try local.vtable.put(local.context, runtime, allocator, address, bytes);
        const bounded = runtime.bounded(combined.options.upload_timeout_ms);
        combined.uploadOnce(bounded, allocator, address, bytes) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => {
                runtime.report(.upload_dropped, err);
                runtime.count(.{ .remote_failure = .put });
            },
        };
    }

    /// Joins an upload of the same digest that is already in flight, so that
    /// concurrent puts send the bytes once. A settled upload is never replayed.
    fn uploadOnce(combined: *CombinedStore, bounded: Runtime, allocator: Allocator, address: Digest, bytes: []const u8) Error!void {
        const io = bounded.io;
        try combined.mutex.lock(io);
        var next = combined.uploads;
        while (next) |upload| : (next = upload.next) {
            if (upload.address.eql(address)) return combined.join(upload, bounded);
        }
        var upload: Upload = .{ .address = address, .next = combined.uploads };
        combined.uploads = &upload;
        combined.mutex.unlock(io);
        const remote = combined.options.remote;
        const result = remote.vtable.put(remote.context, bounded, allocator, address, bytes);
        combined.settle(io, &upload, result);
        return result;
    }

    /// The caller holds the mutex. The upload stays valid while it is held.
    fn join(combined: *CombinedStore, upload: *Upload, bounded: Runtime) Error!void {
        const io = bounded.io;
        var waiter: Waiter = .{ .next = upload.waiters };
        upload.waiters = &waiter;
        const address = upload.address;
        combined.mutex.unlock(io);
        const waited = waiter.settled.waitTimeout(io, bounded.timeout);
        combined.mutex.lockUncancelable(io);
        defer combined.mutex.unlock(io);
        if (waiter.result == null) combined.leave(address, &waiter);
        waited catch |err| if (err == error.Canceled) return error.Canceled;
        return waiter.result orelse error.Unavailable;
    }

    fn leave(combined: *CombinedStore, address: Digest, waiter: *Waiter) void {
        var next = combined.uploads;
        while (next) |upload| : (next = upload.next) {
            if (!upload.address.eql(address)) continue;
            var link = &upload.waiters;
            while (link.*) |entry| : (link = &entry.next) {
                if (entry != waiter) continue;
                link.* = entry.next;
                return;
            }
        }
    }

    fn settle(combined: *CombinedStore, io: std.Io, upload: *Upload, result: Error!void) void {
        combined.mutex.lockUncancelable(io);
        defer combined.mutex.unlock(io);
        var link = &combined.uploads;
        while (link.* != upload) link = &link.*.?.next;
        link.* = upload.next;
        var next = upload.waiters;
        while (next) |waiter| {
            // A waiter returns only after it has taken the mutex again.
            next = waiter.next;
            waiter.result = if (result) |_| {} else |err| switch (err) {
                // The uploader was canceled. The puts that joined it were not.
                error.Canceled => error.Unavailable,
                else => err,
            };
            waiter.settled.set(io);
        }
    }

    fn get(ctx: *anyopaque, runtime: Runtime, allocator: Allocator, address: Digest) Error!contract.Read {
        const combined: *CombinedStore = @ptrCast(@alignCast(ctx));
        const local = combined.options.local;
        const remote = combined.options.remote;
        const cached = try local.getAddress(runtime, allocator, address);
        if (cached == .found) return cached;
        const fetched = try remote.getAddress(runtime, allocator, address);
        errdefer fetched.deinit(allocator);
        if (fetched != .found) return fetched;
        if (combined.policy() != .minimal or cached == .corruption) {
            const bounded = runtime.bounded(combined.options.write_back_timeout_ms);
            local.vtable.put(local.context, bounded, allocator, address, fetched.found) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => {
                    runtime.report(.write_back_dropped, err);
                    runtime.count(.{ .remote_failure = .write_back });
                },
            };
        }
        return fetched;
    }

    fn has(ctx: *anyopaque, runtime: Runtime, allocator: Allocator, address: Digest) Error!bool {
        const combined: *CombinedStore = @ptrCast(@alignCast(ctx));
        const local = combined.options.local;
        const remote = combined.options.remote;
        if (try local.vtable.has(local.context, runtime, allocator, address)) return true;
        return remote.vtable.has(remote.context, runtime, allocator, address);
    }

    fn findMissing(ctx: *anyopaque, runtime: Runtime, allocator: Allocator, addresses: []const Digest) Error![]Digest {
        const combined: *CombinedStore = @ptrCast(@alignCast(ctx));
        const local = combined.options.local;
        const remote = combined.options.remote;
        const missing = try local.findMissingAddresses(runtime, allocator, addresses);
        if (missing.len == 0) return missing;
        defer allocator.free(missing);
        return remote.findMissingAddresses(runtime, allocator, missing);
    }
};
