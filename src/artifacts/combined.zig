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

pub const CombinedStore = struct {
    options: Options,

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
        const remote = combined.options.remote;
        try local.vtable.put(local.context, runtime, allocator, address, bytes);
        const bounded = runtime.bounded(combined.options.upload_timeout_ms);
        remote.vtable.put(remote.context, bounded, allocator, address, bytes) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => runtime.report(.upload_dropped, err),
        };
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
                else => runtime.report(.write_back_dropped, err),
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
