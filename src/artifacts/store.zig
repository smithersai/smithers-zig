//! Content addresses, verified receipts, and the host-independent artifact service.
const std = @import("std");
const metrics = @import("metrics.zig");
const Allocator = std.mem.Allocator;

pub const ArtifactStoreError = Allocator.Error || std.Io.Cancelable || error{
    DigestFailed,
    InvalidConfiguration,
    InvalidDigest,
    Unavailable,
    TransportFailed,
};

pub const ArtifactStoreErrorCode = enum {
    digest_failed,
    invalid_configuration,
    invalid_digest,
    unavailable,
    transport_failed,

    pub const tag = "@smthrs/artifacts/ArtifactStoreError";
};

pub const Digest = struct {
    bytes: [32]u8,

    pub fn parse(value: []const u8) error{InvalidDigest}!Digest {
        if (value.len != 64) return error.InvalidDigest;
        for (value) |c| switch (c) {
            '0'...'9', 'a'...'f' => {},
            else => return error.InvalidDigest,
        };
        var bytes: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&bytes, value) catch return error.InvalidDigest;
        return .{ .bytes = bytes };
    }

    pub fn text(address: Digest) [64]u8 {
        return std.fmt.bytesToHex(address.bytes, .lower);
    }

    pub fn eql(a: Digest, b: Digest) bool {
        return std.mem.eql(u8, &a.bytes, &b.bytes);
    }
};

pub const ArtifactMissing = struct {
    digest: Digest,

    pub const tag = "@smthrs/artifacts/ArtifactMissing";
    pub const code = "artifact_missing";
};

pub const ArtifactCorruption = struct {
    recorded_digest: Digest,
    measured_digest: Digest,

    pub const tag = "@smthrs/artifacts/ArtifactCorruption";
    pub const code = "artifact_corruption";
};

pub const Read = union(enum) {
    found: []u8,
    missing: ArtifactMissing,
    corruption: ArtifactCorruption,

    /// The caller owns found bytes, using the allocator it supplied to get.
    pub fn deinit(read: Read, allocator: Allocator) void {
        if (read == .found) allocator.free(read.found);
    }
};

pub const Hasher = struct {
    context: ?*anyopaque,
    hash_fn: *const fn (?*anyopaque, []const u8) error{DigestFailed}![32]u8,

    pub fn hash(hasher: Hasher, bytes: []const u8) error{DigestFailed}!Digest {
        return .{ .bytes = try hasher.hash_fn(hasher.context, bytes) };
    }
};

pub const Observation = struct {
    event: Event,
    cause: anyerror,

    pub const Event = enum {
        storage_failed,
        upload_dropped,
        write_back_dropped,
        cleanup_failed,
        durability_degraded,
        dedupe_refresh_failed,
        immutable_read_failed,
        immutable_write_failed,
        lease_lost,
    };
};

pub const Observer = struct {
    context: ?*anyopaque,
    observe: *const fn (?*anyopaque, Observation) void,
};

pub const Runtime = struct {
    io: std.Io,
    hash: Hasher,
    timeout: std.Io.Timeout = .none,
    observer: ?Observer = null,
    metrics: ?metrics.Sink = null,

    pub fn count(runtime: Runtime, event: metrics.Event) void {
        if (runtime.metrics) |sink| sink.record(sink.context, runtime.io, event);
    }

    pub fn report(runtime: Runtime, event: Observation.Event, cause: anyerror) void {
        if (runtime.observer) |observer| observer.observe(observer.context, .{ .event = event, .cause = cause });
    }

    /// Applies one local deadline while respecting an earlier caller deadline.
    pub fn bounded(runtime: Runtime, milliseconds: i64) Runtime {
        const local: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(milliseconds), .clock = .awake } };
        const first = runtime.timeout.toDurationFromNow(runtime.io);
        if (first) |remaining| {
            if (remaining.raw.toMilliseconds() <= milliseconds) {
                var unchanged = runtime;
                unchanged.timeout = runtime.timeout.toDeadline(runtime.io);
                return unchanged;
            }
        }
        var next = runtime;
        next.timeout = local.toDeadline(runtime.io);
        return next;
    }
};

pub const DownloadPolicy = enum { all, toplevel, minimal };
pub const Publication = enum { inserted, present };

pub const Store = struct {
    context: *anyopaque,
    vtable: *const VTable,
    download_policy: ?DownloadPolicy = null,
    /// Set by the stores that hold bytes in this process or on this host. Only
    /// their verified reads count as artifact gets.
    local: bool = false,

    pub const VTable = struct {
        /// Address has been computed by Store.put. The backend must preserve the bytes exactly.
        put: *const fn (*anyopaque, Runtime, Allocator, Digest, []const u8) ArtifactStoreError!void,
        get: *const fn (*anyopaque, Runtime, Allocator, Digest) ArtifactStoreError!Read,
        has: *const fn (*anyopaque, Runtime, Allocator, Digest) ArtifactStoreError!bool,
        find_missing: *const fn (*anyopaque, Runtime, Allocator, []const Digest) ArtifactStoreError![]Digest,
    };

    pub fn put(store: Store, runtime: Runtime, allocator: Allocator, bytes: []const u8) ArtifactStoreError!Digest {
        const snapshot = try allocator.dupe(u8, bytes);
        defer allocator.free(snapshot);
        const digest = try runtime.hash.hash(snapshot);
        try store.vtable.put(store.context, runtime, allocator, digest, snapshot);
        return digest;
    }

    pub fn get(store: Store, runtime: Runtime, allocator: Allocator, text: []const u8) ArtifactStoreError!Read {
        return store.getAddress(runtime, allocator, try Digest.parse(text));
    }

    pub fn getAddress(store: Store, runtime: Runtime, allocator: Allocator, digest: Digest) ArtifactStoreError!Read {
        const read = try verifyRead(runtime, allocator, digest, try store.vtable.get(store.context, runtime, allocator, digest));
        if (store.local and read == .found) runtime.count(.get);
        return read;
    }

    pub fn has(store: Store, runtime: Runtime, allocator: Allocator, text: []const u8) ArtifactStoreError!bool {
        return store.vtable.has(store.context, runtime, allocator, try Digest.parse(text));
    }

    pub fn findMissing(
        store: Store,
        runtime: Runtime,
        allocator: Allocator,
        text: []const []const u8,
    ) ArtifactStoreError![]Digest {
        var addresses: std.ArrayList(Digest) = .empty;
        defer addresses.deinit(allocator);
        var seen: std.AutoHashMapUnmanaged(Digest, void) = .empty;
        defer seen.deinit(allocator);
        for (text) |item| {
            const address = try Digest.parse(item);
            const slot = try seen.getOrPut(allocator, address);
            if (slot.found_existing) continue;
            try addresses.append(allocator, address);
        }
        return store.findMissingAddresses(runtime, allocator, addresses.items);
    }

    /// Validates every tier's answer before it can become the next tier's request.
    pub fn findMissingAddresses(
        store: Store,
        runtime: Runtime,
        allocator: Allocator,
        addresses: []const Digest,
    ) ArtifactStoreError![]Digest {
        const missing = try store.vtable.find_missing(store.context, runtime, allocator, addresses);
        errdefer allocator.free(missing);
        if (missing.len == 0) return missing;
        var seen: std.AutoHashMapUnmanaged(Digest, bool) = .empty;
        defer seen.deinit(allocator);
        for (addresses) |address| try seen.put(allocator, address, false);
        for (missing) |address| {
            const slot = seen.getPtr(address) orelse return error.TransportFailed;
            if (slot.*) return error.TransportFailed;
            slot.* = true;
        }
        return missing;
    }
};

/// Validates and consumes a backend read at a public artifact boundary.
pub fn verifyRead(runtime: Runtime, allocator: Allocator, digest: Digest, read: Read) ArtifactStoreError!Read {
    switch (read) {
        .found => {},
        .missing => |miss| return if (miss.digest.eql(digest)) read else error.TransportFailed,
        .corruption => |issue| return if (issue.recorded_digest.eql(digest) and
            !issue.measured_digest.eql(digest)) read else error.TransportFailed,
    }
    errdefer allocator.free(read.found);
    const measured = try runtime.hash.hash(read.found);
    if (digest.eql(measured)) return read;
    allocator.free(read.found);
    return .{ .corruption = .{ .recorded_digest = digest, .measured_digest = measured } };
}

pub fn hostFailure(runtime: Runtime, cause: anyerror) ArtifactStoreError {
    return switch (cause) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        else => blk: {
            runtime.report(.storage_failed, cause);
            break :blk error.Unavailable;
        },
    };
}
