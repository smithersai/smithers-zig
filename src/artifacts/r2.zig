//! Hosted content-addressed artifacts over an explicitly bound object bucket.
const std = @import("std");
const contract = @import("store.zig");

const Allocator = std.mem.Allocator;
const Runtime = contract.Runtime;
const Digest = contract.Digest;
const Error = contract.ArtifactStoreError;

pub const max_artifact_bytes = 16 * 1024 * 1024;
pub const max_publication_attempts = 3;
pub const max_body_chunks = 16_384;
const max_find_missing = 1_000;

/// The host parses the bucket's key and checksum as binary SHA-256 values.
/// Invalid or unrepresentable metadata is a bucket error at that boundary.
pub const Metadata = struct {
    key: Digest,
    size: u64,
    sha256: ?Digest = null,
};

pub const ReadChunk = union(enum) { chunk: usize, eof };
pub const Body = struct {
    context: ?*anyopaque,
    /// Each read borrows output. An empty chunk and end of stream are distinct.
    read: *const fn (?*anyopaque, std.Io, []u8, std.Io.Timeout) Error!ReadChunk,
    /// Releases the body on successful consumption or early cancellation.
    close: *const fn (?*anyopaque, std.Io) void,
};

pub const Object = struct { metadata: Metadata, body: Body };
pub const Condition = enum { if_absent, replace };
pub const Put = struct {
    condition: Condition,
    sha256: Digest,
    content_type: []const u8 = "application/octet-stream",
};
pub const Publication = contract.Publication;

/// A capability for one bucket. Each operation honors the supplied deadline
/// and cancellation. A failed open leaves no live request or body behind.
pub const Bucket = struct {
    context: ?*anyopaque,
    head: *const fn (?*anyopaque, std.Io, Digest, std.Io.Timeout) Error!?Metadata,
    get: *const fn (?*anyopaque, std.Io, Digest, std.Io.Timeout) Error!?Object,
    /// The if_absent outcome is atomic. Null means the condition failed.
    /// Input bytes borrow the call and the provider must verify Put.sha256.
    put: *const fn (?*anyopaque, std.Io, Digest, []const u8, Put, std.Io.Timeout) Error!?Metadata,
};

pub const Options = struct {
    max_bytes: usize = max_artifact_bytes,
    request_timeout_ms: i64 = 30_000,
    body_idle_ms: i64 = 10_000,
};

pub const Store = struct {
    bucket: Bucket,
    options: Options,

    pub fn init(bucket: Bucket, options: Options) Error!Store {
        if (options.max_bytes == 0 or options.max_bytes > max_artifact_bytes or
            options.request_timeout_ms <= 0 or options.body_idle_ms <= 0) return error.InvalidConfiguration;
        return .{ .bucket = bucket, .options = options };
    }

    pub fn store(hosted: *Store) contract.Store {
        return .{ .context = hosted, .vtable = &.{ .put = put, .get = get, .has = has, .find_missing = findMissing } };
    }

    /// Preserve the hosted publication receipt for a direct CAS caller.
    pub fn publish(hosted: *const Store, runtime: Runtime, allocator: Allocator, address: Digest, bytes: []const u8) Error!Publication {
        if (bytes.len > hosted.options.max_bytes) return error.Unavailable;
        const snapshot = try allocator.dupe(u8, bytes);
        defer allocator.free(snapshot);
        if (!(try runtime.hash.hash(snapshot)).eql(address)) return error.InvalidDigest;
        return hosted.publishVerified(runtime, address, snapshot);
    }

    fn put(context: *anyopaque, runtime: Runtime, _: Allocator, address: Digest, bytes: []const u8) Error!void {
        const hosted: *const Store = @ptrCast(@alignCast(context));
        _ = try hosted.publishVerified(runtime, address, bytes);
    }

    /// The caller has verified address against the borrowed bytes.
    pub fn publishVerified(hosted: *const Store, runtime: Runtime, address: Digest, bytes: []const u8) Error!Publication {
        if (bytes.len > hosted.options.max_bytes) return error.Unavailable;
        const bounded = runtime.bounded(hosted.options.request_timeout_ms);
        for (0..max_publication_attempts) |_| {
            try ready(bounded);
            if (try hosted.bucket.put(hosted.bucket.context, bounded.io, address, bytes, .{ .condition = .if_absent, .sha256 = address }, bounded.timeout)) |created| {
                try hosted.confirmWrite(bounded, address, created, bytes.len);
                return .inserted;
            }
            const current = (try hosted.head(bounded, address)) orelse continue;
            try hosted.verifyShape(bounded, address, current);
            if (verified(bounded, address, current)) {
                if (current.size != bytes.len) return unavailable(bounded, error.ArtifactBucketInvalidSize);
                return .present;
            }
            // Losing the checksum cannot give different bytes authority over
            // the key. A repair always writes its address-verified preimage.
            try ready(bounded);
            const repaired = (try hosted.bucket.put(hosted.bucket.context, bounded.io, address, bytes, .{ .condition = .replace, .sha256 = address }, bounded.timeout)) orelse
                return unavailable(bounded, error.ArtifactBucketRepairMissing);
            try hosted.confirmWrite(bounded, address, repaired, bytes.len);
            return .inserted;
        }
        return unavailable(bounded, error.ArtifactBucketPublicationLost);
    }

    fn get(context: *anyopaque, runtime: Runtime, allocator: Allocator, address: Digest) Error!contract.Read {
        const hosted: *const Store = @ptrCast(@alignCast(context));
        return hosted.getBounded(runtime, allocator, address, hosted.options.max_bytes);
    }

    pub fn getBounded(hosted: *const Store, runtime: Runtime, allocator: Allocator, address: Digest, max_bytes: usize) Error!contract.Read {
        const bounded = runtime.bounded(hosted.options.request_timeout_ms);
        const missing: contract.Read = .{ .missing = .{ .digest = address } };
        try ready(bounded);
        const object = (try hosted.bucket.get(hosted.bucket.context, bounded.io, address, bounded.timeout)) orelse {
            try ready(bounded);
            return missing;
        };
        defer {
            const previous = bounded.io.swapCancelProtection(.blocked);
            defer _ = bounded.io.swapCancelProtection(previous);
            object.body.close(object.body.context, bounded.io);
        }
        try ready(bounded);
        try hosted.verifyShape(bounded, address, object.metadata);
        if (object.metadata.size > max_bytes) return unavailable(bounded, error.ArtifactBucketInvalidSize);
        if (!verified(bounded, address, object.metadata)) return missing;
        return .{ .found = try hosted.readBody(bounded, allocator, object) };
    }

    fn readBody(hosted: *const Store, runtime: Runtime, allocator: Allocator, object: Object) Error![]u8 {
        const output = try allocator.alloc(u8, @intCast(object.metadata.size));
        errdefer allocator.free(output);
        var offset: usize = 0;
        var extra: [1]u8 = undefined;
        const body = object.body;
        for (0..max_body_chunks + 1) |chunks| {
            const bounded = runtime.bounded(hosted.options.body_idle_ms);
            try ready(bounded);
            const buffer = if (offset < output.len) output[offset..] else &extra;
            const result = try body.read(body.context, runtime.io, buffer, bounded.timeout);
            try ready(bounded);
            switch (result) {
                .eof => {
                    if (offset != output.len) return unavailable(runtime, error.ArtifactBucketBodyTruncated);
                    return output;
                },
                .chunk => |count| {
                    if (chunks == max_body_chunks or count > buffer.len or count > output.len - offset)
                        return unavailable(runtime, error.ArtifactBucketBodyTooLarge);
                    offset += count;
                },
            }
        }
        return unavailable(runtime, error.ArtifactBucketBodyTooLarge);
    }

    fn has(context: *anyopaque, runtime: Runtime, _: Allocator, address: Digest) Error!bool {
        const hosted: *const Store = @ptrCast(@alignCast(context));
        return hosted.hasAddress(runtime.bounded(hosted.options.request_timeout_ms), address);
    }

    fn hasAddress(hosted: *const Store, runtime: Runtime, address: Digest) Error!bool {
        const metadata = (try hosted.head(runtime, address)) orelse return false;
        try hosted.verifyShape(runtime, address, metadata);
        return verified(runtime, address, metadata);
    }

    fn findMissing(context: *anyopaque, runtime: Runtime, allocator: Allocator, addresses: []const Digest) Error![]Digest {
        const hosted: *const Store = @ptrCast(@alignCast(context));
        var missing: std.ArrayList(Digest) = .empty;
        defer missing.deinit(allocator);
        var seen: std.AutoHashMapUnmanaged(Digest, void) = .empty;
        defer seen.deinit(allocator);
        var offset: usize = 0;
        while (offset < addresses.len) {
            const bounded = runtime.bounded(hosted.options.request_timeout_ms);
            const end = @min(offset +| max_find_missing, addresses.len);
            for (addresses[offset..end]) |address| {
                if ((try seen.getOrPut(allocator, address)).found_existing) continue;
                if (!try hosted.hasAddress(bounded, address)) try missing.append(allocator, address);
            }
            offset = end;
        }
        return missing.toOwnedSlice(allocator);
    }

    fn head(hosted: *const Store, runtime: Runtime, address: Digest) Error!?Metadata {
        try ready(runtime);
        const answer = try hosted.bucket.head(hosted.bucket.context, runtime.io, address, runtime.timeout);
        try ready(runtime);
        return answer;
    }

    fn verifyShape(hosted: *const Store, runtime: Runtime, address: Digest, metadata: Metadata) Error!void {
        if (!address.eql(metadata.key)) return unavailable(runtime, error.ArtifactBucketInvalidKey);
        if (metadata.size > hosted.options.max_bytes) return unavailable(runtime, error.ArtifactBucketInvalidSize);
    }

    fn confirmWrite(hosted: *const Store, runtime: Runtime, address: Digest, metadata: Metadata, written: usize) Error!void {
        try ready(runtime);
        try hosted.verifyShape(runtime, address, metadata);
        if (metadata.size != written) return unavailable(runtime, error.ArtifactBucketInvalidSize);
        if (!verified(runtime, address, metadata)) return error.Unavailable;
    }
};

fn verified(runtime: Runtime, address: Digest, metadata: Metadata) bool {
    if (metadata.sha256) |sum| {
        if (std.crypto.timing_safe.eql([32]u8, address.bytes, sum.bytes)) return true;
        runtime.report(.storage_failed, error.ArtifactBucketChecksumMismatch);
    } else runtime.report(.storage_failed, error.ArtifactBucketChecksumAbsent);
    return false;
}

fn ready(runtime: Runtime) Error!void {
    try runtime.io.checkCancel();
    if (runtime.timeout.toDurationFromNow(runtime.io)) |remaining| {
        if (remaining.raw.nanoseconds <= 0) return unavailable(runtime, error.ArtifactBucketDeadline);
    }
}

fn unavailable(runtime: Runtime, reason: anyerror) Error {
    runtime.report(.storage_failed, reason);
    return error.Unavailable;
}
