//! Conditional R2 publication and stream lifetime fixtures without network access.
const std = @import("std");
const crypto = @import("../crypto.zig");
const contract = @import("store.zig");
const r2 = @import("r2.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = contract.ArtifactStoreError;
const Digest = contract.Digest;
const alloc = std.testing.allocator;
const io = std.testing.io;
const hasher: contract.Hasher = .{ .context = crypto.Digest.standard.context, .hash_fn = crypto.Digest.standard.sha256_fn };

test "hosted artifacts publish a verified snapshot, deduplicate and retain the existing Store interface" {
    var bucket: Fixture = .{};
    var hosted = try r2.Store.init(bucket.service(), .{});
    const rt = bucket.runtime();
    const object = "built artifact";
    const address = try hasher.hash(object);
    try std.testing.expectError(error.InvalidDigest, hosted.publish(rt, alloc, address, "unrelated"));
    try std.testing.expectEqual(@as(usize, 0), bucket.puts);
    const saved = try hosted.store().put(rt, alloc, object);
    try std.testing.expect(saved.eql(address));
    try std.testing.expectEqual(r2.Publication.present, try hosted.publish(rt, alloc, address, object));
    try std.testing.expectEqual(@as(usize, 2), bucket.puts);
    try std.testing.expectEqual(@as(usize, 0), bucket.repairs);
    const body = try hosted.store().getAddress(rt, alloc, address);
    defer body.deinit(alloc);
    try std.testing.expectEqualStrings(object, body.found);
    try std.testing.expectEqual(@as(usize, 1), bucket.closed);
    try std.testing.expect(bucket.timeouts > 3);
}

test "hosted artifacts treat checksum faults as misses and safely republish the verified address" {
    var bucket: Fixture = .{};
    var hosted = try r2.Store.init(bucket.service(), .{});
    const rt = bucket.runtime();
    const first = "fixture one";
    const digest = try hasher.hash(first);
    const other = try hasher.hash("fixture two");
    const absent = try hasher.hash("missing");
    try bucket.seed(digest, first, null);
    try bucket.seed(other, "fixture two", other);
    try std.testing.expect(!try hosted.store().has(rt, alloc, &digest.text()));
    try std.testing.expect((try hosted.store().getAddress(rt, alloc, digest)) == .missing);
    try std.testing.expectEqual(@as(usize, 0), bucket.reads);
    try std.testing.expectEqual(@as(usize, 1), bucket.closed);
    const missing = try hosted.store().findMissingAddresses(rt, alloc, &.{ absent, other, digest, absent });
    defer alloc.free(missing);
    try std.testing.expectEqualSlices(Digest, &.{ absent, digest }, missing);
    try std.testing.expectEqual(error.ArtifactBucketChecksumAbsent, bucket.diagnostic.?);
    bucket.objects[0].metadata.sha256 = other;
    try std.testing.expectEqual(r2.Publication.inserted, try hosted.publish(rt, alloc, digest, first));
    try std.testing.expectEqual(error.ArtifactBucketChecksumMismatch, bucket.diagnostic.?);
    try std.testing.expectEqual(@as(usize, 1), bucket.repairs);
    try std.testing.expect(try hosted.store().has(rt, alloc, &digest.text()));
}

test "hosted artifacts bound conditional races and refuse a provider shape fault without overwriting" {
    var bucket: Fixture = .{ .lost = 2 };
    var hosted = try r2.Store.init(bucket.service(), .{ .max_bytes = 16 });
    const rt = bucket.runtime();
    const body = "fixture";
    var caller = body.*;
    bucket.mutate_caller = &caller[0];
    const address = try hasher.hash(body);
    try std.testing.expectEqual(r2.Publication.inserted, try hosted.publish(rt, alloc, address, &caller));
    try std.testing.expectEqual(@as(u8, 'X'), caller[0]);
    try std.testing.expectEqualStrings(body, bucket.objects[0].bytes[0..body.len]);
    try std.testing.expectEqual(@as(usize, 3), bucket.puts);
    try std.testing.expectEqual(@as(usize, 2), bucket.heads);
    const another = try hasher.hash("unpublished");
    bucket.lost = 3;
    try std.testing.expectError(error.Unavailable, hosted.publish(rt, alloc, another, "unpublished"));
    try std.testing.expectEqual(@as(usize, 6), bucket.puts);
    try std.testing.expectEqual(error.ArtifactBucketPublicationLost, bucket.diagnostic.?);
    bucket.objects[0].metadata.key = another;
    try std.testing.expectError(error.Unavailable, hosted.publish(rt, alloc, address, body));
    try std.testing.expectEqual(error.ArtifactBucketInvalidKey, bucket.diagnostic.?);
    try std.testing.expectEqual(@as(usize, 0), bucket.repairs);
    try std.testing.expectError(error.Unavailable, hosted.store().getAddress(rt, alloc, address));
    try std.testing.expectEqual(@as(usize, 0), bucket.reads);
    try std.testing.expectEqual(@as(usize, 1), bucket.closed);
    bucket.objects[0].metadata.key = address;
    bucket.objects[0].metadata.size = 17;
    try std.testing.expectError(error.Unavailable, hosted.store().has(rt, alloc, &address.text()));
    try std.testing.expectEqual(error.ArtifactBucketInvalidSize, bucket.diagnostic.?);
}

test "hosted read bounds the actual stream, verifies bytes and releases every body" {
    const original = "artifact";
    var bucket: Fixture = .{ .empty_once = true };
    var hosted = try r2.Store.init(bucket.service(), .{});
    const rt = bucket.runtime();
    const address = try hasher.hash(original);
    try bucket.seed(address, original, address);
    const correct = try hosted.store().getAddress(rt, alloc, address);
    defer correct.deinit(alloc);
    try std.testing.expectEqualStrings(original, correct.found);
    try std.testing.expectEqual(@as(usize, 1), bucket.closed);

    bucket.objects[0].metadata.size = 4;
    try std.testing.expectError(error.Unavailable, hosted.store().getAddress(rt, alloc, address));
    try std.testing.expectEqual(error.ArtifactBucketBodyTooLarge, bucket.diagnostic.?);
    bucket.objects[0].metadata.size = 9;
    try std.testing.expectError(error.Unavailable, hosted.store().getAddress(rt, alloc, address));
    try std.testing.expectEqual(error.ArtifactBucketBodyTruncated, bucket.diagnostic.?);
    bucket.objects[0].metadata.size = original.len;
    bucket.objects[0].bytes[0] = 'X';
    const corrupt = try hosted.store().getAddress(rt, alloc, address);
    try std.testing.expect(corrupt == .corruption);
    try std.testing.expect(corrupt.corruption.recorded_digest.eql(address));
    bucket.abort_body = true;
    try std.testing.expectError(error.Canceled, hosted.store().getAddress(rt, alloc, address));
    try std.testing.expectEqual(@as(usize, 5), bucket.closed);
    try std.testing.expect(bucket.cursor == null);
}

test "hosted reads honor an existing deadline and bound empty body chunks" {
    var bucket: Fixture = .{ .empty_forever = true };
    var hosted = try r2.Store.init(bucket.service(), .{});
    const address = try hasher.hash("");
    try bucket.seed(address, "", address);
    var rt = bucket.runtime();
    rt.timeout = .{ .duration = .{ .raw = .zero, .clock = .awake } };
    try std.testing.expectError(error.Unavailable, hosted.store().getAddress(rt, alloc, address));
    try std.testing.expectEqual(@as(usize, 0), bucket.opens);
    try std.testing.expectEqual(error.ArtifactBucketDeadline, bucket.diagnostic.?);
    try std.testing.expectError(error.Unavailable, hosted.store().getAddress(bucket.runtime(), alloc, address));
    try std.testing.expectEqual(@as(usize, r2.max_body_chunks + 1), bucket.reads);
    try std.testing.expectEqual(@as(usize, 1), bucket.closed);
    bucket.empty_forever = false;
    const empty = try hosted.store().getAddress(bucket.runtime(), alloc, address);
    defer empty.deinit(alloc);
    try std.testing.expectEqualStrings("", empty.found);
    try std.testing.expectEqual(@as(usize, 2), bucket.closed);
}

const Entry = struct { address: Digest, metadata: r2.Metadata, bytes: [128]u8, size: usize };

pub const Fixture = struct {
    objects: [4]Entry = undefined,
    count: usize = 0,
    lost: usize = 0,
    heads: usize = 0,
    opens: usize = 0,
    puts: usize = 0,
    repairs: usize = 0,
    reads: usize = 0,
    closed: usize = 0,
    timeouts: usize = 0,
    diagnostic: ?anyerror = null,
    offset: usize = 0,
    cursor: ?*const Entry = null,
    empty_once: bool = false,
    empty_forever: bool = false,
    abort_body: bool = false,
    mutate_caller: ?*u8 = null,

    pub fn service(fixture: *Fixture) r2.Bucket {
        return .{ .context = fixture, .head = head, .get = get, .put = put };
    }

    fn runtime(fixture: *Fixture) contract.Runtime {
        return .{ .io = io, .hash = hasher, .observer = .{ .context = fixture, .observe = observe } };
    }

    fn observe(context: ?*anyopaque, observation: contract.Observation) void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return));
        fixture.diagnostic = observation.cause;
    }

    fn seed(bucket: *Fixture, key: Digest, bytes: []const u8, checksum: ?Digest) Error!void {
        const entry = bucket.find(key) orelse created: {
            if (bucket.count == bucket.objects.len) return error.Unavailable;
            const address = &bucket.objects[bucket.count];
            bucket.count += 1;
            break :created address;
        };
        if (bytes.len > entry.bytes.len) return error.Unavailable;
        entry.address = key;
        entry.metadata = .{ .key = key, .size = bytes.len, .sha256 = checksum };
        entry.size = bytes.len;
        @memcpy(entry.bytes[0..bytes.len], bytes);
    }

    fn find(bucket: *Fixture, key: Digest) ?*Entry {
        for (bucket.objects[0..bucket.count]) |*entry| if (key.eql(entry.address)) return entry;
        return null;
    }

    fn head(context: ?*anyopaque, _: Io, key: Digest, deadline: Io.Timeout) Error!?r2.Metadata {
        const bucket: *Fixture = @ptrCast(@alignCast(context orelse return error.Unavailable));
        try bucket.time(deadline);
        bucket.heads += 1;
        return (bucket.find(key) orelse return null).metadata;
    }

    fn get(context: ?*anyopaque, _: Io, key: Digest, deadline: Io.Timeout) Error!?r2.Object {
        const bucket: *Fixture = @ptrCast(@alignCast(context orelse return error.Unavailable));
        try bucket.time(deadline);
        if (bucket.cursor != null) return error.Unavailable;
        bucket.opens += 1;
        const entry = bucket.find(key) orelse return null;
        bucket.cursor = entry;
        bucket.offset = 0;
        return .{ .metadata = entry.metadata, .body = .{ .context = bucket, .read = read, .close = close } };
    }

    fn put(context: ?*anyopaque, _: Io, key: Digest, bytes: []const u8, options: r2.Put, deadline: Io.Timeout) Error!?r2.Metadata {
        const bucket: *Fixture = @ptrCast(@alignCast(context orelse return error.Unavailable));
        try bucket.time(deadline);
        bucket.puts += 1;
        if (bucket.mutate_caller) |original| {
            original.* = 'X';
            bucket.mutate_caller = null;
        }
        if (!key.eql(options.sha256) or !key.eql(try hasher.hash(bytes)) or !std.mem.eql(u8, options.content_type, "application/octet-stream"))
            return error.InvalidConfiguration;
        if (options.condition == .if_absent) {
            if (bucket.lost > 0) {
                bucket.lost -= 1;
                return null;
            }
            if (bucket.find(key) != null) return null;
        } else bucket.repairs += 1;
        try bucket.seed(key, bytes, options.sha256);
        return bucket.find(key).?.metadata;
    }

    fn read(context: ?*anyopaque, _: Io, output: []u8, deadline: Io.Timeout) Error!r2.ReadChunk {
        const bucket: *Fixture = @ptrCast(@alignCast(context orelse return error.Unavailable));
        try bucket.time(deadline);
        bucket.reads += 1;
        const entry = bucket.cursor orelse return error.Unavailable;
        if (bucket.abort_body) return error.Canceled;
        if (bucket.empty_once or bucket.empty_forever) {
            bucket.empty_once = false;
            return .{ .chunk = 0 };
        }
        if (bucket.offset == entry.size) return .eof;
        const count = @min(3, output.len, entry.size - bucket.offset);
        @memcpy(output[0..count], entry.bytes[bucket.offset..][0..count]);
        bucket.offset += count;
        return .{ .chunk = count };
    }

    fn close(context: ?*anyopaque, _: Io) void {
        const bucket: *Fixture = @ptrCast(@alignCast(context orelse return));
        bucket.cursor = null;
        bucket.closed += 1;
    }

    fn time(bucket: *Fixture, timeout: Io.Timeout) Error!void {
        if (timeout != .deadline) return error.InvalidConfiguration;
        bucket.timeouts += 1;
    }
};
