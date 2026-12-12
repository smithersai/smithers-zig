//! Strict text and byte input for Smithers' one-way SHA-256 boundary.
const std = @import("std");
const crypto = @import("../crypto.zig");
const host = @import("host.zig");
const incremental = @import("incremental.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Digest = [64]u8;
pub const error_tag = "@smthrs/crypto/Sha256Error";
pub const Sha256Error = crypto.Sha256Error || error{InvalidInput};
pub const Sha256ErrorCode = enum {
    invalid_input,
    invalid_text,
    text_encoding_failed,
    digest_failed,
    invalid_digest,

    pub fn fromError(err: Sha256Error) Sha256ErrorCode {
        return switch (err) {
            error.InvalidInput => .invalid_input,
            error.InvalidText => .invalid_text,
            error.DigestFailed => .digest_failed,
            error.InvalidDigest => .invalid_digest,
        };
    }
};

/// Supplies the synchronous SHA-256-only digest service to callers that
/// already accept injected host hashing.
pub const sync_crypto: host.Digests = .{ .compute = syncDigest };

fn syncDigest(_: ?*anyopaque, io: Io, algorithm: host.Algorithm, data: []const u8, output: []u8) (crypto.DigestError || Io.Cancelable)!void {
    if (algorithm != .sha256 or output.len != 32) return error.DigestFailed;
    return host.Digests.standard.compute(null, io, .sha256, data, output);
}

pub const Input = union(enum) {
    text: []const u8,
    bytes: []const u8,

    fn view(input: Input) Sha256Error![]const u8 {
        switch (input) {
            .bytes => |bytes| return bytes,
            .text => |text| {
                if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidText;
                return text;
            },
        }
    }
};

pub fn parse(value: []const u8) Sha256Error!Digest {
    return crypto.parseDigest(value);
}

pub fn digestSync(input: Input) Sha256Error!Digest {
    var state: incremental.State = .{};
    try state.update(try input.view());
    return state.finish();
}

/// Give the host a private snapshot until the injected digest operation ends.
pub fn digest(allocator: Allocator, io: Io, digests: host.Digests, input: Input) (Sha256Error || Allocator.Error || Io.Cancelable)!Digest {
    try io.checkCancel();
    const data = try allocator.dupe(u8, try input.view());
    defer allocator.free(data);
    defer std.crypto.secureZero(u8, data);
    var output: Digest = undefined;
    try digests.hex(io, .sha256, data, &output);
    return output;
}

test "SHA-256 snapshots the supplied view before handing it to the host" {
    const Fixture = struct {
        fn digestBytes(_: ?*anyopaque, _: Io, algorithm: host.Algorithm, data: []const u8, output: []u8) crypto.DigestError!void {
            if (algorithm != .sha256 or !std.mem.eql(u8, data, "abc")) return error.DigestFailed;
            // The host receives only the transient private allocation.
            @constCast(data)[0] = 'z';
            @memset(output, 0x1e);
        }
    };
    const expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    try std.testing.expectEqualStrings(expected, &(try digestSync(.{ .text = "abc" })));
    try std.testing.expectEqualStrings(expected, &(try digestSync(.{ .bytes = "zabcz"[1..4] })));
    var bytes = "abc".*;
    const service: host.Digests = .{ .compute = Fixture.digestBytes };
    const result = try digest(std.testing.allocator, std.testing.io, service, .{ .bytes = &bytes });
    const injected: [32]u8 = @splat(0x1e);
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex(injected, .lower), &result);
    try std.testing.expectEqualStrings("abc", &bytes);
    try std.testing.expectEqual(result, try parse(&result));
    try std.testing.expectError(error.InvalidText, digest(std.testing.allocator, std.testing.io, service, .{ .text = "\xed\xa0\x80" }));
    try std.testing.expectError(error.DigestFailed, digest(std.testing.allocator, std.testing.io, service, .{ .text = "different" }));
}

test "synchronous SHA-256 service admits only the SHA-256 algorithm" {
    const io = std.testing.io;
    var bytes: [32]u8 = undefined;
    try sync_crypto.bytes(io, .sha256, "abc", &bytes);
    try std.testing.expectEqualStrings(&(try digestSync(.{ .text = "abc" })), &std.fmt.bytesToHex(bytes, .lower));
    const algorithms = [_]host.Algorithm{ .md5, .sha1, .sha384, .sha512 };
    var output: [64]u8 = @splat(0xac);
    for (algorithms) |algorithm| {
        try std.testing.expectError(error.DigestFailed, sync_crypto.bytes(io, algorithm, "abc", output[0..algorithm.size()]));
    }
    try std.testing.expect(std.mem.allEqual(u8, &output, 0xac));
}
