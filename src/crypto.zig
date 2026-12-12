//! Smithers SHA-256, callback identities, and the injected Effect digest service.
const std = @import("std");

const incremental = @import("crypto/incremental.zig");
pub const host = @import("crypto/host.zig");
pub const WebCrypto = @import("crypto/web_crypto.zig");
pub const monotonic = @import("crypto/monotonic.zig");
pub const identity = @import("crypto/identity.zig");
pub const Sha256 = @import("crypto/sha256.zig");
pub const DigestParts = incremental.DigestParts;
pub const Sha256State = incremental.State;
pub const Sha256StreamError = incremental.StreamError;
pub const digestStream = incremental.digestStream;

pub const DigestError = error{DigestFailed};
pub const Sha256Error = DigestError || error{ InvalidDigest, InvalidText };
pub const UuidError = DigestError || error{ InvalidNamespace, InvalidText };
pub const UuidHostError = UuidError || std.mem.Allocator.Error || std.Io.Cancelable;

pub const Digest = struct {
    context: ?*anyopaque,
    sha1_fn: *const fn (?*anyopaque, []const u8, []const u8) DigestError![20]u8,
    sha256_fn: *const fn (?*anyopaque, []const u8) DigestError![32]u8,

    pub const standard: Digest = .{
        .context = null,
        .sha1_fn = sha1,
        .sha256_fn = sha256,
    };

    pub fn hash(digester: Digest, bytes: []const u8) DigestError![32]u8 {
        return digester.sha256_fn(digester.context, bytes);
    }

    pub fn digest(digester: Digest, bytes: []const u8) DigestError![64]u8 {
        return std.fmt.bytesToHex(try digester.hash(bytes), .lower);
    }

    pub fn digestText(digester: Digest, value: []const u8) Sha256Error![64]u8 {
        if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidText;
        return digester.digest(value);
    }

    fn sha1(_: ?*anyopaque, first: []const u8, second: []const u8) DigestError![20]u8 {
        var hasher = std.crypto.hash.Sha1.init(.{});
        hasher.update(first);
        hasher.update(second);
        return hasher.finalResult();
    }

    fn sha256(_: ?*anyopaque, bytes: []const u8) DigestError![32]u8 {
        var hash_bytes: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes, &hash_bytes, .{});
        return hash_bytes;
    }
};

pub fn parseDigest(s: []const u8) Sha256Error![64]u8 {
    if (s.len != 64) return error.InvalidDigest;
    for (s) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return error.InvalidDigest,
    };
    return s[0..64].*;
}

pub const Uuid = struct {
    bytes: [16]u8,

    pub fn isUuid(s: []const u8) bool {
        _ = parse(s) catch return false;
        return true;
    }

    pub fn parse(s: []const u8) UuidError!Uuid {
        if (s.len != 36) return error.InvalidNamespace;
        var hex: [32]u8 = undefined;
        var i: usize = 0;
        for (s, 0..) |c, index| switch (index) {
            8, 13, 18, 23 => if (c != '-') return error.InvalidNamespace,
            else => {
                hex[i] = c;
                i += 1;
            },
        };
        var bytes: [16]u8 = undefined;
        _ = std.fmt.hexToBytes(&bytes, &hex) catch return error.InvalidNamespace;
        return .{ .bytes = bytes };
    }

    pub fn v5(namespace: Uuid, digester: Digest, name: []const u8) UuidError!Uuid {
        if (!std.unicode.utf8ValidateSlice(name)) return error.InvalidText;
        const hash = try digester.sha1_fn(digester.context, &namespace.bytes, name);
        return version5(hash);
    }

    /// Uses the deployment's cancellable digest service over the RFC layout.
    pub fn v5WithHost(namespace: Uuid, allocator: std.mem.Allocator, io: std.Io, digests: host.Digests, name: []const u8) UuidHostError!Uuid {
        if (!std.unicode.utf8ValidateSlice(name)) return error.InvalidText;
        try io.checkCancel();
        const input = try std.mem.concat(allocator, u8, &.{ &namespace.bytes, name });
        defer allocator.free(input);
        var hash: [20]u8 = undefined;
        digests.bytes(io, .sha1, input, &hash) catch |err| switch (err) {
            error.InvalidDigest => return error.DigestFailed,
            else => |cause| return cause,
        };
        return version5(hash);
    }

    fn version5(hash: [20]u8) Uuid {
        var uuid: Uuid = .{ .bytes = hash[0..16].* };
        uuid.bytes[6] = (uuid.bytes[6] & 0x0f) | 0x50;
        uuid.bytes[8] = (uuid.bytes[8] & 0x3f) | 0x80;
        return uuid;
    }

    pub fn text(uuid: Uuid) [36]u8 {
        const hex = std.fmt.bytesToHex(uuid.bytes, .lower);
        return hex[0..8].* ++ "-".* ++ hex[8..12].* ++ "-".* ++ hex[12..16].* ++ "-".* ++
            hex[16..20].* ++ "-".* ++ hex[20..32].*;
    }
};

test "SHA-256 text uses lowercase hexadecimal and refuses malformed UTF-8" {
    const hash = try Digest.standard.digestText("abc");
    try std.testing.expectEqualStrings("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", &hash);
    try std.testing.expectEqual(hash, try parseDigest(&hash));
    var uppercase: [64]u8 = undefined;
    try std.testing.expectError(error.InvalidDigest, parseDigest(std.ascii.upperString(&uppercase, &hash)));
    try std.testing.expectError(error.InvalidText, Digest.standard.digestText("\xed\xa0\x80"));
}

test "UUID v5 matches the RFC 9562 DNS namespace example" {
    const dns = try Uuid.parse("6BA7B810-9DAD-11D1-80B4-00C04FD430C8");
    const uuid = try dns.v5(.standard, "www.example.com");
    try std.testing.expectEqualStrings("2ed6657d-e927-568b-95e1-2665a8aea6a2", &uuid.text());
    try std.testing.expectError(error.InvalidNamespace, Uuid.parse("6ba7b810+9dad-11d1-80b4-00c04fd430c8"));
    try std.testing.expect(Uuid.isUuid("6BA7B810-9DAD-11D1-80B4-00C04FD430C8"));
    try std.testing.expect(!Uuid.isUuid("6ba7b810-9dad-11d1-80b4-00c04fd430cX"));
}

test "UUID v5 host receives the namespace and unnormalized UTF-8 in one SHA-1 draw" {
    const Fixture = struct {
        calls: usize = 0,
        recorded: [32]u8 = undefined,
        len: usize = 0,
        fail: bool = false,

        fn digest(pointer: ?*anyopaque, _: std.Io, algorithm: host.Algorithm, input: []const u8, output: []u8) (std.Io.Cancelable || DigestError)!void {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.calls += 1;
            if (fixture.fail or algorithm != .sha1 or output.len != 20 or input.len > fixture.recorded.len) return error.DigestFailed;
            @memcpy(fixture.recorded[0..input.len], input);
            fixture.len = input.len;
            for (output, 0..) |*byte, index| byte.* = @intCast(index);
        }
    };
    var fixture: Fixture = .{};
    const digests: host.Digests = .{ .context = &fixture, .compute = Fixture.digest };
    const dns = try Uuid.parse("6ba7b810-9dad-11d1-80b4-00c04fd430c8");
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    for ([_][]const u8{ "\xed\xa0\x80", "\xed\xbf\xbf", "a😀\xed\xa0\x80" }) |name| {
        try std.testing.expectError(error.InvalidText, dns.v5WithHost(allocator, io, digests, name));
    }
    try std.testing.expectEqual(0, fixture.calls);
    const id = try dns.v5WithHost(allocator, io, digests, "e\u{0301}");
    try std.testing.expectEqualStrings("00010203-0405-5607-8809-0a0b0c0d0e0f", &id.text());
    const expected = dns.bytes ++ "e\u{0301}".*;
    try std.testing.expectEqualSlices(u8, &expected, fixture.recorded[0..fixture.len]);
    try std.testing.expectEqual(1, fixture.calls);
    fixture.fail = true;
    try std.testing.expectError(error.DigestFailed, dns.v5WithHost(allocator, io, digests, "refused"));
}

test "UUID v5 preserves the pinned UTF-8 name vectors with the native host service" {
    const dns = try Uuid.parse("6BA7B810-9DAD-11D1-80B4-00C04FD430C8");
    const vectors = [_]struct { name: []const u8, uuid: []const u8 }{
        .{ .name = "", .uuid = "4ebd0208-8328-5d69-8c44-ec50939c0967" },
        .{ .name = "\u{10000}", .uuid = "1b271d11-85f7-5d66-81d2-ba648116e996" },
        .{ .name = "\u{10ffff}", .uuid = "b3e2daa1-4e3f-5c57-9cef-281b2f2ae5b3" },
        .{ .name = "a😀z", .uuid = "f800937e-746d-57ac-9ef3-bc154a2ddf0d" },
        .{ .name = "😀\u{10000}", .uuid = "c3c60373-fe16-53a0-a74f-ef60036c3e59" },
        .{ .name = "a\u{fffd}", .uuid = "a05a5076-f5f6-52f6-b9a8-62688ee58a0a" },
        .{ .name = "é", .uuid = "ebfe0af8-3997-5ade-b634-ba92cf69f557" },
        .{ .name = "e\u{0301}", .uuid = "39004b7f-2a0b-588c-88f7-aa24552a7636" },
    };
    for (vectors) |fixture| {
        const id = try dns.v5WithHost(std.testing.allocator, std.testing.io, .standard, fixture.name);
        try std.testing.expectEqualStrings(fixture.uuid, &id.text());
        try std.testing.expectEqual(id, try dns.v5(.standard, fixture.name));
    }
}

test {
    _ = incremental;
    _ = identity;
    _ = host;
    _ = WebCrypto;
    _ = monotonic;
    _ = Sha256;
}
