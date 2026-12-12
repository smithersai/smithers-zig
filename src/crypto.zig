//! Smithers SHA-256, callback identities, and the injected Effect digest service.
const std = @import("std");

const incremental = @import("crypto/incremental.zig");
pub const host = @import("crypto/host.zig");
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

test {
    _ = incremental;
    _ = identity;
    _ = host;
    _ = monotonic;
    _ = Sha256;
}
