//! The persistent `key1_` identity shared by Smithers flow packages.
const std = @import("std");
const canonical = @import("canonical.zig");
const crypto = @import("crypto.zig");

pub const KeyDerivationError = std.mem.Allocator.Error || crypto.DigestError || error{CanonicalizationFailed};

pub const KeyV1 = struct {
    hash: [64]u8,

    pub const prefix = "key1_";

    pub fn parse(s: []const u8) error{InvalidStoredKey}!KeyV1 {
        if (!std.mem.startsWith(u8, s, prefix)) return error.InvalidStoredKey;
        const hash = crypto.parseDigest(s[prefix.len..]) catch return error.InvalidStoredKey;
        return .{ .hash = hash };
    }

    pub fn text(key: KeyV1) [prefix.len + 64]u8 {
        return prefix.* ++ key.hash;
    }
};

pub const StoredKey = KeyV1;

pub fn deriveKey(
    allocator: std.mem.Allocator,
    digest: crypto.Digest,
    value: std.json.Value,
) KeyDerivationError!KeyV1 {
    const input = canonical.serialize(allocator, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.CanonicalizationFailed,
    };
    defer allocator.free(input);
    return .{ .hash = try digest.digest(input) };
}

test "stored key derivation agrees with SHA-256 of canonical JSON" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, "{\"b\":2,\"a\":1}", .{});
    defer parsed.deinit();
    const key = try deriveKey(allocator, .standard, parsed.value);
    try std.testing.expectEqualStrings(
        "key1_43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777",
        &key.text(),
    );
    try std.testing.expectEqual(key, try StoredKey.parse(&key.text()));
    try std.testing.expectError(error.InvalidStoredKey, StoredKey.parse("key2_"));
}

test "key derivation preserves failure from injected digest" {
    const Harness = struct {
        fn reject(_: ?*anyopaque, _: []const u8) crypto.DigestError![32]u8 {
            return error.DigestFailed;
        }
    };
    var digest = crypto.Digest.standard;
    digest.sha256_fn = Harness.reject;
    try std.testing.expectError(error.DigestFailed, deriveKey(std.testing.allocator, digest, .null));
}
