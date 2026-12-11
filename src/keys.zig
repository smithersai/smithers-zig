//! The persistent `key1_` identity shared by Smithers flow packages.
const std = @import("std");
const canonical = @import("canonical.zig");
const crypto = @import("crypto.zig");
const material = @import("keys/material.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const Material = material.Material;
pub const Marker = material.Marker;

pub const KeyDerivationError = std.mem.Allocator.Error || crypto.DigestError || error{CanonicalizationFailed};

pub const KeyV1 = struct {
    hash: [64]u8,

    pub const prefix = "key1_";
    pub const expected = "key1_ followed by a 64-character lowercase hexadecimal SHA-256 digest";

    pub fn parse(s: []const u8) error{InvalidStoredKey}!KeyV1 {
        if (!std.mem.startsWith(u8, s, prefix)) return error.InvalidStoredKey;
        const hash = crypto.parseDigest(s[prefix.len..]) catch return error.InvalidStoredKey;
        return .{ .hash = hash };
    }

    pub fn decode(value: Json) error{InvalidStoredKey}!KeyV1 {
        if (value != .string) return error.InvalidStoredKey;
        return parse(value.string);
    }

    pub fn encode(key: KeyV1) error{InvalidStoredKey}![prefix.len + 64]u8 {
        _ = crypto.parseDigest(&key.hash) catch return error.InvalidStoredKey;
        return key.text();
    }

    pub fn text(key: KeyV1) [prefix.len + 64]u8 {
        return prefix.* ++ key.hash;
    }
};

pub const StoredKey = KeyV1;

/// Return the digest of a key already admitted by StoredKey or derivation.
pub fn digest(key: StoredKey) [64]u8 {
    return key.hash;
}

pub const KeyDerivationErrorCode = enum { canonicalization_failed, digest_failed };
pub const key_derivation_error_tag = "@smthrs/keys/KeyDerivationError";

/// A public diagnostic drawn from fixed messages, plus an in-process cause code.
pub const KeyDerivationFailure = struct {
    code: KeyDerivationErrorCode,
    message: []const u8,
    cause: Cause,

    pub const Cause = union(enum) { canonical: material.Refusal, digest: crypto.DigestError };

    pub fn format(failure: KeyDerivationFailure, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("[{s}] {s}", .{ @tagName(failure.code), failure.message });
    }

    pub fn jsonStringify(failure: KeyDerivationFailure, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.write(.{ ._tag = key_derivation_error_tag, .code = failure.code, .message = failure.message });
    }
};

pub const Derivation = union(enum) { key: KeyV1, refused: KeyDerivationFailure };

/// Derive a key with a detailed refusal that is safe to serialize.
pub fn deriveMaterial(allocator: Allocator, digester: crypto.Digest, value: Material) Allocator.Error!Derivation {
    const projected = try material.encode(allocator, value);
    const document = switch (projected) {
        .document => |bytes| bytes,
        .refused => |failure| return .{ .refused = .{
            .code = .canonicalization_failed,
            .message = failure.reason.message(),
            .cause = .{ .canonical = failure },
        } },
    };
    defer allocator.free(document);
    const hex = digester.digest(document) catch |failure| return .{ .refused = .{
        .code = .digest_failed,
        .message = "Canonical key material could not be hashed",
        .cause = .{ .digest = failure },
    } };
    return .{ .key = .{ .hash = hex } };
}

pub fn deriveDetailed(allocator: Allocator, digester: crypto.Digest, value: Json) Allocator.Error!Derivation {
    return deriveMaterial(allocator, digester, .{ .json = value });
}

/// A decode-only derivation boundary. StoredKey handles persisted key text.
pub const DerivedKey = struct {
    pub const Issue = union(enum) {
        InvalidValue: KeyDerivationFailure,
        Forbidden,

        pub fn format(issue: Issue, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            switch (issue) {
                .InvalidValue => |failure| try failure.format(writer),
                .Forbidden => try writer.writeAll("A key cannot be converted back into its input"),
            }
        }

        pub fn jsonStringify(issue: Issue, stream: *std.json.Stringify) std.Io.Writer.Error!void {
            var buffer: [256]u8 = undefined;
            const message = std.fmt.bufPrint(&buffer, "{f}", .{issue}) catch return error.WriteFailed;
            switch (issue) {
                .InvalidValue => |failure| try stream.write(.{ ._tag = "InvalidValue", .annotations = .{
                    .message = message,
                    .code = failure.code,
                    .cause = failure,
                } }),
                .Forbidden => try stream.write(.{ ._tag = "Forbidden", .annotations = .{ .message = message } }),
            }
        }
    };

    pub const Decoded = union(enum) { key: KeyV1, refused: Issue };

    pub fn decode(allocator: Allocator, digester: crypto.Digest, value: Json) Allocator.Error!Decoded {
        return decodeMaterial(allocator, digester, .{ .json = value });
    }

    pub fn decodeMaterial(allocator: Allocator, digester: crypto.Digest, value: Material) Allocator.Error!Decoded {
        return switch (try deriveMaterial(allocator, digester, value)) {
            .key => |key| .{ .key = key },
            .refused => |failure| .{ .refused = .{ .InvalidValue = failure } },
        };
    }

    pub fn encode(_: KeyV1) Issue {
        return .Forbidden;
    }
};

pub fn deriveKey(
    allocator: std.mem.Allocator,
    digester: crypto.Digest,
    value: std.json.Value,
) KeyDerivationError!KeyV1 {
    const input = canonical.serialize(allocator, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.CanonicalizationFailed,
    };
    defer allocator.free(input);
    return .{ .hash = try digester.digest(input) };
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
    var digester = crypto.Digest.standard;
    digester.sha256_fn = Harness.reject;
    try std.testing.expectError(error.DigestFailed, deriveKey(std.testing.allocator, digester, .null));
}

test {
    _ = @import("keys/conformance.zig");
}
