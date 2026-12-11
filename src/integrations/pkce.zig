//! RFC 7636 S256 verification with explicit entropy and digest dependencies.
const std = @import("std");
const crypto = @import("../crypto.zig");
const core = @import("core.zig");
const http = @import("credential_http.zig");

pub const default_random_bytes = 32;
pub const min_random_bytes = 32;
pub const max_random_bytes = 96;
pub const challenge_method = "S256";

pub const PkceError = core.IntegrationError || std.Io.RandomSecureError;

pub const Entropy = struct {
    context: ?*anyopaque,
    fill: *const fn (?*anyopaque, std.Io, []u8) std.Io.RandomSecureError!void,

    pub const secure: Entropy = .{ .context = null, .fill = system };

    fn system(_: ?*anyopaque, io: std.Io, bytes: []u8) std.Io.RandomSecureError!void {
        return io.randomSecure(bytes);
    }
};

pub const Pair = struct {
    verifier: http.Secret,
    challenge: [43]u8,

    pub fn deinit(pair: *Pair, allocator: core.Allocator) void {
        pair.verifier.deinit(allocator);
        pair.* = undefined;
    }
};

pub fn verifier(allocator: core.Allocator, io: std.Io, entropy: Entropy, byte_length: usize) PkceError!http.Secret {
    if (byte_length < min_random_bytes or byte_length > max_random_bytes) return error.InvalidConfig;
    var random: [max_random_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &random);
    const bytes = random[0..byte_length];
    try entropy.fill(entropy.context, io, bytes);
    const encoder = std.base64.url_safe_no_pad.Encoder;
    const text = try allocator.alloc(u8, encoder.calcSize(bytes.len));
    _ = encoder.encode(text, bytes);
    return .{ .bytes = text };
}

pub fn challenge(digest: crypto.Digest, code_verifier: []const u8) core.IntegrationError![43]u8 {
    if (code_verifier.len < 43 or code_verifier.len > 128) return error.InvalidConfig;
    for (code_verifier) |byte| switch (byte) {
        'a'...'z', 'A'...'Z', '0'...'9', '-', '.', '_', '~' => {},
        else => return error.InvalidConfig,
    };
    const hashed = digest.hash(code_verifier) catch return error.InvalidConfig;
    var output: [43]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&output, &hashed);
    return output;
}

pub fn create(
    allocator: core.Allocator,
    io: std.Io,
    entropy: Entropy,
    digest: crypto.Digest,
    byte_length: usize,
) PkceError!Pair {
    var code_verifier = try verifier(allocator, io, entropy, byte_length);
    errdefer code_verifier.deinit(allocator);
    return .{ .verifier = code_verifier, .challenge = try challenge(digest, code_verifier.bytes) };
}
