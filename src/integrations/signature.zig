//! HMAC verification over the exact signed bytes of a webhook delivery.
const std = @import("std");
const crypto = @import("../crypto.zig");
const core = @import("core.zig");

const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
pub const github_prefix = "sha256=";

pub fn compute(payload: []const u8, secret: []const u8) [64]u8 {
    return std.fmt.bytesToHex(mac(payload, secret), .lower);
}

fn mac(payload: []const u8, secret: []const u8) [32]u8 {
    var digest: [32]u8 = undefined;
    Hmac.create(&digest, payload, secret);
    return digest;
}

pub const Options = struct {
    payload: []const u8,
    secret: []const u8,
    signature: ?[]const u8,
    prefix: ?[]const u8 = null,
};

pub fn verify(options: Options) bool {
    if (options.secret.len == 0) return false;
    var header = core.trim(options.signature orelse return false);
    if (options.prefix) |required| {
        if (!startsIgnoreCase(header, required)) return false;
        header = header[required.len..];
    } else if (startsIgnoreCase(header, github_prefix)) {
        header = header[github_prefix.len..];
    }
    const supplied = decode(header) orelse return false;
    return std.crypto.timing_safe.eql([32]u8, mac(options.payload, options.secret), supplied);
}

fn startsIgnoreCase(text: []const u8, prefix: []const u8) bool {
    return text.len >= prefix.len and std.ascii.eqlIgnoreCase(text[0..prefix.len], prefix);
}

fn decode(text: []const u8) ?[32]u8 {
    var bytes: [32]u8 = undefined;
    switch (text.len) {
        64 => {
            _ = std.fmt.hexToBytes(&bytes, text) catch return null;
        },
        43, 44 => {
            const decoder = if (text.len == 44) std.base64.standard.Decoder else std.base64.standard_no_pad.Decoder;
            const size = decoder.calcSizeForSlice(text) catch return null;
            if (size != bytes.len) return null;
            decoder.decode(&bytes, text) catch return null;
        },
        else => return null,
    }
    return bytes;
}

/// Delivery IDs in headers are outside the provider's signed bytes.
pub fn signedBodyKey(allocator: core.Allocator, digest: crypto.Digest, body: []const u8) core.IntegrationError![]const u8 {
    const hex = digest.digest(body) catch return error.DecodeFailed;
    return std.mem.concat(allocator, u8, &.{ "signed-body:sha256:", &hex });
}
