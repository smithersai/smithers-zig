//! Receipt identity, capability checks, and pure request routing policy.
const std = @import("std");
const crypto = @import("../crypto.zig");
const Allocator = std.mem.Allocator;

pub const Kind = enum { bug, demo };
pub const hour_ms: u64 = 3_600_000;
pub const demo_ttl_ms: u64 = 90 * 24 * hour_ms;
pub const max_timestamp: u64 = (1 << 50) - 1;
pub const client_limit: u32 = 20;
pub const bug_global_limit: u32 = 2000;
pub const demo_global_limit: u32 = 200;
pub const replay_limit: u32 = 20;
pub const list_limit: usize = 100;

const alphabet = "0123456789abcdefghjkmnpqrstvwxyz";

pub const Id = [26]u8;

pub fn makeId(milliseconds: u64, entropy: [16]u8) error{InvalidClock}!Id {
    if (milliseconds > max_timestamp) return error.InvalidClock;
    var result: Id = undefined;
    var remaining = milliseconds;
    for (0..10) |index| {
        result[9 - index] = alphabet[remaining & 31];
        remaining >>= 5;
    }
    for (entropy, 10..) |byte, index| result[index] = alphabet[byte & 31];
    return result;
}

pub fn parseId(raw: []const u8) ?Id {
    if (raw.len != @sizeOf(Id)) return null;
    for (raw) |byte| {
        if (std.mem.findScalar(u8, alphabet, byte) == null) return null;
    }
    return raw[0..@sizeOf(Id)].*;
}

pub fn bugUrl(allocator: Allocator, base: []const u8, id: Id) (Allocator.Error || error{InvalidOrigin})![]u8 {
    if (base.len > 2048 or std.mem.findAny(u8, base, " \t\r\n\\") != null) return error.InvalidOrigin;
    const uri = std.Uri.parse(base) catch return error.InvalidOrigin;
    const host = uri.host orelse return error.InvalidOrigin;
    if (!(std.ascii.eqlIgnoreCase(uri.scheme, "https") or std.ascii.eqlIgnoreCase(uri.scheme, "http")) or
        host.isEmpty() or uri.user != null or uri.password != null or uri.query != null or uri.fragment != null) return error.InvalidOrigin;
    const path = switch (uri.path) {
        inline else => |value| value,
    };
    if (path.len != 0 and !std.mem.eql(u8, path, "/")) return error.InvalidOrigin;
    if (parseId(&id) == null) return error.InvalidOrigin;
    return std.fmt.allocPrint(allocator, "{s}/api/bugs/{s}", .{ std.mem.trimEnd(u8, base, "/"), &id });
}

pub const Operator = struct {
    expected: ?[32]u8,
    digest: crypto.Digest,

    pub fn init(digest: crypto.Digest, token: ?[]const u8) (crypto.DigestError || error{InvalidOperatorToken})!Operator {
        const raw = token orelse return .{ .expected = null, .digest = digest };
        if (raw.len == 0 or raw.len > 4096) return error.InvalidOperatorToken;
        return .{ .expected = try digest.hash(raw), .digest = digest };
    }

    pub fn authorized(operator: Operator, header: ?[]const u8) crypto.DigestError!bool {
        const expected = operator.expected orelse return false;
        const raw = header orelse return false;
        if (raw.len == 0 or raw.len > 4096) return false;
        return std.crypto.timing_safe.eql([32]u8, expected, try operator.digest.hash(raw));
    }
};

/// Only call this over the peer address supplied by the trusted request host.
/// Addresses within one IPv6 /64 share a key; IPv4-mapped addresses use IPv4.
pub fn clientKey(digest: crypto.Digest, peer: ?[]const u8) crypto.DigestError![32]u8 {
    const raw = std.mem.trim(u8, peer orelse "", " \t\r\n");
    if (raw.len == 0 or raw.len > 64) return digest.hash("unknown");
    const address = std.Io.net.IpAddress.parse(raw, 0) catch return digest.hash("unknown");
    return switch (address) {
        .ip4 => |ip| digest.hash(&([1]u8{4} ++ ip.bytes)),
        .ip6 => |ip| switch (std.mem.eql(u8, ip.bytes[0..12], &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255 })) {
            true => digest.hash(&([1]u8{4} ++ ip.bytes[12..16].*)),
            false => digest.hash(&([1]u8{6} ++ ip.bytes[0..8].*)),
        },
    };
}

pub const Read = struct { kind: Kind, key: []const u8 };
pub const Route = union(enum) { preflight, health, submit: Kind, list: Kind, read: Read };

pub fn route(method: std.http.Method, path: []const u8) ?Route {
    if (method == .OPTIONS) return .preflight;
    if (method == .GET and std.mem.eql(u8, path, "/healthz")) return .health;
    for ([_][]const u8{ "/api/bugs", "/api/demo-requests" }, [_]Kind{ .bug, .demo }) |prefix, kind| {
        if (std.mem.eql(u8, path, prefix)) {
            return switch (method) {
                .POST => .{ .submit = kind },
                .GET => .{ .list = kind },
                else => null,
            };
        }
        if (method != .GET or !std.mem.startsWith(u8, path, prefix) or path.len <= prefix.len + 1 or path[prefix.len] != '/') continue;
        const key = path[prefix.len + 1 ..];
        if (key.len > 128) return null;
        for (key) |ch| {
            if (!std.ascii.isAlphanumeric(ch) and ch != '_' and ch != '-') return null;
        }
        return .{ .read = .{ .kind = kind, .key = key } };
    }
    return null;
}

pub const operator_headers = [_][2][]const u8{
    .{ "content-type", "application/json; charset=utf-8" },
    .{ "cache-control", "private, no-store" },
    .{ "x-content-type-options", "nosniff" },
};
