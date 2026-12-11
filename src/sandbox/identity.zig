//! Deterministic current identities and pre-SHA compatibility lookups.
const std = @import("std");
const crypto = @import("../crypto.zig");
const encoding = @import("../journal/encoding.zig");
const admission = @import("admission.zig");

const Allocator = std.mem.Allocator;
pub const IdentityError = Allocator.Error || error{ InvalidText, Unavailable };
pub const slug_capacity = 57;

pub const Slug = struct {
    bytes: [slug_capacity]u8,
    len: u8,

    pub fn text(slug: *const Slug) []const u8 {
        return slug.bytes[0..slug.len];
    }
};

pub const SessionSlugs = struct { current: Slug, legacy_lookup: Slug };

pub fn sessionSlugs(allocator: Allocator, digest: crypto.Digest, session: []const u8) IdentityError!SessionSlugs {
    const units = std.unicode.utf8ToUtf16LeAlloc(allocator, session) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidUtf8 => return error.InvalidText,
    };
    defer allocator.free(units);
    for (units) |*unit| unit.* = std.mem.littleToNative(u16, unit.*);
    return sessionSlugsUtf16(allocator, digest, units);
}

/// The explicit code-unit entry point preserves unpaired surrogates in old session keys.
pub fn sessionSlugsUtf16(allocator: Allocator, digest: crypto.Digest, session: []const u16) IdentityError!SessionSlugs {
    var json: std.Io.Writer.Allocating = .init(allocator);
    defer json.deinit();
    writeJsonString(&json.writer, session) catch return error.OutOfMemory;
    const hash = digest.digest(json.written()) catch return error.Unavailable;
    return .{ .current = slugOf(session, 24, hash[0..32]), .legacy_lookup = legacySessionSlugUtf16(session) };
}

/// Used to resolve a saved handle. New provisioning uses the SHA-derived name.
pub fn legacySessionSlugUtf16(session: []const u16) Slug {
    var djb: u32 = 5381;
    var fnv: u32 = 2166136261;
    for (session) |code| {
        djb = djb *% 33 +% code;
        fnv = (fnv ^ code) *% 16777619;
    }
    var numbers: [8]u8 = undefined;
    std.mem.writeInt(u32, numbers[0..4], djb, .big);
    std.mem.writeInt(u32, numbers[4..8], fnv, .big);
    const hex = std.fmt.bytesToHex(numbers, .lower);
    return slugOf(session, 40, &hex);
}

fn slugOf(session: []const u16, prefix_limit: usize, suffix: []const u8) Slug {
    const prefix = session[0..@min(prefix_limit, session.len)];
    const len = prefix.len + 1 + suffix.len;
    var slug: Slug = .{ .bytes = @splat(0), .len = @intCast(len) };
    for (prefix, slug.bytes[0..prefix.len]) |unit, *char| {
        char.* = switch (unit) {
            'A'...'Z', 'a'...'z', '0'...'9', '.', '_', '-' => @intCast(unit),
            else => '-',
        };
    }
    slug.bytes[prefix.len] = '-';
    @memcpy(slug.bytes[prefix.len + 1 .. len], suffix);
    return slug;
}

fn writeJsonString(writer: *std.Io.Writer, units: []const u16) std.Io.Writer.Error!void {
    try writer.writeByte('"');
    var index: usize = 0;
    while (index < units.len) : (index += 1) {
        const unit = units[index];
        switch (unit) {
            '"' => try writer.writeAll("\\\""),
            '\\' => try writer.writeAll("\\\\"),
            '\n' => try writer.writeAll("\\n"),
            '\r' => try writer.writeAll("\\r"),
            '\t' => try writer.writeAll("\\t"),
            8 => try writer.writeAll("\\b"),
            12 => try writer.writeAll("\\f"),
            0...7, 11, 14...31, 0xdc00...0xdfff => try writer.print("\\u{x:0>4}", .{unit}),
            0xd800...0xdbff => {
                if (index + 1 < units.len and units[index + 1] >= 0xdc00 and units[index + 1] <= 0xdfff) {
                    const high: u21 = unit - 0xd800;
                    const low: u21 = units[index + 1] - 0xdc00;
                    try writeScalar(writer, 0x10000 + (high << 10) + low);
                    index += 1;
                } else try writer.print("\\u{x:0>4}", .{unit});
            },
            else => try writeScalar(writer, unit),
        }
    }
    try writer.writeByte('"');
}

fn writeScalar(writer: *std.Io.Writer, point: u21) std.Io.Writer.Error!void {
    var bytes: [4]u8 = undefined;
    const count = std.unicode.utf8Encode(point, &bytes) catch return error.WriteFailed;
    try writer.writeAll(bytes[0..count]);
}

pub const Names = struct {
    current: Name,
    legacy_lookup: Name,

    pub fn recorded(names: *const Names, remote: []const u8) bool {
        return std.mem.eql(u8, remote, names.current.text()) or std.mem.eql(u8, remote, names.legacy_lookup.text());
    }
};

pub const Name = struct {
    bytes: [32 + slug_capacity]u8,
    len: u8,

    pub fn text(name: *const Name) []const u8 {
        return name.bytes[0..name.len];
    }
};

pub const default_workspace_prefix = "smthrs-ws-";

pub fn validateWorkspacePrefix(prefix: []const u8) admission.AdmissionError!void {
    if (prefix.len == 0 or prefix.len > 32 or !std.ascii.isAlphanumeric(prefix[0])) return error.InvalidWorkspacePrefix;
    for (prefix[1..]) |char| if (char != '_' and char != '-' and !std.ascii.isAlphanumeric(char)) return error.InvalidWorkspacePrefix;
}

pub fn workspaceNames(prefix: []const u8, slugs: *const SessionSlugs) admission.AdmissionError!Names {
    try validateWorkspacePrefix(prefix);
    return .{ .current = joinName(prefix, &slugs.current, .workspace), .legacy_lookup = joinName(prefix, &slugs.legacy_lookup, .workspace) };
}

pub fn machineNames(prefix: []const u8, slugs: *const SessionSlugs) admission.AdmissionError!Names {
    if (prefix.len > 32) return error.InvalidWorkspacePrefix;
    for (prefix) |char| {
        if (!std.ascii.isAlphanumeric(char) and char != '-' and char != '_' and char != '.') return error.InvalidWorkspacePrefix;
    }
    return .{ .current = joinName(prefix, &slugs.current, .machine), .legacy_lookup = joinName(prefix, &slugs.legacy_lookup, .machine) };
}

fn joinName(prefix: []const u8, slug: *const Slug, kind: enum { workspace, machine }) Name {
    const len = prefix.len + slug.len;
    var name: Name = .{ .bytes = @splat(0), .len = @intCast(len) };
    @memcpy(name.bytes[0..prefix.len], prefix);
    @memcpy(name.bytes[prefix.len..len], slug.text());
    for (name.bytes[0..len]) |*char| {
        char.* = if (char.* == '.' or (kind == .machine and char.* == '_')) '-' else std.ascii.toLower(char.*);
    }
    return name;
}

pub const fingerprint_length = 46;
const max_configuration_bytes = 8 * 1024 * 1024;

pub fn configurationFingerprint(allocator: Allocator, digest: crypto.Digest, configuration: std.json.Value) admission.ProviderError![fingerprint_length]u8 {
    const canonical = encoding.serialize(allocator, configuration, max_configuration_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Unavailable,
    };
    defer allocator.free(canonical);
    const hash = digest.hash(canonical) catch return error.Unavailable;
    var fingerprint: [fingerprint_length]u8 = undefined;
    @memcpy(fingerprint[0..3], "v1-");
    _ = std.base64.url_safe_no_pad.Encoder.encode(fingerprint[3..], &hash);
    return fingerprint;
}
