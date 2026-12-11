//! Zig 0.17 cache manifest records and the output digests they identify.
const std = @import("std");
const Allocator = std.mem.Allocator;
const cache = std.Build.Cache;

pub const Prefix = enum {
    cwd,
    @"zig-lib",
    @"local-cache",
    @"global-cache",
    @"build-root",
    unknown,

    pub fn fromIndex(index: u6) Prefix {
        return switch (index) {
            0 => .cwd,
            1 => .@"zig-lib",
            2 => .@"local-cache",
            3 => .@"global-cache",
            4 => .@"build-root",
            else => .unknown,
        };
    }
};

pub const Input = struct {
    prefix: Prefix,
    path: []const u8,
    directory: bool,
    digest: [16]u8,
};

pub const Limits = struct {
    bytes: usize = 16 * 1024 * 1024,
    inputs: usize = 200_000,
    path_bytes: usize = 16 * 1024,
};

pub const ManifestError = Allocator.Error || error{ InvalidManifest, InvalidManifestName, ManifestLimit };

pub const Manifest = struct {
    allocator: Allocator,
    bytes: []const u8,
    inputs: []const Input,

    pub fn deinit(manifest: *Manifest) void {
        manifest.allocator.free(manifest.inputs);
        manifest.allocator.free(manifest.bytes);
        manifest.* = undefined;
    }
};

pub fn decode(allocator: Allocator, bytes: []const u8, limits: Limits) ManifestError!Manifest {
    if (bytes.len > limits.bytes) return error.ManifestLimit;
    if (bytes.len == 0 or bytes[bytes.len - 1] != 0) return error.InvalidManifest;
    const owned = try allocator.dupe(u8, bytes);
    errdefer allocator.free(owned);
    var inputs: std.ArrayList(Input) = .empty;
    errdefer inputs.deinit(allocator);
    // The trailing zero is separate from any record's path terminator.
    const records = owned[0 .. owned.len - 1];
    var offset: usize = 0;
    while (offset < records.len) {
        const record = records[offset..];
        if (record.len <= 41) return error.InvalidManifest;
        const end = std.mem.findScalarPos(u8, record, 41, 0) orelse return error.InvalidManifest;
        const path = record[41..end];
        if (path.len == 0 or !std.unicode.utf8ValidateSlice(path)) return error.InvalidManifest;
        if (path.len > limits.path_bytes or inputs.items.len >= limits.inputs) return error.ManifestLimit;
        const flags = record[40];
        try inputs.append(allocator, .{
            .prefix = .fromIndex(@truncate(flags >> 2)),
            .path = path,
            .directory = flags & 1 != 0,
            .digest = record[24..40].*,
        });
        offset += end + 1;
    }
    return .{ .allocator = allocator, .bytes = owned, .inputs = try inputs.toOwnedSlice(allocator) };
}

pub fn isName(name: []const u8) bool {
    if (name.len != 32) return false;
    for (name) |byte| switch (byte) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

pub fn outputDigest(name: []const u8, inputs: []const Input) error{InvalidManifestName}![32]u8 {
    if (!isName(name)) return error.InvalidManifestName;
    var bytes: [16]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, name) catch return error.InvalidManifestName;
    var hasher = cache.hasher_init;
    hasher.update(&bytes);
    for (inputs) |input| hasher.update(&input.digest);
    var digest: [16]u8 = undefined;
    hasher.final(&digest);
    return std.fmt.bytesToHex(digest, .lower);
}

/// Identify an output digest as a complete `o` or `c` cache path segment.
pub fn outputOf(path: []const u8) ?[32]u8 {
    var parts = std.mem.splitScalar(u8, path, '/');
    var cache_dir = false;
    while (parts.next()) |part| {
        if (cache_dir and isName(part)) return part[0..32].*;
        cache_dir = std.mem.eql(u8, part, "o") or std.mem.eql(u8, part, "c");
    }
    return null;
}
