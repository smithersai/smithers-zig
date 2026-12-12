//! Pinned StepBoundary concrete-file manifest, DiffIdentity and refusal wire.
const std = @import("std");
const artifacts = @import("../artifacts/store.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const boundary = @import("action_boundary.zig");
const model = @import("action_boundary_model.zig");
const fs = @import("step_boundary_native_fs.zig");
const provenance = @import("provenance.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const Error = Allocator.Error || std.Io.Cancelable || keys.KeyDerivationError ||
    error{ InvalidManifest, BoundaryLimit, BoundaryCorruption, MissingArtifact, UnsupportedBoundary };
const codec = std.base64.standard;

pub const Output = struct {
    path: []const u8,
    digest: ?artifacts.Digest = null,
    size_bytes: ?usize = null,
    content_base64: ?[]const u8 = null,
};

pub fn materialized(allocator: Allocator, outputs: []const Output) Error!Json {
    var rows: std.json.Array = .init(allocator);
    for (outputs) |entry| {
        var item = try provenance.object(allocator, &.{
            .{ "path", str(entry.path) },
            .{ "digest", if (entry.digest) |digest| str(try allocator.dupe(u8, &digest.text())) else .null },
        });
        if (entry.size_bytes) |size| try item.object.put(allocator, "sizeBytes", .{ .integer = @intCast(size) });
        if (entry.content_base64) |content| try item.object.put(allocator, "content", str(content));
        try rows.append(item);
    }
    return provenance.object(allocator, &.{.{ "outputs", .{ .array = rows } }});
}

/// Captured rows are sorted by UTF-16 path and contain no tree roots.
pub fn diffIdentity(backing: Allocator, digest: crypto.Digest, outputs: []const Output) Error![]const u8 {
    var scratch: std.heap.ArenaAllocator = .init(backing);
    defer scratch.deinit();
    const allocator = scratch.allocator();
    var entries: std.json.Array = .init(allocator);
    for (outputs) |entry| {
        var pair: std.json.Array = .init(allocator);
        try pair.append(str(entry.path));
        try pair.append(if (entry.digest) |address| str(try allocator.dupe(u8, &address.text())) else .null);
        try entries.append(.{ .array = pair });
    }
    const material = try provenance.object(allocator, &.{
        .{ "kind", str("diff-identity") },
        .{ "outputs", .{ .array = entries } },
        .{ "trees", .{ .array = .init(allocator) } },
    });
    const key = try keys.deriveKey(allocator, digest, material);
    return backing.dupe(u8, &key.text());
}

pub fn parseManifest(allocator: Allocator, value: Json, max_paths: usize) Error![]Output {
    if (value != .object) return error.InvalidManifest;
    if (value.object.get("trees")) |trees| if (trees != .array or trees.array.items.len != 0) return error.InvalidManifest;
    const array = value.object.get("outputs") orelse return error.InvalidManifest;
    if (array != .array or array.array.items.len > max_paths) return error.InvalidManifest;
    const results = try allocator.alloc(Output, array.array.items.len);
    errdefer allocator.free(results);
    var previous: ?[]const u8 = null;
    for (array.array.items, results) |entry, *result| {
        if (entry != .object) return error.InvalidManifest;
        const path = text(entry.object.get("path")) orelse return error.InvalidManifest;
        if (!fs.validPath(path)) return error.InvalidManifest;
        if (previous) |last| if (!canonical.utf16LessThan(last, path)) return error.InvalidManifest;
        previous = path;
        const address = entry.object.get("digest") orelse return error.InvalidManifest;
        const digest: ?artifacts.Digest = switch (address) {
            .null => null,
            .string => |hex| artifacts.Digest.parse(hex) catch return error.InvalidManifest,
            else => return error.InvalidManifest,
        };
        const size: ?usize = if (entry.object.get("sizeBytes")) |raw|
            if (raw == .integer) std.math.cast(usize, raw.integer) orelse return error.InvalidManifest else return error.InvalidManifest
        else
            null;
        const content: ?[]const u8 = if (entry.object.get("content")) |raw| text(raw) orelse return error.InvalidManifest else null;
        if (digest == null and (size != null or content != null)) return error.InvalidManifest;
        result.* = .{ .path = path, .digest = digest, .size_bytes = size, .content_base64 = content };
    }
    return results;
}

/// A null result is the declared absence of a removed file. Bytes are owned
/// by the supplied allocator and verified against the captured address.
pub fn load(allocator: Allocator, runtime: artifacts.Runtime, store: artifacts.Store, output: Output, limit: usize) Error!?[]u8 {
    const address = output.digest orelse {
        if (output.size_bytes != null or output.content_base64 != null) return error.InvalidManifest;
        return null;
    };
    if (output.size_bytes) |size| if (size > limit) return error.BoundaryLimit;
    const bytes = if (output.content_base64) |content| blk: {
        const size = codec.Decoder.calcSizeForSlice(content) catch return error.BoundaryCorruption;
        if (size > limit) return error.BoundaryLimit;
        const decoded = try allocator.alloc(u8, size);
        errdefer allocator.free(decoded);
        codec.Decoder.decode(decoded, content) catch return error.BoundaryCorruption;
        break :blk decoded;
    } else blk: {
        const read = store.getAddress(runtime, allocator, address) catch |err| return artifactError(err);
        break :blk switch (read) {
            .found => |bytes| bytes,
            .missing => return error.MissingArtifact,
            .corruption => return error.BoundaryCorruption,
        };
    };
    errdefer allocator.free(bytes);
    if (bytes.len > limit) return error.BoundaryLimit;
    if (output.size_bytes) |expected| if (bytes.len != expected) return error.BoundaryCorruption;
    if (!address.eql(try runtime.hash.hash(bytes))) return error.BoundaryCorruption;
    return bytes;
}

pub fn encodeBase64(allocator: Allocator, bytes: []const u8) Allocator.Error![]const u8 {
    const capacity = codec.Encoder.calcSize(bytes.len);
    const buffer = try allocator.alloc(u8, capacity);
    return codec.Encoder.encode(buffer, bytes);
}

pub fn refusal(allocator: Allocator, kind: model.Fault, data: union(enum) {
    host: struct { operation: []const u8, reason: []const u8 },
    violation: struct { paths: []const []const u8, identity: []const u8 },
    corruption: struct { path: []const u8, recorded: []const u8, measured: []const u8 },
}) Allocator.Error!boundary.Refusal {
    const tag = switch (kind) {
        .unsupported_boundary => "@smthrs/engine-store/UnsupportedBoundary",
        .undeclared_read => "@smthrs/engine-store/UndeclaredRead",
        .undeclared_write => "@smthrs/engine-store/UndeclaredWrite",
        .missing_declared_output => "@smthrs/engine-store/MissingDeclaredOutput",
        .surviving_declared_removal => "@smthrs/engine-store/SurvivingDeclaredRemoval",
        .boundary_corruption => "@smthrs/engine-store/BoundaryCorruption",
        .missing_artifact => "@smthrs/engine-store/MissingArtifact",
    };
    var failure = try provenance.object(allocator, &.{ .{ "_tag", str(tag) }, .{ "code", str(@tagName(kind)) } });
    switch (data) {
        .host => |host| {
            try failure.object.put(allocator, "message", str("the host filesystem could not enforce the step boundary"));
            try failure.object.put(allocator, "cause", try provenance.object(allocator, &.{
                .{ "operation", str(host.operation) }, .{ "reason", str(host.reason) },
            }));
        },
        .violation => |violation| {
            var paths: std.json.Array = .init(allocator);
            for (violation.paths) |path| try paths.append(str(path));
            try failure.object.put(allocator, "paths", .{ .array = paths });
            try failure.object.put(allocator, "diffIdentity", str(violation.identity));
        },
        .corruption => |item| {
            try failure.object.put(allocator, "path", str(item.path));
            try failure.object.put(allocator, "recordedDigest", str(item.recorded));
            try failure.object.put(allocator, "measuredDigest", str(item.measured));
        },
    }
    var reasons: std.json.Array = .init(allocator);
    try reasons.append(try provenance.object(allocator, &.{ .{ "_tag", str("Fail") }, .{ "error", failure } }));
    const cause = try provenance.object(allocator, &.{.{ "reasons", .{ .array = reasons } }});
    return .{ .cause_json = try std.json.Stringify.valueAlloc(allocator, cause, .{}) };
}

pub fn artifactError(err: artifacts.ArtifactStoreError) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.DigestFailed => |problem| problem,
        else => error.UnsupportedBoundary,
    };
}

fn str(value: []const u8) Json {
    return .{ .string = value };
}

fn text(value: ?Json) ?[]const u8 {
    const field = value orelse return null;
    return if (field == .string) field.string else null;
}
