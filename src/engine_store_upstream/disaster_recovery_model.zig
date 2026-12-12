//! Manifest and stable error codes for the pinned disaster-recovery format.
const std = @import("std");
const crypto = @import("../crypto.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const database_file_name = "store.sqlite3";
pub const manifest_file_name = "manifest.json";
pub const objects_directory_name = "objects";
pub const restored_marker_file_name = "restored.json";
pub const default_max_file_size_bytes = 512 * 1024 * 1024;
pub const max_safe_number = (1 << 53) - 1;
pub const error_tag = "@smthrs/engine-store/DisasterRecoveryError";

pub const DisasterRecoveryError = error{
    InvalidOptions,
    NotEmpty,
    InvalidManifest,
    MissingFile,
    DigestMismatch,
    ArtifactCorruption,
    SnapshotIncomplete,
    SchemaMismatch,
    Io,
    Sql,
};
pub const Error = DisasterRecoveryError || Allocator.Error || std.Io.Cancelable;

pub const AppliedMigration = struct { migrationId: f64, name: []const u8 };
pub const ArtifactEntry = struct { digest: []const u8, sizeBytes: f64 };
pub const BackupManifest = struct {
    formatVersion: u8,
    createdAtMs: f64,
    database: struct {
        file: []const u8,
        sha256: []const u8,
        sizeBytes: f64,
        migrations: []const AppliedMigration,
    },
    artifacts: []const ArtifactEntry,
};

pub const Limits = struct {
    max_file_size_bytes: u64 = default_max_file_size_bytes,

    pub fn validate(limits: Limits) Error!void {
        if (limits.max_file_size_bytes > max_safe_number) return error.InvalidOptions;
    }
};

pub const Manifest = struct {
    arena: std.heap.ArenaAllocator,
    value: BackupManifest,

    pub fn deinit(manifest: *Manifest) void {
        manifest.arena.deinit();
        manifest.* = undefined;
    }

    pub fn decode(allocator: Allocator, bytes: []const u8) Error!Manifest {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const raw = std.json.parseFromSliceLeaky(Json, arena.allocator(), bytes, .{
            .allocate = .alloc_always,
            .duplicate_field_behavior = .use_last,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidManifest,
        };
        try validateShape(raw);
        const value = std.json.parseFromValueLeaky(BackupManifest, arena.allocator(), raw, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidManifest,
        };
        try validate(value);
        return .{ .arena = arena, .value = value };
    }

    /// Pretty JSON with the same top-level order and final newline as the exporter.
    pub fn encode(allocator: Allocator, value: BackupManifest, limits: Limits) Error![]u8 {
        try limits.validate();
        try validate(value);
        var counter: std.Io.Writer.Discarding = .init(&.{});
        write(value, &counter.writer) catch return error.Io;
        if (counter.fullCount() > limits.max_file_size_bytes) return error.Io;
        var output: std.Io.Writer.Allocating = .init(allocator);
        defer output.deinit();
        write(value, &output.writer) catch return error.OutOfMemory;
        return output.toOwnedSlice();
    }

    fn write(value: BackupManifest, stream: *std.Io.Writer) std.Io.Writer.Error!void {
        try std.json.Stringify.value(value, .{ .whitespace = .indent_2 }, stream);
        try stream.writeByte('\n');
    }
};

fn validateShape(raw: Json) Error!void {
    const format = try member(raw, "formatVersion");
    const version_ok = (format == .integer and format.integer == 1) or (format == .float and format.float == 1);
    if (!version_ok or !try number(raw, "createdAtMs")) return error.InvalidManifest;
    const database = try member(raw, "database");
    if ((try member(database, "file")) != .string or (try member(database, "sha256")) != .string or
        !try number(database, "sizeBytes")) return error.InvalidManifest;
    const migrations = try member(database, "migrations");
    if (migrations != .array) return error.InvalidManifest;
    for (migrations.array.items) |row| {
        if (!try number(row, "migrationId") or (try member(row, "name")) != .string) return error.InvalidManifest;
    }
    const artifacts = try member(raw, "artifacts");
    if (artifacts != .array) return error.InvalidManifest;
    for (artifacts.array.items) |entry| {
        if ((try member(entry, "digest")) != .string or !try number(entry, "sizeBytes")) return error.InvalidManifest;
    }
}

fn member(value: Json, name: []const u8) Error!Json {
    if (value != .object) return error.InvalidManifest;
    return value.object.get(name) orelse error.InvalidManifest;
}

fn number(object: Json, name: []const u8) Error!bool {
    const value = try member(object, name);
    return value == .integer or (value == .float and std.math.isFinite(value.float));
}

pub fn validate(manifest: BackupManifest) Error!void {
    if (manifest.formatVersion != 1 or !std.mem.eql(u8, database_file_name, manifest.database.file) or
        !std.math.isFinite(manifest.createdAtMs) or !std.math.isFinite(manifest.database.sizeBytes)) return error.InvalidManifest;
    _ = crypto.parseDigest(manifest.database.sha256) catch return error.InvalidManifest;
    for (manifest.database.migrations) |row| {
        if (!std.math.isFinite(row.migrationId) or !std.unicode.utf8ValidateSlice(row.name)) return error.InvalidManifest;
    }
    for (manifest.artifacts) |entry| {
        _ = crypto.parseDigest(entry.digest) catch return error.InvalidManifest;
        if (!std.math.isFinite(entry.sizeBytes)) return error.InvalidManifest;
    }
}
