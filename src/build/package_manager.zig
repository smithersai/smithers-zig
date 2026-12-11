//! Manager composition contracts and versioned store identities.
const std = @import("std");
const crypto = @import("../crypto.zig");
const model = @import("model.zig");
const runtime = @import("runtime.zig");
const config = @import("config.zig");

const Allocator = std.mem.Allocator;
pub const Name = model.Name;
pub const Digest = model.Digest;
pub const Platform = model.Platform;
pub const FileInput = model.FileInput;
pub const PackageManagerError = model.PackageManagerError;
pub const ErrorCode = model.ErrorCode;
pub const error_tag = model.error_tag;
pub const errorCode = model.errorCode;
pub const store_root = model.store_root;
pub const pnpmfile_names = model.pnpmfile_names;
pub const lockfileName = model.lockfileName;
pub const storeDirectory = model.storeDirectory;
pub const minimum_bun_version = model.minimum_bun_version;
pub const maximum_lockfile_bytes = model.maximum_lockfile_bytes;
pub const maximum_package_json_bytes = model.maximum_package_json_bytes;
pub const maximum_npmrc_bytes = model.maximum_npmrc_bytes;
pub const maximum_bunfig_bytes = model.maximum_bunfig_bytes;

pub const Service = struct {
    name: Name,
    root: []const u8,
    executable: []const u8,
    requirement: []const u8,
    lockfile_name: []const u8,
    store_directory: []const u8,
    platform_sensitive: bool = true,
    probe: runtime.VersionProbe,
    timeout_ms: u64 = 30 * 60 * 1000,

    pub fn validate(manager: Service) PackageManagerError!void {
        if (!model.usable(manager.root, 4096) or !std.fs.path.isAbsolute(manager.root) or
            !std.mem.eql(u8, manager.lockfile_name, lockfileName(manager.name)) or
            !std.mem.eql(u8, manager.store_directory, storeDirectory(manager.name)) or
            manager.timeout_ms == 0 or manager.timeout_ms > 24 * 60 * 60 * 1000) return error.EnvironmentMismatch;
    }

    pub fn verify(manager: Service, arena: Allocator, io: std.Io) PackageManagerError![]const u8 {
        try manager.validate();
        const output = manager.probe.output(arena, io, manager.executable, @min(manager.timeout_ms, runtime.probe_timeout_ms)) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |other| return other,
            else => return error.CommandFailed,
        };
        const version = config.trim(output);
        if (version.len == 0) return error.CommandFailed;
        for (version) |byte| if ((byte < 0x20 and byte != '\t') or byte == 0x7f) return error.CommandFailed;
        if (runtime.satisfies(manager.requirement, version) != .satisfied) return error.EnvironmentMismatch;
        if (manager.name == .bun and runtime.satisfies(">=" ++ minimum_bun_version, version) != .satisfied) return error.EnvironmentMismatch;
        return version;
    }
};

pub const StoreManifestInput = struct {
    manager: Name,
    manager_version: []const u8,
    platform: ?Platform,
    lockfile_digest: Digest,
    npmrc_digest: ?Digest = null,
    pnpmfile_digest: ?Digest = null,
    workspace_digest: ?Digest = null,
    bunfig_digest: ?Digest = null,
    patches: []const FileInput = &.{},
};

pub const StoreManifest = struct {
    manager: Name,
    managerVersion: []const u8,
    platform: ?Platform,
    digest: Digest,
};

pub fn storeManifestText(allocator: Allocator, input: StoreManifestInput) PackageManagerError![]u8 {
    if (!model.usable(input.manager_version, model.maximum_version_output_bytes)) return error.EnvironmentMismatch;
    for (input.manager_version) |byte| if (byte < 0x20 or byte == 0x7f) return error.EnvironmentMismatch;
    if (input.platform) |platform| if (!platform.validate()) return error.EnvironmentMismatch;
    if (!model.validDigest(input.lockfile_digest)) return error.EnvironmentMismatch;
    for ([_]?Digest{ input.npmrc_digest, input.pnpmfile_digest, input.workspace_digest, input.bunfig_digest }) |value| {
        if (value) |digest| if (!model.validDigest(digest)) return error.EnvironmentMismatch;
    }
    const patch_rows = try allocator.alloc([2][]const u8, input.patches.len);
    defer allocator.free(patch_rows);
    for (input.patches, patch_rows) |*patch, *row| {
        if (patch.path.len == 0 or !std.unicode.utf8ValidateSlice(patch.path) or !model.validDigest(patch.digest)) return error.EnvironmentMismatch;
        row.* = .{ patch.path, &patch.digest };
    }

    const platform: ?[3]?[]const u8 = if (input.platform) |value| .{ value.os, value.arch, value.libc } else null;
    const npmrc: ?[]const u8 = if (input.npmrc_digest) |*value| value else null;
    const pnpmfile: ?[]const u8 = if (input.pnpmfile_digest) |*value| value else null;
    const workspace: ?[]const u8 = if (input.workspace_digest) |*value| value else null;
    const bunfig: ?[]const u8 = if (input.bunfig_digest) |*value| value else null;
    const manager = @tagName(input.manager);
    if (bunfig != null or patch_rows.len != 0) {
        return std.json.Stringify.valueAlloc(allocator, .{ "smithers-build/store-manifest/v3", manager, input.manager_version, platform, &input.lockfile_digest, npmrc, pnpmfile, workspace, bunfig, patch_rows }, .{});
    }
    if (pnpmfile != null or workspace != null) {
        return std.json.Stringify.valueAlloc(allocator, .{ "smithers-build/store-manifest/v2", manager, input.manager_version, platform, &input.lockfile_digest, npmrc, pnpmfile, workspace }, .{});
    }
    return std.json.Stringify.valueAlloc(allocator, .{ "smithers-build/store-manifest/v1", manager, input.manager_version, platform, &input.lockfile_digest, npmrc }, .{});
}

/// The returned identity borrows manager version and platform text from input.
pub fn storeManifest(allocator: Allocator, digest: crypto.Digest, input: StoreManifestInput) PackageManagerError!StoreManifest {
    const text = try storeManifestText(allocator, input);
    defer allocator.free(text);
    return .{
        .manager = input.manager,
        .managerVersion = input.manager_version,
        .platform = input.platform,
        .digest = digest.digest(text) catch return error.EnvironmentMismatch,
    };
}

pub const LinkedTreeInput = struct { store_digest: Digest, package_json_digest: Digest, manager_evidence: Digest };

pub fn linkedTreeManifest(allocator: Allocator, digest: crypto.Digest, input: LinkedTreeInput) PackageManagerError!Digest {
    for ([_]Digest{ input.store_digest, input.package_json_digest, input.manager_evidence }) |value| {
        if (!model.validDigest(value)) return error.EnvironmentMismatch;
    }
    const text = try std.json.Stringify.valueAlloc(allocator, [4][]const u8{
        "smithers-build/linked-tree-manifest/v1",
        &input.store_digest,
        &input.package_json_digest,
        &input.manager_evidence,
    }, .{});
    defer allocator.free(text);
    return digest.digest(text) catch error.EnvironmentMismatch;
}
