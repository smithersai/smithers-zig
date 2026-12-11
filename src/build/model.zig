//! Stable errors and bounded inputs used by install planning.
const std = @import("std");

pub const PackageManagerError = std.mem.Allocator.Error || std.Io.Cancelable || error{
    CommandFailed,
    EnvironmentMismatch,
    InputDrift,
    LockfileUnreadable,
    ManifestUnreadable,
    UnsafeConfiguration,
    Unsupported,
};

pub const ErrorCode = enum { command_failed, environment_mismatch, input_drift, lockfile_unreadable, manifest_unreadable, unsafe_configuration, unsupported };
pub const error_tag = "smithers-build/PackageManagerError";

pub fn errorCode(err: PackageManagerError) ?ErrorCode {
    return switch (err) {
        error.CommandFailed => .command_failed,
        error.EnvironmentMismatch => .environment_mismatch,
        error.InputDrift => .input_drift,
        error.LockfileUnreadable => .lockfile_unreadable,
        error.ManifestUnreadable => .manifest_unreadable,
        error.UnsafeConfiguration => .unsafe_configuration,
        error.Unsupported => .unsupported,
        error.OutOfMemory, error.Canceled => null,
    };
}

pub const Name = enum { pnpm, bun };
pub const Digest = [64]u8;
pub const FileInput = struct { path: []const u8, digest: Digest };

pub const Platform = struct {
    os: []const u8,
    arch: []const u8,
    libc: ?[]const u8,

    pub fn validate(platform: Platform) bool {
        if (!usable(platform.os, 256) or !usable(platform.arch, 256)) return false;
        return if (platform.libc) |value| usable(value, 256) else true;
    }

    pub fn eql(left: Platform, right: Platform) bool {
        return std.mem.eql(u8, left.os, right.os) and std.mem.eql(u8, left.arch, right.arch) and equalOptional(left.libc, right.libc);
    }
};

pub fn equalOptional(left: ?[]const u8, right: ?[]const u8) bool {
    const a = left orelse return right == null;
    return std.mem.eql(u8, a, right orelse return false);
}

pub fn usable(value: []const u8, limit: usize) bool {
    return value.len != 0 and value.len <= limit and std.unicode.utf8ValidateSlice(value) and std.mem.indexOfScalar(u8, value, 0) == null;
}

pub const store_root = ".flows/store";
pub const pnpmfile_names = [_][]const u8{ ".pnpmfile.mjs", ".pnpmfile.cjs" };
pub const bunfig_name = "bunfig.toml";
pub const minimum_bun_version = "1.4.1";
pub const maximum_npmrc_bytes = 256 * 1024;
pub const maximum_package_json_bytes = 4 * 1024 * 1024;
pub const maximum_lockfile_bytes = 64 * 1024 * 1024;
pub const maximum_bunfig_bytes = 256 * 1024;
pub const maximum_version_output_bytes = 64 * 1024;
pub const maximum_lockfile_paths = 4096;

pub fn lockfileName(manager: Name) []const u8 {
    return switch (manager) {
        .pnpm => "pnpm-lock.yaml",
        .bun => "bun.lock",
    };
}

pub fn storeDirectory(manager: Name) []const u8 {
    return switch (manager) {
        .pnpm => store_root ++ "/pnpm",
        .bun => store_root ++ "/bun",
    };
}

pub fn validDigest(digest: Digest) bool {
    for (digest) |byte| switch (byte) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}
