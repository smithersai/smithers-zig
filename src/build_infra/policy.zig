//! Pure build-cache deployment input and stage policies.
const std = @import("std");
const crypto = @import("../crypto.zig");

const Allocator = std.mem.Allocator;
const Text = []const u8;

pub const stack_name = "SmithersBuildRemoteCache";
pub const state_sync_variable = "SMITHERS_BUILD_INFRA_STATE_SYNCED";
pub const cache_only_variable = "SMITHERS_BUILD_INFRA_CACHE_ONLY";
pub const sandbox_token_variable = "SMITHERS_SANDBOX_TOKEN";
pub const read_token_variable = "SMITHERS_CACHE_READ_TOKEN";
pub const write_token_variable = "SMITHERS_CACHE_WRITE_TOKEN";

pub const retention_cron = "17 3 * * *";
pub const artifact_retention_days = 90;
pub const abandoned_upload_retention_days = 1;
pub const max_token_bytes = 4096;
pub const min_token_bytes = 32;

pub const ConfigError = error{ StateSyncRequired, TokenShape, TokenClasses, SameVerifiers, InvalidVerifier };

pub fn stateSyncGuard(setting: ?Text) ConfigError!void {
    if (!equal(setting orelse "", "1")) return error.StateSyncRequired;
}

pub fn cacheOnly(setting: ?Text) bool {
    return equal(setting orelse "", "1");
}

pub const Verifiers = struct {
    read: [32]u8,
    write: [32]u8,

    pub fn fromHex(read: Text, write: Text) ConfigError!Verifiers {
        return distinct(try decodeDigest(read), try decodeDigest(write));
    }

    pub fn fromTokens(digest: crypto.Digest, read: Text, write: Text) (ConfigError || crypto.DigestError)!Verifiers {
        try validateToken(read);
        try validateToken(write);
        return distinct(try digest.hash(read), try digest.hash(write));
    }

    fn distinct(read: [32]u8, write: [32]u8) ConfigError!Verifiers {
        if (std.crypto.timing_safe.eql([32]u8, read, write)) return error.SameVerifiers;
        return .{ .read = read, .write = write };
    }
};

pub fn decodeDigest(text: Text) ConfigError![32]u8 {
    const hex = crypto.parseDigest(text) catch return error.InvalidVerifier;
    var bytes: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, &hex) catch return error.InvalidVerifier;
    return bytes;
}

pub fn isDigest(text: Text) bool {
    _ = crypto.parseDigest(text) catch return false;
    return true;
}

pub fn validateToken(value: Text) ConfigError!void {
    if (value.len < min_token_bytes or value.len > max_token_bytes) return error.TokenShape;
    var classes: u4 = 0;
    for (value) |byte| {
        classes |= switch (byte) {
            '0'...'9' => 1,
            'a'...'z' => 2,
            'A'...'Z' => 4,
            '!'...'/', ':'...'@', '['...'`', '{'...'~' => 8,
            else => return error.TokenShape,
        };
    }
    if (@popCount(classes) < 2) return error.TokenClasses;
}

pub const BudgetNamespace = struct { request: u32, find_missing: u32 };

pub fn budgetNamespaces(stage: Text) BudgetNamespace {
    if (equal(stage, "prod")) return .{ .request = 1001, .find_missing = 1002 };
    var hash: u32 = 0x811c9dc5;
    for (stage) |byte| hash = (hash ^ byte) *% 0x01000193;
    const request = 1_000_000 + (hash % 100_000_000) * 2;
    return .{ .request = request, .find_missing = request + 1 };
}

pub fn budgetKey(allocator: Allocator, stage: Text, credential_hash: [32]u8) Allocator.Error!Text {
    const hex = std.fmt.bytesToHex(credential_hash, .lower);
    return std.mem.concat(allocator, u8, &.{ stage, "/", &hex });
}

pub const credential_request_budget = .{ .limit = 12_000, .period_seconds = 60 };
pub const find_missing_budget = .{ .limit = 600, .period_seconds = 60 };

pub const StageError = Allocator.Error || error{InvalidStage};

pub fn metricsDataset(allocator: Allocator, stage: Text) StageError!Text {
    const view = std.unicode.Utf8View.init(stage) catch return error.InvalidStage;
    const prefix = "smithers_build_cache_requests_";
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try out.appendSlice(allocator, prefix);
    var it = view.iterator();
    while (it.nextCodepoint()) |point| {
        if (point <= 0x7f and (std.ascii.isAlphanumeric(@intCast(point)) or point == '_')) {
            try out.append(allocator, @intCast(point));
        } else {
            try out.appendNTimes(allocator, '_', if (point > 0xffff) 2 else 1);
        }
    }
    return out.toOwnedSlice(allocator);
}

pub const LifecycleRule = struct {
    id: Text,
    action: enum { delete_objects, abort_multipart_uploads },
    max_age_seconds: u64,
};

pub const artifact_lifecycle = [_]LifecycleRule{
    .{ .id = "expire-cache-artifacts", .action = .delete_objects, .max_age_seconds = artifact_retention_days * 86_400 },
    .{ .id = "abort-abandoned-uploads", .action = .abort_multipart_uploads, .max_age_seconds = abandoned_upload_retention_days * 86_400 },
};

pub fn forceDestroyBucket(stage: Text, throwaway: bool) bool {
    return throwaway and !equal(stage, "prod") and !equal(stage, "vibelang");
}

pub fn equal(left: Text, right: Text) bool {
    return std.mem.eql(u8, left, right);
}
