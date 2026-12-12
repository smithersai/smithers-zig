//! Authored ActionKey identity over native schema representation documents.
const std = @import("std");
const local = @import("engine_store_upstream/action_key_local.zig");
const crypto = @import("crypto.zig");
const identity = @import("step_identity.zig");
const keys = @import("keys.zig");
const plan = @import("plan/model.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const Error = local.Error || identity.IdentityError;
pub const Encoding = local.Encoding;
pub const IdempotencyKey = identity.AllocationIdentity.Idempotency;
pub const CacheEnvironment = local.CacheEnvironment;
pub const CacheContext = local.CacheContext;
pub const encodings: [4]Encoding = .{ .v4, .v3, .v2, .v1 };

pub const Schemas = struct {
    success: Json,
    failure: Json,
};

/// Schema identities are supplied by the caller's codecs. An earlier document
/// may be absent if this declaration has no record in that format.
pub const SchemaVersions = struct {
    current: Schemas,
    v2: ?Schemas = null,
    v1: ?Schemas = null,

    fn at(versions: SchemaVersions, encoding: Encoding) ?Schemas {
        return switch (encoding) {
            .v4 => versions.current,
            .v3, .v2 => versions.v2,
            .v1 => versions.v1,
        };
    }
};

pub const CandidateKeys = struct {
    current: keys.StoredKey,
    legacy: [encodings.len - 1]keys.StoredKey = undefined,
    count: u2 = 0,

    pub fn older(candidates: *const CandidateKeys) []const keys.StoredKey {
        return candidates.legacy[0..candidates.count];
    }

    fn append(candidates: *CandidateKeys, key: keys.StoredKey) void {
        if (std.mem.eql(u8, &candidates.current.hash, &key.hash)) return;
        for (candidates.older()) |previous| {
            if (std.mem.eql(u8, &previous.hash, &key.hash)) return;
        }
        candidates.legacy[candidates.count] = key;
        candidates.count += 1;
    }
};

pub const ActionIdentity = struct {
    name: []const u8,
    tier: plan.Tier = .sealed,
    idempotency_key: ?IdempotencyKey = null,
    implementation_version: ?[]const u8 = null,
    nondeterministic: bool = false,
    schemas: SchemaVersions,
    /// Digest of validated authored FileBoundary metadata, when supplied.
    boundary_digest: ?keys.StoredKey = null,

    pub fn ordinalScope(action: ActionIdentity, allocator: Allocator, digest: crypto.Digest, site: ?[]const u8) Error![]u8 {
        const scope = try identity.allocationScope(allocator, digest, .{
            .kind = .action,
            .name = action.name,
            .idempotency = action.idempotency_key,
            .site = site,
        });
        const version = action.implementation_version orelse return scope;
        defer allocator.free(scope);
        const length = std.unicode.calcUtf16LeLen(version) catch return error.InvalidIdentity;
        return std.fmt.allocPrint(allocator, "{s}/v:{d}:{s}", .{ scope, length, version });
    }

    pub fn invocationKey(action: ActionIdentity, allocator: Allocator, digest: crypto.Digest, execution: []const u8, scope: []const u8, ordinal: u64, encoding: Encoding) Error!keys.StoredKey {
        return action.compositionKey(allocator, digest, execution, scope, ordinal, encoding, null);
    }

    pub fn compositionKey(action: ActionIdentity, allocator: Allocator, digest: crypto.Digest, execution: []const u8, scope: []const u8, ordinal: u64, encoding: Encoding, cache: ?CacheContext) Error!keys.StoredKey {
        if (action.tier == .sealed) {
            if (action.idempotency_key) |idempotency| return action.sealedKey(allocator, digest, address(execution, cache), idempotency, encoding);
        }
        return identity.invocationKey(allocator, digest, .{
            .run_id = execution,
            .ordinal = ordinal,
            .parent_scope = scope,
            .tier = switch (action.tier) {
                .sealed => .unsealed,
                .compensable => .compensable,
                .irreversible => .irreversible,
            },
        });
    }

    fn sealedKey(action: ActionIdentity, allocator: Allocator, digest: crypto.Digest, place: local.Address, idempotency: IdempotencyKey, encoding: Encoding) Error!keys.StoredKey {
        const material: local.Declaration = switch (idempotency) {
            .object => |object| .{ .caller = .{ .object = object } },
            .string => |value| .{ .declared = .{
                .action = action.name,
                .idempotency_key = value,
                .declaration_key = try declarationDigest(allocator, digest, action.schemas.at(encoding) orelse return error.InvalidActionKey),
            } },
        };
        return local.deriveAddress(allocator, digest, place, .{
            .encoding = encoding,
            .declaration = material,
            .implementation_version = action.implementation_version,
            .nondeterministic = action.nondeterministic,
            .boundary = action.boundary_digest,
        });
    }

    pub fn candidates(action: ActionIdentity, allocator: Allocator, digest: crypto.Digest, execution: []const u8, scope: []const u8, ordinal: u64) Error!CandidateKeys {
        return action.compositionCandidates(allocator, digest, execution, scope, ordinal, null);
    }

    pub fn compositionCandidates(action: ActionIdentity, allocator: Allocator, digest: crypto.Digest, execution: []const u8, scope: []const u8, ordinal: u64, cache: ?CacheContext) Error!CandidateKeys {
        var result: CandidateKeys = .{ .current = try action.compositionKey(allocator, digest, execution, scope, ordinal, .v4, cache) };
        if (action.tier != .sealed) return result;
        const idempotency = action.idempotency_key orelse return result;
        for (encodings[1..]) |encoding| {
            if (idempotency == .string and action.schemas.at(encoding) == null) continue;
            result.append(try action.sealedKey(allocator, digest, address(execution, cache), idempotency, encoding));
        }
        return result;
    }
};

fn address(execution: []const u8, cache: ?CacheContext) local.Address {
    return if (cache) |complete| .{ .cache = complete } else .{ .run = execution };
}

fn declarationDigest(allocator: Allocator, digest: crypto.Digest, schemas: Schemas) Error!keys.StoredKey {
    var fields: std.json.ObjectMap = .empty;
    defer fields.deinit(allocator);
    try fields.put(allocator, "success", schemas.success);
    try fields.put(allocator, "error", schemas.failure);
    return keys.deriveKey(allocator, digest, .{ .object = fields });
}

test {
    _ = @import("action_key_conformance.zig");
}
