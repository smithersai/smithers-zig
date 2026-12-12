//! Pinned CacheAdmission and CacheOutputPolicy checks before host materialization.
const std = @import("std");
const files = @import("../plan/file_set.zig");
const crypto = @import("../crypto.zig");

const Allocator = std.mem.Allocator;
const JSON = std.json.Value;
const max_paths = 4_096;
const max_path_bytes = 4_096;
const no_patterns: []const []const u8 = &.{};

pub const Read = struct { path: []const u8, digest: []const u8 };
pub const Descriptor = struct {
    mode: files.BoundaryMode,
    reads: []const Read = &.{},
    writes: []const files.Entry = &.{},
    removes: []const []const u8 = &.{},
};

/// The portable default proves canonical ASCII paths. Platforms providing
/// Unicode normalization can supply a pure NFC predicate.
pub const CanonicalPath = struct {
    context: ?*const anyopaque,
    is_nfc: *const fn (?*const anyopaque, []const u8) bool,

    pub const ascii: CanonicalPath = .{ .context = null, .is_nfc = asciiPath };

    fn asciiPath(_: ?*const anyopaque, path: []const u8) bool {
        for (path) |byte| if (byte > 127) return false;
        return true;
    }

    fn valid(paths: CanonicalPath, path: []const u8) bool {
        return path.len <= max_path_bytes and files.workspaceRelative(path) and
            std.mem.indexOfScalar(u8, path, '\\') == null and paths.is_nfc(paths.context, path);
    }
};

pub const Refusal = enum {
    @"invalid-meta",
    @"unsealed-meta",
    @"missing-evidence",
    deviation,
    @"unverified-writes",
    @"unverified-hermetic-reads",
    @"quarantined-evidence",
    @"contradictory-evidence",
    @"output-boundary-mismatch",
    @"unsupported-output-evidence",
};

pub const Approved = struct {
    boundary: JSON,
    outputs: []const Output,
    trees: []const Tree,
    abstract: bool,

    pub fn names(approved: Approved, path: []const u8, digest: [64]u8) bool {
        for (approved.outputs) |output| {
            if (!equal(output.path, path)) continue;
            const expected = output.digest orelse return false;
            return equal(&expected, &digest);
        }
        return false;
    }
};

pub const Output = struct { path: []const u8, digest: ?[64]u8 };
pub const Tree = struct { path: []const u8, identity: []const u8 };
pub const Admission = union(enum) { approved: Approved, refused: Refusal };

pub fn validDescriptor(descriptor: Descriptor, canonical_path: CanonicalPath) bool {
    if (descriptor.mode != .hard or descriptor.reads.len > max_paths or descriptor.writes.len > max_paths or
        descriptor.removes.len > max_paths) return false;
    for (descriptor.reads) |read| if (!canonical_path.valid(read.path) or !readDigest(read.digest)) return false;
    for (descriptor.removes) |path| if (!canonical_path.valid(path)) return false;
    for (descriptor.writes) |write| switch (write) {
        .path, .tree_artifact => |path| if (!canonical_path.valid(path)) return false,
        .glob => |glob| {
            if (glob.include.len == 0 or glob.include.len > max_paths or (glob.exclude orelse no_patterns).len > max_paths) return false;
            for (glob.include) |pattern| if (!canonical_path.valid(pattern)) return false;
            for (glob.exclude orelse no_patterns) |pattern| if (!canonical_path.valid(pattern)) return false;
        },
    };
    return true;
}

pub fn validMeasurement(measured: []const Read) bool {
    if (measured.len > max_paths) return false;
    for (measured) |item| if (item.path.len > max_path_bytes or !readDigest(item.digest)) return false;
    return true;
}

pub fn readSetMatches(declared: []const Read, measured: []const Read) bool {
    for (declared) |target| {
        for (measured) |actual| {
            if (equal(target.path, actual.path) and equal(target.digest, actual.digest)) break;
        } else return false;
    }
    return true;
}

pub fn admit(allocator: Allocator, descriptor: Descriptor, canonical_path: CanonicalPath, meta: JSON) Allocator.Error!Admission {
    if (meta != .object) return refuse(.@"invalid-meta");
    const fields = meta.object;
    const tier = asText(fields.get("tier")) orelse return refuse(.@"invalid-meta");
    const known_tier = equal(tier, "sealed") or equal(tier, "compensable") or equal(tier, "irreversible");
    if (!known_tier) return refuse(.@"invalid-meta");
    const flags = [_][]const u8{ "readSetVerified", "boundaryQuarantined", "keyed", "nondeterministic" };
    for (flags) |flag| if (fields.get(flag)) |value| {
        if (!isTrue(value)) return refuse(.@"invalid-meta");
    };
    const boundary = fields.get("boundary");
    const read_verified = fields.contains("readSetVerified");
    if (fields.contains("boundaryQuarantined")) return refuse(if (boundary != null or read_verified) .@"contradictory-evidence" else .@"quarantined-evidence");
    if (read_verified and boundary == null) return refuse(.@"contradictory-evidence");
    if (!equal(tier, "sealed")) return refuse(.@"unsealed-meta");
    const evidence = boundary orelse return refuse(.@"missing-evidence");
    if (evidence != .object) return refuse(.@"invalid-meta");
    const proof = evidence.object;
    const identity = asText(proof.get("diffIdentity")) orelse return refuse(.@"invalid-meta");
    if (identity.len == 0) return refuse(.@"invalid-meta");
    if (proof.contains("deviation")) return refuse(.deviation);
    if (!isTrue(proof.get("wholeTreeWritesVerified"))) return refuse(.@"unverified-writes");
    if (!isTrue(proof.get("hermeticReadsVerified"))) return refuse(.@"unverified-hermetic-reads");
    const raw = proof.get("declaredOutputs") orelse return refuse(.@"unsupported-output-evidence");
    if (raw != .object) return refuse(.@"unsupported-output-evidence");
    const manifest = raw.object;
    if (manifest.get("outputs")) |outputs| return material(allocator, descriptor, canonical_path, evidence, outputs, manifest.get("trees"));
    const paths = asArray(manifest.get("paths")) orelse return refuse(.@"unsupported-output-evidence");
    if (paths.len > max_paths) return refuse(.@"unsupported-output-evidence");
    if (descriptor.removes.len != 0 or paths.len != descriptor.writes.len) return refuse(.@"output-boundary-mismatch");
    for (paths, descriptor.writes) |path, write| {
        if (!exact(path, write)) return refuse(.@"output-boundary-mismatch");
    }
    return .{ .approved = .{ .boundary = evidence, .outputs = &.{}, .trees = &.{}, .abstract = true } };
}

/// Output and tree array storage is allocated from the operation's scratch arena.
fn material(allocator: Allocator, descriptor: Descriptor, path_policy: CanonicalPath, evidence: JSON, raw_outputs: JSON, raw_trees: ?JSON) Allocator.Error!Admission {
    const output_values = asArray(raw_outputs) orelse return refuse(.@"unsupported-output-evidence");
    const tree_values = if (raw_trees) |raw| asArray(raw) orelse return refuse(.@"unsupported-output-evidence") else &.{};
    if (output_values.len > max_paths or tree_values.len > max_paths) return refuse(.@"unsupported-output-evidence");
    const outputs = try allocator.alloc(Output, output_values.len);
    const trees = try allocator.alloc(Tree, tree_values.len);
    var seen: std.StringHashMapUnmanaged(?[64]u8) = .empty;
    defer seen.deinit(allocator);
    for (outputs, output_values) |*out, value| {
        if (value != .object) return refuse(.@"unsupported-output-evidence");
        const path = asText(value.object.get("path")) orelse return refuse(.@"unsupported-output-evidence");
        const raw_digest = value.object.get("digest") orelse return refuse(.@"unsupported-output-evidence");
        const digest = switch (raw_digest) {
            .null => null,
            .string => |text| crypto.parseDigest(text) catch return refuse(.@"unsupported-output-evidence"),
            else => return refuse(.@"unsupported-output-evidence"),
        };
        if (!path_policy.valid(path)) return refuse(.@"output-boundary-mismatch");
        const slot = try seen.getOrPut(allocator, path);
        if (slot.found_existing) return refuse(.@"output-boundary-mismatch");
        slot.value_ptr.* = digest;
        const removal = includes(descriptor.removes, path);
        if (digest == null) {
            if (!removal) return refuse(.@"output-boundary-mismatch");
        } else {
            if (removal) return refuse(.@"output-boundary-mismatch");
            if (!try authorized(allocator, descriptor.writes, path)) return refuse(.@"output-boundary-mismatch");
        }
        out.* = .{ .path = path, .digest = digest };
    }
    var roots: std.StringHashMapUnmanaged(void) = .empty;
    defer roots.deinit(allocator);
    for (trees, tree_values) |*tree, value| {
        if (value != .object) return refuse(.@"unsupported-output-evidence");
        const path = asText(value.object.get("path")) orelse return refuse(.@"unsupported-output-evidence");
        const identity = asText(value.object.get("identity")) orelse return refuse(.@"unsupported-output-evidence");
        if (!path_policy.valid(path) or seen.contains(path)) return refuse(.@"output-boundary-mismatch");
        const slot = try roots.getOrPut(allocator, path);
        if (slot.found_existing) return refuse(.@"output-boundary-mismatch");
        for (descriptor.writes) |write| {
            if (write == .tree_artifact and equal(write.tree_artifact, path)) break;
        } else return refuse(.@"output-boundary-mismatch");
        tree.* = .{ .path = path, .identity = identity };
    }
    for (descriptor.removes) |path| {
        const digest = seen.get(path) orelse return refuse(.@"output-boundary-mismatch");
        if (digest != null) return refuse(.@"output-boundary-mismatch");
    }
    for (descriptor.writes) |write| switch (write) {
        .tree_artifact => |path| if (!roots.contains(path)) return refuse(.@"output-boundary-mismatch"),
        .path => |path| {
            const digest = seen.get(path) orelse return refuse(.@"output-boundary-mismatch");
            if (digest == null) return refuse(.@"output-boundary-mismatch");
        },
        .glob => {},
    };
    return .{ .approved = .{ .boundary = evidence, .outputs = outputs, .trees = trees, .abstract = false } };
}

fn exact(value: JSON, wanted: files.Entry) bool {
    switch (wanted) {
        .path => |path| return value == .string and equal(value.string, path),
        .tree_artifact => |path| return tagged(value, "TreeArtifact") and sameText(value.object.get("path"), path),
        .glob => |glob| {
            if (!tagged(value, "Glob")) return false;
            const include = asArray(value.object.get("include")) orelse return false;
            const exclude = value.object.get("exclude");
            if (!stringsEqual(include, glob.include)) return false;
            return if (glob.exclude) |names|
                stringsEqual(asArray(exclude) orelse return false, names)
            else
                exclude == null;
        },
    }
}

fn authorized(allocator: Allocator, writes: []const files.Entry, path: []const u8) Allocator.Error!bool {
    for (writes) |write| switch (write) {
        .path => |name| if (equal(name, path)) return true,
        .tree_artifact => |root| if (path.len > root.len and path[root.len] == '/' and std.mem.startsWith(u8, path, root)) return true,
        .glob => |glob| {
            for (glob.exclude orelse no_patterns) |pattern| {
                if (try files.matchPattern(allocator, pattern, path, false)) break;
            } else {
                for (glob.include) |pattern| if (try files.matchPattern(allocator, pattern, path, false)) return true;
            }
        },
    };
    return false;
}

fn readDigest(digest: []const u8) bool {
    if (equal(digest, "absent")) return true;
    _ = crypto.parseDigest(digest) catch return false;
    return true;
}

fn isTrue(value: ?JSON) bool {
    const present = value orelse return false;
    return present == .bool and present.bool;
}

fn tagged(value: JSON, tag: []const u8) bool {
    return value == .object and sameText(value.object.get("_tag"), tag);
}

fn stringsEqual(values: []const JSON, wanted: []const []const u8) bool {
    if (values.len != wanted.len) return false;
    for (values, wanted) |value, name| if (value != .string or !equal(value.string, name)) return false;
    return true;
}

fn includes(values: []const []const u8, wanted: []const u8) bool {
    for (values) |value| if (equal(value, wanted)) return true;
    return false;
}

fn asArray(value: ?JSON) ?[]const JSON {
    const item = value orelse return null;
    return if (item == .array) item.array.items else null;
}

fn sameText(value: ?JSON, wanted: []const u8) bool {
    return equal(asText(value) orelse return false, wanted);
}

fn asText(value: ?JSON) ?[]const u8 {
    const item = value orelse return null;
    return if (item == .string) item.string else null;
}

fn refuse(reason: Refusal) Admission {
    return .{ .refused = reason };
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
