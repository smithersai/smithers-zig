//! Content commitments for the whole-tree settlement receipt.
const std = @import("std");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const boundary = @import("action_boundary.zig");
const tree = @import("step_boundary_tree.zig");
const snapshot = @import("step_boundary_tree_snapshot.zig");
const provenance = @import("provenance.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const Error = keys.KeyDerivationError || error{ReceiptCoordinateOverflow};
pub const Stamp = [64]u8;

pub const Mediation = struct {
    dispatch: Stamp,
    before_tree: Stamp,
    after_tree: Stamp,
    transcript: Stamp,
    result: ?Stamp,
    /// The supported adapter cannot deliver queued external effects.
    effect_count: u32,
};

pub const Installation = struct {
    path: []const u8,
    before: ?[32]u8,
    after: ?[32]u8,
};

pub const Preflight = struct {
    dispatch: Stamp,
    mediation: Stamp,
    destination: snapshot.Identity,
    /// One sorted entry per declared output or removal, including no-ops.
    installations: []const Installation,
};

pub const CopyBack = struct {
    dispatch: Stamp,
    preflight: Stamp,
    destination: snapshot.Identity,
    bundle: keys.StoredKey,
    manifest: Stamp,
    rebases: u32,
};

pub fn dispatch(
    allocator: Allocator,
    hash: crypto.Digest,
    request: boundary.Request,
    prepared: boundary.Prepared,
    source: []const u8,
    key_digest: Stamp,
    destination: snapshot.Identity,
) Error!Stamp {
    const owner = request.fence.scope.owner;
    const value = try provenance.object(allocator, &.{
        .{ "kind", str("native-boundary-dispatch/v1") },
        .{ "runId", str(request.invocation.run) },
        .{ "flow", str(request.invocation.flow) },
        .{ "sourceId", str(source) },
        .{ "stepKeyDigest", str(&key_digest) },
        .{ "cacheKey", if (request.invocation.cache_key) |*key| str(key) else .null },
        .{ "attempt", .{ .integer = request.invocation.number } },
        .{ "tier", str(@tagName(request.invocation.tier)) },
        .{ "nondeterministic", .{ .bool = request.invocation.nondeterministic } },
        .{ "generation", .{ .integer = request.fence.generation } },
        .{ "owner", try provenance.object(allocator, &.{
            .{ "hostId", str(owner.host_id) }, .{ "pid", .{ .integer = try coordinate(owner.pid) } }, .{ "nonce", str(owner.nonce) },
        }) },
        .{ "descriptorDigest", str(&prepared.descriptor_digest) },
        .{ "prepareHandle", str(prepared.handle) },
        .{ "readSetVerified", .{ .bool = prepared.read_set_verified } },
        .{ "destination", str(try identity(allocator, destination)) },
    });
    return commit(allocator, hash, value);
}

pub fn capturedTree(allocator: Allocator, hash: crypto.Digest, captured: snapshot.Snapshot) Error!Stamp {
    var entries: std.json.Array = .init(allocator);
    for (captured.entries) |entry| switch (entry.node) {
        .file => |file| try entries.append(try provenance.object(allocator, &.{
            .{ "path", str(entry.path) },
            .{ "mode", .{ .integer = file.mode } },
            .{ "size", .{ .integer = try coordinate(file.size) } },
            .{ "digest", try rawDigest(allocator, file.digest) },
        })),
        .directory => |mode| try entries.append(try provenance.object(allocator, &.{
            .{ "path", str(entry.path) },
            .{ "mode", .{ .integer = mode } },
            .{ "directory", .{ .bool = true } },
        })),
    };
    const value = try provenance.object(allocator, &.{
        .{ "kind", str("native-boundary-tree/v1") },
        .{ "root", str(try identity(allocator, captured.root)) },
        .{ "phase", str(@tagName(captured.phase)) },
        .{ "entries", .{ .array = entries } },
    });
    return commit(allocator, hash, value);
}

pub fn transcript(allocator: Allocator, hash: crypto.Digest, trace: tree.Transcript) Error!Stamp {
    var events: std.json.Array = .init(allocator);
    for (trace.events) |event| {
        const entry = switch (event) {
            .read => |read| try provenance.object(allocator, &.{
                .{ "operation", str("read") }, .{ "path", str(read.path) }, .{ "digest", try rawDigest(allocator, read.digest) },
            }),
            .presence => |read| try provenance.object(allocator, &.{
                .{ "operation", str("presence") }, .{ "path", str(read.path) }, .{ "observation", str(@tagName(read.observation)) },
            }),
            .list => |list| list: {
                var names: std.json.Array = .init(allocator);
                for (list.entries) |name| try names.append(str(name));
                break :list try provenance.object(allocator, &.{
                    .{ "operation", str("list") }, .{ "path", str(list.path) }, .{ "entries", .{ .array = names } },
                });
            },
            .write => |write| try provenance.object(allocator, &.{
                .{ "operation", str("write") },                          .{ "path", str(write.path) }, .{ "digest", try rawDigest(allocator, write.digest) },
                .{ "size", .{ .integer = try coordinate(write.size) } },
            }),
            .remove => |path| try provenance.object(allocator, &.{ .{ "operation", str("remove") }, .{ "path", str(path) } }),
        };
        try events.append(entry);
    }
    const value = try provenance.object(allocator, &.{
        .{ "kind", str("native-boundary-transcript/v1") },
        .{ "dispatch", str(&trace.scope.dispatch_digest) },
        .{ "generation", .{ .integer = trace.scope.generation } },
        .{ "attempt", .{ .integer = trace.scope.attempt } },
        .{ "events", .{ .array = events } },
    });
    return commit(allocator, hash, value);
}

pub fn mediation(allocator: Allocator, hash: crypto.Digest, record: Mediation) Error!Stamp {
    const value = try provenance.object(allocator, &.{
        .{ "kind", str("native-boundary-mediation/v1") },
        .{ "dispatch", str(&record.dispatch) },
        .{ "before", str(&record.before_tree) },
        .{ "after", str(&record.after_tree) },
        .{ "transcript", str(&record.transcript) },
        .{ "result", if (record.result) |*result| str(result) else .null },
        .{ "effectCount", .{ .integer = record.effect_count } },
    });
    return commit(allocator, hash, value);
}

pub fn preflight(allocator: Allocator, hash: crypto.Digest, record: Preflight) Error!Stamp {
    var entries: std.json.Array = .init(allocator);
    for (record.installations) |entry| try entries.append(try installation(allocator, entry));
    const value = try provenance.object(allocator, &.{
        .{ "kind", str("native-boundary-preflight/v1") },
        .{ "dispatch", str(&record.dispatch) },
        .{ "mediation", str(&record.mediation) },
        .{ "destination", str(try identity(allocator, record.destination)) },
        .{ "entries", .{ .array = entries } },
    });
    return commit(allocator, hash, value);
}

pub fn bundle(allocator: Allocator, hash: crypto.Digest, entries: []const Installation) Error!keys.StoredKey {
    var changed: std.json.Array = .init(allocator);
    for (entries) |entry| {
        if (!std.meta.eql(entry.before, entry.after)) try changed.append(try installation(allocator, entry));
    }
    const value = try provenance.object(allocator, &.{
        .{ "kind", str("bundle-identity") }, .{ "entries", .{ .array = changed } },
    });
    return keys.deriveKey(allocator, hash, value);
}

pub fn manifest(allocator: Allocator, hash: crypto.Digest, evidence: boundary.Evidence) Error!Stamp {
    const value = try provenance.object(allocator, &.{
        .{ "kind", str("native-boundary-manifest/v1") },
        .{ "diffIdentity", str(evidence.diff_identity) },
        .{ "declaredOutputs", evidence.declared_outputs },
    });
    return commit(allocator, hash, value);
}

fn installation(allocator: Allocator, entry: Installation) Allocator.Error!Json {
    return provenance.object(allocator, &.{
        .{ "path", str(entry.path) },
        .{ "before", try rawDigest(allocator, entry.before) },
        .{ "after", try rawDigest(allocator, entry.after) },
    });
}

fn commit(allocator: Allocator, hash: crypto.Digest, value: Json) Error!Stamp {
    return (try keys.deriveKey(allocator, hash, value)).hash;
}

fn identity(allocator: Allocator, value: snapshot.Identity) Allocator.Error![]const u8 {
    return std.fmt.allocPrint(allocator, "{x}/{x}/{x}", .{ value.device, value.mount, value.inode });
}

fn coordinate(value: anytype) Error!i64 {
    return std.math.cast(u53, value) orelse error.ReceiptCoordinateOverflow;
}

fn rawDigest(allocator: Allocator, digest: ?[32]u8) Allocator.Error!Json {
    return if (digest) |raw| str(try allocator.dupe(u8, &std.fmt.bytesToHex(raw, .lower))) else .null;
}

fn str(value: []const u8) Json {
    return .{ .string = value };
}
