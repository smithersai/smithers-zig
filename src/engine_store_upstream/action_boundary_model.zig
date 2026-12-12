//! Durable preparation and pinned settled boundary evidence for ActionPersistence.
const std = @import("std");
const crypto = @import("../crypto.zig");
const rpc = @import("../rpc/json.zig");
const files = @import("../plan/file_set.zig");
const cache = @import("../step_cache/model.zig");
const runs = @import("../run_store_upstream.zig");
const cause = @import("action_cause.zig");
const provenance = @import("provenance.zig");

const Allocator = std.mem.Allocator;
const JSON = std.json.Value;
pub const Error = Allocator.Error || error{ InvalidBoundaryEvidence, BoundaryPreparationChanged, CopyBackEscrowChanged, GenerationChanged };
pub const preparation_member = "nativeBoundaryPreparation";
pub const escrow_member = "nativeCopyBackEscrow";

pub const Authority = struct { owner: runs.OwnerId, generation: u53 };

/// The handle names a reattachable host preparation. It is stored only in
/// private running-attempt metadata and is omitted from journal/cache records.
pub const Prepared = struct {
    generation: u53,
    descriptor_digest: [64]u8,
    handle: []const u8,
    read_set_verified: bool,
    mode: files.BoundaryMode = .hard,

    pub fn eql(left: Prepared, right: Prepared) bool {
        return left.generation == right.generation and left.mode == right.mode and left.read_set_verified == right.read_set_verified and
            same(&left.descriptor_digest, &right.descriptor_digest) and same(left.handle, right.handle);
    }

    pub fn valid(value: Prepared) bool {
        _ = crypto.parseDigest(&value.descriptor_digest) catch return false;
        return value.handle.len > 0 and value.handle.len <= 4096 and std.unicode.utf8ValidateSlice(value.handle) and
            std.mem.indexOfScalar(u8, value.handle, 0) == null;
    }

    pub fn copy(value: Prepared, allocator: Allocator) Allocator.Error!Prepared {
        var owned = value;
        owned.handle = try allocator.dupe(u8, value.handle);
        return owned;
    }

    pub fn encode(value: *const Prepared, allocator: Allocator) Error!JSON {
        if (!value.valid()) return error.InvalidBoundaryEvidence;
        var document = try provenance.object(allocator, &.{
            .{ "generation", .{ .integer = value.generation } },
            .{ "descriptorDigest", str(&value.descriptor_digest) },
            .{ "handle", str(value.handle) },
            .{ "readSetVerified", .{ .bool = value.read_set_verified } },
        });
        errdefer document.object.deinit(allocator);
        if (value.mode == .expected) try document.object.put(allocator, "boundaryMode", str("expected"));
        return document;
    }

    pub fn fromMeta(meta: JSON) Error!?Prepared {
        if (meta != .object) return error.InvalidBoundaryEvidence;
        const raw = meta.object.get(preparation_member) orelse return null;
        if (raw != .object) return error.InvalidBoundaryEvidence;
        const data = raw.object;
        const encoded_mode = data.get("boundaryMode");
        if (data.count() != @as(usize, if (encoded_mode == null) 4 else 5)) return error.InvalidBoundaryEvidence;
        const mode = if (encoded_mode) |value|
            std.meta.stringToEnum(files.BoundaryMode, text(value) orelse return error.InvalidBoundaryEvidence) orelse return error.InvalidBoundaryEvidence
        else
            .hard;
        const generation = rpc.integer(data.get("generation") orelse return error.InvalidBoundaryEvidence) catch return error.InvalidBoundaryEvidence;
        const descriptor = crypto.parseDigest(text(data.get("descriptorDigest")) orelse return error.InvalidBoundaryEvidence) catch return error.InvalidBoundaryEvidence;
        const verified = data.get("readSetVerified") orelse return error.InvalidBoundaryEvidence;
        if (verified != .bool) return error.InvalidBoundaryEvidence;
        const value: Prepared = .{
            .generation = std.math.cast(u53, generation) orelse return error.InvalidBoundaryEvidence,
            .descriptor_digest = descriptor,
            .handle = text(data.get("handle")) orelse return error.InvalidBoundaryEvidence,
            .read_set_verified = verified.bool,
            .mode = mode,
        };
        if (!value.valid()) return error.InvalidBoundaryEvidence;
        return value;
    }
};

pub const Plan = struct { authority: Authority, prepared: Prepared };

pub const CopyBackReference = struct {
    ticket: [64]u8,
    capsule_digest: [64]u8,

    pub fn sameOptional(left: ?CopyBackReference, right: ?CopyBackReference) bool {
        if (left) |bound| return if (right) |expected| same(&bound.ticket, &expected.ticket) and same(&bound.capsule_digest, &expected.capsule_digest) else false;
        return right == null;
    }

    pub fn fromMeta(meta: JSON) Error!?CopyBackReference {
        if (meta != .object) return error.InvalidBoundaryEvidence;
        const raw = meta.object.get(escrow_member) orelse return null;
        if (raw != .object or raw.object.count() != 3) return error.InvalidBoundaryEvidence;
        const version = raw.object.get("version") orelse return error.InvalidBoundaryEvidence;
        if (version != .integer or version.integer != 1) return error.InvalidBoundaryEvidence;
        return .{
            .ticket = crypto.parseDigest(text(raw.object.get("ticket")) orelse return error.InvalidBoundaryEvidence) catch return error.InvalidBoundaryEvidence,
            .capsule_digest = crypto.parseDigest(text(raw.object.get("capsuleDigest")) orelse return error.InvalidBoundaryEvidence) catch return error.InvalidBoundaryEvidence,
        };
    }

    pub fn encode(value: *const CopyBackReference, allocator: Allocator) Error!JSON {
        _ = crypto.parseDigest(&value.ticket) catch return error.InvalidBoundaryEvidence;
        _ = crypto.parseDigest(&value.capsule_digest) catch return error.InvalidBoundaryEvidence;
        return provenance.object(allocator, &.{
            .{ "version", .{ .integer = 1 } },
            .{ "ticket", str(&value.ticket) },
            .{ "capsuleDigest", str(&value.capsule_digest) },
        });
    }
};

pub const BindCopyBack = struct { authority: Authority, prepared: Prepared, reference: CopyBackReference };

pub const deviation_event = "flows.engine.expected-set-deviation";

pub const Deviation = struct {
    kind: Kind,
    paths: []const []const u8,
    /// A sandbox's isolated bundle can have a different identity from the
    /// settled boundary evidence that accompanies it.
    diff_identity: []const u8,

    pub const Kind = enum {
        expected_set_deviation,
        missing_declared_output,
        surviving_declared_removal,

        fn wire(kind: Kind) []const u8 {
            return switch (kind) {
                .expected_set_deviation => "ExpectedSetDeviation",
                .missing_declared_output => "MissingDeclaredOutput",
                .surviving_declared_removal => "SurvivingDeclaredRemoval",
            };
        }
    };

    pub fn encode(value: Deviation, allocator: Allocator) Error!JSON {
        if (!identity(value.diff_identity) or value.paths.len > 4096) return error.InvalidBoundaryEvidence;
        var paths: std.json.Array = .init(allocator);
        errdefer paths.deinit();
        for (value.paths) |path| {
            if (!validPathText(path)) return error.InvalidBoundaryEvidence;
            try paths.append(str(path));
        }
        return provenance.object(allocator, &.{
            .{ "_tag", str(value.kind.wire()) },
            .{ "paths", .{ .array = paths } },
            .{ "diffIdentity", str(value.diff_identity) },
        });
    }

    /// The returned path slice is owned by the scratch allocator. Strings
    /// borrow the input JSON, which must survive through the append.
    pub fn decode(value: JSON, allocator: Allocator) Error!Deviation {
        if (value != .object) return error.InvalidBoundaryEvidence;
        const tag = text(value.object.get("_tag")) orelse return error.InvalidBoundaryEvidence;
        const diff = text(value.object.get("diffIdentity")) orelse return error.InvalidBoundaryEvidence;
        if (!identity(diff)) return error.InvalidBoundaryEvidence;
        const list = value.object.get("paths") orelse return error.InvalidBoundaryEvidence;
        if (list != .array or list.array.items.len > 4096) return error.InvalidBoundaryEvidence;
        const kind: Kind = blk: {
            inline for (@typeInfo(Kind).@"enum".field_values) |number| {
                const candidate: Kind = @fromBackingInt(@intCast(number));
                if (same(tag, candidate.wire())) break :blk candidate;
            }
            return error.InvalidBoundaryEvidence;
        };
        const paths = try allocator.alloc([]const u8, list.array.items.len);
        errdefer allocator.free(paths);
        for (list.array.items, paths) |entry, *path| {
            path.* = text(entry) orelse return error.InvalidBoundaryEvidence;
            if (!validPathText(path.*)) return error.InvalidBoundaryEvidence;
        }
        return .{ .kind = kind, .paths = paths, .diff_identity = diff };
    }

    fn validPathText(path: []const u8) bool {
        return path.len <= 4096 and std.unicode.utf8ValidateSlice(path);
    }
};

pub const Evidence = struct {
    declared_outputs: JSON,
    diff_identity: []const u8,
    /// Missing flags are meaningful. They preserve an authoritative outcome
    /// with incomplete evidence and prevent shared-cache publication.
    proof: enum { partial, whole_tree, hermetic_reads, complete },
    deviation: ?Deviation = null,

    pub fn encode(value: Evidence, allocator: Allocator) Error!JSON {
        if (!identity(value.diff_identity)) return error.InvalidBoundaryEvidence;
        cache.validateJson(allocator, value.declared_outputs) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidBoundaryEvidence,
        };
        var document = try provenance.object(allocator, &.{
            .{ "declaredOutputs", value.declared_outputs },
            .{ "diffIdentity", str(value.diff_identity) },
        });
        errdefer document.object.deinit(allocator);
        if (value.proof == .whole_tree or value.proof == .complete)
            try document.object.put(allocator, "wholeTreeWritesVerified", .{ .bool = true });
        if (value.proof == .hermetic_reads or value.proof == .complete)
            try document.object.put(allocator, "hermeticReadsVerified", .{ .bool = true });
        if (value.deviation) |deviation|
            try document.object.put(allocator, "deviation", try deviation.encode(allocator));
        return document;
    }
};

pub const Refusal = struct {
    /// The persisted inert Effect Cause envelope from the boundary service.
    cause_json: []const u8,
};

pub const Completion = struct {
    authority: Authority,
    prepared: ?Prepared,
    escrow: ?CopyBackReference = null,
    result: union(enum) {
        success: struct { result_json: ?[]const u8, evidence: Evidence },
        refusal: Refusal,
        failed: []const u8,
        interrupted: struct { disposition: enum { parked, released, cancelled }, cause_json: []const u8 },
    },
};

pub const Fault = enum {
    unsupported_boundary,
    undeclared_read,
    undeclared_write,
    missing_declared_output,
    surviving_declared_removal,
    boundary_corruption,
    missing_artifact,

    pub fn hard(value: Fault) bool {
        return switch (value) {
            .undeclared_read, .undeclared_write, .missing_declared_output, .surviving_declared_removal => true,
            .unsupported_boundary, .boundary_corruption, .missing_artifact => false,
        };
    }
};

pub fn fault(reason: cause.Reason) ?Fault {
    if (reason.cause != .fail or reason.cause.fail != .object) return null;
    const fields = reason.cause.fail.object;
    const code = std.meta.stringToEnum(Fault, text(fields.get("code")) orelse return null) orelse return null;
    const tag = switch (code) {
        .unsupported_boundary => "@smthrs/engine-store/UnsupportedBoundary",
        .undeclared_read => "@smthrs/engine-store/UndeclaredRead",
        .undeclared_write => "@smthrs/engine-store/UndeclaredWrite",
        .missing_declared_output => "@smthrs/engine-store/MissingDeclaredOutput",
        .surviving_declared_removal => "@smthrs/engine-store/SurvivingDeclaredRemoval",
        .boundary_corruption => "@smthrs/engine-store/BoundaryCorruption",
        .missing_artifact => "@smthrs/engine-store/MissingArtifact",
    };
    return if (same(text(fields.get("_tag")) orelse return null, tag)) code else null;
}

fn identity(value: []const u8) bool {
    return value.len != 0 and value.len <= 16 * 1024 and std.unicode.utf8ValidateSlice(value);
}

fn text(value: ?JSON) ?[]const u8 {
    const item = value orelse return null;
    return if (item == .string) item.string else null;
}

fn str(value: []const u8) JSON {
    return .{ .string = value };
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
