//! Versioned sync wire models, including public snapshot identities.
const std = @import("std");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");
const canonical = @import("../canonical.zig");

pub const version: i64 = 1;
pub const max_read_limit = 1024;
pub const max_subscribe_credit = 4096;
pub const default_max_frame_bytes = 2 * 1024 * 1024;
pub const Seq = journal.Seq;
pub const RunId = journal.RunId;
pub const Json = json.Json;
pub const ShapeError = error{InvalidPayload};

pub const ErrorCode = enum {
    invalid_request,
    unsupported,
    unauthorized,
    not_found,
    backpressure,
    frame_too_large,
    decode_failed,
    transport_failed,
    protocol_violation,
    lineage_changed,
    compacted,
    closed,
    unknown,
};

pub const SyncError = struct {
    pub const tag = "@smthrs/sync/SyncError";

    code: ErrorCode,
    message: []const u8,
    cause: ?[]const u8 = null,
    resync: ?Resync = null,
    rewind: ?Rewind = null,

    pub fn jsonStringify(err: SyncError, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try field(stream, "_tag", tag);
        try field(stream, "code", err.code);
        try field(stream, "message", err.message);
        if (err.cause) |cause| try field(stream, "cause", cause);
        if (err.resync) |resync| try field(stream, "resync", resync);
        if (err.rewind) |rewind| try field(stream, "rewind", rewind);
        try stream.endObject();
    }
};

pub const SyncGapError = struct {
    pub const tag = "@smthrs/sync/SyncGapError";

    run_id: RunId,
    expected_from: Seq,
    received_from: Seq,

    pub fn jsonStringify(err: SyncGapError, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.write(.{
            ._tag = tag,
            .runId = err.run_id,
            .expectedFrom = err.expected_from,
            .receivedFrom = err.received_from,
        });
    }
};

pub const Scope = union(enum) {
    workspace,
    run: RunId,

    pub fn validate(scope: Scope) ShapeError!void {
        if (scope == .run) try validateRunId(scope.run);
    }

    pub fn covers(scope: Scope, run_id: RunId) bool {
        return scope == .workspace or std.mem.eql(u8, scope.run, run_id);
    }

    pub fn decode(value: Json) ShapeError!Scope {
        const object = try json.object(value);
        const tag = try json.field(object, "_tag");
        if (std.mem.eql(u8, tag, "Workspace")) return .workspace;
        if (!std.mem.eql(u8, tag, "Run")) return error.InvalidPayload;
        const scope: Scope = .{ .run = try json.field(object, "runId") };
        try scope.validate();
        return scope;
    }

    pub fn jsonStringify(scope: Scope, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (scope) {
            .workspace => try stream.write(.{ ._tag = "Workspace" }),
            .run => |run| try stream.write(.{ ._tag = "Run", .runId = run }),
        }
    }
};

pub const RunCursor = struct {
    run_id: RunId,
    after_seq: Seq,
    generation: ?u64 = null,

    pub fn validate(cursor: RunCursor) ShapeError!void {
        try validateRunId(cursor.run_id);
        try validateSeq(cursor.after_seq);
        if (cursor.generation) |generation| try validateGeneration(generation);
    }

    pub fn decode(value: Json) ShapeError!RunCursor {
        const object = try json.object(value);
        const generation = if (object.get("generation")) |raw| try natur(raw) else null;
        const cursor: RunCursor = .{
            .run_id = try json.field(object, "runId"),
            .after_seq = try json.natur(object, "afterSeq"),
            .generation = generation,
        };
        try cursor.validate();
        return cursor;
    }

    pub fn jsonStringify(cursor: RunCursor, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try field(stream, "runId", cursor.run_id);
        try field(stream, "afterSeq", cursor.after_seq);
        if (cursor.generation) |generation| try field(stream, "generation", generation);
        try stream.endObject();
    }
};

pub const ServerCursor = struct {
    run_id: RunId,
    after_seq: Seq,
    generation: u64,

    pub fn asRunCursor(cursor: ServerCursor) RunCursor {
        return .{ .run_id = cursor.run_id, .after_seq = cursor.after_seq, .generation = cursor.generation };
    }

    pub fn jsonStringify(cursor: ServerCursor, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.write(cursor.asRunCursor());
    }
};

pub const Progress = struct {
    delivered: []const RunCursor = &.{},
    applied: []const RunCursor = &.{},
};

pub const Rewind = struct {
    run_id: RunId,
    generation: u64,
    after_seq: i64,

    pub fn jsonStringify(rewind: Rewind, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.write(.{
            .runId = rewind.run_id,
            .generation = rewind.generation,
            .afterSeq = rewind.after_seq,
        });
    }
};

pub const Resync = struct {
    run_id: RunId,
    checkpoint_seq: Seq,
    generation: ?u64 = null,

    pub fn validate(resync: Resync) ShapeError!void {
        try validateRunId(resync.run_id);
        try validateSeq(resync.checkpoint_seq);
        if (resync.generation) |generation| try validateGeneration(generation);
    }

    pub fn jsonStringify(resync: Resync, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try field(stream, "runId", resync.run_id);
        try field(stream, "checkpointSeq", resync.checkpoint_seq);
        if (resync.generation) |generation| try field(stream, "generation", generation);
        try stream.endObject();
    }
};

pub const ShareCapability = struct {
    claims: Claims,
    signature: []const u8,

    pub const Claims = struct {
        kid: []const u8,
        branchId: []const u8,
        capabilityId: []const u8,
        access: Access,
        issuedAtMs: u64,
        expiresAtMs: u64,
    };
    pub const Access = enum { read, write };

    pub fn decode(value: Json) ShapeError!ShareCapability {
        const outer = try json.object(value);
        const claims = try json.object(try json.require(outer, "claims"));
        const access = std.meta.stringToEnum(Access, try json.field(claims, "access")) orelse
            return error.InvalidPayload;
        const capability: ShareCapability = .{
            .claims = .{
                .kid = try json.field(claims, "kid"),
                .branchId = try json.field(claims, "branchId"),
                .capabilityId = try json.field(claims, "capabilityId"),
                .access = access,
                .issuedAtMs = try json.natur(claims, "issuedAtMs"),
                .expiresAtMs = try json.natur(claims, "expiresAtMs"),
            },
            .signature = try json.field(outer, "signature"),
        };
        try capability.validate();
        return capability;
    }

    pub fn validate(capability: ShareCapability) ShapeError!void {
        const claims = capability.claims;
        for ([_][]const u8{ claims.kid, claims.branchId, claims.capabilityId }) |text| {
            if (text.len == 0 or !std.unicode.utf8ValidateSlice(text)) return error.InvalidPayload;
        }
        if (!std.unicode.utf8ValidateSlice(capability.signature)) return error.InvalidPayload;
        try validateGeneration(claims.issuedAtMs);
        try validateGeneration(claims.expiresAtMs);
    }

    fn clone(capability: ShareCapability, allocator: std.mem.Allocator) std.mem.Allocator.Error!ShareCapability {
        var copy = capability;
        copy.signature = try allocator.dupe(u8, copy.signature);
        copy.claims.kid = try allocator.dupe(u8, copy.claims.kid);
        copy.claims.branchId = try allocator.dupe(u8, copy.claims.branchId);
        copy.claims.capabilityId = try allocator.dupe(u8, copy.claims.capabilityId);
        return copy;
    }
};

pub const Identity = struct {
    protocol_version: i64 = version,
    run_id: RunId,
    lineage_id: []const u8,
    projection: []const u8,
    projection_version: u64,

    pub fn validate(identity: Identity) ShapeError!void {
        if (identity.protocol_version < -json.max_safe_integer or identity.protocol_version > json.max_safe_integer)
            return error.InvalidPayload;
        try validateRunId(identity.run_id);
        try textLength(identity.lineage_id, 512);
        try textLength(identity.projection, 128);
        if (identity.projection_version == 0 or identity.projection_version > journal.max_sequence)
            return error.InvalidPayload;
    }

    pub fn eql(left: Identity, right: Identity) bool {
        return left.protocol_version == right.protocol_version and
            left.projection_version == right.projection_version and
            std.mem.eql(u8, left.run_id, right.run_id) and
            std.mem.eql(u8, left.lineage_id, right.lineage_id) and
            std.mem.eql(u8, left.projection, right.projection);
    }

    /// Uses a caller-owned arena.
    pub fn clone(identity: Identity, allocator: std.mem.Allocator) std.mem.Allocator.Error!Identity {
        var copy = identity;
        copy.run_id = try allocator.dupe(u8, copy.run_id);
        copy.lineage_id = try allocator.dupe(u8, copy.lineage_id);
        copy.projection = try allocator.dupe(u8, copy.projection);
        return copy;
    }

    fn writeFields(identity: Identity, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try field(stream, "protocolVersion", identity.protocol_version);
        try field(stream, "runId", identity.run_id);
        try field(stream, "lineageId", identity.lineage_id);
        try field(stream, "projection", identity.projection);
        try field(stream, "projectionVersion", identity.projection_version);
    }
};

pub const SnapshotRequest = struct {
    identity: Identity,
    at_least_seq: Seq,
    capability: ?ShareCapability = null,

    pub fn validate(request: SnapshotRequest) ShapeError!void {
        try request.identity.validate();
        try validateSeq(request.at_least_seq);
        if (request.capability) |capability| try capability.validate();
    }

    /// Uses a caller-owned arena.
    pub fn clone(request: SnapshotRequest, allocator: std.mem.Allocator) std.mem.Allocator.Error!SnapshotRequest {
        return .{
            .identity = try request.identity.clone(allocator),
            .at_least_seq = request.at_least_seq,
            .capability = if (request.capability) |capability| try capability.clone(allocator) else null,
        };
    }

    pub fn decode(allocator: std.mem.Allocator, text: []const u8) json.DecodeError!std.json.Parsed(SnapshotRequest) {
        const wire = try json.parseTyped(WireRequest, allocator, text, .{}, false);
        errdefer wire.deinit();
        const value: SnapshotRequest = .{
            .identity = fromWire(wire.value),
            .at_least_seq = wire.value.atLeastSeq,
            .capability = wire.value.capability,
        };
        try value.validate();
        return .{ .arena = wire.arena, .value = value };
    }

    pub fn jsonStringify(request: SnapshotRequest, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try request.identity.writeFields(stream);
        try field(stream, "atLeastSeq", request.at_least_seq);
        if (request.capability) |capability| try field(stream, "capability", capability);
        try stream.endObject();
    }
};

pub const Snapshot = struct {
    identity: Identity,
    seq: Seq,
    state: Json,

    pub fn validate(snapshot: Snapshot) ShapeError!void {
        try snapshot.identity.validate();
        try validateSeq(snapshot.seq);
    }

    pub fn decode(
        allocator: std.mem.Allocator,
        text: []const u8,
        limits: json.Limits,
    ) json.DecodeError!std.json.Parsed(Snapshot) {
        const wire = try json.parseTyped(WireSnapshot, allocator, text, limits, false);
        errdefer wire.deinit();
        const value: Snapshot = .{ .identity = fromWire(wire.value), .seq = wire.value.seq, .state = wire.value.state };
        try value.validate();
        return .{ .arena = wire.arena, .value = value };
    }

    pub fn write(
        snapshot: Snapshot,
        allocator: std.mem.Allocator,
        writer: *std.Io.Writer,
    ) canonical.CanonicalError!void {
        var stream: std.json.Stringify = .{ .writer = writer };
        try stream.beginObject();
        try snapshot.identity.writeFields(&stream);
        try field(&stream, "seq", snapshot.seq);
        try stream.objectField("state");
        try stream.beginWriteRaw();
        try canonical.write(allocator, writer, snapshot.state);
        stream.endWriteRaw();
        try stream.endObject();
    }
};

const WireRequest = struct {
    protocolVersion: i64,
    runId: RunId,
    lineageId: []const u8,
    projection: []const u8,
    projectionVersion: u64,
    atLeastSeq: Seq,
    capability: ?ShareCapability = null,
};

const WireSnapshot = struct {
    protocolVersion: i64,
    runId: RunId,
    lineageId: []const u8,
    projection: []const u8,
    projectionVersion: u64,
    seq: Seq,
    state: Json,
};

fn fromWire(wire: anytype) Identity {
    return .{
        .protocol_version = wire.protocolVersion,
        .run_id = wire.runId,
        .lineage_id = wire.lineageId,
        .projection = wire.projection,
        .projection_version = wire.projectionVersion,
    };
}

pub fn validateRunId(text: RunId) ShapeError!void {
    try textLength(text, 1024);
    if (std.mem.findScalar(u8, text, 0) != null) return error.InvalidPayload;
}

pub fn validateSeq(seq: Seq) ShapeError!void {
    if (seq > journal.max_sequence) return error.InvalidPayload;
}

pub fn validateGeneration(generation: u64) ShapeError!void {
    if (generation > json.max_safe_integer) return error.InvalidPayload;
}

fn textLength(text: []const u8, max: usize) ShapeError!void {
    const len = json.utf16Length(text) orelse return error.InvalidPayload;
    if (len == 0 or len > max) return error.InvalidPayload;
}

fn natur(value: Json) ShapeError!u64 {
    const int = try json.integer(value);
    return if (int < 0) error.InvalidPayload else @intCast(int);
}

pub fn field(stream: *std.json.Stringify, name: []const u8, value: anytype) std.Io.Writer.Error!void {
    try stream.objectField(name);
    try stream.write(value);
}

test "snapshot wire request accepts other versions and rejects unknown and coerced fields" {
    const allocator = std.testing.allocator;
    const body = "{\"protocolVersion\":2,\"runId\":\"run\",\"lineageId\":\"line\",\"projection\":\"summary\"," ++
        "\"projectionVersion\":1,\"atLeastSeq\":2";
    const request = try SnapshotRequest.decode(allocator, body ++ "}");
    defer request.deinit();
    try std.testing.expectEqual(@as(i64, 2), request.value.identity.protocol_version);
    try std.testing.expectEqual(@as(u64, 2), request.value.at_least_seq);
    try std.testing.expectError(error.InvalidPayload, SnapshotRequest.decode(allocator, body ++ ",\"extra\":1}"));
    const invalid = "{\"protocolVersion\":\"1\",\"runId\":\"run\",\"lineageId\":\"line\",\"projection\":\"summary\"," ++
        "\"projectionVersion\":1,\"atLeastSeq\":2}";
    try std.testing.expectError(error.InvalidPayload, SnapshotRequest.decode(allocator, invalid));
}
