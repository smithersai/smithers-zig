//! Pinned ActionPersistence pre-image metadata and EffectRecords payloads.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const db = @import("../database.zig");
const runs = @import("../run_store_upstream.zig");
const model = @import("../run_store_upstream/model.zig");
const attempt = @import("action_attempt.zig");
const history = @import("action_history.zig");
const provenance = @import("provenance.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = attempt.Error;

pub const Handle = union(enum) {
    undefined,
    /// An inert JSON value. Explicit null is the byte string `null`.
    json: []const u8,
};

pub const Snapshot = struct {
    commit_id: []const u8,
    operation_id: ?[]const u8 = null,

    pub fn valid(value: Snapshot) bool {
        return identity(value.commit_id) and if (value.operation_id) |id| identity(id) else true;
    }
};

pub const Crossing = enum { intended, parked, succeeded };
pub const Status = enum { intended, succeeded, unknown };

pub fn decodeHandle(value: Json, allocator: Allocator) Error!Handle {
    if (value != .object) return error.DecodeFailed;
    if (value.object.get("handle")) |handle| return .{ .json = try encode(allocator, handle) };
    return .undefined;
}

pub fn decodeSnapshot(value: Json) Error!?Snapshot {
    if (value != .object) return error.DecodeFailed;
    const commit = value.object.get("snapshotId") orelse {
        if (value.object.contains("snapshotOperationId")) return error.DecodeFailed;
        return null;
    };
    const snapshot: Snapshot = .{
        .commit_id = string(commit) orelse return error.DecodeFailed,
        .operation_id = if (value.object.get("snapshotOperationId")) |operation| string(operation) orelse return error.DecodeFailed else null,
    };
    if (!snapshot.valid()) return error.DecodeFailed;
    return snapshot;
}

pub fn setSnapshot(meta: *Json, allocator: Allocator, snapshot: Snapshot) Error!void {
    if (!snapshot.valid()) return error.InvalidAttempt;
    try meta.object.put(allocator, "snapshotId", .{ .string = snapshot.commit_id });
    if (snapshot.operation_id) |id| try meta.object.put(allocator, "snapshotOperationId", .{ .string = id });
}

/// Caller keeps the parsed document alive until its parent is serialized.
pub fn setHandle(meta: *Json, allocator: Allocator, handle: ?Json) Error!void {
    var wrapper: Json = .{ .object = .{} };
    if (handle) |value| try wrapper.object.put(allocator, "handle", value);
    try meta.object.put(allocator, "boundarySnapshot", wrapper);
}

pub fn decodeOwner(value: Json) Error!runs.OwnerId {
    if (value != .object) return error.DecodeFailed;
    const fields = value.object;
    const pid = fields.get("pid") orelse return error.DecodeFailed;
    if (pid != .integer or pid.integer <= 0) return error.DecodeFailed;
    const owner: runs.OwnerId = .{
        .host_id = string(fields.get("hostId")) orelse return error.DecodeFailed,
        .nonce = string(fields.get("nonce")) orelse return error.DecodeFailed,
        .pid = @intCast(pid.integer),
    };
    if (!model.validOwner(owner)) return error.DecodeFailed;
    return owner;
}

pub fn setOwner(meta: *Json, allocator: Allocator, owner: runs.OwnerId) Allocator.Error!void {
    return meta.object.put(allocator, "admittedBy", try provenance.object(allocator, &.{
        .{ "hostId", .{ .string = owner.host_id } },
        .{ "nonce", .{ .string = owner.nonce } },
        .{ "pid", .{ .integer = @intCast(owner.pid) } },
    }));
}

pub fn encode(allocator: Allocator, value: Json) Error![]const u8 {
    // AttemptStore applies JSON.stringify after detached admission.
    var document = try bounded.admit(allocator, value, .{
        .max_bytes = attempt.cause.max_bytes,
        .max_depth = 128,
        .max_members = 100_000,
        .max_nodes = 100_000,
    }, .{});
    defer document.deinit();
    if (document != .ok) return error.DecodeFailed;
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    bounded.writeAdmitted(&output.writer, document.ok.value) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    return output.toOwnedSlice();
}

pub fn snapshotEvent(sink: history.Sink, tx: *db.Transaction, allocator: Allocator, owner: runs.OwnerId, address: history.Address, snapshot: Snapshot) Error!void {
    const source = try std.fmt.allocPrint(allocator, "{s}:attempt:{s}:{d}:snapshot", .{ sink.source, &address.digest, address.number });
    const lineage = try provenance.journalLineage(allocator, address.run);
    var payload = try provenance.object(allocator, &.{
        .{ "runId", .{ .string = address.run } },
        .{ "stepKeyDigest", .{ .string = &address.digest } },
        .{ "attempt", .{ .integer = address.number } },
        .{ "snapshotId", .{ .string = snapshot.commit_id } },
    });
    if (snapshot.operation_id) |id| try payload.object.put(allocator, "operationId", .{ .string = id });
    _ = try sink.store.appendInTransaction(tx, allocator, .{
        .run_id = address.run,
        .source_id = source,
        .source_seq = 0,
        .event_type = "flows.engine.snapshot-identified",
        .payload = payload,
        .meta = try provenance.object(allocator, &.{.{ "lineageId", .{ .string = lineage } }}),
    }, .{ .owned = owner }, sink.services);
}

pub fn effectEvent(sink: history.Sink, tx: *db.Transaction, allocator: Allocator, owner: runs.OwnerId, address: history.Address, snapshot: Snapshot, kind: []const u8, key: ?[]const u8, status: Status, result: ?Json) Error!void {
    const id = try std.fmt.allocPrint(allocator, "{s}:{s}:{d}", .{ address.run, &address.digest, address.number });
    const source = try std.fmt.allocPrint(allocator, "{s}:effect:{s}:{s}", .{ sink.source, id, @tagName(status) });
    const lineage = try provenance.journalLineage(allocator, address.run);
    var payload = try provenance.object(allocator, &.{
        .{ "id", .{ .string = id } },
        .{ "kind", .{ .string = kind } },
        .{ "tier", .{ .string = "compensable" } },
        .{ "status", .{ .string = @tagName(status) } },
        .{ "runId", .{ .string = address.run } },
        .{ "lineageId", .{ .string = lineage } },
        .{ "attempt", .{ .integer = address.number } },
        .{ "durableBoundary", .{ .bool = true } },
        .{ "providerStream", .{ .bool = false } },
        .{ "changeId", .{ .string = snapshot.commit_id } },
    });
    if (key) |value| try payload.object.put(allocator, "idempotencyKey", .{ .string = value });
    if (result) |value| try payload.object.put(allocator, "output", value);
    _ = try sink.store.appendInTransaction(tx, allocator, .{
        .run_id = address.run,
        .source_id = source,
        .source_seq = 0,
        .event_type = provenance.effect_boundary,
        .payload = try provenance.object(allocator, &.{ .{ "version", .{ .integer = 1 } }, .{ "effect", payload } }),
        .meta = try provenance.object(allocator, &.{
            .{ "lineageId", .{ .string = lineage } },
            .{ "timeTravel", try provenance.object(allocator, &.{
                .{ "effectId", .{ .string = id } },
                .{ "kind", .{ .string = kind } },
                .{ "tier", .{ .string = "compensable" } },
                .{ "status", .{ .string = @tagName(status) } },
            }) },
        }),
    }, .{ .owned = owner }, sink.services);
}

pub fn string(value: ?Json) ?[]const u8 {
    const current = value orelse return null;
    return if (current == .string) current.string else null;
}

fn identity(value: []const u8) bool {
    if (value.len == 0 or value.len > 256) return false;
    for (value) |byte| if (!(std.ascii.isAlphanumeric(byte) or byte == '-' or byte == '_')) return false;
    return true;
}
