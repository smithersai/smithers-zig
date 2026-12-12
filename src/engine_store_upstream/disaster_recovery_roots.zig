//! Artifact addresses and migration receipts from one frozen SQL snapshot.
const std = @import("std");
const artifact = @import("../artifacts/store.zig");
const db = @import("../database.zig");
const model = @import("disaster_recovery_model.zig");
const Ladder = @import("disaster_recovery_fence.zig").Ladder;

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = model.Error;
pub const DecodeError = Allocator.Error || error{ArtifactRootDecodeError};
pub const Addresses = std.AutoHashMapUnmanaged(artifact.Digest, void);

pub const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    migrations: []const model.AppliedMigration,
    artifacts: Addresses,

    pub fn deinit(snapshot: *Snapshot) void {
        snapshot.arena.deinit();
        snapshot.* = undefined;
    }
};

pub fn inspect(allocator: Allocator, writer: *db.DurableWriter) Error!Snapshot {
    var snapshot: Snapshot = .{ .arena = .init(allocator), .migrations = &.{}, .artifacts = .empty };
    errdefer snapshot.deinit();
    var inspection: Inspection = .{ .snapshot = &snapshot };
    writer.readSnapshot(.{ .context = &inspection, .run = Inspection.apply }) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |specific| return specific,
        error.InvalidStatement => return if (inspection.corrupt) error.SnapshotIncomplete else error.Sql,
        else => return error.Sql,
    };
    return snapshot;
}

/// Add a durable root row. The caller owns the live set; JSON and its
/// traversal storage are released after each row.
pub fn addRow(
    roots: *Addresses,
    allocator: Allocator,
    scratch_allocator: Allocator,
    meta: []const u8,
    checkpoint: ?[]const u8,
) DecodeError!void {
    var scratch: std.heap.ArenaAllocator = .init(scratch_allocator);
    defer scratch.deinit();
    try metadata(roots, allocator, scratch.allocator(), meta);
    if (checkpoint) |bytes| try checkpointRoots(roots, allocator, scratch.allocator(), bytes);
}

const Inspection = struct {
    snapshot: *Snapshot,
    corrupt: bool = false,

    fn apply(ctx: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const inspection: *Inspection = @ptrCast(@alignCast(ctx orelse return error.InvalidStatement));
        const arena = inspection.snapshot.arena.allocator();
        inspection.snapshot.migrations = try Ladder.load(tx, arena);
        _ = try tx.execute("SELECT meta_json FROM flows_step_cache", &.{}, .{ .context = inspection, .row = cacheRow });
        _ = try tx.execute("SELECT meta_json,checkpoint_json FROM flows_attempts", &.{}, .{ .context = inspection, .row = attemptRow });
    }

    fn cacheRow(ctx: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const inspection: *Inspection = @ptrCast(@alignCast(ctx orelse return error.InvalidStatement));
        if (fields.len != 1 or fields[0].value != .text) return inspection.refuse(error.ArtifactRootDecodeError);
        inspection.scan(fields[0].value.text, null) catch |err| return inspection.refuse(err);
    }

    fn attemptRow(ctx: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const inspection: *Inspection = @ptrCast(@alignCast(ctx orelse return error.InvalidStatement));
        if (fields.len != 2 or fields[0].value != .text) return inspection.refuse(error.ArtifactRootDecodeError);
        const checkpoint = switch (fields[1].value) {
            .null => null,
            .text => |text| text,
            else => return inspection.refuse(error.ArtifactRootDecodeError),
        };
        inspection.scan(fields[0].value.text, checkpoint) catch |err| return inspection.refuse(err);
    }

    fn scan(inspection: *Inspection, meta: []const u8, checkpoint: ?[]const u8) DecodeError!void {
        try addRow(&inspection.snapshot.artifacts, inspection.snapshot.arena.allocator(), inspection.snapshot.arena.child_allocator, meta, checkpoint);
    }

    fn refuse(inspection: *Inspection, err: DecodeError) db.DatabaseError {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        inspection.corrupt = true;
        return error.InvalidStatement;
    }
};

fn metadata(roots: *Addresses, arena: Allocator, scratch: Allocator, bytes: []const u8) DecodeError!void {
    const value = try parse(scratch, bytes);
    if (value != .object) return;
    const boundary = value.object.get("boundary") orelse return;
    if (boundary != .object or !nonempty(boundary.object.get("diffIdentity"))) return error.ArtifactRootDecodeError;
    const outputs = boundary.object.get("declaredOutputs") orelse return error.ArtifactRootDecodeError;
    for ([_][]const u8{ "wholeTreeWritesVerified", "hermeticReadsVerified" }) |field| {
        if (boundary.object.get(field)) |flag| {
            if (flag != .bool or !flag.bool) return error.ArtifactRootDecodeError;
        }
    }
    if (boundary.object.get("deviation")) |deviation| {
        if (!validDeviation(deviation)) return error.ArtifactRootDecodeError;
    }
    if (outputs != .object) return;
    const files = outputs.object.get("outputs") orelse return;
    if (files != .array) return;
    if (outputs.object.get("trees")) |trees| {
        if (trees != .array) return;
        for (trees.array.items) |tree| {
            if (tree != .object or !isText(tree.object.get("path")) or !isText(tree.object.get("identity"))) return;
        }
    }
    // Foreign MaterializedOutputs are opaque. A partially decodable object
    // contributes no addresses, matching the pinned aggregate schema.
    for (files.array.items) |item| {
        if (item != .object or !isText(item.object.get("path"))) return;
        const stored = item.object.get("digest") orelse return;
        if (stored != .null and address(stored) == null) return;
        if (item.object.get("sizeBytes")) |size| if (size != .float and size != .integer) return;
        if (item.object.get("content")) |content| if (content != .string) return;
    }
    for (files.array.items) |item| {
        if (item.object.contains("content")) continue;
        if (address(item.object.get("digest").?)) |digest| try roots.put(arena, digest, {});
    }
}

fn checkpointRoots(roots: *Addresses, arena: Allocator, scratch: Allocator, bytes: []const u8) DecodeError!void {
    var queue: std.ArrayList(Json) = .empty;
    defer queue.deinit(scratch);
    try queue.append(scratch, try parse(scratch, bytes));
    while (queue.pop()) |value| switch (value) {
        .string => if (address(value)) |digest| try roots.put(arena, digest, {}),
        .array => |array| try queue.appendSlice(scratch, array.items),
        .object => |object| try queue.appendSlice(scratch, object.values()),
        else => {},
    };
}

fn validDeviation(value: Json) bool {
    if (value != .object or !nonempty(value.object.get("diffIdentity"))) return false;
    const tag = value.object.get("_tag") orelse return false;
    if (tag != .string) return false;
    if (!std.mem.eql(u8, tag.string, "ExpectedSetDeviation") and
        !std.mem.eql(u8, tag.string, "MissingDeclaredOutput") and
        !std.mem.eql(u8, tag.string, "SurvivingDeclaredRemoval")) return false;
    const paths = value.object.get("paths") orelse return false;
    if (paths != .array) return false;
    for (paths.array.items) |path| if (path != .string) return false;
    return true;
}

fn address(value: Json) ?artifact.Digest {
    if (value != .string) return null;
    return artifact.Digest.parse(value.string) catch null;
}

fn nonempty(value: ?Json) bool {
    const text = value orelse return false;
    return text == .string and text.string.len != 0;
}

fn isText(value: ?Json) bool {
    const text = value orelse return false;
    return text == .string;
}

fn parse(arena: Allocator, bytes: []const u8) DecodeError!Json {
    return std.json.parseFromSliceLeaky(Json, arena, bytes, .{ .duplicate_field_behavior = .use_last }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ArtifactRootDecodeError,
    };
}

test "backup roots collect blob references and addresses in opaque checkpoints" {
    var storage: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer storage.deinit();
    const arena = storage.allocator();
    var roots: Addresses = .empty;
    const blob = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const inline_blob = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const checkpoint_blob = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const recorded = "{\"boundary\":{\"diffIdentity\":\"id\",\"declaredOutputs\":{\"outputs\":[" ++
        "{\"path\":\"a\",\"digest\":\"" ++ blob ++ "\"}," ++
        "{\"path\":\"b\",\"digest\":\"" ++ inline_blob ++ "\",\"content\":\"YWJj\"}]}}}";
    try metadata(&roots, arena, arena, recorded);
    try checkpointRoots(&roots, arena, arena, "[null,{\"recovery\":[\"" ++ checkpoint_blob ++ "\"]}]");
    try std.testing.expectEqual(@as(usize, 2), roots.count());
    try std.testing.expect(roots.contains(try artifact.Digest.parse(blob)));
    try std.testing.expect(roots.contains(try artifact.Digest.parse(checkpoint_blob)));
    try std.testing.expectError(error.ArtifactRootDecodeError, metadata(&roots, arena, arena, "{\"boundary\":{\"diffIdentity\":\"id\"}}"));
    try std.testing.expectError(error.ArtifactRootDecodeError, checkpointRoots(&roots, arena, arena, "["));
}
