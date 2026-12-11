//! Durable stop receipts and offline verification of existing local checkpoints.
const std = @import("std");
const json = @import("../rpc/json.zig");
const crypto = @import("../crypto.zig");
const protocol = @import("protocol.zig");

const Allocator = protocol.Allocator;
const key_prefix = "sandbox-stop/receipt/";
const local_prefix = "local:";
pub const CheckpointKind = enum { pristine, sfs, snapshot, local };
pub const StopReceipt = struct {
    sandboxId: []const u8,
    operationId: []const u8,
    checkpointKind: CheckpointKind,
    checkpointId: []const u8,
    checkpointImage: ?[]const u8 = null,
    checkpointSize: ?u64 = null,
    computeStopped: bool = true,
};
pub const ComputeAbsentReceipt = struct {
    sandboxId: []const u8,
    operationId: []const u8,
    outcome: []const u8 = "compute-absent",
    computeStopped: bool = true,
    absenceVerified: bool = true,
    checkpointAvailable: bool = false,
};
pub const SandboxStopOutcome = union(enum) {
    checkpoint: StopReceipt,
    absent: ComputeAbsentReceipt,

    pub fn jsonStringify(outcome: SandboxStopOutcome, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (outcome) {
            .absent => |absent| try writer.write(absent),
            .checkpoint => |saved| {
                try writer.beginObject();
                try writer.objectField("sandboxId");
                try writer.write(saved.sandboxId);
                try writer.objectField("operationId");
                try writer.write(saved.operationId);
                try writer.objectField("checkpointKind");
                try writer.write(saved.checkpointKind);
                try writer.objectField("checkpointId");
                try writer.write(saved.checkpointId);
                if (saved.checkpointImage) |image| {
                    try writer.objectField("checkpointImage");
                    try writer.write(image);
                }
                if (saved.checkpointSize) |size| {
                    try writer.objectField("checkpointSize");
                    try writer.write(size);
                }
                try writer.objectField("computeStopped");
                try writer.write(saved.computeStopped);
                try writer.endObject();
            },
        }
    }
};

pub fn key(allocator: Allocator, operation: []const u8) protocol.StoreError![]u8 {
    if (!protocol.validOperation(operation)) return error.Corrupt;
    return std.fmt.allocPrint(allocator, "{s}{s}", .{ key_prefix, operation });
}

/// All returned text lives in the caller's arena. The projection never
/// includes draft files or any unrecognized storage fields.
pub fn decode(allocator: Allocator, raw: []const u8, sandbox: []const u8, operation: []const u8) protocol.StoreError!SandboxStopOutcome {
    if (!protocol.validId(sandbox) or !protocol.validOperation(operation)) return error.Corrupt;
    const document = try parse(allocator, raw, protocol.maximum_receipt_bytes);
    errdefer document.deinit();
    const record = json.object(document.value) catch return error.Corrupt;
    const sandbox_id = field(record, "sandboxId") orelse return error.Corrupt;
    const operation_id = field(record, "operationId") orelse return error.Corrupt;
    if (!protocol.equal(sandbox_id, sandbox) or !protocol.equal(operation_id, operation) or !flag(record, "computeStopped", true)) return error.Corrupt;
    if (protocol.equal(field(record, "outcome") orelse "", "compute-absent")) {
        if (!flag(record, "absenceVerified", true) or !flag(record, "checkpointAvailable", false)) return error.Corrupt;
        for ([_][]const u8{ "checkpointKind", "checkpointId", "checkpointImage", "checkpointSize" }) |name| {
            if (record.contains(name)) return error.Corrupt;
        }
        return .{ .absent = .{ .sandboxId = sandbox_id, .operationId = operation_id } };
    }
    if (flag(record, "checkpointAvailable", false)) return error.Corrupt;
    const kind = std.meta.stringToEnum(CheckpointKind, field(record, "checkpointKind") orelse return error.Corrupt) orelse return error.Corrupt;
    const checkpoint = field(record, "checkpointId") orelse return error.Corrupt;
    if (checkpoint.len == 0 or !utf16Within(checkpoint, 512)) return error.Corrupt;
    const image = field(record, "checkpointImage");
    const size = if (record.get("checkpointSize")) |value| positive(value) else null;
    if (kind == .snapshot and (image == null or image.?.len == 0 or size == null)) return error.Corrupt;
    return .{ .checkpoint = .{
        .sandboxId = sandbox_id,
        .operationId = operation_id,
        .checkpointKind = kind,
        .checkpointId = checkpoint,
        .checkpointImage = image,
        .checkpointSize = size,
    } };
}

/// Validates a supplied local manifest against the byte-exact durable receipt.
/// It reads no paths named in the document and returns no file metadata.
pub fn verifyLocal(allocator: Allocator, digester: crypto.Digest, receipt: StopReceipt, raw: []const u8) (protocol.StoreError || crypto.DigestError || error{CheckpointMismatch})!void {
    if (receipt.checkpointKind != .local or !receipt.computeStopped or
        !std.mem.startsWith(u8, receipt.checkpointId, local_prefix)) return error.CheckpointMismatch;
    const expected = crypto.parseDigest(receipt.checkpointId[local_prefix.len..]) catch return error.CheckpointMismatch;
    if (raw.len > protocol.maximum_read_bytes) return error.ResourceLimit;
    const observed = try digester.digest(raw);
    if (!std.crypto.timing_safe.eql([64]u8, observed, expected)) return error.CheckpointMismatch;
    const document = try parse(allocator, raw, protocol.maximum_read_bytes);
    defer document.deinit();
    const record = json.object(document.value) catch return error.Corrupt;
    if (positive(record.get("version") orelse .null) != 1) return error.Corrupt;
    if (!protocol.equal(field(record, "sandboxId") orelse "", receipt.sandboxId) or
        !protocol.equal(field(record, "operationId") orelse "", receipt.operationId)) return error.CheckpointMismatch;
    const entries = record.get("entries") orelse return error.Corrupt;
    if (entries != .array) return error.Corrupt;
    for (entries.array.items) |entry| {
        const item = json.object(entry) catch return error.Corrupt;
        const path = field(item, "path") orelse return error.Corrupt;
        if (!relativePath(path)) return error.Corrupt;
        const kind = std.meta.stringToEnum(EntryKind, field(item, "kind") orelse return error.Corrupt) orelse return error.Corrupt;
        _ = positive(item.get("mode") orelse .null) orelse return error.Corrupt;
        const size = positive(item.get("size") orelse .null) orelse return error.Corrupt;
        if (kind == .file or kind == .symlink) {
            _ = crypto.parseDigest(field(item, "sha256") orelse return error.Corrupt) catch return error.Corrupt;
        } else if (size != 0 or item.contains("sha256")) return error.Corrupt;
    }
}

const EntryKind = enum { dir, file, symlink, fifo, socket, @"character-device", @"block-device" };

fn relativePath(value: []const u8) bool {
    if (value.len == 0 or value[0] == '/' or std.mem.indexOfScalar(u8, value, 0) != null) return false;
    var parts = std.mem.splitScalar(u8, value, '/');
    while (parts.next()) |segment| {
        if (segment.len == 0 or protocol.equal(segment, ".") or protocol.equal(segment, "..")) return false;
    }
    return true;
}

fn parse(allocator: Allocator, raw: []const u8, limit: usize) protocol.StoreError!std.json.Parsed(protocol.Json) {
    return json.parse(allocator, raw, .{ .max_frame = limit, .max_depth = 12, .max_tokens = 250_000 }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.ResourceLimit => error.ResourceLimit,
        else => error.Corrupt,
    };
}

fn field(record: json.Object, label: []const u8) ?[]const u8 {
    return json.field(record, label) catch null;
}

fn flag(record: json.Object, label: []const u8, expected: bool) bool {
    const value = record.get(label) orelse return false;
    return value == .bool and value.bool == expected;
}

fn positive(value: protocol.Json) ?u64 {
    const n = json.integer(value) catch return null;
    return std.math.cast(u64, n);
}

fn utf16Within(bytes: []const u8, limit: usize) bool {
    const view = std.unicode.Utf8View.init(bytes) catch return false;
    var chars = view.iterator();
    var n: usize = 0;
    while (chars.nextCodepoint()) |char| {
        n += if (char > 0xffff) @as(usize, 2) else 1;
        if (n > limit) return false;
    }
    return true;
}
