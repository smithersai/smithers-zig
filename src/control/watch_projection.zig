//! Pinned Control Watch lineage and notification-delivery expansion.
const std = @import("std");
const json = @import("../rpc/json.zig");
const journal = @import("../journal.zig");
const redaction = @import("../journal/redaction.zig");

pub const Cursor = struct {
    sequence: journal.Seq,
    offset: ?u64 = null,

    pub fn valid(cursor: Cursor) bool {
        return cursor.sequence <= journal.max_sequence and
            (cursor.offset == null or cursor.offset.? <= journal.max_sequence);
    }
};

pub const Lineage = struct {
    runId: []const u8,
    parentRunId: []const u8,
    lineageId: ?[]const u8 = null,
    roundOrdinal: ?u64 = null,
    origin: enum { child, fork, continuation },
};
pub const Delivery = struct { runId: []const u8, messageId: []const u8, boundary: []const u8 };

pub const Payload = union(enum) {
    raw: json.Json,
    lineage: Lineage,
    delivery: Delivery,

    pub fn jsonStringify(payload: Payload, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (payload) {
            inline else => |value| try stream.write(value),
        }
    }
};

pub const Event = struct {
    cursor: Cursor,
    sequence: journal.Seq,
    kind: []const u8,
    runId: []const u8,
    occurredAt: u64,
    payload: Payload,
};

pub const Expansion = struct {
    entry: journal.Entry,
    document: std.json.Parsed(json.Json),
    lineage: ?Lineage = null,
    boundary: []const u8 = "",
    ids: []const json.Json = &.{},
    count: usize = 1,
    offset: usize = 0,
    message: usize = 0,

    pub fn init(allocator: std.mem.Allocator, entry: journal.Entry, cursor: ?Cursor, max_bytes: usize) json.DecodeError!Expansion {
        const doc = try json.parse(allocator, entry.payload_json, .{
            .max_frame = max_bytes,
            .max_depth = redaction.max_depth + 1,
            .max_tokens = max_bytes,
        });
        var expansion: Expansion = .{ .entry = entry, .document = doc };
        if (doc.value == .object) {
            const record = doc.value.object;
            expansion.lineage = deriveLineage(entry, record);
            if (expansion.lineage != null) expansion.count += 1;
            if (std.mem.eql(u8, entry.event_type, "flows/notifications/Promoted")) {
                if (record.get("boundary")) |boundary| {
                    if (record.get("ids")) |ids| {
                        if (boundary == .string and ids == .array) {
                            expansion.boundary = boundary.string;
                            expansion.ids = ids.array.items;
                            for (expansion.ids) |id| {
                                if (id == .string) expansion.count += 1;
                            }
                        }
                    }
                }
            }
        }
        if (cursor) |checkpoint| {
            if (checkpoint.sequence == entry.seq) {
                if (checkpoint.offset) |offset| {
                    var skip: u64 = 0;
                    while (skip <= offset) : (skip += 1) {
                        if (expansion.next() == null) break;
                    }
                }
            }
        }
        return expansion;
    }

    pub fn deinit(expansion: *Expansion) void {
        expansion.document.deinit();
        expansion.* = undefined;
    }

    pub fn next(expansion: *Expansion) ?Event {
        const index = expansion.offset;
        if (index >= expansion.count) return null;
        const entry = expansion.entry;
        var result: Event = .{
            .cursor = .{ .sequence = entry.seq, .offset = if (index + 1 == expansion.count) null else index },
            .sequence = entry.seq,
            .kind = entry.event_type,
            .runId = entry.run_id,
            .occurredAt = entry.emitted_at_ms,
            .payload = .{ .raw = expansion.document.value },
        };
        expansion.offset += 1;
        if (index == 0) return result;
        if (index == 1) {
            if (expansion.lineage) |lineage| {
                result.kind = "control.run.lineage";
                result.payload = .{ .lineage = lineage };
                return result;
            }
        }
        while (expansion.message < expansion.ids.len) {
            const member = expansion.ids[expansion.message];
            expansion.message += 1;
            if (member != .string) continue;
            result.kind = "control.steer.delivered";
            result.payload = .{ .delivery = .{ .runId = entry.run_id, .messageId = member.string, .boundary = expansion.boundary } };
            return result;
        }
        return null;
    }
};

fn deriveLineage(entry: journal.Entry, record: json.Object) ?Lineage {
    if (std.mem.eql(u8, entry.event_type, "flows.time-travel.fork-created")) {
        return .{ .runId = entry.run_id, .parentRunId = text(record, "parentRunId") orelse return null, .origin = .fork };
    }
    if (!std.mem.eql(u8, entry.event_type, "flows.engine.run-decision")) return null;
    const decision = text(record, "decision") orelse return null;
    const round = ordinal(record.get("roundOrdinal") orelse .null);
    if (std.mem.eql(u8, decision, "created")) {
        if ((round orelse 0) > 0) return null;
        return .{ .runId = entry.run_id, .parentRunId = text(record, "parentExecutionId") orelse return null, .origin = .child };
    }
    if (!std.mem.eql(u8, decision, "handed-off")) return null;
    return .{
        .runId = text(record, "nextExecutionId") orelse return null,
        .parentRunId = entry.run_id,
        .lineageId = text(record, "lineageId"),
        .roundOrdinal = round,
        .origin = if ((round orelse 0) > 0) .continuation else .child,
    };
}

fn text(record: json.Object, field: []const u8) ?[]const u8 {
    const value = record.get(field) orelse return null;
    if (value != .string or value.string.len == 0) return null;
    return value.string;
}

fn ordinal(value: json.Json) ?u64 {
    const number = json.integer(value) catch return null;
    if (number < 0) return null;
    return @intCast(number);
}
