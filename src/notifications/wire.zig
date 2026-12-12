//! Journal wire vocabulary and admission validation.
const std = @import("std");
const model = @import("model.zig");
const journal = @import("../journal.zig");
const ids = @import("../journal/model.zig");
const json = @import("../rpc/json.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");

const Allocator = std.mem.Allocator;
const Error = model.Error;
const Json = std.json.Value;
const Notification = model.Notification;
const max_units = 1_048_576;
const max_depth = 256;
pub const admitted_type = "flows/notifications/Admitted";
pub const promoted_type = "flows/notifications/Promoted";
pub const types = [_][]const u8{ admitted_type, promoted_type };
pub const admission_prefix = "/notifications/admission/";
pub const drain_prefix = "/notifications/drain/";

pub const Admitted = struct {
    notification: Notification,
    decision: model.AdmissionDecision,
    fingerprint: ?[]const u8 = null,
    identity_fingerprint: ?[]const u8 = null,
    version: ?u64 = null,
};
pub const Promoted = struct {
    boundary: []const u8,
    target_lineage_id: []const u8,
    ids: []const []const u8,
    chain_cutoff_seq: ?journal.Seq = null,
};
pub const Event = union(enum) { admitted: Admitted, promoted: Promoted };

pub fn invalid(detail: ?*model.Diagnostic, path: ?[]const u8) Error {
    if (detail) |out| out.path = path;
    return error.NotificationInvalid;
}

pub fn validId(value: []const u8) bool {
    _ = ids.identifierLength(value) catch return false;
    return true;
}

pub fn admissionSource(allocator: Allocator, id: []const u8) Error![]const u8 {
    return std.mem.concat(allocator, u8, &.{ admission_prefix, id });
}

pub fn drainSource(allocator: Allocator, lineage: []const u8, boundary: []const u8, detail: ?*model.Diagnostic) Error![]const u8 {
    if (!validId(lineage)) return invalid(detail, "targetLineageId");
    if (!validId(boundary)) return invalid(detail, "boundary");
    const left = encodedLength(lineage);
    const right = encodedLength(boundary);
    const room = ids.max_identifier_length - drain_prefix.len - 1;
    if (left >= room) return invalid(detail, "targetLineageId");
    if (right >= room) return invalid(detail, "boundary");
    if (left + right > room) return invalid(detail, null);
    const result = try allocator.alloc(u8, drain_prefix.len + left + 1 + right);
    @memcpy(result[0..drain_prefix.len], drain_prefix);
    const slash = drain_prefix.len + left;
    encodeComponent(result[drain_prefix.len..slash], lineage);
    result[slash] = '/';
    encodeComponent(result[slash + 1 ..], boundary);
    return result;
}

fn unescaped(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.indexOfScalar(u8, "-_.!~*'()", byte) != null;
}

fn encodedLength(text: []const u8) usize {
    var count: usize = 0;
    for (text) |byte| count += if (unescaped(byte)) @as(usize, 1) else 3;
    return count;
}

fn encodeComponent(encoded: []u8, text: []const u8) void {
    const digits = "0123456789ABCDEF";
    var cursor: usize = 0;
    for (text) |byte| {
        if (unescaped(byte)) {
            encoded[cursor] = byte;
            cursor += 1;
            continue;
        }
        encoded[cursor..][0..3].* = .{ '%', digits[byte >> 4], digits[byte & 15] };
        cursor += 3;
    }
}

pub fn outsideChange(value: Notification) bool {
    const record = json.object(value.payload) catch return false;
    const kind = json.field(record, "kind") catch return false;
    return std.mem.eql(u8, kind, "outside_change");
}

pub fn parkBoundary(boundary: []const u8) bool {
    var parts = std.mem.splitScalar(u8, boundary, ':');
    const turn = parts.next() orelse return false;
    const hash = parts.next() orelse return false;
    const tag = parts.next() orelse return false;
    const count = parts.next() orelse return false;
    if (hash.len != 64 or !std.mem.eql(u8, tag, "park") or parts.next() != null) return false;
    for (hash) |byte| if (!std.ascii.isDigit(byte) and (byte < 'a' or byte > 'f')) return false;
    return allDigits(turn) and allDigits(count);
}

fn allDigits(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

pub fn validate(allocator: Allocator, run_id: []const u8, notice: Notification, version: ?u64, detail: ?*model.Diagnostic) Error!Json {
    if (version) |n| if (n == 0 or n > journal.max_sequence) return invalid(detail, "version");
    if (!validId(run_id)) return invalid(detail, "runId");
    if (!validId(notice.id)) return invalid(detail, "id");
    const source = try admissionSource(allocator, notice.id);
    if (!validId(source)) return invalid(detail, "id");
    _ = try drainSource(allocator, notice.target_lineage_id, "x", detail);
    if (notice.delivery != expectedDelivery(notice.tag)) return invalid(detail, "delivery");
    if (notice.tag != .@"system-event" and notice.coalescing_key != null) return invalid(detail, "coalescingKey");
    if (notice.provenance.source_turn > json.max_safe_integer) return invalid(detail, "provenance.sourceTurn");
    const value = try encodeNotification(allocator, notice);
    var room: usize = max_units;
    if (!within(value, 0, &room)) return invalid(detail, null);
    if (outsideChange(notice)) return error.NotificationRefused;
    return value;
}

fn charge(text: []const u8, room: *usize) bool {
    if (text.len > room.* * 3) return false;
    const view = std.unicode.Utf8View.init(text) catch return false;
    var cursor = view.iterator();
    while (cursor.nextCodepoint()) |cp| {
        const cost: usize = if (cp > 0xffff) 2 else 1;
        room.* = std.math.sub(usize, room.*, cost) catch return false;
    }
    return true;
}

fn within(value: Json, depth: usize, room: *usize) bool {
    if (depth >= max_depth) return false;
    if (value == .string) return charge(value.string, room);
    room.* = std.math.sub(usize, room.*, 1) catch return false;
    switch (value) {
        .object => |object| {
            for (object.keys(), object.values()) |key, child| {
                if (!charge(key, room) or !within(child, depth + 1, room)) return false;
            }
        },
        .array => |array| {
            for (array.items) |child| if (!within(child, depth + 1, room)) return false;
        },
        .float => |number| return std.math.isFinite(number),
        .number_string => |text| {
            if (text.len > 1024) return false;
            const number = std.fmt.parseFloat(f64, text) catch return false;
            return std.math.isFinite(number);
        },
        else => {},
    }
    return true;
}

pub fn fingerprint(allocator: Allocator, digest: crypto.Digest, value: Json) Error![64]u8 {
    const bytes = canonical.serialize(allocator, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.NotificationInvalid,
    };
    defer allocator.free(bytes);
    return digest.digest(bytes) catch error.SinkFailed;
}

pub fn equalContent(allocator: Allocator, lhs: Json, rhs: Json) Error!bool {
    const first = canonical.serialize(allocator, lhs) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.NotificationUnavailable,
    };
    defer allocator.free(first);
    const second = canonical.serialize(allocator, rhs) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.NotificationUnavailable,
    };
    defer allocator.free(second);
    return std.mem.eql(u8, first, second);
}

pub fn encodeNotification(allocator: Allocator, notice: Notification) Allocator.Error!Json {
    var origin: std.json.ObjectMap = .{};
    try put(allocator, &origin, "sourceRunId", notice.provenance.source_run_id);
    try put(allocator, &origin, "sourceLineageId", notice.provenance.source_lineage_id);
    try origin.put(allocator, "sourceTurn", .{ .integer = @intCast(notice.provenance.source_turn) });
    try put(allocator, &origin, "sourceActor", notice.provenance.source_actor);
    if (notice.provenance.attribution) |values| {
        var attrs: std.json.ObjectMap = .{};
        for (values) |item| try put(allocator, &attrs, item.key, item.value);
        try origin.put(allocator, "attribution", .{ .object = attrs });
    }
    var item: std.json.ObjectMap = .{};
    try put(allocator, &item, "_tag", @tagName(notice.tag));
    try put(allocator, &item, "id", notice.id);
    try put(allocator, &item, "targetLineageId", notice.target_lineage_id);
    try put(allocator, &item, "delivery", @tagName(notice.delivery));
    try item.put(allocator, "provenance", .{ .object = origin });
    try item.put(allocator, "payload", notice.payload);
    if (notice.coalescing_key) |key| try put(allocator, &item, "coalescingKey", key);
    return .{ .object = item };
}

pub fn encodeAdmitted(allocator: Allocator, notification: Json, decision: model.AdmissionDecision, hash: []const u8, identity: []const u8, version: ?u64) Allocator.Error!Json {
    var record: std.json.ObjectMap = .{};
    try record.put(allocator, "notification", notification);
    try put(allocator, &record, "decision", @tagName(decision));
    try put(allocator, &record, "fingerprint", hash);
    try put(allocator, &record, "identityFingerprint", identity);
    if (version) |number| try record.put(allocator, "version", .{ .integer = @intCast(number) });
    return .{ .object = record };
}

pub fn encodePromoted(allocator: Allocator, boundary: []const u8, lineage: []const u8, notices: []const Notification, chain_cutoff_seq: ?journal.Seq) Allocator.Error!Json {
    var record: std.json.ObjectMap = .{};
    try put(allocator, &record, "boundary", boundary);
    try put(allocator, &record, "targetLineageId", lineage);
    var list = try std.json.Array.initCapacity(allocator, notices.len);
    for (notices) |notice| list.appendAssumeCapacity(.{ .string = notice.id });
    try record.put(allocator, "ids", .{ .array = list });
    if (chain_cutoff_seq) |sequence| try record.put(allocator, "chainCutoffSeq", .{ .integer = @intCast(sequence) });
    return .{ .object = record };
}

fn put(allocator: Allocator, object: *std.json.ObjectMap, key: []const u8, value: []const u8) Allocator.Error!void {
    try object.put(allocator, key, .{ .string = value });
}

pub fn fromEntry(allocator: Allocator, entry: journal.Entry) Allocator.Error!?Event {
    const admission = std.mem.eql(u8, entry.event_type, admitted_type) and std.mem.startsWith(u8, entry.source_id, admission_prefix);
    const promotion = std.mem.eql(u8, entry.event_type, promoted_type) and std.mem.startsWith(u8, entry.source_id, drain_prefix);
    if (!admission and !promotion) return null;
    json.preflight(allocator, entry.payload_json, .{ .max_depth = max_depth, .max_tokens = 2 * max_units }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    const value = std.json.parseFromSliceLeaky(Json, allocator, entry.payload_json, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    if (admission) {
        const event = decodeAdmitted(allocator, value) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidPayload => return null,
        };
        if (!std.mem.eql(u8, entry.source_id[admission_prefix.len..], event.notification.id)) return null;
        return .{ .admitted = event };
    }
    const promoted = decodePromoted(allocator, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidPayload => return null,
    };
    if (promoted.chain_cutoff_seq) |cutoff| {
        if (cutoff > entry.seq or entry.source_seq != 0) return null;
        const source = drainSource(allocator, promoted.target_lineage_id, promoted.boundary, null) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        defer allocator.free(source);
        if (!std.mem.eql(u8, entry.source_id, source)) return null;
    }
    return .{ .promoted = promoted };
}

pub fn decodeAdmitted(allocator: Allocator, value: Json) (Allocator.Error || error{InvalidPayload})!Admitted {
    const record = try json.object(value);
    return .{
        .notification = try decodeNotification(allocator, try json.require(record, "notification")),
        .decision = std.meta.stringToEnum(model.AdmissionDecision, try json.field(record, "decision")) orelse return error.InvalidPayload,
        .version = if (record.contains("version")) try json.natur(record, "version") else null,
        .fingerprint = try json.optional(record, "fingerprint"),
        .identity_fingerprint = try json.optional(record, "identityFingerprint"),
    };
}

fn decodePromoted(allocator: Allocator, value: Json) (Allocator.Error || error{InvalidPayload})!Promoted {
    const record = try json.object(value);
    const vector = try json.require(record, "ids");
    if (vector != .array) return error.InvalidPayload;
    const list = try allocator.alloc([]const u8, vector.array.items.len);
    for (list, vector.array.items) |*id, item| id.* = try json.string(item);
    return .{
        .boundary = try json.field(record, "boundary"),
        .target_lineage_id = try json.field(record, "targetLineageId"),
        .ids = list,
        .chain_cutoff_seq = if (record.contains("chainCutoffSeq")) try json.natur(record, "chainCutoffSeq") else null,
    };
}

fn decodeNotification(allocator: Allocator, value: Json) (Allocator.Error || error{InvalidPayload})!Notification {
    const record = try json.object(value);
    const origin = try json.object(try json.require(record, "provenance"));
    const kind = std.meta.stringToEnum(model.Kind, try json.field(record, "_tag")) orelse return error.InvalidPayload;
    const delivery = std.meta.stringToEnum(model.Delivery, try json.field(record, "delivery")) orelse return error.InvalidPayload;
    const id = try json.field(record, "id");
    const lineage = try json.field(record, "targetLineageId");
    if (id.len == 0 or lineage.len == 0 or expectedDelivery(kind) != delivery) return error.InvalidPayload;
    const attribution = if (origin.get("attribution")) |field| try decodeAttribution(allocator, field) else null;
    return .{
        .tag = kind,
        .id = id,
        .target_lineage_id = lineage,
        .delivery = delivery,
        .coalescing_key = if (kind == .@"system-event") try json.optional(record, "coalescingKey") else null,
        .payload = try json.require(record, "payload"),
        .provenance = .{
            .source_run_id = try json.field(origin, "sourceRunId"),
            .source_lineage_id = try json.field(origin, "sourceLineageId"),
            .source_turn = try json.natur(origin, "sourceTurn"),
            .source_actor = try json.field(origin, "sourceActor"),
            .attribution = attribution,
        },
    };
}

fn decodeAttribution(allocator: Allocator, value: Json) (Allocator.Error || error{InvalidPayload})![]const model.Attribution {
    const attrs = try json.object(value);
    const list = try allocator.alloc(model.Attribution, attrs.count());
    for (attrs.keys(), attrs.values(), list) |key, item, *out| out.* = .{ .key = key, .value = try json.string(item) };
    return list;
}

fn expectedDelivery(kind: model.Kind) model.Delivery {
    return if (kind == .@"human-steer") .steer else .queue;
}
