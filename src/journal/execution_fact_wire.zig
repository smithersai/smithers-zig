//! The typed v1 lifecycle fact schema and semantic observation comparison.
const std = @import("std");
const journal = @import("model.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const max_json_depth = 256;

pub const DecodeError = error{ InvalidFact, InvalidObservation, InvalidView, InvalidEnvelope };
pub const Baseline = enum { created, legacy };
pub const ParentPolicy = enum { cancel, detach };
pub const Status = enum { pending, running, suspended, completed, failed, cancelled };

/// An omitted extension, an explicit null and a named point are distinct.
pub const Point = union(enum) { absent, null, named: []const u8 };

pub const Waiting = struct {
    reason: []const u8,
    wake_at_ms: ?i64,
    token_digest: ?[]const u8,
    point: Point = .absent,
    /// A present JSON null differs from an omitted request.
    request: ?Json = null,
};

pub const Observation = struct {
    execution_id: []const u8,
    flow_name: []const u8,
    status: Status,
    created_at_ms: i64,
    started_at_ms: ?i64,
    finished_at_ms: ?i64,
    parent_run_id: ?[]const u8,
    lineage_id: []const u8,
    round_ordinal: i64,
    cancel_requested_at_ms: ?i64,
    tree_version: ?u8 = null,
    parent_policy: ?ParentPolicy = null,
    waiting: ?Waiting,
};

pub const Fact = struct {
    baseline: Baseline,
    observation: Observation,
};
pub const UnavailableFact = enum { invalid_observation };

pub const View = struct {
    root: Observation,
    current: Observation,
    human_waits: ?[]const Observation = null,
};

/// Views parsed from public event payloads borrow their strings and JSON.
pub fn parseObservation(value: Json) DecodeError!Observation {
    if (value != .object) return error.InvalidObservation;
    const fields = value.object;
    const version = if (fields.get("treeVersion")) |present| guarded: {
        if (natural(present) != 1) return error.InvalidObservation;
        break :guarded @as(?u8, 1);
    } else null;
    const parent_policy = if (fields.get("parentPolicy")) |present| try exactEnum(ParentPolicy, present) else null;
    const waiting = try required(fields, "waiting");
    return .{
        .execution_id = try identifier(try required(fields, "executionId")),
        .flow_name = try nonEmpty(try required(fields, "flowName")),
        .status = try exactEnum(Status, try required(fields, "status")),
        .created_at_ms = natural(try required(fields, "createdAtMs")) orelse return error.InvalidObservation,
        .started_at_ms = try nullableTime(try required(fields, "startedAtMs")),
        .finished_at_ms = try nullableTime(try required(fields, "finishedAtMs")),
        .parent_run_id = try nullableId(try required(fields, "parentRunId")),
        .lineage_id = try identifier(try required(fields, "lineageId")),
        .round_ordinal = natural(try required(fields, "roundOrdinal")) orelse return error.InvalidObservation,
        .cancel_requested_at_ms = try nullableTime(try required(fields, "cancelRequestedAtMs")),
        .tree_version = version,
        .parent_policy = parent_policy,
        .waiting = if (waiting == .null) null else try parseWaiting(waiting),
    };
}

pub fn parseFact(value: Json) DecodeError!Fact {
    if (value != .object) return error.InvalidFact;
    const fields = value.object;
    const version = fields.get("version") orelse return error.InvalidFact;
    if (natural(version) != 1) return error.InvalidFact;
    const baseline = exactEnum(Baseline, fields.get("baseline") orelse return error.InvalidFact) catch return error.InvalidFact;
    const observation = try parseObservation(fields.get("observation") orelse return error.InvalidFact);
    return .{ .baseline = baseline, .observation = observation };
}

pub fn parseUnavailableFact(value: Json) DecodeError!UnavailableFact {
    if (value != .object) return error.InvalidFact;
    const version = value.object.get("version") orelse return error.InvalidFact;
    if (natural(version) != 1) return error.InvalidFact;
    const unavailable = value.object.get("unavailable") orelse return error.InvalidFact;
    if (unavailable != .string or !eql(unavailable.string, "invalid-observation")) return error.InvalidFact;
    return .invalid_observation;
}

/// The caller's scratch owns the optional wait list. Strings and JSON still
/// borrow the decoded view payload through any subsequent fold.
pub fn parseView(scratch: Allocator, value: Json) (Allocator.Error || DecodeError)!View {
    if (value != .object) return error.InvalidView;
    const root = try parseObservation(value.object.get("root") orelse return error.InvalidView);
    const current = try parseObservation(value.object.get("current") orelse return error.InvalidView);
    const wait_list = value.object.get("humanWaits") orelse return .{ .root = root, .current = current };
    if (wait_list != .array) return error.InvalidView;
    const waits = try scratch.alloc(Observation, wait_list.array.items.len);
    errdefer scratch.free(waits);
    for (wait_list.array.items, waits) |raw, *parsed| parsed.* = try parseObservation(raw);
    return .{ .root = root, .current = current, .human_waits = waits };
}

fn parseWaiting(value: Json) DecodeError!Waiting {
    if (value != .object) return error.InvalidObservation;
    const fields = value.object;
    const point: Point = if (fields.get("point")) |present| switch (present) {
        .null => .null,
        .string => |text| if (std.unicode.utf8ValidateSlice(text)) .{ .named = text } else return error.InvalidObservation,
        else => return error.InvalidObservation,
    } else .absent;
    const request = fields.get("request");
    if (request) |item| if (!validJson(item, 0)) return error.InvalidObservation;
    const token = try required(fields, "tokenDigest");
    return .{
        .reason = try nonEmpty(try required(fields, "reason")),
        .wake_at_ms = try nullableTime(try required(fields, "wakeAtMs")),
        .token_digest = if (token == .null) null else try nonEmpty(token),
        .point = point,
        .request = request,
    };
}

fn required(fields: std.json.ObjectMap, name: []const u8) DecodeError!Json {
    return fields.get(name) orelse error.InvalidObservation;
}

fn identifier(value: Json) DecodeError![]const u8 {
    if (value != .string) return error.InvalidObservation;
    _ = journal.identifierLength(value.string) catch return error.InvalidObservation;
    return value.string;
}

fn nullableId(value: Json) DecodeError!?[]const u8 {
    return if (value == .null) null else try identifier(value);
}

fn nullableTime(value: Json) DecodeError!?i64 {
    if (value == .null) return null;
    return natural(value) orelse error.InvalidObservation;
}

fn nonEmpty(value: Json) DecodeError![]const u8 {
    if (value != .string or value.string.len == 0 or !std.unicode.utf8ValidateSlice(value.string)) return error.InvalidObservation;
    return value.string;
}

fn exactEnum(comptime T: type, value: Json) DecodeError!T {
    if (value != .string) return error.InvalidObservation;
    return std.meta.stringToEnum(T, value.string) orelse error.InvalidObservation;
}

pub fn number(value: Json) ?f64 {
    return switch (value) {
        .integer => |n| @floatFromInt(n),
        .float => |n| n,
        .number_string => |str| std.fmt.parseFloat(f64, str) catch null,
        else => null,
    };
}

pub fn natural(value: Json) ?i64 {
    const amount = number(value) orelse return null;
    if (!std.math.isFinite(amount) or amount < 0 or amount > journal.max_timestamp or @trunc(amount) != amount) return null;
    return @intFromFloat(amount);
}

fn validJson(value: Json, depth: usize) bool {
    if (depth > max_json_depth) return false;
    switch (value) {
        .string => |text| return std.unicode.utf8ValidateSlice(text),
        .float, .number_string => return std.math.isFinite(number(value) orelse return false),
        .array => |array| for (array.items) |item| {
            if (!validJson(item, depth + 1)) return false;
        },
        .object => |object| for (object.keys(), object.values()) |key, item| {
            if (!std.unicode.utf8ValidateSlice(key) or !validJson(item, depth + 1)) return false;
        },
        else => {},
    }
    return true;
}

pub fn equal(left: Observation, right: Observation) bool {
    return eql(left.execution_id, right.execution_id) and eql(left.flow_name, right.flow_name) and left.status == right.status and
        left.created_at_ms == right.created_at_ms and left.started_at_ms == right.started_at_ms and left.finished_at_ms == right.finished_at_ms and
        eqlOptional(left.parent_run_id, right.parent_run_id) and eql(left.lineage_id, right.lineage_id) and
        left.round_ordinal == right.round_ordinal and left.cancel_requested_at_ms == right.cancel_requested_at_ms and
        left.tree_version == right.tree_version and left.parent_policy == right.parent_policy and
        equalWaiting(left.waiting, right.waiting);
}

fn equalWaiting(left: ?Waiting, right: ?Waiting) bool {
    const first = left orelse return right == null;
    const second = right orelse return false;
    if (!eql(first.reason, second.reason) or first.wake_at_ms != second.wake_at_ms or
        !eqlOptional(first.token_digest, second.token_digest) or
        std.meta.activeTag(first.point) != std.meta.activeTag(second.point)) return false;
    if (first.point == .named and !eql(first.point.named, second.point.named)) return false;
    const request = first.request orelse return second.request == null;
    return equalJson(request, second.request orelse return false, 0);
}

fn equalJson(left: Json, right: Json, depth: usize) bool {
    if (depth > max_json_depth) return false;
    return switch (left) {
        .null => right == .null,
        .bool => |b| right == .bool and b == right.bool,
        .integer, .float, .number_string => (number(left) orelse return false) == (number(right) orelse return false),
        .string => |s| right == .string and eql(s, right.string),
        .array => |array| ordered: {
            if (right != .array or array.items.len != right.array.items.len) break :ordered false;
            for (array.items, right.array.items) |a, b| if (!equalJson(a, b, depth + 1)) break :ordered false;
            break :ordered true;
        },
        .object => |object| keyed: {
            if (right != .object or object.count() != right.object.count()) break :keyed false;
            for (object.keys(), object.values()) |key, item| {
                const other = right.object.get(key) orelse break :keyed false;
                if (!equalJson(item, other, depth + 1)) break :keyed false;
            }
            break :keyed true;
        },
    };
}

pub fn cloneObservation(arena: Allocator, source: Observation) (Allocator.Error || DecodeError)!Observation {
    var value = source;
    value.execution_id = try arena.dupe(u8, source.execution_id);
    value.flow_name = try arena.dupe(u8, source.flow_name);
    value.parent_run_id = if (source.parent_run_id) |id| try arena.dupe(u8, id) else null;
    value.lineage_id = try arena.dupe(u8, source.lineage_id);
    if (source.waiting) |waiting| value.waiting = .{
        .reason = try arena.dupe(u8, waiting.reason),
        .wake_at_ms = waiting.wake_at_ms,
        .token_digest = if (waiting.token_digest) |digest| try arena.dupe(u8, digest) else null,
        .point = if (waiting.point == .named) .{ .named = try arena.dupe(u8, waiting.point.named) } else waiting.point,
        .request = if (waiting.request) |request| try cloneJson(arena, request, 0) else null,
    };
    return value;
}

fn cloneJson(arena: Allocator, source: Json, depth: usize) (Allocator.Error || DecodeError)!Json {
    if (depth > max_json_depth) return error.InvalidObservation;
    return switch (source) {
        .string => |text| .{ .string = try arena.dupe(u8, text) },
        .number_string => |text| .{ .number_string = try arena.dupe(u8, text) },
        .array => |array| cloned: {
            var target = try std.json.Array.initCapacity(arena, array.items.len);
            for (array.items) |item| target.appendAssumeCapacity(try cloneJson(arena, item, depth + 1));
            break :cloned .{ .array = target };
        },
        .object => |object| cloned: {
            var target: std.json.ObjectMap = .{};
            try target.ensureTotalCapacity(arena, object.count());
            for (object.keys(), object.values()) |key, item| {
                const owned = try arena.dupe(u8, key);
                target.putAssumeCapacityNoClobber(owned, try cloneJson(arena, item, depth + 1));
            }
            break :cloned .{ .object = target };
        },
        else => source,
    };
}

fn eqlOptional(left: ?[]const u8, right: ?[]const u8) bool {
    const text = left orelse return right == null;
    return eql(text, right orelse return false);
}

pub fn eql(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
