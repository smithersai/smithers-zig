const std = @import("std");
const bounded = @import("../bounded_json.zig");
const canonical = @import("../canonical.zig");
const database = @import("../database.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Error = model.AttemptStoreError;

pub const columns = "run_id, step_key_digest, attempt, state, started_at_ms, finished_at_ms, " ++
    "heartbeat_at_ms, checkpoint_json, error_json, outcome_json, meta_json";

pub const Fields = struct {
    checkpoint: ?[]const u8 = null,
    err: ?[]const u8 = null,
    outcome: ?[]const u8 = null,
    meta: ?[]const u8 = null,

    pub fn prepare(arena: Allocator, value: model.AttemptPatch, checkpoint_limit: usize) Error!Fields {
        return .{
            .checkpoint = try encodeOptional(arena, value.checkpoint, checkpoint_limit),
            .err = try encodeOptional(arena, value.@"error", model.maximum_value_bytes),
            .outcome = try encodeOptional(arena, value.outcome, model.maximum_value_bytes),
            .meta = try encodeOptional(arena, value.meta, model.maximum_value_bytes),
        };
    }

    pub fn bindings(value: Fields) [4]database.Value {
        return .{ textOption(value.checkpoint), textOption(value.err), textOption(value.outcome), textOption(value.meta) };
    }
};

pub const Row = struct {
    id: model.AttemptId,
    state: []const u8,
    started: u64,
    finished: ?u64,
    heartbeat: ?u64,
    fields: Fields,

    pub fn prepare(arena: Allocator, value: model.Attempt, checkpoint_limit: usize) Error!Row {
        try value.id.validate();
        if (!model.validIdentifier(value.state)) return error.InvalidAttempt;
        try model.validateBound(value.started_at_ms);
        if (value.finished_at_ms) |stamp| try model.validateBound(stamp);
        if (value.heartbeat_at_ms) |stamp| try model.validateBound(stamp);
        return .{
            .id = try copyId(arena, value.id),
            .state = try arena.dupe(u8, value.state),
            .started = value.started_at_ms,
            .finished = value.finished_at_ms,
            .heartbeat = value.heartbeat_at_ms,
            .fields = try Fields.prepare(arena, .{
                .checkpoint = value.checkpoint,
                .@"error" = value.@"error",
                .outcome = value.outcome,
                .meta = value.meta,
            }, checkpoint_limit),
        };
    }

    pub fn read(arena: Allocator, row: []const database.Field) Error!Row {
        if (row.len != 11) return error.DecodeFailed;
        const value: Row = .{
            .id = .{
                .run_id = try fieldText(arena, row[0].value),
                .step_key_digest = try fieldText(arena, row[1].value),
                .attempt = try fieldNumber(row[2].value),
            },
            .state = try fieldText(arena, row[3].value),
            .started = try fieldNumber(row[4].value),
            .finished = try fieldOptionalNumber(row[5].value),
            .heartbeat = try fieldOptionalNumber(row[6].value),
            .fields = .{
                .checkpoint = try fieldOptionalText(arena, row[7].value),
                .err = try fieldOptionalText(arena, row[8].value),
                .outcome = try fieldOptionalText(arena, row[9].value),
                .meta = try fieldText(arena, row[10].value),
            },
        };
        value.id.validate() catch return error.DecodeFailed;
        if (!model.validIdentifier(value.state)) return error.DecodeFailed;
        return value;
    }

    pub fn decode(row: Row, arena: Allocator) Error!model.Attempt {
        return .{
            .id = row.id,
            .state = row.state,
            .started_at_ms = row.started,
            .finished_at_ms = row.finished,
            .heartbeat_at_ms = row.heartbeat,
            .checkpoint = try decodeOptional(arena, row.fields.checkpoint, model.maximum_checkpoint_bytes),
            .@"error" = try decodeOptional(arena, row.fields.err, null),
            .outcome = try decodeOptional(arena, row.fields.outcome, null),
            .meta = try parseJson(arena, row.fields.meta orelse return error.DecodeFailed, null),
        };
    }

    pub fn bindings(value: Row) [11]database.Value {
        return idBindings(value.id) ++ [_]database.Value{
            .{ .text = value.state },
            .{ .integer = @intCast(value.started) },
            numberOption(value.finished),
            numberOption(value.heartbeat),
        } ++ value.fields.bindings();
    }

    pub fn sameContent(stored: Row, expected: Row, arena: Allocator) Error!bool {
        const old = try stored.decode(arena);
        const same = std.mem.eql(u8, stored.state, expected.state) and stored.started == expected.started and
            stored.finished == expected.finished and stored.heartbeat == expected.heartbeat;
        return same and (try sameJson(arena, old.checkpoint, expected.fields.checkpoint)) and
            (try sameJson(arena, old.@"error", expected.fields.err)) and
            (try sameJson(arena, old.outcome, expected.fields.outcome)) and
            (try sameJson(arena, old.meta, expected.fields.meta));
    }
};

fn sameJson(arena: Allocator, old: ?model.JsonValue, expected: ?[]const u8) Error!bool {
    const value = old orelse return expected == null;
    const other = expected orelse return false;
    const encoded = canonical.serialize(arena, value) catch |err| return canonicalError(err, error.DecodeFailed);
    defer arena.free(encoded);
    return std.mem.eql(u8, encoded, other);
}

pub fn idBindings(id: model.AttemptId) [3]database.Value {
    return .{ .{ .text = id.run_id }, .{ .text = id.step_key_digest }, .{ .integer = @intCast(id.attempt) } };
}

pub fn copyId(arena: Allocator, id: model.AttemptId) Allocator.Error!model.AttemptId {
    return .{
        .run_id = try arena.dupe(u8, id.run_id),
        .step_key_digest = try arena.dupe(u8, id.step_key_digest),
        .attempt = id.attempt,
    };
}

pub fn copyOwner(arena: Allocator, owner: model.OwnerId) Allocator.Error!model.OwnerId {
    return .{
        .host_id = try arena.dupe(u8, owner.host_id),
        .pid = owner.pid,
        .nonce = try arena.dupe(u8, owner.nonce),
    };
}

fn limits(max: ?usize) bounded.Limits {
    return .{
        .max_bytes = max,
        .max_depth = model.maximum_json_depth,
        .max_nodes = model.maximum_json_nodes,
        .max_members = model.maximum_json_nodes,
        .max_string_bytes = max,
    };
}

fn encodeOptional(arena: Allocator, value: ?model.JsonValue, max: usize) Error!?[]const u8 {
    const json = value orelse return null;
    var copy = try bounded.admit(arena, json, limits(max), .{});
    defer copy.deinit();
    if (copy != .ok) return error.InvalidAttempt;
    const encoded = canonical.serialize(arena, copy.ok.value) catch |err| return canonicalError(err, error.InvalidAttempt);
    if (encoded.len > max) return error.InvalidAttempt;
    return encoded;
}

fn decodeOptional(arena: Allocator, value: ?[]const u8, max: ?usize) Error!?model.JsonValue {
    return try parseJson(arena, value orelse return null, max);
}

fn parseJson(arena: Allocator, json: []const u8, max: ?usize) Error!model.JsonValue {
    if (max) |size| if (json.len > size) return error.DecodeFailed;
    const value = std.json.parseFromSliceLeaky(std.json.Value, arena, json, .{
        .duplicate_field_behavior = .use_last,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    var inspected = try bounded.admit(arena, value, limits(max), .{});
    defer inspected.deinit();
    if (inspected != .ok) return error.DecodeFailed;
    return value;
}

fn canonicalError(err: canonical.CanonicalError, fallback: Error) Error {
    return if (err == error.OutOfMemory) error.OutOfMemory else fallback;
}

fn fieldText(arena: Allocator, value: database.Value) Error![]const u8 {
    if (value != .text) return error.DecodeFailed;
    return arena.dupe(u8, value.text);
}

fn fieldOptionalText(arena: Allocator, value: database.Value) Error!?[]const u8 {
    return if (value == .null) null else try fieldText(arena, value);
}

fn fieldNumber(value: database.Value) Error!u64 {
    if (value != .integer or value.integer < 0 or value.integer > model.max_safe_integer) return error.DecodeFailed;
    return @intCast(value.integer);
}

fn fieldOptionalNumber(value: database.Value) Error!?u64 {
    return if (value == .null) null else try fieldNumber(value);
}

pub fn textOption(value: ?[]const u8) database.Value {
    return if (value) |text| .{ .text = text } else .null;
}

fn numberOption(value: ?u64) database.Value {
    return if (value) |n| .{ .integer = @intCast(n) } else .null;
}

pub fn sql(comptime source: []const u8, dialect: database.Dialect) []const u8 {
    const postgres = comptime blk: {
        var result: [source.len]u8 = source[0..source.len].*;
        for (&result) |*c| if (c.* == '?') {
            c.* = '$';
        };
        break :blk result;
    };
    return if (dialect == .sqlite) source else &postgres;
}
