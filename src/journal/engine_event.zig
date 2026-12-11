//! Versioned, lineage-scoped engine evidence, independent of journal storage.
const std = @import("std");
const model = @import("model.zig");

pub const state_event_type = "flows.engine.v2.state-event";
pub const attempt_event_type = "flows.engine.v2.attempt-lifecycle";
pub const EngineEventError = std.mem.Allocator.Error || error{ Malformed, Unsupported, Foreign, Transition };
pub const EventError = EngineEventError;

pub const Lineage = struct {
    kind: enum { root, child, fork, continuation },
    run_id: model.RunId,
    lineage_id: []const u8,
    root_run_id: model.RunId,
    round: u64,
    parent_run_id: ?model.RunId,
};

pub const Consumer = struct {
    run_id: model.RunId,
    lineage_id: []const u8,
    root_run_id: model.RunId,
    round: u64,
    parent_run_id: ?model.RunId,
    sources: []const model.SourceId,
    unknown: enum { ignore, surface },
};

pub const Known = struct {
    entry: model.Entry,
    payload: std.json.Parsed(std.json.Value),
    lineage: Lineage,
};

/// Entry strings borrow the input entry. A known event owns its decoded payload.
pub const Decoded = union(enum) {
    attempt: Known,
    state: Known,
    ignored,
    unknown: model.Entry,

    pub fn deinit(decoded: *Decoded) void {
        switch (decoded.*) {
            .attempt, .state => |known| known.payload.deinit(),
            .ignored, .unknown => {},
        }
        decoded.* = undefined;
    }
};

pub fn decodeEntry(allocator: std.mem.Allocator, entry: model.Entry, consumer: Consumer) EngineEventError!Decoded {
    try validateEntry(entry);
    if (!eql(entry.run_id, consumer.run_id) or !hasSource(consumer, entry.source_id)) return error.Foreign;
    const kind: Kind = if (eql(entry.event_type, attempt_event_type)) .attempt else if (eql(entry.event_type, state_event_type))
        .state
    else {
        if (std.mem.startsWith(u8, entry.event_type, "flows.engine.")) return error.Unsupported;
        return if (consumer.unknown == .ignore) .ignored else .{ .unknown = entry };
    };
    const parsed = try parse(allocator, entry.payload_json);
    errdefer parsed.deinit();
    const lineage = try validatePayload(kind, parsed.value);
    if (!eql(lineage.run_id, entry.run_id) or !eql(lineage.lineage_id, consumer.lineage_id) or
        !eql(lineage.root_run_id, consumer.root_run_id) or lineage.round != consumer.round or
        !sameParent(lineage.parent_run_id, consumer.parent_run_id)) return error.Foreign;
    const meta = try parse(allocator, entry.meta_json);
    defer meta.deinit();
    try validateJson(meta.value, 0);
    const value: Known = .{ .entry = entry, .payload = parsed, .lineage = lineage };
    return switch (kind) {
        .attempt => .{ .attempt = value },
        .state => .{ .state = value },
    };
}

pub fn attempt(
    payload: std.json.Value,
    source_id: model.SourceId,
    source_seq: model.SourceSeq,
    diagnostics: std.json.Value,
) EngineEventError!model.Input {
    return submission(.attempt, payload, source_id, source_seq, diagnostics);
}

pub fn stateEvent(
    payload: std.json.Value,
    source_id: model.SourceId,
    source_seq: model.SourceSeq,
    diagnostics: std.json.Value,
) EngineEventError!model.Input {
    return submission(.state, payload, source_id, source_seq, diagnostics);
}

const Kind = enum { attempt, state };

fn submission(
    kind: Kind,
    payload: std.json.Value,
    source_id: model.SourceId,
    source_seq: model.SourceSeq,
    diagnostics: std.json.Value,
) EngineEventError!model.Input {
    const lineage = try validatePayload(kind, payload);
    _ = try identifier(.{ .string = source_id });
    if (source_seq > model.max_sequence) return error.Malformed;
    try validateJson(diagnostics, 0);
    return .{
        .run_id = lineage.run_id,
        .source_id = source_id,
        .source_seq = source_seq,
        .event_type = if (kind == .attempt) attempt_event_type else state_event_type,
        .payload = payload,
        .meta = diagnostics,
    };
}

fn validateEntry(entry: model.Entry) EngineEventError!void {
    _ = try identifier(.{ .string = entry.run_id });
    _ = try identifier(.{ .string = entry.source_id });
    _ = try identifier(.{ .string = entry.event_type });
    if (entry.seq > model.max_sequence or entry.source_seq > model.max_sequence or entry.emitted_at_ms > model.max_timestamp) {
        return error.Malformed;
    }
}

fn validatePayload(kind: Kind, value: std.json.Value) EngineEventError!Lineage {
    const obj = switch (kind) {
        .attempt => try shape(value, &.{ "version", "lineage", "executionId", "stepKeyDigest", "attempt", "lifecycle" }, &.{}),
        .state => try shape(value, &.{ "version", "lineage", "executionId", "event" }, &.{}),
    };
    if (try quantity(obj.get("version").?) != 2) return error.Malformed;
    const lineage = try decodeLineage(obj.get("lineage").?);
    if (!eql(lineage.run_id, try identifier(obj.get("executionId").?))) return error.Malformed;
    switch (kind) {
        .attempt => {
            _ = try quantity(obj.get("attempt").?);
            _ = try identifier(obj.get("stepKeyDigest").?);
            try validateAttempt(obj.get("lifecycle").?);
        },
        .state => try validateState(obj.get("event").?),
    }
    return lineage;
}

fn decodeLineage(value: std.json.Value) EngineEventError!Lineage {
    const obj = try shape(value, &.{ "kind", "runId", "lineageId", "rootRunId", "round", "parentRunId" }, &.{});
    const kind = try text(obj.get("kind").?);
    const run = try identifier(obj.get("runId").?);
    const root = try identifier(obj.get("rootRunId").?);
    const lineage = try identifier(obj.get("lineageId").?);
    const round = try quantity(obj.get("round").?);
    const raw_parent = obj.get("parentRunId").?;
    var output: Lineage = .{ .kind = .root, .run_id = run, .lineage_id = lineage, .root_run_id = root, .round = round, .parent_run_id = null };
    if (eql(kind, "root")) {
        if (raw_parent != .null or round != 0 or !eql(run, root)) return error.Malformed;
        return output;
    }
    const parent = try identifier(raw_parent);
    if (eql(run, parent) or eql(run, root)) return error.Malformed;
    output.parent_run_id = parent;
    output.kind = if (eql(kind, "child")) .child else if (eql(kind, "fork")) .fork else if (eql(kind, "continuation") and round > 0)
        .continuation
    else
        return error.Malformed;
    return output;
}

fn validateAttempt(value: std.json.Value) EngineEventError!void {
    const state = try variant(value, "state");
    if (eql(state, "running") or eql(state, "suspended")) {
        const live = try shape(value, &.{ "state", "startedAtMs" }, &.{ "heartbeatAtMs", "checkpoint" });
        _ = try quantity(live.get("startedAtMs").?);
        if (live.get("heartbeatAtMs")) |heartbeat| _ = try quantity(heartbeat);
        if (live.get("checkpoint")) |checkpoint| try validateJson(checkpoint, 0);
        return;
    }
    const success = eql(state, "succeeded");
    if (!success and !eql(state, "failed")) return error.Malformed;
    const terminal = try shape(value, &.{ "state", "startedAtMs", "finishedAtMs", "result" }, &.{});
    _ = try quantity(terminal.get("startedAtMs").?);
    _ = try quantity(terminal.get("finishedAtMs").?);
    if ((try resultSuccess(terminal.get("result").?)) != success) return error.Malformed;
}

fn validateState(value: std.json.Value) EngineEventError!void {
    const tag = try variant(value, "_tag");
    if (eql(tag, "Execution")) {
        const event = try shape(value, &.{ "_tag", "lifecycle" }, &.{});
        return validateExecution(event.get("lifecycle").?);
    }
    if (eql(tag, "DeferredCompleted")) {
        const event = try shape(value, &.{ "_tag", "waitId", "result" }, &.{});
        _ = try identifier(event.get("waitId").?);
        _ = try resultSuccess(event.get("result").?);
        return;
    }
    if (eql(tag, "ClockScheduled")) {
        const event = try shape(value, &.{ "_tag", "clockId", "waitId", "dueAtMs" }, &.{});
        _ = try identifier(event.get("clockId").?);
        _ = try identifier(event.get("waitId").?);
        _ = try quantity(event.get("dueAtMs").?);
        return;
    }
    return error.Malformed;
}

fn validateExecution(value: std.json.Value) EngineEventError!void {
    const state = try variant(value, "state");
    if (eql(state, "completed")) {
        const event = try shape(value, &.{ "state", "result" }, &.{});
        _ = try resultSuccess(event.get("result").?);
        return;
    }
    const suspended = eql(state, "suspended");
    if (!suspended and !eql(state, "running")) return error.Malformed;
    const event = try shape(value, &.{ "state", "waits" }, &.{});
    const waits = event.get("waits").?;
    if (waits != .array or (suspended and waits.array.items.len == 0)) return error.Malformed;
    for (waits.array.items) |wait| try validateWait(wait);
}

fn validateWait(value: std.json.Value) EngineEventError!void {
    const tag = try variant(value, "_tag");
    if (eql(tag, "Deferred")) {
        const event = try shape(value, &.{ "_tag", "waitId" }, &.{});
        _ = try identifier(event.get("waitId").?);
        return;
    }
    if (eql(tag, "Clock")) {
        const event = try shape(value, &.{ "_tag", "waitId", "dueAtMs" }, &.{});
        _ = try identifier(event.get("waitId").?);
        _ = try quantity(event.get("dueAtMs").?);
        return;
    }
    return error.Malformed;
}

fn resultSuccess(value: std.json.Value) EngineEventError!bool {
    const tag = try variant(value, "_tag");
    if (eql(tag, "Success")) {
        const obj = try shape(value, &.{ "_tag", "value" }, &.{});
        try validateJson(obj.get("value").?, 0);
        return true;
    }
    if (!eql(tag, "Failure")) return error.Malformed;
    const obj = try shape(value, &.{ "_tag", "reason", "detail" }, &.{});
    try validateJson(obj.get("detail").?, 0);
    const reason = try text(obj.get("reason").?);
    for ([_][]const u8{ "error", "defect", "interrupted", "encoding" }) |known| if (eql(reason, known)) return false;
    return error.Malformed;
}

fn parse(allocator: std.mem.Allocator, data: []const u8) EngineEventError!std.json.Parsed(std.json.Value) {
    return std.json.parseFromSlice(std.json.Value, allocator, data, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Malformed,
    };
}

fn validateJson(value: std.json.Value, depth: usize) EngineEventError!void {
    if (depth > 256) return error.Malformed;
    switch (value) {
        .float => |n| if (!std.math.isFinite(n)) return error.Malformed,
        .number_string => |s| {
            const n = std.fmt.parseFloat(f64, s) catch return error.Malformed;
            if (!std.math.isFinite(n)) return error.Malformed;
        },
        .string => |s| if (!std.unicode.utf8ValidateSlice(s)) return error.Malformed,
        .array => |array| for (array.items) |item| try validateJson(item, depth + 1),
        .object => |obj| {
            for (obj.keys(), obj.values()) |key, item| {
                if (!std.unicode.utf8ValidateSlice(key)) return error.Malformed;
                try validateJson(item, depth + 1);
            }
        },
        else => {},
    }
}

fn shape(value: std.json.Value, required: []const []const u8, optional: []const []const u8) EngineEventError!std.json.ObjectMap {
    if (value != .object) return error.Malformed;
    const obj = value.object;
    for (required) |key| if (!obj.contains(key)) return error.Malformed;
    var count = required.len;
    for (optional) |key| count += @intFromBool(obj.contains(key));
    if (count != obj.count()) return error.Malformed;
    return obj;
}

fn variant(value: std.json.Value, key: []const u8) EngineEventError![]const u8 {
    if (value != .object) return error.Malformed;
    return text(value.object.get(key) orelse return error.Malformed);
}

fn text(value: std.json.Value) EngineEventError![]const u8 {
    if (value != .string or !std.unicode.utf8ValidateSlice(value.string)) return error.Malformed;
    return value.string;
}

fn identifier(value: std.json.Value) EngineEventError![]const u8 {
    const id = try text(value);
    _ = model.identifierLength(id) catch return error.Malformed;
    return id;
}

fn quantity(value: std.json.Value) EngineEventError!u64 {
    const n = switch (value) {
        .integer => |integer| @as(f64, @floatFromInt(integer)),
        .float => |float| float,
        .number_string => |number| std.fmt.parseFloat(f64, number) catch return error.Malformed,
        else => return error.Malformed,
    };
    if (!(n >= 0 and n <= @as(f64, @floatFromInt(model.max_timestamp))) or n != @trunc(n)) return error.Malformed;
    return @intFromFloat(n);
}

fn hasSource(consumer: Consumer, source: model.SourceId) bool {
    for (consumer.sources) |allowed| if (eql(source, allowed)) return true;
    return false;
}

fn sameParent(a: ?model.RunId, b: ?model.RunId) bool {
    if (a) |left| return if (b) |right| eql(left, right) else false;
    return b == null;
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

test "known engine evidence validates strict lifecycle, source, and semantic lineage" {
    const gpa = std.testing.allocator;
    const lineage = "{\"kind\":\"root\",\"runId\":\"run\",\"lineageId\":\"lineage\",\"rootRunId\":\"run\",\"round\":0,\"parentRunId\":null}";
    const payload = "{\"version\":2,\"lineage\":" ++ lineage ++ ",\"executionId\":\"run\",\"stepKeyDigest\":\"dispatch\",\"attempt\":1,\"lifecycle\":{\"state\":\"running\",\"startedAtMs\":10}}";
    const decoded_payload = try parse(gpa, payload);
    defer decoded_payload.deinit();
    const event = try attempt(decoded_payload.value, "engine", 3, .null);
    try std.testing.expectEqualStrings(attempt_event_type, event.event_type);
    const consumer: Consumer = .{
        .run_id = "run",
        .lineage_id = "lineage",
        .root_run_id = "run",
        .round = 0,
        .parent_run_id = null,
        .sources = &.{"engine"},
        .unknown = .ignore,
    };
    var entry: model.Entry = .{
        .run_id = "run",
        .seq = 0,
        .event_id = "event",
        .source_id = "engine",
        .source_seq = 3,
        .emitted_at_ms = 10,
        .event_type = attempt_event_type,
        .payload_json = payload,
        .meta_json = "null",
    };
    var decoded = try decodeEntry(gpa, entry, consumer);
    defer decoded.deinit();
    try std.testing.expectEqualStrings("lineage", decoded.attempt.lineage.lineage_id);
    try std.testing.expectEqualStrings("run", decoded.attempt.lineage.root_run_id);
    try std.testing.expect(decoded.attempt.lineage.kind == .root and decoded.attempt.lineage.parent_run_id == null);
    entry.source_id = "foreign";
    try std.testing.expectError(error.Foreign, decodeEntry(gpa, entry, consumer));
    entry.source_id = "engine";
    entry.event_type = "flows.engine.v3.attempt-lifecycle";
    try std.testing.expectError(error.Unsupported, decodeEntry(gpa, entry, consumer));
    entry.event_type = "vendor.extension";
    try std.testing.expect((try decodeEntry(gpa, entry, consumer)) == .ignored);

    entry.event_type = state_event_type;
    entry.payload_json = "{\"version\":2,\"lineage\":" ++ lineage ++ ",\"executionId\":\"run\",\"event\":{\"_tag\":\"ClockScheduled\",\"clockId\":\"clock\",\"waitId\":\"wait\",\"dueAtMs\":20}}";
    var state = try decodeEntry(gpa, entry, consumer);
    defer state.deinit();
    try std.testing.expect(state == .state);
    entry.payload_json = "{\"version\":2,\"lineage\":" ++ lineage ++ ",\"executionId\":\"run\",\"event\":{\"_tag\":\"Execution\",\"lifecycle\":{\"state\":\"suspended\",\"waits\":[]}}}";
    try std.testing.expectError(error.Malformed, decodeEntry(gpa, entry, consumer));
}
