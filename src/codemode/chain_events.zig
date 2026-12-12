//! Pinned Chain event data, scope folds, and bounded observation text.
const std = @import("std");
const json = @import("../rpc/json.zig");
const bounded = @import("../bounded_json.zig");
const fields = @import("../journal/action_fact_wire.zig");
const guest = @import("guest.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Object = std.json.ObjectMap;
const Json = std.json.Value;

pub const Error = Allocator.Error || error{ InvalidEvent, ResourceLimit };
pub const max_event_bytes = 4 * 1024 * 1024;
pub const max_fold_events = 16 * 1024;
pub const max_messages = 4096;
pub const max_observation_units = 8192;
pub const max_recovery_units = 32_768;
const truncation = "[truncated]";

pub const Kind = enum { shape, fuel, catalog, call_failed, script_failed, denied };

pub const Observation = struct {
    kind: Kind,
    message: []const u8,

    /// Admits only Unicode or WTF-8 from a legacy string. Isolated surrogates
    /// become U+FFFD, and the message cap counts UTF-16 code units.
    pub fn make(allocator: Allocator, kind: Kind, message: []const u8) Error!Observation {
        if (!std.unicode.wtf8ValidateSlice(message)) return error.InvalidEvent;
        var iterator: std.unicode.Wtf8Iterator = .{ .bytes = message, .i = 0 };
        var output: Io.Writer.Allocating = .init(allocator);
        defer output.deinit();
        var units: usize = 0;
        var prefix_end: usize = 0;
        while (true) {
            const start = iterator.i;
            const point = iterator.nextCodepoint() orelse break;
            units += width(point);
            if (units > max_observation_units) {
                output.writer.end = prefix_end;
                output.writer.writeAll(truncation) catch return error.OutOfMemory;
                break;
            }
            const scalar = if (point >= 0xd800 and point <= 0xdfff) "�" else message[start..iterator.i];
            output.writer.writeAll(scalar) catch return error.OutOfMemory;
            if (units <= max_observation_units - truncation.len) prefix_end = output.written().len;
        }
        return .{ .kind = kind, .message = try output.toOwnedSlice() };
    }

    pub fn render(observation: Observation, allocator: Allocator) Error![]u8 {
        const normalized = try make(allocator, observation.kind, observation.message);
        defer allocator.free(normalized.message);
        return std.fmt.allocPrint(allocator, "[{t}] {s}", .{ normalized.kind, normalized.message });
    }
};

pub const Script = struct { text: []const u8, digest: []const u8 };
pub const CallKey = struct { link: u53, scriptDigest: []const u8, ordinal: u53, entryDigest: []const u8 };
pub const Reason = struct { code: guest.ParkCode, message: []const u8 };
pub const Outcome = union(enum) { Done: Json, To: Script, Park: Reason };

pub const Started = struct { goal: []const u8, envelope: Json };
pub const Authored = struct { link: u53, script: Script };
pub const Settled = struct { link: u53, key: CallKey, name: []const u8, payload: Json, result: Json };
pub const Rejected = struct { link: u53, ordinal: u53, observation: Observation };
pub const Ended = struct { link: u53, outcome: Outcome };
pub const Steered = struct { link: u53, ordinal: u53, messages: []const []const u8 };

pub const Data = union(enum) {
    ChainStarted: Started,
    LinkAuthored: Authored,
    CallSettled: Settled,
    GateRejected: Rejected,
    LinkEnded: Ended,
    SteeringDrained: Steered,
};

pub const Event = struct {
    chain: ?[]const u8 = null,
    data: Data,

    pub fn inScope(event: Event, scope: []const u8) bool {
        return std.mem.eql(u8, event.chain orelse "", scope);
    }
};

pub const Decoded = struct {
    document: std.json.Parsed(Json),
    event: Event,

    pub fn deinit(value: *Decoded) void {
        value.document.deinit();
        value.* = undefined;
    }
};

pub fn decode(allocator: Allocator, bytes: []const u8) Error!Decoded {
    const document = json.parse(allocator, bytes, .{ .max_frame = max_event_bytes, .max_depth = 128, .max_tokens = 128 * 1024 }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidEvent,
    };
    errdefer document.deinit();
    const event = try fromValue(document.arena.allocator(), document.value);
    return .{ .document = document, .event = event };
}

/// The outer data uses the same keys and tags as the pinned schema. Extra
/// object fields are ignored as they are by Effect's ordinary decoding.
pub fn fromValue(arena: Allocator, value: Json) Error!Event {
    const object = try asObject(value);
    const scope = if (object.get("chain")) |item| try text(item) else null;
    const tag = std.meta.stringToEnum(std.meta.Tag(Data), try string(object, "_tag")) orelse return error.InvalidEvent;
    const data: Data = switch (tag) {
        .ChainStarted => .{ .ChainStarted = .{ .goal = try string(object, "goal"), .envelope = try require(object, "envelope") } },
        .LinkAuthored => .{ .LinkAuthored = .{ .link = try index(object, "link"), .script = try readScript(try require(object, "script")) } },
        .CallSettled => .{ .CallSettled = .{
            .link = try index(object, "link"),
            .key = try readCallKey(try require(object, "key")),
            .name = try string(object, "name"),
            .payload = try require(object, "payload"),
            .result = try require(object, "result"),
        } },
        .GateRejected => rejection: {
            const observation = try asObject(try require(object, "observation"));
            break :rejection .{ .GateRejected = .{
                .link = try index(object, "link"),
                .ordinal = try index(object, "ordinal"),
                .observation = .{
                    .kind = std.meta.stringToEnum(Kind, try string(observation, "kind")) orelse return error.InvalidEvent,
                    .message = try string(observation, "message"),
                },
            } };
        },
        .LinkEnded => .{ .LinkEnded = .{ .link = try index(object, "link"), .outcome = try readOutcome(try require(object, "outcome")) } },
        .SteeringDrained => steering: {
            const messages = try require(object, "messages");
            if (messages != .array) return error.InvalidEvent;
            if (messages.array.items.len > max_messages) return error.ResourceLimit;
            const lines = try arena.alloc([]const u8, messages.array.items.len);
            errdefer arena.free(lines);
            for (messages.array.items, lines) |item, *line| line.* = try text(item);
            break :steering .{ .SteeringDrained = .{ .link = try index(object, "link"), .ordinal = try index(object, "ordinal"), .messages = lines } };
        },
    };
    return .{ .chain = scope, .data = data };
}

/// Returns owned JSON bytes. The detached admission bounds caller-provided
/// JSON and preserves its ECMAScript own-key ordering.
pub fn encode(allocator: Allocator, event: Event) Error![]u8 {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const value = try toValue(scratch, event);
    var admitted = try bounded.admit(scratch, value, .{
        .max_bytes = max_event_bytes,
        .max_depth = 128,
        .max_members = 128 * 1024,
        .max_nodes = 128 * 1024,
        .max_total_members = 128 * 1024,
    }, .{});
    defer admitted.deinit();
    if (admitted != .ok) return error.InvalidEvent;
    var output: Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    bounded.writeAdmitted(&output.writer, admitted.ok.value) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
        else => return error.InvalidEvent,
    };
    return output.toOwnedSlice();
}

/// Nested JSON and string leaves borrow the supplied event until detached.
pub fn toValue(arena: Allocator, event: Event) Error!Json {
    var output = try tagged(arena, @tagName(event.data));
    errdefer output.object.deinit(arena);
    if (event.chain) |scope| try output.object.put(arena, "chain", fields.text(scope));
    switch (event.data) {
        .ChainStarted => |value| {
            try output.object.put(arena, "goal", fields.text(value.goal));
            try output.object.put(arena, "envelope", value.envelope);
        },
        .LinkAuthored => |value| {
            try output.object.put(arena, "link", fields.natural(value.link));
            try output.object.put(arena, "script", try scriptValue(arena, value.script));
        },
        .CallSettled => |value| {
            try output.object.put(arena, "link", fields.natural(value.link));
            try output.object.put(arena, "key", try fields.record(arena, &.{
                .{ "link", fields.natural(value.key.link) },       .{ "scriptDigest", fields.text(value.key.scriptDigest) },
                .{ "ordinal", fields.natural(value.key.ordinal) }, .{ "entryDigest", fields.text(value.key.entryDigest) },
            }));
            try output.object.put(arena, "name", fields.text(value.name));
            try output.object.put(arena, "payload", value.payload);
            try output.object.put(arena, "result", value.result);
        },
        .GateRejected => |value| {
            try output.object.put(arena, "link", fields.natural(value.link));
            try output.object.put(arena, "ordinal", fields.natural(value.ordinal));
            try output.object.put(arena, "observation", try fields.record(arena, &.{
                .{ "kind", fields.text(@tagName(value.observation.kind)) }, .{ "message", fields.text(value.observation.message) },
            }));
        },
        .LinkEnded => |value| {
            try output.object.put(arena, "link", fields.natural(value.link));
            try output.object.put(arena, "outcome", try outcomeValue(arena, value.outcome));
        },
        .SteeringDrained => |value| {
            if (value.messages.len > max_messages) return error.ResourceLimit;
            var messages = try std.json.Array.initCapacity(arena, value.messages.len);
            errdefer messages.deinit();
            for (value.messages) |message| messages.appendAssumeCapacity(fields.text(message));
            try output.object.put(arena, "link", fields.natural(value.link));
            try output.object.put(arena, "ordinal", fields.natural(value.ordinal));
            try output.object.put(arena, "messages", .{ .array = messages });
        },
    }
    return output;
}

fn tagged(arena: Allocator, name: []const u8) Allocator.Error!Json {
    return fields.record(arena, &.{.{ "_tag", fields.text(name) }});
}

fn scriptValue(arena: Allocator, script: Script) Allocator.Error!Json {
    return fields.record(arena, &.{ .{ "text", fields.text(script.text) }, .{ "digest", fields.text(script.digest) } });
}

fn outcomeValue(arena: Allocator, outcome: Outcome) Allocator.Error!Json {
    var value = try tagged(arena, @tagName(outcome));
    errdefer value.object.deinit(arena);
    switch (outcome) {
        .Done => |result| try value.object.put(arena, "value", result),
        .To => |script| try value.object.put(arena, "script", try scriptValue(arena, script)),
        .Park => |reason| try value.object.put(arena, "reason", try fields.record(arena, &.{
            .{ "code", fields.text(@tagName(reason.code)) }, .{ "message", fields.text(reason.message) },
        })),
    }
    return value;
}

fn readOutcome(value: Json) Error!Outcome {
    const body = try asObject(value);
    const tag = std.meta.stringToEnum(std.meta.Tag(Outcome), try string(body, "_tag")) orelse return error.InvalidEvent;
    return switch (tag) {
        .Done => .{ .Done = try require(body, "value") },
        .To => .{ .To = try readScript(try require(body, "script")) },
        .Park => parked: {
            const reason = try asObject(try require(body, "reason"));
            break :parked .{ .Park = .{
                .code = std.meta.stringToEnum(guest.ParkCode, try string(reason, "code")) orelse return error.InvalidEvent,
                .message = try string(reason, "message"),
            } };
        },
    };
}

fn readScript(value: Json) Error!Script {
    const object = try asObject(value);
    return .{ .text = try string(object, "text"), .digest = try string(object, "digest") };
}

fn readCallKey(value: Json) Error!CallKey {
    const object = try asObject(value);
    return .{
        .link = try index(object, "link"),
        .scriptDigest = try string(object, "scriptDigest"),
        .ordinal = try index(object, "ordinal"),
        .entryDigest = try string(object, "entryDigest"),
    };
}

fn asObject(value: Json) Error!Object {
    return json.object(value) catch error.InvalidEvent;
}

fn text(value: Json) Error![]const u8 {
    return json.string(value) catch error.InvalidEvent;
}

fn require(object: Object, name: []const u8) Error!Json {
    return json.require(object, name) catch error.InvalidEvent;
}

fn string(object: Object, name: []const u8) Error![]const u8 {
    return text(try require(object, name));
}

fn index(object: Object, name: []const u8) Error!u53 {
    const number = json.integer(try require(object, name)) catch return error.InvalidEvent;
    if (number < 0) return error.InvalidEvent;
    return @intCast(number);
}

pub const Fold = struct {
    arena: std.heap.ArenaAllocator,
    started: bool = false,
    link_count: usize = 0,
    authored: ?Script = null,
    terminal: ?Outcome = null,
    settled: std.AutoHashMapUnmanaged(u53, Settled) = .empty,
    rejected: std.AutoHashMapUnmanaged(u53, Rejected) = .empty,
    observations: std.ArrayList(Observation) = .empty,
    steering: std.ArrayList([]const u8) = .empty,
    steered_ordinals: std.AutoHashMapUnmanaged(u53, void) = .empty,

    pub fn deinit(folded: *Fold) void {
        folded.arena.deinit();
        folded.* = undefined;
    }
};

/// Scope and coordinate folds borrow event leaves. The returned collections
/// own only their indices and lists, and the input remains live.
pub fn fold(allocator: Allocator, events: []const Event, scope: []const u8, link: u53) Error!Fold {
    if (events.len > max_fold_events) return error.ResourceLimit;
    var result: Fold = .{ .arena = .init(allocator) };
    errdefer result.deinit();
    const arena = result.arena.allocator();
    for (events) |event| {
        if (!event.inScope(scope)) continue;
        switch (event.data) {
            .ChainStarted => result.started = true,
            .LinkAuthored => |item| if (item.link == link and result.authored == null) {
                result.authored = item.script;
            },
            .CallSettled => |item| if (item.link == link) {
                try result.settled.put(arena, item.key.ordinal, item);
            },
            .GateRejected => |item| if (item.link == link) {
                try result.rejected.put(arena, item.ordinal, item);
                try result.observations.append(arena, item.observation);
            },
            .LinkEnded => |item| {
                result.link_count += 1;
                result.terminal = if (item.outcome == .To) null else item.outcome;
            },
            .SteeringDrained => |item| if (item.link == link) {
                if (item.messages.len > max_messages - result.steering.items.len) return error.ResourceLimit;
                try result.steered_ordinals.put(arena, item.ordinal, {});
                try result.steering.appendSlice(arena, item.messages);
            },
        }
    }
    return result;
}

/// The returned lines and their strings belong to the caller's arena.
pub fn recoveryContext(arena: Allocator, observations: []const Observation) Error![]const []const u8 {
    var lines: std.ArrayList([]const u8) = .empty;
    errdefer lines.deinit(arena);
    var remaining = max_recovery_units - truncation.len;
    for (observations) |observation| {
        const rendered = try observation.render(arena);
        const units = utf16Units(rendered);
        if (units >= remaining) {
            defer arena.free(rendered);
            const last = try std.mem.concat(arena, u8, &.{ prefix(rendered, remaining -| 1), truncation });
            try lines.append(arena, last);
            break;
        }
        try lines.append(arena, rendered);
        remaining -= units + 1;
    }
    return lines.toOwnedSlice(arena);
}

fn width(point: u21) usize {
    return if (point >= 0x10000) 2 else 1;
}

fn utf16Units(value: []const u8) usize {
    var count: usize = 0;
    var iterator = std.unicode.Utf8View.initUnchecked(value).iterator();
    while (iterator.nextCodepoint()) |point| count += width(point);
    return count;
}

fn prefix(value: []const u8, max: usize) []const u8 {
    var units: usize = 0;
    var end: usize = 0;
    var iterator = std.unicode.Utf8View.initUnchecked(value).iterator();
    while (iterator.nextCodepoint()) |point| {
        units += width(point);
        if (units > max) break;
        end = iterator.i;
    }
    return value[0..end];
}
