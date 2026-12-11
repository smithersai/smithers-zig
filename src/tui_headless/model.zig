//! Injected turn, event, and I/O contracts shared by headless TUI callers.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Json = std.json.Value;
pub const Error = Allocator.Error || std.Io.Cancelable || error{
    InvalidTurn,
    InvalidEvent,
    InvalidOutcome,
    InvalidWorker,
    HostUnavailable,
    OutputFailed,
    SessionCorrupt,
    SessionWriteFailed,
    SessionCommitUncertain,
    SessionConflict,
    SessionMissing,
    RecordLimit,
    SteeringUnavailable,
    NoAnswer,
    InvalidBoundary,
};

pub const Clock = struct {
    context: ?*anyopaque = null,
    now: *const fn (?*anyopaque, std.Io) i64,

    pub fn millis(clock: Clock, io: std.Io) i64 {
        return clock.now(clock.context, io);
    }
};

pub const Turn = struct {
    prompt: []const u8,
    seat: []const u8,
    role: enum { coordinator, worker } = .coordinator,
    source: ?[]const u8 = null,
    history: []const Json = &.{},
    steering: ?BoundarySource = null,
};

pub const EventSink = struct {
    context: ?*anyopaque,
    publish: *const fn (?*anyopaque, std.Io, Json) Error!void,

    pub fn emit(sink: EventSink, io: std.Io, event: Json) Error!void {
        _ = tag(event, "_tag") orelse return error.InvalidEvent;
        return sink.publish(sink.context, io, event);
    }
};

pub const Boundary = struct { id: []const u8, would_idle: bool = false, park: ?[]const u8 = null };
pub const Delivery = struct {
    texts: []const []const u8,
    duplicate: bool,
};

pub const BoundarySource = struct {
    context: ?*anyopaque,
    drain_fn: *const fn (?*anyopaque, Allocator, std.Io, Boundary) Error!Delivery,

    pub fn drain(source: BoundarySource, arena: Allocator, io: std.Io, boundary: Boundary) Error!Delivery {
        return source.drain_fn(source.context, arena, io, boundary);
    }
};

/// The transport publishes serially, waits for each receipt, and joins its event
/// producer before returning. The outcome borrows from the provided call arena.
pub const Host = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, Allocator, std.Io, Turn, EventSink) Error!Json,
    dispose: *const fn (?*anyopaque, std.Io) void,

    pub fn execute(host: Host, arena: Allocator, io: std.Io, input: Turn, sink: EventSink) Error!Json {
        if (!validText(input.prompt) or !validIdentifier(input.seat)) return error.InvalidTurn;
        const result = try host.run(host.context, arena, io, input, sink);
        _ = try outcome(result);
        return result;
    }
};

pub const Outcome = enum { done, failed, cancelled };

pub fn outcome(value: Json) Error!Outcome {
    const name = tag(value, "_tag") orelse return error.InvalidOutcome;
    return std.meta.stringToEnum(Outcome, name) orelse error.InvalidOutcome;
}

pub fn get(value: Json, key: []const u8) ?Json {
    return if (value == .object) value.object.get(key) else null;
}

pub fn tag(value: Json, key: []const u8) ?[]const u8 {
    const field = get(value, key) orelse return null;
    return if (field == .string and validIdentifier(field.string)) field.string else null;
}

pub fn millis(value: Json, key: []const u8) ?i64 {
    const field = get(value, key) orelse return null;
    return if (field == .integer) field.integer else null;
}

pub fn validText(bytes: []const u8) bool {
    return std.unicode.utf8ValidateSlice(bytes);
}

pub fn validIdentifier(bytes: []const u8) bool {
    return bytes.len > 0 and bytes.len <= 4096 and validText(bytes) and std.mem.findScalar(u8, bytes, 0) == null;
}

pub fn json(arena: Allocator, value: anytype) Error!Json {
    const encoded = try std.json.Stringify.valueAlloc(arena, value, .{ .emit_null_optional_fields = false });
    defer arena.free(encoded);
    return std.json.parseFromSliceLeaky(Json, arena, encoded, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidEvent,
    };
}

pub fn message(arena: Allocator, kind: []const u8, text: []const u8) Error!Json {
    return json(arena, .{ ._tag = kind, .message = text });
}
