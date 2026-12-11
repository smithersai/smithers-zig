//! Integration failure classifications and normalized event identities.
const std = @import("std");

pub const Allocator = std.mem.Allocator;
pub const Text = []const u8;
pub const Json = std.json.Value;

pub const IntegrationError = Allocator.Error || std.Io.Cancelable || error{
    InvalidConfig,
    InvalidSignature,
    DecodeFailed,
    PollFailed,
    DeliveryFailed,
    CredentialsMissing,
    PermissionDenied,
    ListenerConflict,
    RateLimited,
};

pub const Reason = enum {
    @"invalid-config",
    @"invalid-signature",
    @"decode-failed",
    @"poll-failed",
    @"delivery-failed",
    @"credentials-missing",
    @"permission-denied",
    @"listener-conflict",
    @"rate-limited",
};

pub const tag = "IntegrationError";
pub const code = "INTEGRATION_ERROR";

pub fn reason(failure: IntegrationError) ?Reason {
    return switch (failure) {
        error.OutOfMemory, error.Canceled => null,
        error.InvalidConfig => .@"invalid-config",
        error.InvalidSignature => .@"invalid-signature",
        error.DecodeFailed => .@"decode-failed",
        error.PollFailed => .@"poll-failed",
        error.DeliveryFailed => .@"delivery-failed",
        error.CredentialsMissing => .@"credentials-missing",
        error.PermissionDenied => .@"permission-denied",
        error.ListenerConflict => .@"listener-conflict",
        error.RateLimited => .@"rate-limited",
    };
}

pub const signal_prefix = "integration:";
pub const SignalName = struct { service: Text, event: Text };

pub fn signalName(allocator: Allocator, service: Text, event: Text) IntegrationError!Text {
    if (!validText(service) or !validText(event)) return error.InvalidConfig;
    const s = trim(service);
    const e = trim(event);
    if (!isSegment(s) or !isSegment(e)) return error.InvalidConfig;
    return std.mem.concat(allocator, u8, &.{ signal_prefix, s, ":", e });
}

pub fn parseSignalName(name: Text) ?SignalName {
    if (!std.mem.startsWith(u8, name, signal_prefix)) return null;
    const relative = name[signal_prefix.len..];
    const colon = std.mem.findScalar(u8, relative, ':') orelse return null;
    const service = relative[0..colon];
    const event = relative[colon + 1 ..];
    if (!isSegment(service) or !isSegment(event)) return null;
    return .{ .service = service, .event = event };
}

pub fn receivedBy(allocator: Allocator, service: Text) IntegrationError!Text {
    if (!validText(service)) return error.InvalidConfig;
    const s = trim(service);
    if (!isSegment(s)) return error.InvalidConfig;
    return std.mem.concat(allocator, u8, &.{ signal_prefix, s });
}

fn isSegment(value: Text) bool {
    return value.len > 0 and validText(value) and trim(value).len == value.len and
        std.mem.findScalar(u8, value, ':') == null;
}

pub fn isWhitespace(point: u21) bool {
    return switch (point) {
        0x09...0x0d, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

/// Match ECMAScript string trimming. Invalid UTF-8 is returned for validation by the caller.
pub fn trim(value: Text) Text {
    const view = std.unicode.Utf8View.init(value) catch return value;
    var it = view.iterator();
    var first: ?usize = null;
    var end: usize = 0;
    while (true) {
        const position = it.i;
        const point = it.nextCodepoint() orelse break;
        if (isWhitespace(point)) continue;
        if (first == null) first = position;
        end = it.i;
    }
    return if (first) |begin| value[begin..end] else value[0..0];
}

pub fn validText(value: Text) bool {
    return std.unicode.utf8ValidateSlice(value) and std.mem.findScalar(u8, value, 0) == null;
}

pub const ExternalEvent = struct {
    source: Text,
    event_name: Text,
    correlation_id: ?Text,
    payload: Json,
    dedupe_key: Text,
    received_at_ms: i64,

    pub fn validate(event: ExternalEvent) IntegrationError!void {
        if (event.source.len == 0 or !validText(event.source) or parseSignalName(event.event_name) == null)
            return error.DecodeFailed;
        if (event.dedupe_key.len == 0 or !validText(event.dedupe_key)) return error.DecodeFailed;
        if (event.correlation_id) |id| {
            if (!validText(id)) return error.DecodeFailed;
        }
    }

    pub fn jsonStringify(event: ExternalEvent, stream: anytype) !void {
        try stream.write(.{
            .source = event.source,
            .eventName = event.event_name,
            .correlationId = event.correlation_id,
            .payload = event.payload,
            .dedupeKey = event.dedupe_key,
            .receivedAtMs = event.received_at_ms,
        });
    }

    pub fn signal(event: ExternalEvent) SignalPayload {
        return .{ .name = event.event_name, .payload = event.payload };
    }

    pub fn coalescingKey(event: ExternalEvent, allocator: Allocator) Allocator.Error!?Text {
        const id = event.correlation_id orelse return null;
        return try std.mem.concat(allocator, u8, &.{ event.event_name, ":", id });
    }
};

pub const SignalPayload = struct { name: Text, payload: Json };

pub const Clock = struct {
    context: ?*anyopaque,
    now_millis: *const fn (?*anyopaque, std.Io) std.Io.Cancelable!i64,
};

pub fn readPath(root: Json, path: ?Text) ?Json {
    const lookup = path orelse return root;
    if (lookup.len == 0) return root;
    var value = root;
    var parts = std.mem.splitScalar(u8, lookup, '.');
    while (parts.next()) |part| {
        if (value != .object) return null;
        value = value.object.get(part) orelse return null;
    }
    return value;
}

pub fn readString(root: Json, path: Text) ?Text {
    const value = readPath(root, path) orelse return null;
    return if (value == .string and value.string.len > 0) value.string else null;
}

pub fn readInt(root: Json, path: Text) ?i64 {
    const value = readPath(root, path) orelse return null;
    return switch (value) {
        .integer => |number| number,
        .float => |number| if (std.math.isFinite(number) and @trunc(number) == number and
            number >= -0x1p63 and number < 0x1p63)
            @intFromFloat(number)
        else
            null,
        else => null,
    };
}

pub fn active(value: Json, path: Text) bool {
    const member = readPath(value, path) orelse return false;
    return member == .bool and member.bool;
}

pub fn own(allocator: Allocator) Allocator.Error!*std.heap.ArenaAllocator {
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    return arena;
}

pub fn release(arena: *std.heap.ArenaAllocator) void {
    const allocator = arena.child_allocator;
    arena.deinit();
    allocator.destroy(arena);
}
