//! Person-private pin decisions and canonical last-write-wins projections.
const std = @import("std");
const codec = @import("codec.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || error{InvalidPayload};
pub const Fields = struct {
    conversationId: []const u8,
    personId: []const u8,
    messageId: ?[]const u8,
    changedAt: []const u8,
    atMs: u64,

    fn validate(pin: Fields) error{InvalidPayload}!void {
        if (!uuid(pin.conversationId) or pin.personId.len == 0 or pin.changedAt.len == 0 or pin.atMs > codec.max_safe_integer or
            !std.unicode.utf8ValidateSlice(pin.personId) or !std.unicode.utf8ValidateSlice(pin.changedAt)) return error.InvalidPayload;
        if (pin.messageId) |id| if (!uuid(id)) return error.InvalidPayload;
    }
};
pub const Entry = struct {
    conversationId: []const u8,
    personId: []const u8,
    messageId: ?[]const u8,
    changedAt: []const u8,
    atMs: u64,
    hubSeq: u64,

    fn fields(entry: Entry) Fields {
        return .{
            .conversationId = entry.conversationId,
            .personId = entry.personId,
            .messageId = entry.messageId,
            .changedAt = entry.changedAt,
            .atMs = entry.atMs,
        };
    }
};
pub const Command = union(enum) {
    SetPin: Fields,

    pub fn decode(allocator: Allocator, input: []const u8, limits: codec.Limits) codec.DecodeError!std.json.Parsed(Command) {
        const doc = try codec.parse(Command, allocator, input, limits);
        errdefer doc.deinit();
        try doc.value.SetPin.validate();
        return doc;
    }

    pub fn jsonStringify(command: Command, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        return codec.writeTagged(command, stream);
    }
};
pub const Event = union(enum) {
    PinSet: Fields,

    pub fn decode(allocator: Allocator, input: []const u8, limits: codec.Limits) codec.DecodeError!std.json.Parsed(Event) {
        const doc = try codec.parse(Event, allocator, input, limits);
        errdefer doc.deinit();
        try doc.value.PinSet.validate();
        return doc;
    }

    pub fn jsonStringify(event: Event, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        return codec.writeTagged(event, stream);
    }
};
pub const Refusal = enum { wrong_person, stale_pin };
pub const Decision = union(enum) {
    Accepted: ?Event,
    Refused: Refusal,

    pub fn jsonStringify(decision: Decision, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (decision) {
            .Accepted => |event| {
                if (event) |payload| return stream.write(.{ ._tag = "Accepted", .events = @as([]const Event, &.{payload}) });
                try stream.write(.{ ._tag = "Accepted", .events = @as([]const Event, &.{}) });
            },
            .Refused => |reason| try stream.write(.{ ._tag = "Refused", .reason = reason }),
        }
    }
};

const Stored = struct {
    arena: std.heap.ArenaAllocator,
    value: Entry,

    fn init(allocator: Allocator, input: Fields, hub_seq: u64) Error!Stored {
        try input.validate();
        if (hub_seq > codec.max_safe_integer) return error.InvalidPayload;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        const value: Entry = .{
            .conversationId = try scratch.dupe(u8, input.conversationId),
            .personId = try scratch.dupe(u8, input.personId),
            .messageId = if (input.messageId) |id| try scratch.dupe(u8, id) else null,
            .changedAt = try scratch.dupe(u8, input.changedAt),
            .atMs = input.atMs,
            .hubSeq = hub_seq,
        };
        return .{ .value = value, .arena = arena };
    }
};

pub const Pins = struct {
    allocator: Allocator,
    entries: std.ArrayList(Stored) = .empty,

    pub fn init(allocator: Allocator) Pins {
        return .{ .allocator = allocator };
    }

    pub fn deinit(pins: *Pins) void {
        for (pins.entries.items) |*entry| entry.arena.deinit();
        pins.entries.deinit(pins.allocator);
        pins.* = undefined;
    }

    pub fn count(pins: *const Pins) usize {
        return pins.entries.items.len;
    }

    /// Returned entries borrow the projection until its next mutation.
    pub fn at(pins: *const Pins, index: usize) ?*const Entry {
        return if (index < pins.count()) &pins.entries.items[index].value else null;
    }

    pub fn findPin(pins: *const Pins, conversation_id: []const u8) ?*const Entry {
        for (pins.entries.items) |*entry| {
            if (std.mem.eql(u8, entry.value.conversationId, conversation_id)) return &entry.value;
        }
        return null;
    }

    /// The expected person comes from the authenticated shard boundary.
    pub fn decide(pins: *const Pins, command: Command, expected_person_id: ?[]const u8) Decision {
        const pin = command.SetPin;
        if (expected_person_id) |person| {
            if (!std.mem.eql(u8, person, pin.personId)) return .{ .Refused = .wrong_person };
        }
        if (pins.findPin(pin.conversationId)) |existing| {
            if (pin.atMs == existing.atMs and sameTarget(pin.messageId, existing.messageId) and
                std.mem.eql(u8, pin.changedAt, existing.changedAt)) return .{ .Accepted = null };
            if (pin.atMs <= existing.atMs) return .{ .Refused = .stale_pin };
        }
        return .{ .Accepted = .{ .PinSet = pin } };
    }

    pub fn apply(pins: *Pins, hub_seq: u64, command: Command, expected_person_id: ?[]const u8) Error!Decision {
        try command.SetPin.validate();
        const decision = pins.decide(command, expected_person_id);
        if (decision == .Accepted) {
            if (decision.Accepted) |event| try pins.evolve(hub_seq, event);
        }
        return decision;
    }

    /// Folds the admitted event and retains explicit clears as tombstones.
    pub fn evolve(pins: *Pins, hub_seq: u64, event: Event) Error!void {
        const pin = event.PinSet;
        var stored = try Stored.init(pins.allocator, pin, hub_seq);
        errdefer stored.arena.deinit();
        try pins.entries.ensureUnusedCapacity(pins.allocator, 1);
        var kept: usize = 0;
        for (pins.entries.items) |*entry| {
            if (std.mem.eql(u8, entry.value.conversationId, stored.value.conversationId)) {
                entry.arena.deinit();
                continue;
            }
            pins.entries.items[kept] = entry.*;
            kept += 1;
        }
        pins.entries.items.len = kept;
        pins.entries.appendAssumeCapacity(stored);
        std.mem.sort(Stored, pins.entries.items, {}, before);
    }

    pub fn decode(allocator: Allocator, input: []const u8, limits: codec.Limits) codec.DecodeError!Pins {
        const doc = try json.parse(allocator, input, limits);
        defer doc.deinit();
        const values = try json.require(try json.object(doc.value), "entries");
        if (values != .array) return error.InvalidPayload;
        var pins: Pins = .init(allocator);
        errdefer pins.deinit();
        try pins.entries.ensureTotalCapacity(allocator, values.array.items.len);
        for (values.array.items) |value| {
            const entry = try codec.read(Entry, doc.arena.allocator(), value);
            pins.entries.appendAssumeCapacity(try Stored.init(allocator, entry.fields(), entry.hubSeq));
        }
        return pins;
    }

    pub fn jsonStringify(pins: Pins, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try stream.objectField("entries");
        try stream.beginArray();
        for (pins.entries.items) |entry| {
            const pin = entry.value;
            try stream.beginObject();
            inline for (@typeInfo(Entry).@"struct".field_names) |field| {
                try stream.objectField(field);
                try stream.write(@field(pin, field));
            }
            try stream.endObject();
        }
        try stream.endArray();
        try stream.endObject();
    }

    pub fn canonicalHash(pins: *const Pins, allocator: Allocator, digest: crypto.Digest) ![64]u8 {
        const raw = try std.json.Stringify.valueAlloc(allocator, pins.*, .{});
        defer allocator.free(raw);
        const parsed = try std.json.parseFromSlice(codec.Json, allocator, raw, .{});
        defer parsed.deinit();
        const canonical_json = try canonical.serialize(allocator, parsed.value);
        defer allocator.free(canonical_json);
        return digest.digest(canonical_json);
    }
};

fn uuid(text: []const u8) bool {
    if (text.len != 36) return false;
    for (text, 0..) |byte, index| switch (index) {
        8, 13, 18, 23 => if (byte != '-') return false,
        else => switch (byte) {
            '0'...'9', 'a'...'f' => {},
            else => return false,
        },
    };
    return true;
}
fn sameTarget(lhs: ?[]const u8, rhs: ?[]const u8) bool {
    const left = lhs orelse return rhs == null;
    const right = rhs orelse return false;
    return std.mem.eql(u8, left, right);
}
fn before(_: void, lhs: Stored, rhs: Stored) bool {
    return std.mem.lessThan(u8, lhs.value.conversationId, rhs.value.conversationId);
}

test "pins enforce person ownership and tombstones prevent stale resurrection" {
    const allocator = std.testing.allocator;
    var pins: Pins = .init(allocator);
    defer pins.deinit();
    var command: Command = .{ .SetPin = .{
        .conversationId = "00000000-0000-4000-8000-000000000001",
        .personId = "person-1",
        .messageId = "00000000-0000-4000-8000-00000000000a",
        .changedAt = "2026-11-27T10:00:00Z",
        .atMs = 1000,
    } };
    const foreign = try pins.apply(1, command, "person-2");
    try std.testing.expectEqual(.wrong_person, foreign.Refused);
    try std.testing.expectEqual(@as(usize, 0), pins.count());
    const adopted = try pins.apply(1, command, "person-1");
    try std.testing.expect(adopted.Accepted != null);
    try std.testing.expect((try pins.apply(2, command, "person-1")).Accepted == null);
    const original = command;
    command.SetPin.atMs += 1;
    command.SetPin.messageId = null;
    const cleared = try pins.apply(3, command, "person-1");
    try std.testing.expect(cleared.Accepted != null);
    try std.testing.expectEqual(.stale_pin, (try pins.apply(4, original, "person-1")).Refused);
    try std.testing.expect(pins.at(0).?.messageId == null);
    try std.testing.expectEqual(@as(u64, 3), pins.at(0).?.hubSeq);
    const raw = try std.json.Stringify.valueAlloc(allocator, pins, .{ .emit_null_optional_fields = false });
    defer allocator.free(raw);
    try std.testing.expect(std.mem.indexOf(u8, raw, "\"messageId\":null") != null);
    var recovered = try Pins.decode(allocator, raw, .{});
    defer recovered.deinit();
    try std.testing.expect(recovered.findPin(command.SetPin.conversationId).?.messageId == null);
}

test "pins converge in canonical conversation order and reject noncanonical UUIDs" {
    const allocator = std.testing.allocator;
    var first: Pins = .init(allocator);
    defer first.deinit();
    var second: Pins = .init(allocator);
    defer second.deinit();
    const raw = "{\"_tag\":\"PinSet\",\"conversationId\":\"00000000-0000-4000-8000-00000000000a\",\"personId\":\"p\",\"messageId\":null,\"changedAt\":\"fixture\",\"atMs\":10}";
    const decoded = try Event.decode(allocator, raw, .{});
    defer decoded.deinit();
    const left = decoded.value;
    var right = left;
    right.PinSet.conversationId = "00000000-0000-4000-8000-00000000000b";
    try first.evolve(1, left);
    try first.evolve(2, right);
    try second.evolve(2, right);
    try second.evolve(1, left);
    try std.testing.expectEqual(try first.canonicalHash(allocator, .standard), try second.canonicalHash(allocator, .standard));
    try std.testing.expectEqualStrings(left.PinSet.conversationId, second.at(0).?.conversationId);
    try std.testing.expectError(error.InvalidPayload, Command.decode(allocator, "{\"_tag\":\"SetPin\",\"conversationId\":\"00000000-0000-4000-8000-00000000000A\",\"personId\":\"p\",\"messageId\":null,\"changedAt\":\"fixture\",\"atMs\":10}", .{}));
}
