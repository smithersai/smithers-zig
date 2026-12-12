//! Portable JSON projection from the pinned testing Fixture schema.
const std = @import("std");
const event_wire = @import("../model/event_wire.zig");
const route = @import("../model/route.zig");
const model_failure = @import("../model/failure.zig");
const recorded = @import("recorded_model.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Error = Allocator.Error || error{ InvalidFixture, UnsupportedFixtureEvent, UnsupportedFixtureNumber };

/// Build a temporary call. Strings borrow the decoded input. Event storage
/// belongs to the loader's scratch arena until Fixture.init snapshots it.
pub fn call(allocator: Allocator, input: Json, max_events: usize) Error!recorded.RecordedCall {
    if (input != .object) return error.InvalidFixture;
    const record = input.object;
    const request = record.get("request") orelse return error.InvalidFixture;
    const model = try decode([]const u8, allocator, record.get("model") orelse return error.InvalidFixture);
    if (request != .object) return error.InvalidFixture;
    const model_id = try decode([]const u8, allocator, request.object.get("modelId") orelse return error.InvalidFixture);
    if (!std.mem.eql(u8, model, model_id)) return error.InvalidFixture;
    const entries = record.get("events") orelse return error.InvalidFixture;
    if (entries != .array or entries.array.items.len > max_events) return error.InvalidFixture;
    const events = try allocator.alloc(route.ModelEvent, entries.array.items.len);
    for (entries.array.items, events) |entry, *event| event.* = event_wire.event(allocator, entry) catch |err| return fixtureError(err);
    return .{
        .request = request,
        .model = model,
        .events = events,
        .failure = if (record.get("failure")) |value| .fromWire(try decode(model_failure.ModelError.Wire, allocator, value)) else null,
    };
}

fn decode(comptime T: type, allocator: Allocator, value: Json) Error!T {
    return event_wire.decode(T, allocator, value) catch |err| return fixtureError(err);
}

pub fn number(value: Json) Error!f64 {
    return event_wire.number(value) catch |err| return fixtureError(err);
}

fn fixtureError(err: event_wire.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidModelWire => error.InvalidFixture,
        error.InvalidModelWireNumber => error.UnsupportedFixtureNumber,
    };
}
