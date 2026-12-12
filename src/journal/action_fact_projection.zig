//! Guarded, detached normalization of native action facts copied by Control.
const std = @import("std");
const canonical = @import("../canonical.zig");
const call = @import("call_fact.zig");
const step = @import("step_fact.zig");
const wire = @import("action_fact_wire.zig");

const Allocator = std.mem.Allocator;
const Json = wire.Json;
const eql = struct {
    fn bytes(lhs: []const u8, rhs: []const u8) bool {
        return std.mem.eql(u8, lhs, rhs);
    }
}.bytes;

pub const bridge_event = "control.engine.event";
pub const call_started = "control.agent.cell-call-started";
pub const call_settled = "control.agent.cell-call-settled";

/// The consuming Control reader retains its other envelope metadata.
pub const Event = struct {
    kind: []const u8,
    run_id: ?[]const u8 = null,
    sequence: ?u53 = null,
    payload: Json,
};

pub const Owned = struct {
    arena: std.heap.ArenaAllocator,
    value: Event,

    pub fn deinit(value: *Owned) void {
        value.arena.deinit();
        value.* = undefined;
    }
};

/// This verifies the recorded native producer and coordinates. It grants no
/// permission. The caller supplies events from its authorized control stream.
pub fn normalize(allocator: Allocator, event: Event) Allocator.Error!?Owned {
    if (!eql(event.kind, bridge_event) or event.payload != .object) return null;
    const fields = event.payload.object;
    wire.version(fields) catch return null;
    const event_type = asString(fields.get("eventType")) orelse return null;
    if (!eql(event_type, call.event_type) and !eql(event_type, step.event_type)) return null;
    const generation = asPosition(fields.get("generation")) orelse return null;
    _ = asPosition(fields.get("sequence")) orelse return null;
    const emitted = wire.number(fields.get("emittedAtMs") orelse return null) catch return null;
    if (!std.math.isFinite(emitted) or emitted < 0) return null;
    const source = asString(fields.get("sourceId")) orelse return null;
    const source_sequence = asPosition(fields.get("sourceSequence")) orelse return null;
    const execution = asString(fields.get("executionId")) orelse return null;
    const payload = fields.get("payload") orelse return null;

    var scratch_arena: std.heap.ArenaAllocator = .init(allocator);
    defer scratch_arena.deinit();
    const scratch = scratch_arena.allocator();
    const projection = if (eql(event_type, call.event_type))
        try callProjection(scratch, event.run_id, source, source_sequence, emitted, payload)
    else
        try stepProjection(scratch, execution, generation, source, source_sequence, payload);
    const decoded = projection orelse return null;

    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owned = arena.allocator();
    const data = canonical.serialize(scratch, decoded.payload) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            arena.deinit();
            return null;
        },
    };
    const detached = wire.parse(owned, data) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidActionFact => {
            arena.deinit();
            return null;
        },
    };
    const kind = try owned.dupe(u8, decoded.kind);
    const run_id = if (event.run_id) |id| try owned.dupe(u8, id) else null;
    return .{ .arena = arena, .value = .{
        .kind = kind,
        .run_id = run_id,
        .sequence = event.sequence,
        .payload = detached,
    } };
}

const Projection = struct { kind: []const u8, payload: Json };

fn callProjection(scratch: Allocator, run_id: ?[]const u8, source: []const u8, sequence: i64, emitted: f64, payload: Json) Allocator.Error!?Projection {
    const id = run_id orelse return null;
    if (sequence != 0) return null;
    const fact = call.Fact.decode(scratch, payload) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidActionFact => return null,
    };
    if (!eql(fact.coordinates.identity.run_id, id)) return null;
    const expected = try fact.coordinates.sourceId(scratch, fact.phase);
    if (!eql(expected, source)) return null;
    var result = try fact.encode(scratch);
    try result.object.put(scratch, "callFactVersion", wire.natural(1));
    try result.object.put(scratch, "at", .{ .float = emitted });
    return .{ .kind = if (fact.phase == .invoked) call_started else call_settled, .payload = result };
}

fn stepProjection(scratch: Allocator, execution: []const u8, generation: i64, source: []const u8, sequence: i64, payload: Json) Allocator.Error!?Projection {
    const fact = step.Fact.decode(scratch, payload) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidActionFact => return null,
    };
    if (!eql(execution, fact.step.execution_id) or fact.source_sequence != sequence or fact.generation > generation or
        !std.math.isFinite(fact.at) or fact.payload != .object) return null;
    const expected = try fact.step.sourceId(scratch);
    if (!eql(expected, source)) return null;
    var projected_step = try fact.step.encode(scratch);
    try projected_step.object.put(scratch, "generation", wire.natural(fact.generation));
    try projected_step.object.put(scratch, "frame", wire.natural(fact.frame));
    try projected_step.object.put(scratch, "ordinal", wire.natural(fact.ordinal));
    var fields = try fact.payload.object.clone(scratch);
    try fields.put(scratch, "step", projected_step);
    try fields.put(scratch, "at", .{ .float = fact.at });
    return .{ .kind = fact.kind, .payload = .{ .object = fields } };
}

fn asString(value: ?Json) ?[]const u8 {
    return wire.string(value orelse return null) catch null;
}

fn asPosition(value: ?Json) ?i64 {
    return wire.integer(value orelse return null, 0) catch null;
}
