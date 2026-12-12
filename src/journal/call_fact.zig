//! Stable public evidence for an authorized cell invocation and delivery.
const std = @import("std");
const crypto = @import("../crypto.zig");
const wire = @import("action_fact_wire.zig");

const Allocator = std.mem.Allocator;
const Json = wire.Json;
pub const Error = wire.Error;
pub const event_type = "flows.harness.call-fact.v1";
pub const annotation_tag = "@smthrs/journal/CallFact/Annotation";
pub const Phase = enum { invoked, settled };
pub const Outcome = enum { success, failure };

pub const Identity = struct {
    run_id: []const u8,
    frame: u53,
    cell: []const u8,
    ordinal: u53,
    declaration: []const u8,
    layers: []const []const u8,

    pub fn decode(scratch: Allocator, value: Json) Error!Identity {
        const fields = try wire.object(value);
        const run_id = try wire.string(try wire.required(fields, "runId"));
        const frame = try wire.integer(try wire.required(fields, "frame"), 0);
        const cell = try wire.string(try wire.required(fields, "cell"));
        const ordinal = try wire.integer(try wire.required(fields, "ordinal"), 0);
        const declaration = try wire.string(try wire.required(fields, "declaration"));
        const layer_values = try wire.required(fields, "layers");
        if (layer_values != .array) return error.InvalidActionFact;
        const layers = try scratch.alloc([]const u8, layer_values.array.items.len);
        errdefer scratch.free(layers);
        for (layer_values.array.items, layers) |item, *layer| layer.* = try wire.string(item);
        return .{
            .run_id = run_id,
            .frame = @intCast(frame),
            .cell = cell,
            .ordinal = @intCast(ordinal),
            .declaration = declaration,
            .layers = layers,
        };
    }

    pub fn encode(value: Identity, scratch: Allocator) Allocator.Error!Json {
        var layers = try std.json.Array.initCapacity(scratch, value.layers.len);
        errdefer layers.deinit();
        for (value.layers) |layer| layers.appendAssumeCapacity(wire.text(layer));
        return wire.record(scratch, &.{
            .{ "runId", wire.text(value.run_id) },
            .{ "frame", wire.natural(value.frame) },
            .{ "cell", wire.text(value.cell) },
            .{ "ordinal", wire.natural(value.ordinal) },
            .{ "declaration", wire.text(value.declaration) },
            .{ "layers", .{ .array = layers } },
        });
    }
};

pub const Coordinates = struct {
    call_id: []const u8,
    identity: Identity,
    flow_name: []const u8,

    fn decode(scratch: Allocator, fields: wire.Object) Error!Coordinates {
        const prefix = "cell-call-v1:";
        const id = try wire.string(try wire.required(fields, "callId"));
        if (!std.mem.startsWith(u8, id, prefix)) return error.InvalidActionFact;
        _ = crypto.parseDigest(id[prefix.len..]) catch return error.InvalidActionFact;
        const flow = try wire.string(try wire.required(fields, "flowName"));
        return .{ .call_id = id, .identity = try Identity.decode(scratch, try wire.required(fields, "identity")), .flow_name = flow };
    }

    pub fn sourceId(value: Coordinates, scratch: Allocator, phase: Phase) Allocator.Error![]const u8 {
        return std.fmt.allocPrint(scratch, "call-fact-v1:{s}:{s}", .{ value.call_id, @tagName(phase) });
    }
};

pub const Invoked = struct {
    input: Json,
    descriptor: ?Json = null,
};

pub const Settled = struct {
    outcome: Outcome,
    value: Json,
    message: ?Json = null,
    code: ?[]const u8 = null,
};

pub const Call = struct {
    coordinates: Coordinates,
    data: Invoked,

    pub fn decode(scratch: Allocator, value: Json) Error!Call {
        const fields = try wire.object(value);
        return .{ .coordinates = try Coordinates.decode(scratch, fields), .data = try decodeInvoked(scratch, fields) };
    }
};

/// A controller result is stricter than the bounded public settlement. The
/// encoded success codec runs before this broad schema is consulted.
pub const Result = struct {
    outcome: Outcome,
    value: Json,
    message: ?[]const u8 = null,
    code: ?[]const u8 = null,

    pub fn decode(scratch: Allocator, value: Json) Error!Result {
        const fields = try wire.object(value);
        const outcome = try wire.enumeration(Outcome, try wire.required(fields, "outcome"));
        const code = fields.get("code");
        const message = fields.get("message");
        if (outcome == .success and code != null) return error.InvalidActionFact;
        return .{
            .outcome = outcome,
            .value = try wire.json(scratch, try wire.required(fields, "value")),
            .message = if (message) |raw| try wire.string(raw) else null,
            .code = if (code) |raw| try wire.string(raw) else null,
        };
    }
};

pub const Fact = struct {
    coordinates: Coordinates,
    phase: union(Phase) { invoked: Invoked, settled: Settled },

    pub fn decode(scratch: Allocator, value: Json) Error!Fact {
        const fields = try wire.object(value);
        try wire.version(fields);
        const phase = try wire.enumeration(Phase, try wire.required(fields, "phase"));
        const coordinates = try Coordinates.decode(scratch, fields);
        return .{
            .coordinates = coordinates,
            .phase = switch (phase) {
                .invoked => .{ .invoked = try decodeInvoked(scratch, fields) },
                .settled => .{ .settled = try decodeSettled(scratch, fields) },
            },
        };
    }

    pub fn encode(fact: Fact, scratch: Allocator) Allocator.Error!Json {
        const value = fact.coordinates;
        var output = try wire.record(scratch, &.{
            .{ "version", wire.natural(1) },
            .{ "callId", wire.text(value.call_id) },
            .{ "identity", try value.identity.encode(scratch) },
            .{ "flowName", wire.text(value.flow_name) },
            .{ "phase", wire.text(@tagName(fact.phase)) },
        });
        errdefer output.object.deinit(scratch);
        switch (fact.phase) {
            .invoked => |invoked| {
                try output.object.put(scratch, "input", invoked.input);
                if (invoked.descriptor) |descriptor| try output.object.put(scratch, "descriptor", descriptor);
            },
            .settled => |settled| {
                try output.object.put(scratch, "outcome", wire.text(@tagName(settled.outcome)));
                try output.object.put(scratch, "value", settled.value);
                if (settled.message) |message| try output.object.put(scratch, "message", message);
                if (settled.code) |code| try output.object.put(scratch, "code", wire.text(code));
            },
        }
        return output;
    }
};

fn decodeInvoked(scratch: Allocator, fields: wire.Object) Error!Invoked {
    const descriptor = fields.get("descriptor");
    return .{
        .input = try wire.json(scratch, try wire.required(fields, "input")),
        .descriptor = if (descriptor) |raw| try wire.json(scratch, raw) else null,
    };
}

fn decodeSettled(scratch: Allocator, fields: wire.Object) Error!Settled {
    const message = fields.get("message");
    const code = fields.get("code");
    return .{
        .outcome = try wire.enumeration(Outcome, try wire.required(fields, "outcome")),
        .value = try wire.json(scratch, try wire.required(fields, "value")),
        .message = if (message) |raw| try wire.json(scratch, raw) else null,
        .code = if (code) |raw| try wire.string(raw) else null,
    };
}
