//! Versioned observation saved by an annotated agent checkpoint.
const std = @import("std");
const crypto = @import("../crypto.zig");
const wire = @import("action_fact_wire.zig");

const Allocator = std.mem.Allocator;
const Json = wire.Json;
pub const Error = wire.Error;
pub const event_type = "flows.harness.step-fact.v1";
pub const annotation_tag = "@smthrs/journal/StepFact/Annotation";

pub const Ask = union(enum) { index: u53, repair };

pub const Step = struct {
    step_id: [64]u8,
    execution_id: []const u8,
    action: []const u8,
    attempt: u53,
    ask: Ask,
    retry: u53,
    scope: []const u8,

    pub fn decode(value: Json) error{InvalidActionFact}!Step {
        const fields = try wire.object(value);
        const id = try wire.string(try wire.required(fields, "stepId"));
        const ask = try wire.required(fields, "ask");
        return .{
            .step_id = crypto.parseDigest(id) catch return error.InvalidActionFact,
            .execution_id = try wire.string(try wire.required(fields, "executionId")),
            .action = try wire.string(try wire.required(fields, "action")),
            .attempt = @intCast(try wire.integer(try wire.required(fields, "attempt"), 1)),
            .ask = if (ask == .string and std.mem.eql(u8, ask.string, "repair")) .repair else .{
                .index = @intCast(try wire.integer(ask, 0)),
            },
            .retry = @intCast(try wire.integer(try wire.required(fields, "retry"), 1)),
            .scope = try wire.string(try wire.required(fields, "scope")),
        };
    }

    pub fn sourceId(step: Step, scratch: Allocator) Allocator.Error![]const u8 {
        return switch (step.ask) {
            .index => |index| std.fmt.allocPrint(scratch, "step-fact-v1:{s}:{d}:{d}:{d}", .{ &step.step_id, step.attempt, index, step.retry }),
            .repair => std.fmt.allocPrint(scratch, "step-fact-v1:{s}:{d}:repair:{d}", .{ &step.step_id, step.attempt, step.retry }),
        };
    }

    pub fn encode(step: Step, scratch: Allocator) Allocator.Error!Json {
        return wire.record(scratch, &.{
            .{ "stepId", wire.text(try scratch.dupe(u8, &step.step_id)) },
            .{ "executionId", wire.text(step.execution_id) },
            .{ "action", wire.text(step.action) },
            .{ "attempt", wire.natural(step.attempt) },
            .{ "ask", switch (step.ask) {
                .index => |index| wire.natural(index),
                .repair => wire.text("repair"),
            } },
            .{ "retry", wire.natural(step.retry) },
            .{ "scope", wire.text(step.scope) },
        });
    }
};

pub const Fact = struct {
    step: Step,
    generation: u53,
    frame: i64,
    ordinal: u53,
    cell: []const u8,
    at: f64,
    kind: []const u8,
    source_sequence: u53,
    payload: Json,

    pub fn decode(scratch: Allocator, value: Json) Error!Fact {
        const fields = try wire.object(value);
        try wire.version(fields);
        const kind = try wire.string(try wire.required(fields, "eventType"));
        if (!eventKind(kind)) return error.InvalidActionFact;
        const at = try wire.number(try wire.required(fields, "at"));
        if (!(at >= 0)) return error.InvalidActionFact;
        return .{
            .step = try Step.decode(try wire.required(fields, "step")),
            .generation = @intCast(try wire.integer(try wire.required(fields, "generation"), 0)),
            .frame = try wire.integer(try wire.required(fields, "frame"), -1),
            .ordinal = @intCast(try wire.integer(try wire.required(fields, "ordinal"), 0)),
            .cell = try wire.string(try wire.required(fields, "cell")),
            .at = at,
            .kind = kind,
            .source_sequence = @intCast(try wire.integer(try wire.required(fields, "sourceSequence"), 0)),
            .payload = try wire.json(scratch, try wire.required(fields, "payload")),
        };
    }

    pub fn encode(fact: Fact, scratch: Allocator) Allocator.Error!Json {
        return wire.record(scratch, &.{
            .{ "version", wire.natural(1) },
            .{ "step", try fact.step.encode(scratch) },
            .{ "generation", wire.natural(fact.generation) },
            .{ "frame", wire.natural(fact.frame) },
            .{ "ordinal", wire.natural(fact.ordinal) },
            .{ "cell", wire.text(fact.cell) },
            .{ "at", .{ .float = fact.at } },
            .{ "eventType", wire.text(fact.kind) },
            .{ "sourceSequence", wire.natural(fact.source_sequence) },
            .{ "payload", fact.payload },
        });
    }
};

fn eventKind(kind: []const u8) bool {
    const prefix = "control.agent.";
    if (!std.mem.startsWith(u8, kind, prefix) or kind.len == prefix.len) return false;
    for (kind[prefix.len..]) |c| switch (c) {
        'a'...'z', '-' => {},
        else => return false,
    };
    return true;
}
