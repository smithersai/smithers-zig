//! Request-dependent model fixtures from Smithers testing/ScriptedModel.ts.
const std = @import("std");
const model = @import("../model/route.zig");
const failure = @import("../model/failure.zig");
const turn_gate = @import("turn_gate.zig");

pub const UnscriptedModelError = error{UnscriptedModelError};

/// Reply and refusal slices stay valid to the stream consumer's lifetime.
pub const Reply = struct {
    name: []const u8,
    text: []const u8,
    hold: ?[]const u8 = null,
    detail: std.json.Value = .null,
};

pub const Decision = union(enum) {
    reply: Reply,
    unmatched,
    refused: []const u8,
};

pub const Script = struct {
    context: ?*const anyopaque,
    evaluate: *const fn (?*const anyopaque, std.json.Value) Decision,
};

pub const Turn = struct {
    context: ?*const anyopaque = null,
    name: []const u8,
    when: *const fn (?*const anyopaque, std.json.Value) bool,
    reply: *const fn (?*const anyopaque, std.json.Value) []const u8,
    hold: ?*const fn (?*const anyopaque, std.json.Value) ?[]const u8 = null,
};

pub const OrderedTurns = struct {
    turns: []const Turn,

    pub fn script(rules: *const OrderedTurns) Script {
        return .{ .context = rules, .evaluate = select };
    }

    fn select(ctx: ?*const anyopaque, request: std.json.Value) Decision {
        const rules: *const OrderedTurns = @ptrCast(@alignCast(ctx.?));
        for (rules.turns) |turn| {
            if (!turn.when(turn.context, request)) continue;
            return .{ .reply = .{
                .name = turn.name,
                .text = turn.reply(turn.context, request),
                .hold = if (turn.hold) |hold| hold(turn.context, request) else null,
            } };
        }
        return .unmatched;
    }
};

pub const Dispatch = struct {
    name: []const u8,
    hold: ?[]const u8 = null,
    detail: std.json.Value = .null,
};

pub const Observer = struct {
    context: ?*anyopaque,
    record: *const fn (?*anyopaque, std.Io, Dispatch) anyerror!void,
};

pub const ScriptedModel = struct {
    script: Script,
    fallback: ?model.Model = null,
    gate: ?*turn_gate.TurnGate = null,
    observer: ?Observer = null,
    usage: struct { input: f64 = 100, output: f64 = 100 } = .{},

    pub fn service(scripted: *ScriptedModel) model.Model {
        return .{
            .context = scripted,
            .provider_name = if (scripted.fallback) |fallback| fallback.provider_name else "scripted",
            .stream = stream,
        };
    }

    fn stream(context: ?*anyopaque, allocator: std.mem.Allocator, io: std.Io, request: std.json.Value, sink: model.EventSink, liveness: ?model.Liveness) anyerror!?failure.ModelError {
        const scripted: *const ScriptedModel = @ptrCast(@alignCast(context.?));
        const decision = scripted.script.evaluate(scripted.script.context, request);
        switch (decision) {
            .refused => |message| return .{ .code = .invalid_request, .message = message, .httpStatus = 400 },
            .unmatched => {
                try scripted.record(io, .{ .name = "unscripted" });
                const fallback = scripted.fallback orelse return error.UnscriptedModelError;
                return fallback.stream(fallback.context, allocator, io, request, sink, liveness);
            },
            .reply => |reply| {
                try scripted.record(io, .{ .name = reply.name, .hold = reply.hold, .detail = reply.detail });
                if (scripted.gate) |gate| {
                    if (reply.hold) |key| try gate.hold(key);
                }
                const events = [_]model.ModelEvent{
                    .{ .@"text-start" = .{ .id = "scripted" } },
                    .{ .@"text-delta" = .{ .id = "scripted", .text = reply.text } },
                    .{ .@"text-end" = .{ .id = "scripted" } },
                    .{ .settle = .{ .stopReason = .stop } },
                    .{ .usage = .{
                        .inputTokens = scripted.usage.input,
                        .outputTokens = scripted.usage.output,
                        .totalTokens = scripted.usage.input + scripted.usage.output,
                    } },
                };
                for (events) |event| try sink.receive(sink.context, event);
                return null;
            },
        }
    }

    fn record(scripted: *const ScriptedModel, io: std.Io, turn: Dispatch) anyerror!void {
        if (scripted.observer) |observer| try observer.record(observer.context, io, turn);
    }
};
