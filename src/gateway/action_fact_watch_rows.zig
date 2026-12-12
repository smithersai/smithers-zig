//! The gateway transcript row fold over already-deduplicated observations.
const std = @import("std");
const canonical = @import("../canonical.zig");
const facts = @import("action_fact_events.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Row = struct {
    runId: []const u8,
    sequence: u53,
    turn: u53,
    at: f64,
    kind: []const u8,
    callId: ?[]const u8,
    text: []const u8,
};

pub const Error = Allocator.Error || error{InvalidProjectionEvent};

pub fn reported(kind: []const u8) bool {
    return std.mem.startsWith(u8, kind, "control.run.") or std.mem.startsWith(u8, kind, "control.agent.") or
        eq(kind, "control.approval.requested");
}

pub fn append(arena: Allocator, event: facts.Event, turns: *u53) Error!?Row {
    const kind = event.kind orelse return null;
    if (!reported(kind)) return null;
    const payload = record(event.payload);
    const run = string(payload.get("runId")) orelse event.run_id orelse return null;
    const sequence = event.sequence orelse return error.InvalidProjectionEvent;
    const at = number(payload.get("at")) orelse event.occurred_at_ms orelse return error.InvalidProjectionEvent;
    const turn = turns.* + @as(u53, @intFromBool(eq(kind, "control.agent.turn-opened")));
    const row: Row = .{
        .runId = run,
        .sequence = sequence,
        .turn = turn,
        .at = at,
        .kind = kind,
        .callId = string(payload.get("callId")),
        .text = try line(arena, kind, payload),
    };
    turns.* = turn;
    return row;
}

fn line(arena: Allocator, kind: []const u8, payload: std.json.ObjectMap) Error![]const u8 {
    if (eq(kind, "control.agent.turn-opened")) {
        return concat(arena, "turn opened · ", firstLine(string(payload.get("seat")) orelse ""));
    }
    if (eq(kind, "control.agent.model-settled")) {
        const usage = record(payload.get("usage") orelse .null);
        var input: [32]u8 = undefined;
        var output: [32]u8 = undefined;
        const used_input = try numberText(&input, number(usage.get("inputTokens")) orelse 0);
        const used_output = try numberText(&output, number(usage.get("outputTokens")) orelse 0);
        return std.fmt.allocPrint(arena, "model {s} in / {s} out", .{ used_input, used_output });
    }
    if (eq(kind, "control.agent.cell-call-started")) {
        return concat(arena, "call ", firstLine(string(payload.get("flowName")) orelse "?"));
    }
    if (eq(kind, "control.agent.cell-call-settled")) {
        if (!eq(string(payload.get("outcome")) orelse "", "failure")) return "  -> ok";
        const message = try clip(arena, firstLine(string(payload.get("message")) orelse ""), 100);
        return concat(arena, "  -> FAIL ", message);
    }
    if (eq(kind, "control.agent.resolved")) {
        const message = try clip(arena, firstLine(string(payload.get("text")) orelse ""), 100);
        return concat(arena, "resolved ", message);
    }
    if (eq(kind, "control.approval.requested")) {
        return concat(arena, "approval requested: ", firstLine(string(payload.get("question")) orelse ""));
    }
    return kind["control.".len..];
}

fn firstLine(string_value: []const u8) []const u8 {
    const end = std.mem.indexOfAny(u8, string_value, "\r\n") orelse string_value.len;
    return string_value[0..end];
}

fn clip(arena: Allocator, input: []const u8, comptime width: usize) Error![]const u8 {
    const view = std.unicode.Utf8View.init(input) catch return error.InvalidProjectionEvent;
    var scalars = view.iterator();
    var count: usize = 0;
    var end: usize = 0;
    while (scalars.nextCodepointSlice()) |scalar| : (count += 1) {
        if (count == width) return concat(arena, input[0..end], "…");
        if (count + 1 < width) end += scalar.len;
    }
    return input;
}

fn concat(arena: Allocator, left: []const u8, right: []const u8) Allocator.Error![]const u8 {
    return std.mem.concat(arena, u8, &.{ left, right });
}

fn record(value: Json) std.json.ObjectMap {
    return if (value == .object) value.object else .{};
}

fn string(value: ?Json) ?[]const u8 {
    const held = value orelse return null;
    return if (held == .string) held.string else null;
}

fn number(value: ?Json) ?f64 {
    const held = value orelse return null;
    const n: f64 = switch (held) {
        .integer => |integer| @floatFromInt(integer),
        .float => |float| float,
        .number_string => |text| std.fmt.parseFloat(f64, text) catch return null,
        else => return null,
    };
    return if (std.math.isFinite(n)) n else null;
}

fn numberText(buffer: []u8, n: f64) Error![]const u8 {
    var output = std.Io.Writer.fixed(buffer);
    canonical.writeNumber(&output, n) catch return error.InvalidProjectionEvent;
    return output.buffered();
}

fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
