//! Native Responses stream handling for stored and encrypted continuation.
const std = @import("std");
const canonical = @import("../../canonical.zig");
const json = @import("../../rpc/json.zig");
const event = @import("event.zig");
const framing = @import("../framing.zig");
const route = @import("../route.zig");
const tools = @import("tools.zig");

const Allocator = std.mem.Allocator;
const Json = json.Json;
const Sink = route.EventSink;
const max_ids = 4096;
const Thinking = struct { open: bool = false, paragraph_break: bool = false, encrypted_written: bool = false };

const State = struct {
    arena: std.heap.ArenaAllocator,
    encrypted: bool,
    calls: tools.Tools,
    texts: std.StringHashMapUnmanaged(bool) = .empty,
    thinking: std.StringArrayHashMapUnmanaged(Thinking) = .empty,
    item_ids: std.StringArrayHashMapUnmanaged(void) = .empty,
    response_id: ?[]const u8 = null,
    settled: bool = false,

    fn close(context: ?*anyopaque, allocator: Allocator) void {
        const state: *State = @ptrCast(@alignCast(context orelse return));
        state.calls.deinit();
        state.arena.deinit();
        allocator.destroy(state);
    }

    fn step(context: ?*anyopaque, allocator: Allocator, frame: []const u8, sink: Sink, now: i64) anyerror!route.Step {
        const state: *State = @ptrCast(@alignCast(context orelse return error.InvalidProviderOutput));
        if (state.settled) return .terminal;
        var parsed = json.parse(allocator, frame, .{ .max_frame = framing.default_max_record_bytes, .max_depth = 64 }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidProviderOutput,
        };
        defer parsed.deinit();
        const value = parsed.value;
        try event.validate(value);
        const tag = event.text(value, "type").?;
        const item = event.field(value, "item");
        const id = event.text(value, "item_id") orelse event.text(item, "id") orelse "output-0";
        const delta = event.text(value, "delta");
        const kind = event.text(item, "type") orelse "";
        const scratch = parsed.arena.allocator();

        if (equal(tag, "response.created")) {
            if (state.response_id == null) {
                if (event.text(event.field(value, "response"), "id")) |response_id| state.response_id = try state.copyId(response_id);
            }
        } else if (equal(tag, "response.output_text.delta")) {
            if (delta) |part| try state.textDelta(sink, id, part);
        } else if (equal(tag, "response.output_text.done")) {
            if (state.texts.getPtr(id)) |open| {
                if (open.*) try emit(sink, .{ .@"text-end" = .{ .id = id } });
                open.* = false;
            }
        } else if (reasoningTag(tag, "delta")) {
            if (delta) |part| try state.thinkingDelta(scratch, sink, id, part);
        } else if (reasoningTag(tag, "done")) {
            try state.remember(id);
            if (state.thinking.getPtr(id)) |part| part.paragraph_break = part.open;
        } else if (equal(tag, "response.output_item.added")) {
            if (equal(kind, "reasoning")) try state.remember(id);
            if (equal(kind, "function_call")) try state.calls.open(state.arena.allocator(), sink, id, item);
        } else if (equal(tag, "response.function_call_arguments.delta")) {
            if (delta) |part| try state.calls.delta(sink, id, part);
        } else if (equal(tag, "response.function_call_arguments.done")) {
            try state.calls.complete(sink, id, null, event.text(value, "arguments"));
        } else if (equal(tag, "response.output_item.done")) {
            if (equal(kind, "reasoning")) try state.finishReasoning(scratch, sink, id, item);
            if (equal(kind, "function_call")) try state.calls.complete(sink, id, event.text(item, "call_id"), event.text(value, "arguments") orelse event.text(item, "arguments"));
        } else if (equal(tag, "response.completed") or equal(tag, "response.incomplete")) {
            return state.terminal(scratch, sink, event.field(value, "response"), equal(tag, "response.incomplete"));
        } else if (equal(tag, "response.failed") or equal(tag, "error")) {
            return .{ .failure = try event.streamedFailure(scratch, value, now) };
        }
        return .more;
    }

    fn finish(context: ?*anyopaque, sink: Sink) anyerror!void {
        const state: *State = @ptrCast(@alignCast(context orelse return error.InvalidProviderOutput));
        try state.endThinking(sink);
        try state.calls.finish(sink, null);
    }

    fn copyId(state: *State, id: []const u8) route.ProtocolError![]const u8 {
        if (!tools.validId(id)) return error.InvalidProviderOutput;
        return state.arena.allocator().dupe(u8, id);
    }

    fn textDelta(state: *State, sink: Sink, id: []const u8, part: []const u8) anyerror!void {
        if (state.texts.get(id)) |open| {
            if (!open) return error.InvalidProviderOutput;
        } else {
            if (state.texts.count() == max_ids) return error.InvalidProviderOutput;
            try state.texts.put(state.arena.allocator(), try state.copyId(id), true);
            try emit(sink, .{ .@"text-start" = .{ .id = id } });
        }
        try emit(sink, .{ .@"text-delta" = .{ .id = id, .text = part } });
    }

    fn remember(state: *State, id: []const u8) route.ProtocolError!void {
        if (state.encrypted or state.item_ids.contains(id)) return;
        if (state.item_ids.count() == max_ids) return error.InvalidProviderOutput;
        try state.item_ids.put(state.arena.allocator(), try state.copyId(id), {});
    }

    fn thinkingSlot(state: *State, id: []const u8) route.ProtocolError!*Thinking {
        if (state.thinking.getPtr(id)) |slot| return slot;
        if (state.thinking.count() == max_ids) return error.InvalidProviderOutput;
        try state.thinking.put(state.arena.allocator(), try state.copyId(id), .{});
        return &state.thinking.values()[state.thinking.count() - 1];
    }

    fn thinkingDelta(state: *State, scratch: Allocator, sink: Sink, id: []const u8, part: []const u8) anyerror!void {
        try state.remember(id);
        const slot = try state.thinkingSlot(id);
        if (!slot.open) try emit(sink, .{ .@"thinking-start" = .{ .id = id, .signature = if (state.encrypted) null else id } });
        const bytes = if (slot.paragraph_break) try std.mem.concat(scratch, u8, &.{ "\n\n", part }) else part;
        slot.open = true;
        slot.paragraph_break = false;
        try emit(sink, .{ .@"thinking-delta" = .{ .id = id, .text = bytes } });
    }

    fn finishReasoning(state: *State, scratch: Allocator, sink: Sink, id: []const u8, item: Json) anyerror!void {
        if (state.thinking.getPtr(id)) |part| try endPart(sink, id, part);
        if (!state.encrypted) return state.remember(id);
        const encrypted = event.text(item, "encrypted_content") orelse return;
        const slot = try state.thinkingSlot(id);
        if (slot.encrypted_written) return;
        var signature: json.Object = .empty;
        try signature.put(scratch, "type", .{ .string = "reasoning" });
        try signature.put(scratch, "id", .{ .string = id });
        try signature.put(scratch, "encrypted_content", .{ .string = encrypted });
        const summary = event.field(item, "summary");
        if (summary == .array) try signature.put(scratch, "summary", summary);
        const bytes = canonical.serialize(scratch, .{ .object = signature }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidProviderOutput,
        };
        const part_id = try std.mem.concat(scratch, u8, &.{ id, ":encrypted" });
        try emit(sink, .{ .@"thinking-start" = .{ .id = part_id, .signature = bytes } });
        try emit(sink, .{ .@"thinking-end" = .{ .id = part_id } });
        slot.encrypted_written = true;
    }

    fn endThinking(state: *State, sink: Sink) anyerror!void {
        for (state.thinking.keys(), state.thinking.values()) |id, *part| try endPart(sink, id, part);
    }

    fn terminal(state: *State, scratch: Allocator, sink: Sink, response: Json, incomplete: bool) anyerror!route.Step {
        sink.terminalFrame();
        const completed = if (incomplete) null else try state.calls.prepare(scratch, event.field(response, "output"));
        try state.endThinking(sink);
        if (event.usage(event.field(response, "usage"))) |billed| try emit(sink, .{ .usage = billed });
        try state.calls.finish(sink, completed);
        const reason: route.StopReason = if (incomplete)
            if (equal(event.text(event.field(response, "incomplete_details"), "reason") orelse "", "content_filter")) .@"content-filter" else .length
        else if (state.calls.by_call.count() > 0) .@"tool-calls" else .stop;
        try emit(sink, .{ .settle = .{
            .stopReason = reason,
            .responseId = event.text(response, "id") orelse state.response_id,
            .servedTier = event.text(response, "service_tier"),
            .itemIds = if (state.item_ids.count() > 0) state.item_ids.keys() else null,
        } });
        state.settled = true;
        return .terminal;
    }
};

pub fn start(allocator: Allocator, encrypted: bool) route.ProtocolError!route.ProtocolSession {
    const state = try allocator.create(State);
    state.* = .{ .arena = .init(allocator), .calls = .{ .allocator = allocator }, .encrypted = encrypted };
    return .{ .context = state, .on_frame = .{ .timed = State.step }, .finish = State.finish, .close = State.close };
}

fn endPart(sink: Sink, id: []const u8, part: *Thinking) anyerror!void {
    if (!part.open) return;
    try emit(sink, .{ .@"thinking-end" = .{ .id = id } });
    part.open = false;
    part.paragraph_break = false;
}

fn reasoningTag(tag: []const u8, comptime suffix: []const u8) bool {
    return equal(tag, "response.reasoning_summary." ++ suffix) or equal(tag, "response.reasoning_summary_text." ++ suffix) or
        equal(tag, "response.reasoning_text." ++ suffix);
}

fn emit(sink: Sink, value: route.ModelEvent) anyerror!void {
    try sink.receive(sink.context, value);
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
