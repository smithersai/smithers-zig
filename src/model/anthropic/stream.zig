//! Anthropic SSE projection into native model events.
const std = @import("std");
const json = @import("../../rpc/json.zig");
const route = @import("../route.zig");
const failure = @import("../failure.zig");
const request = @import("request.zig");

const Allocator = std.mem.Allocator;
const Sink = route.EventSink;
const max_block_bytes = 4 * 1024 * 1024;
const max_blocks = 4096;
const max_identifier_bytes = 4096;

const Usage = struct {
    input_tokens: ?f64 = null,
    output_tokens: ?f64 = null,
    cache_creation_input_tokens: ?f64 = null,
    cache_read_input_tokens: ?f64 = null,
    service_tier: ?[]const u8 = null,
};

const Content = struct {
    type: []const u8,
    id: ?[]const u8 = null,
    name: ?[]const u8 = null,
    text: ?[]const u8 = null,
    thinking: ?[]const u8 = null,
    signature: ?[]const u8 = null,
    data: ?[]const u8 = null,
};

const Delta = struct {
    type: ?[]const u8 = null,
    text: ?[]const u8 = null,
    thinking: ?[]const u8 = null,
    signature: ?[]const u8 = null,
    partial_json: ?[]const u8 = null,
    stop_reason: ?[]const u8 = null,
};

const Event = struct {
    type: []const u8,
    index: ?u32 = null,
    message: ?struct { id: ?[]const u8 = null, usage: ?Usage = null } = null,
    content_block: ?Content = null,
    delta: ?Delta = null,
    usage: ?Usage = null,
    @"error": ?struct { type: ?[]const u8 = null, message: ?[]const u8 = null } = null,
};

const Kind = enum { text, thinking, tool, provider_managed };
const Block = struct {
    kind: Kind,
    id: []const u8,
    ended: bool = false,
    signed: bool = false,
    signature: std.ArrayList(u8) = .empty,
    buffered: std.ArrayList([]const u8) = .empty,
    buffered_bytes: usize = 0,
    arguments: std.ArrayList(u8) = .empty,
};

const State = struct {
    arena: std.heap.ArenaAllocator,
    blocks: std.ArrayList(*Block) = .empty,
    active: std.AutoHashMapUnmanaged(u32, *Block) = .empty,
    tool_ids: std.StringHashMapUnmanaged(void) = .empty,
    usage: route.Usage = .{},
    response_id: ?[]const u8 = null,
    tier: ?[]const u8 = null,
    reason: route.StopReason = .unknown,
    settled: bool = false,

    fn close(context: ?*anyopaque, allocator: Allocator) void {
        const state: *State = @ptrCast(@alignCast(context orelse return));
        state.arena.deinit();
        allocator.destroy(state);
    }

    fn step(context: ?*anyopaque, allocator: Allocator, frame: []const u8, sink: Sink) anyerror!route.Step {
        const state: *State = @ptrCast(@alignCast(context orelse return error.InvalidProviderOutput));
        if (state.settled) return .terminal;
        var message = json.parseTyped(Event, allocator, frame, .{ .max_frame = max_block_bytes, .max_depth = 64 }, true) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidProviderOutput,
        };
        defer message.deinit();
        const event = message.value;
        const kind = event.type;
        if (equal(kind, "message_start")) {
            if (event.message) |initial| {
                if (initial.id) |id| state.response_id = try state.copyId(id);
                if (initial.usage) |billed| try state.reportUsage(sink, billed);
            }
        } else if (equal(kind, "content_block_start")) {
            if (event.index) |index| if (event.content_block) |content| try state.open(sink, index, content);
        } else if (equal(kind, "content_block_delta")) {
            if (event.index) |index| if (event.delta) |delta| try state.update(sink, index, delta);
        } else if (equal(kind, "content_block_stop")) {
            if (event.index) |index| try state.detach(allocator, sink, index);
        } else if (equal(kind, "message_delta")) {
            if (event.usage) |billed| try state.reportUsage(sink, billed);
            if (event.delta) |delta| if (delta.stop_reason) |reason| {
                state.reason = stopReason(reason);
            };
        } else if (equal(kind, "message_stop")) {
            return state.terminate(allocator, sink);
        } else if (equal(kind, "error")) {
            const code = if (event.@"error") |report| report.type else null;
            const text = if (event.@"error") |report| report.message orelse "" else "";
            return .{ .failure = .{ .code = try classify(allocator, null, code, text), .message = "Anthropic Messages stream failed" } };
        }
        return .more;
    }

    fn finish(context: ?*anyopaque, sink: Sink) anyerror!void {
        const state: *State = @ptrCast(@alignCast(context orelse return error.InvalidProviderOutput));
        if (!state.settled) try state.emitEnds(sink, true);
    }

    fn open(state: *State, sink: Sink, index: u32, content: Content) !void {
        const allocator = state.arena.allocator();
        const kind: Kind = if (equal(content.type, "text"))
            .text
        else if (equal(content.type, "thinking") or equal(content.type, "redacted_thinking"))
            .thinking
        else if (equal(content.type, "tool_use"))
            .tool
        else if (serverManaged(content.type))
            .provider_managed
        else
            return;
        if (state.blocks.items.len >= max_blocks or state.active.contains(index)) return error.InvalidProviderOutput;
        const block = try allocator.create(Block);
        block.* = .{ .kind = kind, .id = switch (kind) {
            .text => try std.fmt.allocPrint(allocator, "text-{d}", .{index}),
            .thinking => try std.fmt.allocPrint(allocator, "thinking-{d}", .{index}),
            .tool => try state.copyId(content.id orelse return error.InvalidProviderOutput),
            .provider_managed => "",
        } };
        try state.blocks.append(allocator, block);
        try state.active.put(allocator, index, block);
        switch (kind) {
            .text => {
                try emit(sink, .{ .@"text-start" = .{ .id = block.id } });
                if (content.text) |text| if (text.len != 0) try emit(sink, .{ .@"text-delta" = .{ .id = block.id, .text = text } });
            },
            .thinking => {
                if (equal(content.type, "redacted_thinking")) {
                    try append(&block.signature, allocator, request.redacted_prefix);
                    try state.sign(sink, block, content.data orelse "");
                } else {
                    if (content.signature) |signature| if (signature.len != 0) try state.sign(sink, block, signature);
                    if (content.thinking) |text| if (text.len != 0) try state.think(sink, block, text);
                }
            },
            .tool => {
                const name = content.name orelse return error.InvalidProviderOutput;
                if (name.len == 0 or name.len > max_identifier_bytes) return error.InvalidProviderOutput;
                if ((try state.tool_ids.getOrPut(allocator, block.id)).found_existing) return error.InvalidProviderOutput;
                try emit(sink, .{ .@"tool-call-start" = .{ .id = block.id, .name = name } });
            },
            .provider_managed => {},
        }
    }

    fn update(state: *State, sink: Sink, index: u32, delta: Delta) !void {
        const block = state.active.get(index) orelse return;
        const kind = delta.type orelse return;
        switch (block.kind) {
            .text => if (equal(kind, "text_delta")) {
                if (delta.text) |text| try emit(sink, .{ .@"text-delta" = .{ .id = block.id, .text = text } });
            },
            .thinking => if (equal(kind, "thinking_delta")) {
                if (delta.thinking) |text| try state.think(sink, block, text);
            } else if (equal(kind, "signature_delta")) {
                if (delta.signature) |signature| if (signature.len != 0) try state.sign(sink, block, signature);
            },
            .tool => if (equal(kind, "input_json_delta")) {
                if (delta.partial_json) |fragment| {
                    try append(&block.arguments, state.arena.allocator(), fragment);
                    try emit(sink, .{ .@"tool-call-delta" = .{ .id = block.id, .arguments = fragment } });
                }
            },
            .provider_managed => {},
        }
    }

    fn sign(state: *State, sink: Sink, block: *Block, signature: []const u8) !void {
        try append(&block.signature, state.arena.allocator(), signature);
        try emit(sink, .{ .@"thinking-start" = .{ .id = block.id, .signature = block.signature.items } });
        if (!block.signed) {
            try flushThinking(sink, block);
            block.signed = true;
        }
    }

    fn think(state: *State, sink: Sink, block: *Block, text: []const u8) !void {
        if (block.signed) return emit(sink, .{ .@"thinking-delta" = .{ .id = block.id, .text = text } });
        if (text.len > max_block_bytes - block.buffered_bytes or block.buffered.items.len >= 65_536) return error.InvalidProviderOutput;
        const allocator = state.arena.allocator();
        try block.buffered.append(allocator, try allocator.dupe(u8, text));
        block.buffered_bytes += text.len;
    }

    fn detach(state: *State, allocator: Allocator, sink: Sink, index: u32) !void {
        const block = state.active.get(index) orelse return;
        _ = state.active.remove(index);
        if (block.kind == .tool and !try validArguments(allocator, block.arguments.items)) return;
        try end(sink, block, false);
    }

    fn terminate(state: *State, allocator: Allocator, sink: Sink) !route.Step {
        sink.terminalFrame();
        const truncated = state.reason == .length or state.reason == .@"content-filter";
        if (!truncated) {
            for (state.blocks.items) |block| {
                if (block.kind == .tool and !block.ended and !try validArguments(allocator, block.arguments.items)) return error.InvalidProviderOutput;
            }
        }
        try state.emitEnds(sink, truncated);
        state.settled = true;
        try emit(sink, .{ .settle = .{ .stopReason = state.reason, .responseId = state.response_id, .servedTier = state.tier } });
        return .terminal;
    }

    fn emitEnds(state: *State, sink: Sink, aborted: bool) !void {
        for (state.blocks.items) |block| if (block.kind == .tool and !block.ended) try end(sink, block, aborted);
        for (state.blocks.items) |block| if (block.kind != .tool and !block.ended) try end(sink, block, aborted);
    }

    fn reportUsage(state: *State, sink: Sink, counted: Usage) !void {
        if (counted.service_tier) |tier| state.tier = try state.copyId(tier);
        const has_input = counted.input_tokens != null or counted.cache_read_input_tokens != null or counted.cache_creation_input_tokens != null;
        if (has_input) {
            state.usage.inputTokens = (counted.input_tokens orelse 0) + (counted.cache_read_input_tokens orelse 0) + (counted.cache_creation_input_tokens orelse 0);
        }
        if (counted.output_tokens) |value| state.usage.outputTokens = value;
        if (counted.cache_read_input_tokens) |value| state.usage.cachedInputTokens = value;
        if (counted.cache_creation_input_tokens) |value| state.usage.cacheWriteTokens = value;
        if (state.usage.inputTokens != null or state.usage.outputTokens != null) {
            const total = (state.usage.inputTokens orelse 0) + (state.usage.outputTokens orelse 0);
            if (!std.math.isFinite(total)) return error.InvalidProviderOutput;
            state.usage.totalTokens = total;
        }
        try emit(sink, .{ .usage = state.usage });
    }

    fn copyId(state: *State, id: []const u8) ![]const u8 {
        if (id.len == 0 or id.len > max_identifier_bytes) return error.InvalidProviderOutput;
        return state.arena.allocator().dupe(u8, id);
    }
};

pub fn start(_: ?*anyopaque, allocator: Allocator, _: json.Json) route.ProtocolError!route.ProtocolSession {
    const state = try allocator.create(State);
    state.* = .{ .arena = .init(allocator) };
    return .{ .context = state, .on_frame = .{ .pure = State.step }, .finish = State.finish, .close = State.close };
}

fn end(sink: Sink, block: *Block, aborted: bool) !void {
    defer block.ended = true;
    switch (block.kind) {
        .text => try emit(sink, .{ .@"text-end" = .{ .id = block.id } }),
        .thinking => {
            if (!block.signed) {
                try emit(sink, .{ .@"thinking-start" = .{ .id = block.id } });
                try flushThinking(sink, block);
            }
            try emit(sink, .{ .@"thinking-end" = .{ .id = block.id } });
        },
        .tool => try emit(sink, .{ .@"tool-call-end" = .{
            .id = block.id,
            .arguments = if (block.arguments.items.len == 0 and !aborted) "{}" else block.arguments.items,
        } }),
        .provider_managed => {},
    }
}

fn serverManaged(kind: []const u8) bool {
    // Reserve the index through block_stop so these opaque frames cannot
    // attach arguments to a caller-owned tool on the same index.
    return equal(kind, "server_tool_use") or equal(kind, "mcp_tool_use") or std.mem.endsWith(u8, kind, "_tool_result");
}

fn validArguments(allocator: Allocator, args: []const u8) Allocator.Error!bool {
    if (args.len == 0) return true;
    var decoded = json.parse(allocator, args, .{ .max_frame = max_block_bytes }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    defer decoded.deinit();
    return decoded.value == .object;
}

fn append(list: *std.ArrayList(u8), allocator: Allocator, bytes: []const u8) !void {
    if (bytes.len > max_block_bytes - list.items.len) return error.InvalidProviderOutput;
    try list.appendSlice(allocator, bytes);
}

fn flushThinking(sink: Sink, block: *Block) !void {
    for (block.buffered.items) |text| try emit(sink, .{ .@"thinking-delta" = .{ .id = block.id, .text = text } });
    block.buffered.items.len = 0;
    block.buffered_bytes = 0;
}

fn emit(sink: Sink, event: route.ModelEvent) !void {
    try sink.receive(sink.context, event);
}

fn stopReason(reason: []const u8) route.StopReason {
    const reasons = .{
        .{ "end_turn", .stop },             .{ "stop_sequence", .stop },                   .{ "pause_turn", .stop },
        .{ "max_tokens", .length },         .{ "model_context_window_exceeded", .length }, .{ "tool_use", .@"tool-calls" },
        .{ "refusal", .@"content-filter" },
    };
    inline for (reasons) |mapping| if (equal(reason, mapping[0])) return mapping[1];
    return .unknown;
}

pub fn classify(allocator: Allocator, status: ?u16, code: ?[]const u8, message: []const u8) Allocator.Error!failure.ModelErrorCode {
    const fallback = try failure.classifyHttpStatus(allocator, status, code, message, .provider);
    if (fallback == .quota_exceeded or fallback == .authentication) return fallback;
    if (status == 529 or contains(code orelse "", "overloaded") or contains(message, "overloaded")) return .rate_limited;
    if (fallback == .unknown and (contains(code orelse "", "api_error") or contains(message, "api_error"))) return .provider_internal;
    return fallback;
}

fn contains(value: []const u8, needle: []const u8) bool {
    if (value.len < needle.len) return false;
    for (0..value.len - needle.len + 1) |index| if (std.ascii.eqlIgnoreCase(value[index..][0..needle.len], needle)) return true;
    return false;
}

fn equal(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
