//! Provider-event redaction before a host stream can reach a durable consumer.
const std = @import("std");
const provider = @import("../model.zig");
const secrets = @import("../secrets.zig");
const cutter = @import("cutter.zig");

const Allocator = std.mem.Allocator;
const Event = provider.route.ModelEvent;
const Sink = provider.route.EventSink;
const max_open_parts = 1024;
const max_arguments_bytes = 64 * 1024 * 1024;

pub const Source = struct {
    model: provider.Model,
    credentials: []const secrets.binding.Redacted = &.{},

    pub fn safeModel(source: *Source) provider.Model {
        return .{ .context = source, .provider_name = source.model.provider_name, .stream = stream };
    }

    fn stream(
        context: ?*anyopaque,
        allocator: Allocator,
        io: std.Io,
        request: std.json.Value,
        sink: Sink,
        liveness: ?provider.route.Liveness,
    ) anyerror!?provider.ModelError {
        const source: *Source = @ptrCast(@alignCast(context.?));
        var parts = try cutter.Parts.init(allocator, source.credentials);
        defer parts.deinit();

        var state: State = .{ .allocator = allocator, .parts = &parts, .sink = sink };
        defer state.deinit();
        const outcome = source.model.stream(source.model.context, allocator, io, request, .{
            .context = &state,
            .receive = State.receive,
        }, liveness) catch |err| switch (err) {
            error.UnsafeModelIdentity => return .{ .code = .invalid_provider_output, .message = "Model identity contains a credential" },
            error.UnsafeModelDelta => return .{ .code = .invalid_provider_output, .message = "Model tool arguments arrived before the call opened" },
            else => return err,
        };
        if (outcome) |refusal| return state.safeFailure(refusal);
        if (!state.settled) return .{ .code = .invalid_provider_output, .message = "Model stream ended without settlement" };
        return null;
    }
};

const TextBuffers = std.StringArrayHashMapUnmanaged(cutter.Cutter);
const ToolBuffers = std.StringArrayHashMapUnmanaged(std.ArrayList(u8));
const TextKind = enum { text, thinking };

const State = struct {
    allocator: Allocator,
    parts: *const cutter.Parts,
    sink: Sink,
    settled: bool = false,
    text: TextBuffers = .empty,
    thinking: TextBuffers = .empty,
    arguments: ToolBuffers = .empty,
    arguments_bytes: usize = 0,

    fn deinit(state: *State) void {
        state.reset();
        state.text.deinit(state.allocator);
        state.thinking.deinit(state.allocator);
        state.arguments.deinit(state.allocator);
    }

    fn reset(state: *State) void {
        for ([_]*TextBuffers{ &state.text, &state.thinking }) |buffers| {
            for (buffers.keys(), buffers.values()) |id, *buffer| {
                state.allocator.free(id);
                buffer.deinit();
            }
            buffers.clearRetainingCapacity();
        }
        for (state.arguments.keys(), state.arguments.values()) |id, *bytes| {
            state.allocator.free(id);
            cutter.wipeFree(state.allocator, bytes.allocatedSlice());
        }
        state.arguments.clearRetainingCapacity();
        state.arguments_bytes = 0;
        state.settled = false;
    }

    fn receive(context: ?*anyopaque, event: Event) anyerror!void {
        const state: *State = @ptrCast(@alignCast(context.?));
        if (event == .settle) state.settled = true;
        if (event == .retry) {
            try state.checkIdentity(event.retry.code);
            state.reset();
            return state.emit(event);
        }
        if (state.parts.longest == 0) return state.emit(event);

        switch (event) {
            inline else => |payload| {
                if (@hasField(@TypeOf(payload), "id") and state.parts.contains(payload.id)) return error.UnsafeModelIdentity;
            },
        }
        switch (event) {
            .@"text-delta" => |part| return state.pushText(.text, part.id, part.text),
            .@"thinking-delta" => |part| return state.pushText(.thinking, part.id, part.text),
            .@"text-end" => |part| try state.closeText(.text, part.id),
            .@"thinking-end" => |part| try state.closeText(.thinking, part.id),
            .@"thinking-start" => |part| try state.checkIdentity(part.signature),
            .@"tool-call-start" => |part| return state.startTool(part.id, part.name),
            .@"tool-call-delta" => |part| return state.addArguments(part.id, part.arguments),
            .@"tool-call-end" => |part| return state.finishTool(part.id, part.arguments),
            .@"tool-result" => |part| {
                const output = try state.parts.cut(state.allocator, part.output);
                defer cutter.wipeFree(state.allocator, output);
                var redacted = part;
                redacted.output = output;
                return state.emit(.{ .@"tool-result" = redacted });
            },
            .settle => |settle| {
                try state.checkIdentity(settle.responseId);
                try state.checkIdentity(settle.sessionId);
                for (settle.itemIds orelse &.{}) |id| try state.checkIdentity(id);
                if (settle.timing) |timing| {
                    for (timing.failedTries orelse &.{}) |failed| try state.checkIdentity(failed.code);
                }
                try state.flushAll(.thinking);
                try state.flushAll(.text);
                if (settle.servedTier) |tier| {
                    const safe = try state.parts.cut(state.allocator, tier);
                    defer cutter.wipeFree(state.allocator, safe);
                    var redacted = settle;
                    redacted.servedTier = safe;
                    return state.emit(.{ .settle = redacted });
                }
            },
            else => {},
        }
        return state.emit(event);
    }

    fn emit(state: *State, event: Event) anyerror!void {
        return state.sink.receive(state.sink.context, event);
    }

    fn checkIdentity(state: *const State, id: ?[]const u8) error{UnsafeModelIdentity}!void {
        if (id) |value| if (state.parts.contains(value)) return error.UnsafeModelIdentity;
    }

    fn pushText(state: *State, kind: TextKind, id: []const u8, text: []const u8) anyerror!void {
        const buffers = state.textBuffers(kind);
        const buffer = buffers.getPtr(id) orelse try state.openText(buffers, id);
        const safe = try buffer.push(text);
        defer cutter.wipeFree(state.allocator, safe);
        try state.delta(kind, id, safe);
    }

    fn openText(state: *State, buffers: *TextBuffers, id: []const u8) cutter.Error!*cutter.Cutter {
        if (buffers.count() >= max_open_parts) return error.StreamTooLarge;
        const key = try state.allocator.dupe(u8, id);
        errdefer state.allocator.free(key);
        var stream = try cutter.Cutter.init(state.allocator, state.parts);
        errdefer stream.deinit();
        try buffers.put(state.allocator, key, stream);
        return buffers.getPtr(key).?;
    }

    fn closeText(state: *State, kind: TextKind, id: []const u8) anyerror!void {
        const buffers = state.textBuffers(kind);
        var entry = buffers.fetchOrderedRemove(id) orelse return;
        defer state.allocator.free(entry.key);
        defer entry.value.deinit();
        const safe = try entry.value.finish();
        defer cutter.wipeFree(state.allocator, safe);
        if (safe.len != 0) try state.delta(kind, entry.key, safe);
    }

    fn flushAll(state: *State, kind: TextKind) anyerror!void {
        const buffers = state.textBuffers(kind);
        while (buffers.count() != 0) try state.closeText(kind, buffers.keys()[0]);
    }

    fn textBuffers(state: *State, kind: TextKind) *TextBuffers {
        return if (kind == .text) &state.text else &state.thinking;
    }

    fn delta(state: *State, kind: TextKind, id: []const u8, safe: []const u8) anyerror!void {
        return state.emit(switch (kind) {
            .text => .{ .@"text-delta" = .{ .id = id, .text = safe } },
            .thinking => .{ .@"thinking-delta" = .{ .id = id, .text = safe } },
        });
    }

    fn startTool(state: *State, id: []const u8, name: []const u8) anyerror!void {
        if (state.arguments.fetchOrderedRemove(id)) |old| state.freeArguments(old.key, old.value);
        if (state.arguments.count() >= max_open_parts) return error.StreamTooLarge;
        const key = try state.allocator.dupe(u8, id);
        var stored = false;
        errdefer if (!stored) state.allocator.free(key);
        try state.arguments.put(state.allocator, key, .empty);
        stored = true;
        const safe = try state.parts.cut(state.allocator, name);
        defer cutter.wipeFree(state.allocator, safe);
        try state.emit(.{ .@"tool-call-start" = .{ .id = id, .name = safe } });
    }

    fn addArguments(state: *State, id: []const u8, text: []const u8) anyerror!void {
        if (state.arguments.getPtr(id)) |bytes| {
            if (text.len > max_arguments_bytes - state.arguments_bytes) return error.StreamTooLarge;
            try bytes.appendSlice(state.allocator, text);
            state.arguments_bytes += text.len;
            return;
        }
        return error.UnsafeModelDelta;
    }

    fn finishTool(state: *State, id: []const u8, arguments: ?[]const u8) anyerror!void {
        const buffered = state.arguments.fetchOrderedRemove(id);
        defer if (buffered) |entry| state.freeArguments(entry.key, entry.value);
        const complete = arguments orelse if (buffered) |entry| entry.value.items else {
            return state.emit(.{ .@"tool-call-end" = .{ .id = id } });
        };
        const safe = try state.parts.cutJson(state.allocator, complete);
        defer cutter.wipeFree(state.allocator, safe);
        try state.emit(.{ .@"tool-call-end" = .{ .id = id, .arguments = safe } });
    }

    fn freeArguments(state: *State, id: []const u8, bytes: std.ArrayList(u8)) void {
        state.allocator.free(id);
        state.arguments_bytes -= bytes.items.len;
        cutter.wipeFree(state.allocator, bytes.allocatedSlice());
    }

    fn safeFailure(state: *const State, refusal: provider.ModelError) provider.ModelError {
        var safe = refusal;
        if (state.parts.contains(safe.message)) safe.message = "";
        if (safe.path) |text| if (state.parts.contains(text)) {
            safe.path = null;
        };
        if (safe.providerCode) |text| if (state.parts.contains(text)) {
            safe.providerCode = null;
        };
        if (safe.requestId) |text| if (state.parts.contains(text)) {
            safe.requestId = null;
        };
        if (safe.resetSourceText()) |text| if (state.parts.contains(text)) {
            safe.resetSource = null;
            safe.reported_reset_source = null;
        };
        return safe;
    }
};

test "host removes split credential echoes and only delivers sanitized complete tool arguments" {
    const Probe = struct {
        text: std.Io.Writer.Allocating,
        calls: usize = 0,

        fn open(_: ?*anyopaque, _: Allocator, _: std.Io, _: std.json.Value, sink: Sink, _: ?provider.route.Liveness) anyerror!?provider.ModelError {
            try sink.receive(sink.context, .{ .@"text-delta" = .{ .id = "1", .text = "before cre" } });
            try sink.receive(sink.context, .{ .@"text-delta" = .{ .id = "1", .text = "dential-fixture after" } });
            try sink.receive(sink.context, .{ .@"tool-call-start" = .{ .id = "2", .name = "record" } });
            try sink.receive(sink.context, .{ .@"tool-call-delta" = .{ .id = "2", .arguments = "{\"fixture\":\"credential\\u002d" } });
            try sink.receive(sink.context, .{ .@"tool-call-delta" = .{ .id = "2", .arguments = "fixture\"}" } });
            try sink.receive(sink.context, .{ .@"tool-call-end" = .{ .id = "2" } });
            try sink.receive(sink.context, .{ .settle = .{ .stopReason = .stop, .servedTier = "credential-fixture" } });
            return null;
        }

        fn read(context: ?*anyopaque, event: Event) anyerror!void {
            const probe: *@This() = @ptrCast(@alignCast(context.?));
            switch (event) {
                .@"text-delta" => |delta| try probe.text.writer.writeAll(delta.text),
                .@"tool-call-end" => |call| {
                    try std.testing.expectEqualStrings("{\"fixture\":\"\"}", call.arguments.?);
                    probe.calls += 1;
                },
                .@"tool-call-delta" => return error.UnexpectedArgumentFragment,
                .settle => |settle| try std.testing.expectEqualStrings("", settle.servedTier.?),
                else => {},
            }
        }
    };
    const allocator = std.testing.allocator;
    var probe: Probe = .{ .text = .init(allocator) };
    defer probe.text.deinit();
    var source: Source = .{
        .model = .{ .context = null, .provider_name = "fixture", .stream = Probe.open },
        .credentials = &.{.init("credential-fixture")},
    };
    const model = source.safeModel();
    const result = try model.stream(model.context, allocator, std.testing.io, .null, .{ .context = &probe, .receive = Probe.read }, null);
    try std.testing.expect(result == null);
    try std.testing.expectEqualStrings("before  after", probe.text.written());
    try std.testing.expectEqual(@as(usize, 1), probe.calls);
}

test "host refuses credential-bearing identities and incomplete successful streams" {
    const Probe = struct {
        fn unsafe(_: ?*anyopaque, _: Allocator, _: std.Io, _: std.json.Value, sink: Sink, _: ?provider.route.Liveness) anyerror!?provider.ModelError {
            try sink.receive(sink.context, .{ .settle = .{ .stopReason = .stop, .responseId = "fixture-echo" } });
            return null;
        }

        fn incomplete(_: ?*anyopaque, _: Allocator, _: std.Io, _: std.json.Value, _: Sink, _: ?provider.route.Liveness) anyerror!?provider.ModelError {
            return null;
        }

        fn read(_: ?*anyopaque, _: Event) anyerror!void {
            return error.UnexpectedEvent;
        }
    };
    var source: Source = .{
        .model = .{ .context = null, .provider_name = "fixture", .stream = Probe.unsafe },
        .credentials = &.{.init("fixture-echo")},
    };
    const model = source.safeModel();
    const sink: Sink = .{ .context = null, .receive = Probe.read };
    const refusal = (try model.stream(model.context, std.testing.allocator, std.testing.io, .null, sink, null)).?;
    try std.testing.expectEqual(provider.ModelErrorCode.invalid_provider_output, refusal.code);
    try std.testing.expect(std.mem.find(u8, refusal.message, "fixture-echo") == null);
    source.model.stream = Probe.incomplete;
    source.credentials = &.{};
    const incomplete = (try model.stream(model.context, std.testing.allocator, std.testing.io, .null, sink, null)).?;
    try std.testing.expectEqual(provider.ModelErrorCode.invalid_provider_output, incomplete.code);
}
