//! A no-tool Chain author seat backed by one injected model step.
const std = @import("std");
const author = @import("author.zig");
const catalog = @import("catalog.zig");
const model = @import("../model.zig");
const host = @import("../model_host.zig");
const bounded = @import("../bounded_json.zig");
const fields = @import("../journal/action_fact_wire.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Event = model.route.ModelEvent;

pub const step_id = "/chain/ModelAuthor/Step";
pub const default_step_name = "chain/author/model";
pub const no_context = "(no context was provided)";
pub const Config = struct { model_id: []const u8, params: ?Json = null, step_name: ?[]const u8 = null };
pub const RequestError = Allocator.Error || error{ InvalidRequest, ResourceLimit };
pub const Call = struct { name: []const u8, request: Json, slot: ?catalog.CallSlot = null };
pub const Failure = struct { code: ?[]const u8 = null, tag: ?[]const u8 = null, message: ?[]const u8 = null };

/// The host owns retries, deadlines and settlement. Event fields borrow the
/// callback duration. A failure's text must belong to the invocation arena.
pub const Step = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, Allocator, Io, Call, model.route.EventSink) author.Error!?Failure,
};

pub const ModelAuthor = struct {
    config: Config,
    step: Step,

    pub fn service(seat: *ModelAuthor) author.Service {
        return .{ .context = seat, .author = receive };
    }

    fn receive(context: ?*anyopaque, arena: Allocator, io: Io, input: author.Input) author.Error!author.Answer {
        const seat: *ModelAuthor = @ptrCast(@alignCast(context orelse return unavailable("author is unavailable", "unknown")));
        const request = requestFor(arena, seat.config, input) catch |err| switch (err) {
            error.InvalidRequest => return unavailable("the author request is invalid", "invalid_request"),
            else => |failure| return failure,
        };
        const name = seat.config.step_name orelse default_step_name;
        if (name.len == 0 or name.len > 256 or !std.unicode.utf8ValidateSlice(name))
            return unavailable("the author step name is invalid", "invalid_request");

        var collector: Visible = .{ .arena = arena };
        defer collector.deinit();
        if (try seat.step.run(seat.step.context, arena, io, .{ .name = name, .request = request, .slot = input.slot }, collector.sink())) |failure|
            return describe(arena, failure);
        const reason = collector.reason orelse .aborted;
        if (reason != .stop) return unavailable(
            try std.fmt.allocPrint(arena, "the model stream settled with stopReason \"{t}\"", .{reason}),
            @tagName(reason),
        );
        const output = try collector.finish();
        if (author.blank(output)) {
            arena.free(output);
            return unavailable("the model returned no visible text", "no_text");
        }
        return .{ .output = output };
    }
};

/// Builds detached, wire-neutral request data in the caller's invocation arena.
pub fn requestFor(arena: Allocator, config: Config, input: author.Input) RequestError!Json {
    if (config.model_id.len == 0 or config.model_id.len > 4096 or !std.unicode.utf8ValidateSlice(config.model_id))
        return error.InvalidRequest;
    if (input.context.len > author.max_context_lines or input.prefix.len > author.max_output_bytes)
        return error.ResourceLimit;
    var available = author.max_output_bytes - input.prefix.len;
    var content = try std.json.Array.initCapacity(arena, @max(input.context.len, 1));
    errdefer content.deinit();
    if (input.context.len == 0) {
        content.appendAssumeCapacity(try textPart(arena, no_context));
    } else for (input.context) |line| {
        if (line.len > available) return error.ResourceLimit;
        content.appendAssumeCapacity(try textPart(arena, line));
        available -= line.len;
    }
    const user = try fields.record(arena, &.{
        .{ "role", fields.text("user") },
        .{ "content", .{ .array = content } },
    });
    const system: Json = if (input.prefix.len == 0) try array(arena, &.{}) else try array(arena, &.{try textPart(arena, input.prefix)});
    var params: Json = .{ .object = .empty };
    if (config.params) |input_params| {
        if (input_params != .object) return error.InvalidRequest;
        var copied = try bounded.admit(arena, input_params, .{
            .max_bytes = 64 * 1024,
            .max_depth = 16,
            .max_members = 512,
            .max_total_members = 2048,
            .max_nodes = 4096,
        }, .{});
        if (copied == .refused) {
            copied.deinit();
            return error.InvalidRequest;
        }
        params = copied.ok.value;
    }
    return fields.record(arena, &.{
        .{ "modelId", fields.text(try arena.dupe(u8, config.model_id)) },
        .{ "system", system },
        .{ "messages", try array(arena, &.{user}) },
        .{ "tools", try array(arena, &.{}) },
        .{ "toolChoice", fields.text("none") },
        .{ "params", params },
    });
}

fn textPart(arena: Allocator, text: []const u8) RequestError!Json {
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidRequest;
    return fields.record(arena, &.{ .{ "type", fields.text("text") }, .{ "text", fields.text(try arena.dupe(u8, text)) } });
}

fn array(arena: Allocator, items: []const Json) Allocator.Error!Json {
    var values = try std.json.Array.initCapacity(arena, items.len);
    values.appendSliceAssumeCapacity(items);
    return .{ .array = values };
}

fn unavailable(message: []const u8, cause: []const u8) author.Answer {
    return .{ .failure = .{ .code = .author_unavailable, .cause = cause, .message = message } };
}

fn describe(arena: Allocator, failure: Failure) Allocator.Error!author.Answer {
    var parts: [3][]const u8 = undefined;
    var used: usize = 0;
    for ([_]?[]const u8{ failure.tag, failure.code, failure.message }) |part| if (part) |value| {
        parts[used] = value;
        used += 1;
    };
    return unavailable(
        if (used > 0) try std.mem.join(arena, ": ", parts[0..used]) else "Unexpected author step failure",
        failure.code orelse failure.tag orelse "unknown",
    );
}

const Part = struct { text: ?std.ArrayList(u8) };

/// First sighting fixes the order and kind of a part. Stream deltas can
/// arrive across part boundaries and prior provider attempts stay sealed.
const Visible = struct {
    arena: Allocator,
    positions: std.StringHashMapUnmanaged(usize) = .empty,
    parts: std.ArrayList(Part) = .empty,
    bytes: usize = 0,
    reason: ?model.route.StopReason = null,

    fn deinit(visible: *Visible) void {
        var keys = visible.positions.keyIterator();
        while (keys.next()) |key| visible.arena.free(key.*);
        visible.positions.deinit(visible.arena);
        for (visible.parts.items) |*item| if (item.text) |*text| text.deinit(visible.arena);
        visible.parts.deinit(visible.arena);
    }

    fn sink(visible: *Visible) model.route.EventSink {
        return .{ .context = visible, .receive = read };
    }

    fn read(context: ?*anyopaque, event: Event) author.Error!void {
        const visible: *Visible = @ptrCast(@alignCast(context orelse return error.ResourceLimit));
        switch (event) {
            .@"text-start" => |item| _ = try visible.part(item.id, true),
            .@"text-delta" => |item| {
                if ((try visible.part(item.id, true)).text) |*text| {
                    if (item.text.len > author.max_output_bytes - visible.bytes) return error.ResourceLimit;
                    try text.appendSlice(visible.arena, item.text);
                    visible.bytes += item.text.len;
                }
            },
            .@"thinking-start" => |item| _ = try visible.part(item.id, false),
            .@"thinking-delta" => |item| _ = try visible.part(item.id, false),
            .@"tool-call-start" => |item| _ = try visible.part(item.id, false),
            .@"tool-call-delta" => |item| _ = try visible.part(item.id, false),
            .settle => |item| {
                if (visible.reason == null) visible.reason = item.stopReason;
            },
            else => {},
        }
    }

    fn part(visible: *Visible, id: []const u8, text: bool) author.Error!*Part {
        if (visible.positions.get(id)) |index| return &visible.parts.items[index];
        if (id.len > 4096 or visible.parts.items.len >= 8192) return error.ResourceLimit;
        const key = try visible.arena.dupe(u8, id);
        errdefer visible.arena.free(key);
        const index = visible.parts.items.len;
        try visible.parts.append(visible.arena, .{ .text = if (text) .empty else null });
        errdefer _ = visible.parts.pop();
        try visible.positions.put(visible.arena, key, index);
        return &visible.parts.items[index];
    }

    fn finish(visible: *Visible) author.Error![]u8 {
        var lines: std.ArrayList([]const u8) = .empty;
        defer lines.deinit(visible.arena);
        for (visible.parts.items) |part_value| {
            const text = part_value.text orelse continue;
            try lines.append(visible.arena, text.items);
        }
        if (lines.items.len > 0 and lines.items.len - 1 > author.max_output_bytes - visible.bytes) return error.ResourceLimit;
        return std.mem.join(visible.arena, "\n", lines.items);
    }
};

/// The injected model is called exactly once. Suitable for synthetic replay
/// or for a model which already supplies durable outcomes.
pub const Unsealed = struct {
    model: model.Model,
    liveness: ?model.route.Liveness = null,

    pub fn step(adapter: *Unsealed) Step {
        return .{ .context = adapter, .run = run };
    }

    fn run(context: ?*anyopaque, arena: Allocator, io: Io, call: Call, sink: model.route.EventSink) author.Error!?Failure {
        const adapter: *Unsealed = @ptrCast(@alignCast(context orelse return .{ .tag = "ModelUnavailable" }));
        const received = adapter.model.stream(adapter.model.context, arena, io, call.request, sink, adapter.liveness) catch |err|
            return fromError(err);
        return if (received) |failure| try modelFailure(arena, failure) else null;
    }
};

/// Uses the existing durable sealed model-outcome store. The embedding action
/// supplies a stable scope for this logical author call. No retries are added.
pub const Durable = struct {
    route: *const model.route.Route,
    source: *host.Source,
    outcomes: host.outcome.Durable,
    scope: []const u8,
    liveness: ?model.route.Liveness = null,

    pub fn step(adapter: *Durable) Step {
        return .{ .context = adapter, .run = run };
    }

    fn run(context: ?*anyopaque, arena: Allocator, io: Io, call: Call, sink: model.route.EventSink) author.Error!?Failure {
        const adapter: *Durable = @ptrCast(@alignCast(context orelse return .{ .tag = "ModelUnavailable" }));
        var prepared = adapter.route.prepare(arena, call.request) catch |err| return fromError(err);
        defer prepared.deinit();
        var outcomes = adapter.outcomes;
        outcomes.io = io;
        const scope = if (call.slot) |slot| adapter.callScope(arena, slot) catch |err| return fromError(err) else adapter.scope;
        var result = outcomes.call(.{
            .scope = scope,
            .name = call.name,
            .source = adapter.source,
            .prepared = &prepared,
            .sink = sink,
            .liveness = adapter.liveness,
        }) catch |err| return fromError(err);
        defer result.deinit();
        return if (result.failure) |failure| try modelFailure(arena, failure) else null;
    }

    fn callScope(adapter: *const Durable, arena: Allocator, slot: catalog.CallSlot) (Allocator.Error || error{AuthorDigestFailed})![]const u8 {
        const material = try std.json.Stringify.valueAlloc(arena, .{ adapter.scope, slot.chain, slot.key }, .{});
        defer arena.free(material);
        const hash = adapter.outcomes.digest.digest(material) catch return error.AuthorDigestFailed;
        return std.fmt.allocPrint(arena, "chain-author:{s}", .{&hash});
    }
};

fn modelFailure(arena: Allocator, failure: model.ModelError) Allocator.Error!Failure {
    return .{ .tag = model.ModelError.tag, .code = @tagName(failure.code), .message = try arena.dupe(u8, failure.message) };
}

fn fromError(err: anyerror) author.Error!?Failure {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.ResourceLimit => |native| native,
        error.StreamTooLarge => error.ResourceLimit,
        else => .{ .tag = @errorName(err) },
    };
}
