//! Adapts an injected model route and its durable outcome store to Zig cell authoring.
const std = @import("std");
const canonical = @import("../canonical.zig");
const model = @import("../model.zig");
const model_host = @import("../model_host.zig");
const session = @import("session.zig");
const cell = @import("cell.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Event = model.route.ModelEvent;

const instructions =
    "Write one complete Zig source file in a fenced zig block. Use the smithers guest module to call the listed tools through Client.call. " ++
    "Use Client.done to return the final JSON result, Client.to to submit a successor Zig source file, or Client.park to wait. " ++
    "The program runs in an isolated process. Persist information needed by a successor in its source or in authorized tool state.";

pub const ModelAuthor = struct {
    route: *const model.route.Route,
    source: *model_host.Source,
    outcomes: model_host.outcome.Durable,
    model_id: []const u8,
    max_output_tokens: ?u32 = null,
    liveness: ?model.route.Liveness = null,

    pub fn author(service: *ModelAuthor) session.Author {
        return .{ .context = service, .propose = propose };
    }

    fn propose(context: ?*anyopaque, allocator: Allocator, _: std.Io, request: session.Request) session.HarnessError!session.Proposal {
        const service: *ModelAuthor = @ptrCast(@alignCast(context.?));
        var prompt = requestJson(allocator, service.model_id, request) catch |err| return translate(err);
        if (service.max_output_tokens) |limit| {
            if (limit == 0) return error.ResourceLimit;
            const parameters = try object(allocator, .{ .maxTokens = Json{ .integer = limit } });
            try prompt.object.put(allocator, "params", parameters);
        }
        var prepared = service.route.prepare(allocator, prompt) catch |err| return translate(err);
        defer prepared.deinit();
        const step = try std.fmt.allocPrint(allocator, "harness-frame-{d}", .{request.frame});
        defer allocator.free(step);
        var answer: Collect = .{ .allocator = allocator };
        defer answer.text.deinit(allocator);
        var result = service.outcomes.call(.{
            .scope = request.id,
            .name = step,
            .source = service.source,
            .prepared = &prepared,
            .sink = .{ .context = &answer, .receive = Collect.receive },
            .liveness = service.liveness,
        }) catch |err| switch (err) {
            error.StreamTooLarge => return truncated(),
            else => return translate(err),
        };
        defer result.deinit();
        if (result.failure != null or answer.reason == null) return error.AuthorUnavailable;
        if (answer.reason == .length) return truncated();
        return .{ .source_reply = try answer.text.toOwnedSlice(allocator) };
    }
};

const Collect = struct {
    allocator: Allocator,
    text: std.ArrayList(u8) = .empty,
    reason: ?model.route.StopReason = null,

    fn receive(context: ?*anyopaque, event: Event) anyerror!void {
        const collect: *Collect = @ptrCast(@alignCast(context.?));
        switch (event) {
            .@"text-delta" => |delta| {
                if (delta.text.len > cell.max_response_bytes - collect.text.items.len) return error.StreamTooLarge;
                try collect.text.appendSlice(collect.allocator, delta.text);
            },
            .settle => |settle| collect.reason = settle.stopReason,
            else => {},
        }
    }
};

fn truncated() session.Proposal {
    return .{ .rejected = .{
        .code = .output_truncated,
        .message = "The model reached its output limit. Submit a shorter, complete Zig cell.",
    } };
}

/// Call with the invocation's arena. The request uses stable frame evidence
/// and deliberately keeps elapsed time out of the durable authoring key.
pub fn requestJson(allocator: Allocator, model_id: []const u8, request: session.Request) session.HarnessError!Json {
    if (request.tools.len > 1024) return error.ResourceLimit;
    var task: std.Io.Writer.Allocating = .init(allocator);
    defer task.deinit();
    const writer = &task.writer;
    writer.writeAll(request.task) catch return error.OutOfMemory;
    if (request.wake_input) |input| {
        const value = canonical.serialize(allocator, input.value) catch |err| return translate(err);
        defer allocator.free(value);
        if (value.len > session.max_wake_bytes) return error.ResourceLimit;
        writer.print("\n\nResume input (JSON data)\n{s}", .{value}) catch return error.OutOfMemory;
    }
    if (request.prior_rejection) |previous| {
        writer.print("\n\nPrevious cell rejection ({t})\n{s}", .{ previous.code, previous.message }) catch return error.OutOfMemory;
    }
    if (request.tools.len != 0) {
        writer.writeAll("\n\nAvailable host tools\n") catch return error.OutOfMemory;
        for (request.tools) |tool| {
            writer.print("- {s}\n  {s}\n", .{ tool.name, tool.description }) catch return error.OutOfMemory;
            if (tool.input_schema_json) |schema|
                writer.print("  Input schema {s}\n", .{schema}) catch return error.OutOfMemory;
            if (task.written().len > 1024 * 1024) return error.ResourceLimit;
        }
    }
    const context = try object(allocator, .{ .type = "text", .text = instructions });
    const user = try object(allocator, .{ .type = "text", .text = try task.toOwnedSlice() });
    const message = try object(allocator, .{ .role = "user", .content = try array(allocator, &.{user}) });
    return object(allocator, .{
        .modelId = model_id,
        .cacheKey = request.id,
        .system = try array(allocator, &.{context}),
        .messages = try array(allocator, &.{message}),
        .tools = try array(allocator, &.{}),
        .params = Json{ .object = .empty },
    });
}

fn object(allocator: Allocator, fields: anytype) Allocator.Error!Json {
    var result: std.json.ObjectMap = .empty;
    errdefer result.deinit(allocator);
    inline for (@typeInfo(@TypeOf(fields)).@"struct".field_names) |name| {
        const value = @field(fields, name);
        try result.put(allocator, name, if (@TypeOf(value) == Json) value else Json{ .string = value });
    }
    return .{ .object = result };
}

fn array(allocator: Allocator, items: []const Json) Allocator.Error!Json {
    var values = try std.json.Array.initCapacity(allocator, items.len);
    values.appendSliceAssumeCapacity(items);
    return .{ .array = values };
}

fn translate(err: anyerror) session.HarnessError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.ResourceLimit, error.StreamTooLarge => error.ResourceLimit,
        error.PermissionRequired => error.ApprovalRequired,
        error.PermissionDenied => error.ToolDenied,
        error.ModelOutcomeInFlight => error.CallUncertain,
        else => error.AuthorUnavailable,
    };
}

test "the injected model receives only explicit tools and stable frame material" {
    const allocator = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const owned = arena.allocator();
    var request: session.Request = .{
        .id = "run",
        .frame = 2,
        .task = "Build a fixture",
        .tools = &.{},
        .prior_rejection = .{ .code = .compile_failed, .message = "Use a complete Zig file" },
        .remaining_ms = 500,
    };
    const initial = try canonical.serialize(owned, try requestJson(owned, "fixture", request));
    request.remaining_ms = 100;
    const repeated = try canonical.serialize(owned, try requestJson(owned, "fixture", request));
    try std.testing.expectEqualStrings(initial, repeated);
    try std.testing.expect(std.mem.find(u8, repeated, "fenced zig block") != null);
    try std.testing.expect(std.mem.find(u8, repeated, "compile_failed") != null);
    request.wake_input = .{ .value = .null };
    const resumed = try requestJson(owned, "fixture", request);
    const message = resumed.object.get("messages").?.array.items[0];
    const content = message.object.get("content").?.array.items[0];
    try std.testing.expect(std.mem.find(u8, content.object.get("text").?.string, "Resume input (JSON data)\nnull") != null);
}
