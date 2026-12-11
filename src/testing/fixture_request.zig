//! Provider-neutral request projection and exact fixture key bytes.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const object_order = @import("../bounded_json/object_order.zig");
const canonical = @import("../canonical.zig");
const route = @import("../model/route.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const max_depth = 128;
const max_nodes = 262_144;

pub const FixtureEncodingError = error{FixtureEncodingError};
pub const Error = Allocator.Error || FixtureEncodingError;

const Text = struct { type: enum { text }, text: []const u8 };
const Thinking = struct { type: enum { thinking }, text: []const u8, signature: ?[]const u8 };
const ToolCall = struct { type: enum { @"tool-call" }, id: []const u8, name: []const u8, arguments: []const u8 };
const ToolResult = struct { type: enum { @"tool-result" }, toolCallId: []const u8, content: []const u8, addedToolNames: []const []const u8 };
const AssistantPart = union(enum) { text: Text, thinking: Thinking, @"tool-call": ToolCall };
const Message = union(enum) {
    user: struct { role: enum { user }, content: []const Text },
    assistant: struct {
        role: enum { assistant },
        content: []const AssistantPart,
        stopReason: route.StopReason,
        responseId: ?[]const u8,
        itemIds: ?[]const []const u8,
    },
    tool: struct { role: enum { tool }, content: []const ToolResult },
};
const Parameters = struct {};
const Request = struct {
    modelId: []const u8,
    system: []const Text,
    messages: []const Message,
    tools: []const struct {
        name: []const u8,
        description: []const u8,
        parameters: Parameters,
        deferred: ?bool,
        loader: ?bool,
    },
    params: struct {
        maxTokens: ?f64,
        temperature: ?f64,
        topP: ?f64,
        topK: ?f64,
        stopSequences: ?[]const []const u8,
        thinkingBudget: ?f64,
        reasoningEffort: ?enum { none, minimal, low, medium, high, xhigh, max },
    },
    toolChoice: ?enum { none },
    serverTools: ?[]const struct { type: enum { web_search }, allowedDomains: ?[]const []const u8 },
};

pub const Keys = struct { full: []const u8, shape: []const u8, model: []const u8 };

/// The upstream name refers to canonical JSON bytes, rather than a digest hash.
/// The caller owns the returned bytes.
pub fn canonicalRequestDigest(allocator: Allocator, request: Json) Error![]u8 {
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    const admitted = try prepare(temporary.allocator(), request);
    return encode(allocator, admitted);
}

pub fn requestKeys(allocator: Allocator, request: Json) Error!Keys {
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    const admitted = try prepare(temporary.allocator(), request);
    const full = try encode(allocator, admitted);
    errdefer allocator.free(full);
    const model_field = admitted.object.getPtr("modelId") orelse return error.FixtureEncodingError;
    const model = try allocator.dupe(u8, model_field.string);
    errdefer allocator.free(model);
    model_field.* = .{ .string = "" };
    const shape = try encode(allocator, admitted);
    return .{ .full = full, .shape = shape, .model = model };
}

pub fn requestModelId(request: Json) FixtureEncodingError![]const u8 {
    if (request != .object) return error.FixtureEncodingError;
    const model = request.object.get("modelId") orelse return error.FixtureEncodingError;
    if (model != .string or !std.unicode.utf8ValidateSlice(model.string))
        return error.FixtureEncodingError;
    return model.string;
}

pub fn requestShape(allocator: Allocator, request: Json) Error![]u8 {
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    const admitted = try prepare(temporary.allocator(), request);
    const model = admitted.object.getPtr("modelId") orelse return error.FixtureEncodingError;
    model.* = .{ .string = "" };
    return encode(allocator, admitted);
}

fn prepare(arena: Allocator, request: Json) Error!Json {
    var remaining: usize = max_nodes;
    const selected = try project(Request, arena, &remaining, request);
    const admitted = try bounded.admit(arena, selected, .{
        .max_bytes = 16 * 1024 * 1024,
        .max_depth = max_depth,
        .max_members = max_nodes,
        .max_nodes = max_nodes,
    }, .{ .preflight_objects = false });
    return switch (admitted) {
        // arena owns the detached admission and its nested allocations.
        .ok => |ok| ok.value,
        .refused => error.FixtureEncodingError,
    };
}

fn project(comptime Shape: type, arena: Allocator, remaining: *usize, input: Json) Error!Json {
    if (@typeInfo(Shape) != .@"union") {
        if (remaining.* == 0) return error.FixtureEncodingError;
        remaining.* -= 1;
    }
    if (Shape == Parameters) {
        if (input != .object) return error.FixtureEncodingError;
        return input;
    }
    switch (@typeInfo(Shape)) {
        .@"struct" => |shape| {
            if (input != .object) return error.FixtureEncodingError;
            var object: std.json.ObjectMap = .empty;
            inline for (shape.field_names, shape.field_types) |name, Type| {
                const field = input.object.get(name);
                if (@typeInfo(Type) == .optional) {
                    if (field) |value| try object.put(arena, name, try project(@typeInfo(Type).optional.child, arena, remaining, value));
                } else {
                    try object.put(arena, name, try project(Type, arena, remaining, field orelse return error.FixtureEncodingError));
                }
            }
            return .{ .object = object };
        },
        .@"union" => |shape| {
            if (input != .object) return error.FixtureEncodingError;
            const tag = input.object.get(if (Shape == Message) "role" else "type") orelse return error.FixtureEncodingError;
            if (tag != .string) return error.FixtureEncodingError;
            inline for (shape.field_names, shape.field_types) |name, Type| {
                if (std.mem.eql(u8, name, tag.string)) return project(Type, arena, remaining, input);
            }
            return error.FixtureEncodingError;
        },
        .pointer => |pointer| {
            if (pointer.child == u8) {
                if (input != .string) return error.FixtureEncodingError;
                return input;
            }
            if (input != .array or input.array.items.len > remaining.*) return error.FixtureEncodingError;
            var array = try std.json.Array.initCapacity(arena, input.array.items.len);
            for (input.array.items) |item| array.appendAssumeCapacity(try project(pointer.child, arena, remaining, item));
            return .{ .array = array };
        },
        .@"enum" => {
            if (input != .string or std.meta.stringToEnum(Shape, input.string) == null) return error.FixtureEncodingError;
            return input;
        },
        .bool => if (input == .bool) return input,
        .float => if (input == .integer or input == .float or input == .number_string) return input,
        else => @compileError("unsupported fixture request schema shape"),
    }
    return error.FixtureEncodingError;
}

fn encode(allocator: Allocator, value: Json) Error![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    write(allocator, &output.writer, value, 0) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |e| return e,
    };
    return output.toOwnedSlice();
}

fn write(allocator: Allocator, writer: *std.Io.Writer, value: Json, depth: usize) (Error || std.Io.Writer.Error)!void {
    if (depth >= max_depth and (value == .object or value == .array)) return error.FixtureEncodingError;
    switch (value) {
        .object => |object| {
            const sorted = try allocator.dupe([]const u8, object.keys());
            defer allocator.free(sorted);
            std.mem.sortUnstable([]const u8, sorted, {}, lessThan);
            const indexed = try object_order.indices(allocator, sorted);
            defer if (indexed) |order| allocator.free(order);
            try writer.writeByte('{');
            for (sorted, 0..) |_, index| {
                if (index != 0) try writer.writeByte(',');
                const key = sorted[if (indexed) |order| order[index] else index];
                try std.json.Stringify.encodeJsonString(key, .{}, writer);
                try writer.writeByte(':');
                try write(allocator, writer, object.get(key) orelse return error.FixtureEncodingError, depth + 1);
            }
            try writer.writeByte('}');
        },
        .array => |array| {
            try writer.writeByte('[');
            for (array.items, 0..) |item, index| {
                if (index != 0) try writer.writeByte(',');
                try write(allocator, writer, item, depth + 1);
            }
            try writer.writeByte(']');
        },
        else => canonical.write(allocator, writer, value) catch |err| switch (err) {
            error.OutOfMemory, error.WriteFailed => |e| return e,
            else => return error.FixtureEncodingError,
        },
    }
}

fn lessThan(_: void, left: []const u8, right: []const u8) bool {
    return canonical.utf16LessThan(left, right);
}
