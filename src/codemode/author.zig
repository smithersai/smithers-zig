//! The injected author seat and normalization of a link's JSON context.
const std = @import("std");
const canonical = @import("../canonical.zig");
const bounded = @import("../bounded_json.zig");
const catalog = @import("catalog.zig");
const whitespace = @import("author_whitespace.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const declaration = @import("author_declaration.zig");
pub const link = @import("author_link.zig");
pub const model = @import("author_model.zig");
pub const prompt = @import("author_prompt.zig");
pub const script = @import("author_script.zig");
pub const service_id = "/chain/Author";
pub const max_output_bytes = 2 * 1024 * 1024;
pub const max_context_lines = 4096;
pub const Error = Allocator.Error || Io.Cancelable || error{ResourceLimit};
pub const testing = @import("author_conformance.zig");

pub const AuthorError = struct {
    code: enum { author_unavailable, exhausted },
    message: []const u8,
    cause: ?[]const u8 = null,

    pub const tag = "/chain/AuthorError";
};

pub const Input = struct {
    prefix: []const u8,
    context: []const []const u8,
    /// Trusted invocation identity for a durable adapter. It never reaches the prompt.
    slot: ?catalog.CallSlot = null,
};
pub const Answer = union(enum) { output: []const u8, failure: AuthorError };

/// All returned strings are static or belong to the supplied invocation arena.
pub const Service = struct {
    context: ?*anyopaque,
    author: *const fn (?*anyopaque, Allocator, Io, Input) Error!Answer,

    pub fn run(service: Service, arena: Allocator, io: Io, input: Input) Error!Answer {
        try io.checkCancel();
        return service.author(service.context, arena, io, input);
    }

    pub const unavailable: Service = .{ .context = null, .author = noAuthor };

    fn noAuthor(_: ?*anyopaque, _: Allocator, _: Io, _: Input) Error!Answer {
        return .{ .failure = .{ .code = .author_unavailable, .message = "author is unavailable" } };
    }
};

/// Retains an immutable snapshot of scripted text. Each call consumes at most
/// one response even when the same test service is provided to concurrent links.
pub const Mock = struct {
    arena: std.heap.ArenaAllocator,
    responses: []const []const u8,
    next: std.atomic.Value(usize) = .init(0),

    pub fn init(allocator: Allocator, responses: []const []const u8) Error!Mock {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        const copy = try scratch.alloc([]const u8, responses.len);
        for (responses, copy) |text, *entry| entry.* = try scratch.dupe(u8, text);
        return .{ .arena = arena, .responses = copy };
    }

    pub fn deinit(mock: *Mock) void {
        mock.arena.deinit();
        mock.* = undefined;
    }

    pub fn service(mock: *Mock) Service {
        return .{ .context = mock, .author = receive };
    }

    fn receive(context: ?*anyopaque, arena: Allocator, _: Io, _: Input) Error!Answer {
        const mock: *Mock = @ptrCast(@alignCast(context orelse return .{ .failure = .{
            .code = .author_unavailable,
            .message = "author is unavailable",
        } }));
        var index = mock.next.load(.monotonic);
        while (index < mock.responses.len) {
            const copy = try arena.dupe(u8, mock.responses[index]);
            if (mock.next.cmpxchgWeak(index, index + 1, .monotonic, .monotonic)) |observed| {
                arena.free(copy);
                index = observed;
                continue;
            }
            return .{ .output = copy };
        }
        return .{ .failure = .{ .code = .exhausted, .message = try std.fmt.allocPrint(
            arena,
            "the mock author ran out of outputs after {d}",
            .{mock.responses.len},
        ) } };
    }
};

/// Normalize inert JSON like JavaScript's String coercion. Context strings are
/// owned by the supplied invocation arena.
pub fn contextOf(arena: Allocator, payload: Json) Error![]const []const u8 {
    const context = if (payload == .object) payload.object.get("context") orelse return &.{} else return &.{};
    if (context != .array) return &.{};
    if (context.array.items.len > max_context_lines) return error.ResourceLimit;
    const lines = try arena.alloc([]const u8, context.array.items.len);
    var remaining: usize = max_output_bytes;
    for (context.array.items, lines) |part, *line| {
        var text: Io.Writer.Allocating = .init(arena);
        defer text.deinit();
        coerce(&text, part, 0, remaining) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ResourceLimit => return error.ResourceLimit,
            error.CoercionFailed => {
                line.* = try stringifyContext(arena, part, remaining);
                if (line.len > remaining) return error.ResourceLimit;
                remaining -= line.len;
                continue;
            },
        };
        line.* = try text.toOwnedSlice();
        remaining -= line.len;
    }
    return lines;
}

fn stringifyContext(arena: Allocator, value: Json, max_bytes: usize) Error![]const u8 {
    const placeholder = "[unprintable context]";
    var admitted = try bounded.admit(arena, value, .{
        .max_bytes = max_bytes,
        .max_depth = 128,
        .max_members = 8192,
        .max_total_members = 32_768,
        .max_nodes = 32_768,
    }, .{ .preflight_objects = false });
    defer admitted.deinit();
    if (admitted == .refused) return placeholder;
    var output: Io.Writer.Allocating = .init(arena);
    defer output.deinit();
    bounded.writeAdmitted(&output.writer, admitted.ok.value) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
        else => return placeholder,
    };
    return output.toOwnedSlice();
}

const CoercionError = error{ CoercionFailed, ResourceLimit, OutOfMemory };

fn coerce(output: *Io.Writer.Allocating, value: Json, depth: usize, limit: usize) CoercionError!void {
    if (depth > 128 or output.written().len > limit) return error.ResourceLimit;
    const writer = &output.writer;
    switch (value) {
        .string => |text| {
            if (text.len > limit - output.written().len) return error.ResourceLimit;
            if (!std.unicode.utf8ValidateSlice(text)) return error.CoercionFailed;
            writer.writeAll(text) catch return error.OutOfMemory;
        },
        .bool => |flag| writer.writeAll(if (flag) "true" else "false") catch return error.OutOfMemory,
        .null => writer.writeAll("null") catch return error.OutOfMemory,
        .object => |object| {
            if (object.contains("toString")) return error.CoercionFailed;
            writer.writeAll("[object Object]") catch return error.OutOfMemory;
        },
        .array => |array| {
            for (array.items, 0..) |item, i| {
                if (i != 0) writer.writeByte(',') catch return error.OutOfMemory;
                if (output.written().len > limit) return error.ResourceLimit;
                if (item != .null) try coerce(output, item, depth + 1, limit);
            }
        },
        .integer => |number| try numberText(writer, @floatFromInt(number)),
        .float => |number| try numberText(writer, number),
        .number_string => |lexeme| try numberText(writer, std.fmt.parseFloat(f64, lexeme) catch return error.CoercionFailed),
    }
    if (output.written().len > limit) return error.ResourceLimit;
}

fn numberText(writer: *Io.Writer, number: f64) CoercionError!void {
    if (std.math.isNan(number)) return writer.writeAll("NaN") catch error.OutOfMemory;
    if (std.math.isInf(number)) return writer.writeAll(if (number > 0) "Infinity" else "-Infinity") catch error.OutOfMemory;
    canonical.writeNumber(writer, number) catch |err| return switch (err) {
        error.OutOfMemory, error.WriteFailed => error.OutOfMemory,
        else => error.CoercionFailed,
    };
}

pub fn blank(text: []const u8) bool {
    const view = std.unicode.Utf8View.init(text) catch return false;
    var iterator = view.iterator();
    while (iterator.nextCodepoint()) |point| if (!whitespace.isSpace(point)) return false;
    return true;
}
