//! The closed error vocabulary shared by Smithers integration adapters.
//! Zig distinguishes native type identity, wire shape, and exact tag routing.
const std = @import("std");
const object_order = @import("bounded_json/object_order.zig");
const encoding = @import("errors/encoding.zig");

pub const ERROR_REFERENCE_URL =
    "https://github.com/smithersai/smithers/blob/main/packages/errors/docs/reference/error-codes.md";

pub const SmithersErrorCode = enum { INVALID_INPUT, INTEGRATION_ERROR };
pub const smithers_error_codes = std.enums.values(SmithersErrorCode);
pub const SmithersErrorDefinition = struct { when: []const u8, details: []const u8 };
pub const smithers_error_definitions = std.EnumArray(SmithersErrorCode, SmithersErrorDefinition).init(.{
    .INVALID_INPUT = .{
        .when = "An integration signal service or event segment is empty after trimming or contains a colon.",
        .details = "`{ service: value }` or `{ event: value }`, naming the invalid segment",
    },
    .INTEGRATION_ERROR = .{
        .when = "An integration client, webhook source, or listener reconciliation fails. " ++
            "`reason` classifies the failure so a caller can map it to a transport status.",
        .details = "{ reason, ...providerSafeDetails }",
    },
});

pub fn isSmithersErrorCode(s: []const u8) bool {
    return std.meta.stringToEnum(SmithersErrorCode, s) != null;
}

pub fn getSmithersErrorDefinition(s: []const u8) ?SmithersErrorDefinition {
    return smithers_error_definitions.get(std.meta.stringToEnum(SmithersErrorCode, s) orelse return null);
}

pub const smithers_error_tag = "SmithersError";

pub const SmithersErrorOptions = struct {
    include_docs_url: bool = true,
    cause: ?std.json.Value = null,
    tag: []const u8 = smithers_error_tag,
};

pub const SmithersError = struct {
    arena: std.heap.ArenaAllocator,
    tag: []const u8,
    code: SmithersErrorCode,
    message: []const u8,
    summary: []const u8,
    details: ?std.json.ObjectMap,
    cause: ?std.json.Value,

    pub const Error = std.mem.Allocator.Error || error{InvalidText};

    /// The top-level details map is copied. Any borrowed storage in nested
    /// values and cause must stay alive with stable addresses until deinit.
    pub fn make(
        allocator: std.mem.Allocator,
        code: SmithersErrorCode,
        message: []const u8,
        details: ?std.json.ObjectMap,
        options: SmithersErrorOptions,
    ) Error!SmithersError {
        if (!std.unicode.utf8ValidateSlice(message) or !std.unicode.utf8ValidateSlice(options.tag)) {
            return error.InvalidText;
        }
        var arena_state = std.heap.ArenaAllocator.init(allocator);
        errdefer arena_state.deinit();
        const arena = arena_state.allocator();
        const suffix = " See " ++ ERROR_REFERENCE_URL;
        var original = message;
        while (true) {
            const trimmed = trimEnd(original);
            if (!std.mem.endsWith(u8, trimmed, suffix)) break;
            original = trimmed[0 .. trimmed.len - suffix.len];
        }
        const summary = try arena.dupe(u8, original);
        const decorated = if (options.include_docs_url and trimEnd(summary).len != 0)
            try std.mem.concat(arena, u8, &.{ summary, suffix })
        else
            summary;
        var copied: ?std.json.ObjectMap = null;
        if (details) |fields| {
            var snapshot: std.json.ObjectMap = .{};
            try snapshot.ensureTotalCapacity(arena, fields.count());
            for (fields.keys(), fields.values()) |key, value| {
                const owned = try arena.dupe(u8, key);
                snapshot.putAssumeCapacityNoClobber(owned, value);
            }
            copied = snapshot;
        }
        const tag = try arena.dupe(u8, options.tag);
        return .{
            .arena = arena_state,
            .tag = tag,
            .code = code,
            .message = decorated,
            .summary = summary,
            .details = copied,
            .cause = options.cause,
        };
    }

    pub fn deinit(failure: *SmithersError) void {
        failure.arena.deinit();
        failure.* = undefined;
    }

    pub fn name(failure: SmithersError) []const u8 {
        return failure.tag;
    }

    pub fn docsUrl(_: SmithersError) []const u8 {
        return ERROR_REFERENCE_URL;
    }

    pub fn matchesTag(failure: SmithersError, tag: []const u8) bool {
        return std.mem.eql(u8, failure.tag, tag);
    }

    pub fn shape(failure: *const SmithersError) SmithersErrorShape {
        return .{ .code = failure.code, .summary = failure.summary, .docs_url = failure.docsUrl(), .details = failure.details };
    }

    /// A borrowed wire view for adapters with typed enumerable fields.
    pub fn withFields(failure: *const SmithersError, fields: anytype) ErrorWithFields(@TypeOf(fields)) {
        return .{ .failure = failure, .fields = fields };
    }

    pub fn jsonStringify(failure: SmithersError, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        try failure.writeFields(writer);
        try writer.endObject();
    }

    fn writeFields(failure: SmithersError, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.objectField("code");
        try writer.write(@tagName(failure.code));
        try writer.objectField("summary");
        try writer.write(failure.summary);
        try writer.objectField("docsUrl");
        try writer.write(ERROR_REFERENCE_URL);
        if (failure.details) |details| {
            try writer.objectField("details");
            try encoding.write(failure.arena.child_allocator, writer, .{ .object = details });
        }
        try writer.objectField("_tag");
        try writer.write(failure.tag);
    }
};

fn fieldBefore(_: void, a: []const u8, b: []const u8) bool {
    return object_order.propertyIndex(a) < object_order.propertyIndex(b);
}

pub fn ErrorWithFields(comptime Fields: type) type {
    const info = @typeInfo(Fields);
    if (info != .@"struct" or info.@"struct".is_tuple) @compileError("Smithers error adapter fields must be a named struct");
    const names = info.@"struct".field_names;
    for (names) |field| {
        for ([_][]const u8{ "_tag", "name", "code", "summary", "docsUrl", "details", "message", "cause", "stack" }) |reserved| {
            if (std.mem.eql(u8, field, reserved)) @compileError("reserved Smithers error field: " ++ field);
        }
    }
    // The base fields are all non-index keys. A stable sort keeps them together
    // at the position of their first key, ahead of other non-index fields.
    const ordered_names = blk: {
        var ordered: [names.len + 1][]const u8 = undefined;
        ordered[0] = "code";
        for (names, 1..) |name, i| ordered[i] = name;
        std.mem.sort([]const u8, &ordered, {}, fieldBefore);
        break :blk ordered;
    };
    return struct {
        failure: *const SmithersError,
        fields: Fields,

        pub fn jsonStringify(value: @This(), writer: *std.json.Stringify) std.Io.Writer.Error!void {
            try writer.beginObject();
            inline for (ordered_names) |name| {
                if (comptime std.mem.eql(u8, name, "code")) {
                    try value.failure.writeFields(writer);
                    continue;
                }
                try writer.objectField(name);
                const field = @field(value.fields, name);
                if (@TypeOf(field) == std.json.Value)
                    try encoding.write(value.failure.arena.child_allocator, writer, field)
                else
                    try writer.write(field);
            }
            try writer.endObject();
        }
    };
}

/// Recognizes the native type or one of its single-item pointers. Custom
/// adapter tags remain native SmithersError values.
pub fn isSmithersError(value: anytype) bool {
    const T = @TypeOf(value);
    return switch (@typeInfo(T)) {
        .optional => if (value) |present| isSmithersError(present) else false,
        .pointer => |pointer| pointer.size == .one and pointer.child == SmithersError,
        else => T == SmithersError,
    };
}

/// The VibeLang base matcher accepts native instances and the literal base
/// tag on a record. Adapter tags are selected separately by exact equality.
pub fn matchesSmithersError(value: anytype) bool {
    return switch (@typeInfo(@TypeOf(value))) {
        .optional => if (value) |present| matchesSmithersError(present) else false,
        else => if (@TypeOf(value) == std.json.Value) matchesErrorTag(value, smithers_error_tag) else isSmithersError(value),
    };
}

pub fn matchesErrorTag(value: std.json.Value, expected: []const u8) bool {
    const tag = stringField(value, "_tag") orelse return false;
    return std.mem.eql(u8, tag, expected);
}

pub const SmithersErrorShape = struct {
    code: SmithersErrorCode,
    summary: []const u8,
    docs_url: []const u8,
    details: ?std.json.ObjectMap,
};

/// Validates the field shape of a decoded record. Borrowed fields live as
/// long as that record. Native identity stays independent of wire data.
pub fn smithersErrorShape(value: std.json.Value) ?SmithersErrorShape {
    const code = std.meta.stringToEnum(SmithersErrorCode, stringField(value, "code") orelse return null) orelse return null;
    const summary = stringField(value, "summary") orelse return null;
    const docs_url = stringField(value, "docsUrl") orelse return null;
    const details: ?std.json.ObjectMap = if (value.object.get("details")) |context|
        if (context == .object) context.object else return null
    else
        null;
    return .{ .code = code, .summary = summary, .docs_url = docs_url, .details = details };
}

pub fn hasSmithersErrorShape(value: std.json.Value) bool {
    return smithersErrorShape(value) != null;
}

fn stringField(value: std.json.Value, field: []const u8) ?[]const u8 {
    if (value != .object) return null;
    const field_value = value.object.get(field) orelse return null;
    return if (field_value == .string) field_value.string else null;
}

fn trimEnd(bytes: []const u8) []const u8 {
    var end = bytes.len;
    while (end > 0) {
        var start = end - 1;
        while (start > 0 and bytes[start] & 0xc0 == 0x80) start -= 1;
        const point = std.unicode.utf8Decode(bytes[start..end]) catch return bytes[0..end];
        switch (point) {
            0x09...0x0d, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => end = start,
            else => break,
        }
    }
    return bytes[0..end];
}

test "SmithersError preserves original whitespace and strips repeated documentation suffixes" {
    const allocator = std.testing.allocator;
    const summary = "Bad event  ";
    const suffix = " See " ++ ERROR_REFERENCE_URL;
    var failure = try SmithersError.make(allocator, .INVALID_INPUT, summary ++ suffix ++ "\n" ++ suffix ++ "\u{feff}", null, .{});
    defer failure.deinit();
    try std.testing.expectEqualStrings(summary ++ suffix, failure.message);
    try std.testing.expectEqualStrings(summary, failure.summary);
    var blank = try SmithersError.make(allocator, .INTEGRATION_ERROR, "\u{a0}\t", null, .{});
    defer blank.deinit();
    try std.testing.expectEqualStrings("\u{a0}\t", blank.message);
}

test "SmithersError omits its cause and message from JSON and snapshots top-level details" {
    const allocator = std.testing.allocator;
    var details: std.json.ObjectMap = .{};
    defer details.deinit(allocator);
    try details.put(allocator, "event", .{ .string = "before" });
    var failure = try SmithersError.make(allocator, .INVALID_INPUT, "Bad event", details, .{
        .cause = .{ .bool = false },
        .include_docs_url = false,
        .tag = "IntegrationError",
    });
    defer failure.deinit();
    try details.put(allocator, "event", .{ .string = "after" });
    const encoded = try std.json.Stringify.valueAlloc(allocator, failure, .{});
    defer allocator.free(encoded);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, encoded, .{});
    defer parsed.deinit();
    try std.testing.expect(hasSmithersErrorShape(parsed.value));
    try std.testing.expectEqualStrings("IntegrationError", parsed.value.object.get("_tag").?.string);
    try std.testing.expectEqualStrings("before", parsed.value.object.get("details").?.object.get("event").?.string);
    try std.testing.expect(parsed.value.object.get("cause") == null and parsed.value.object.get("message") == null);
    try std.testing.expectEqual(false, failure.cause.?.bool);
    try std.testing.expectEqualStrings("Bad event", failure.message);
    try std.testing.expect(!isSmithersErrorCode("constructor"));
}

test {
    _ = @import("errors/conformance.zig");
}
