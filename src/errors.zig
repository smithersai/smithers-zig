//! The closed error vocabulary shared by Smithers integration adapters.
const std = @import("std");

pub const ERROR_REFERENCE_URL =
    "https://github.com/smithersai/smithers/blob/main/packages/errors/docs/reference/error-codes.md";

pub const SmithersErrorCode = enum { INVALID_INPUT, INTEGRATION_ERROR };
pub const smithers_error_codes = std.enums.values(SmithersErrorCode);
pub const SmithersErrorDefinition = struct { when: []const u8, details: []const u8 };

pub fn isSmithersErrorCode(s: []const u8) bool {
    return std.meta.stringToEnum(SmithersErrorCode, s) != null;
}

pub fn getSmithersErrorDefinition(s: []const u8) ?SmithersErrorDefinition {
    return switch (std.meta.stringToEnum(SmithersErrorCode, s) orelse return null) {
        .INVALID_INPUT => .{
            .when = "An integration signal service or event segment is empty after trimming or contains a colon.",
            .details = "`{ service: value }` or `{ event: value }`, naming the invalid segment",
        },
        .INTEGRATION_ERROR => .{
            .when = "An integration client, webhook source, or listener reconciliation fails. " ++
                "`reason` classifies the failure so a caller can map it to a transport status.",
            .details = "{ reason, ...providerSafeDetails }",
        },
    };
}

pub const SmithersErrorOptions = struct {
    include_docs_url: bool = true,
    cause: ?std.json.Value = null,
    tag: []const u8 = "SmithersError",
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

    /// The top-level details map is copied. Nested values and cause are borrowed.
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
        return .{
            .arena = arena_state,
            .tag = try arena.dupe(u8, options.tag),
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

    pub fn jsonStringify(failure: SmithersError, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        try writer.objectField("_tag");
        try writer.write(failure.tag);
        try writer.objectField("code");
        try writer.write(@tagName(failure.code));
        try writer.objectField("summary");
        try writer.write(failure.summary);
        try writer.objectField("docsUrl");
        try writer.write(ERROR_REFERENCE_URL);
        if (failure.details) |details| {
            try writer.objectField("details");
            try writer.write(std.json.Value{ .object = details });
        }
        try writer.endObject();
    }
};

/// Checks a decoded error record from another native module or a wire boundary.
pub fn hasSmithersErrorShape(value: std.json.Value) bool {
    if (value != .object) return false;
    const code = value.object.get("code") orelse return false;
    if (code != .string or !isSmithersErrorCode(code.string)) return false;
    const summary = value.object.get("summary") orelse return false;
    const docs = value.object.get("docsUrl") orelse return false;
    if (summary != .string or docs != .string) return false;
    const details = value.object.get("details") orelse return true;
    return details == .object;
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
