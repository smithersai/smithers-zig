//! RFC 8785 canonical serialization of the Zig JSON value model.
const std = @import("std");
const unicode = @import("canonical/unicode.zig");
const document_parser = @import("canonical/document.zig");
const object_order = @import("bounded_json/object_order.zig");
pub const issue_path = @import("canonical/issue_path.zig");
pub const ReadonlyMap = @import("canonical/readonly_map.zig").ReadonlyMap;
pub const collections = @import("canonical/collections.zig");
pub const sortCollections = collections.sortCollections;

pub const max_depth = 10_000;

const Refusal = error{
    CanonicalCircular,
    CanonicalDepthExceeded,
    CanonicalLoneSurrogate,
    CanonicalNan,
    CanonicalNonFinite,
    CanonicalUnsupportedValue,
};

pub const CanonicalError = std.mem.Allocator.Error || std.Io.Writer.Error || Refusal;

pub const Options = struct {
    lone_surrogates: enum { reject, escape } = .reject,
    non_finite: enum { reject, stringify_null } = .reject,
    /// Ordinary JSON.stringify enumerates array-index names first, even
    /// after a model sorts its object keys lexically.
    object_order: enum { lexical, javascript, javascript_insertion } = .lexical,
    include_member: ?*const fn (std.json.ObjectMap, []const u8) bool = null,
};

pub const CanonicalErrorCode = enum {
    canonical_circular,
    canonical_depth_exceeded,
    canonical_lone_surrogate,
    canonical_nan,
    canonical_non_finite,
    canonical_unsupported_value,

    fn fromError(err: Refusal) CanonicalErrorCode {
        return switch (err) {
            error.CanonicalCircular => .canonical_circular,
            error.CanonicalDepthExceeded => .canonical_depth_exceeded,
            error.CanonicalLoneSurrogate => .canonical_lone_surrogate,
            error.CanonicalNan => .canonical_nan,
            error.CanonicalNonFinite => .canonical_non_finite,
            error.CanonicalUnsupportedValue => .canonical_unsupported_value,
        };
    }
};

pub const Diagnostic = struct {
    code: CanonicalErrorCode,
    detail: []const u8,
    path: []const u8,

    pub fn write(diagnostic: Diagnostic, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("{s}: {s} at {s}", .{ @tagName(diagnostic.code), diagnostic.detail, diagnostic.path });
    }
};

pub const Serialization = union(enum) {
    ok: []u8,
    refused: Diagnostic,

    pub fn deinit(result: Serialization, allocator: std.mem.Allocator) void {
        switch (result) {
            .ok => |bytes| allocator.free(bytes),
            .refused => |diagnostic| allocator.free(diagnostic.path),
        }
    }
};

/// Guard the shape of the native value without inspecting any member.
pub fn isRecord(value: std.json.Value) bool {
    return value == .object;
}

/// Parse the native JSON document representation into an owned value.
pub fn parseDocument(allocator: std.mem.Allocator, document: []const u8) (std.mem.Allocator.Error || error{CanonicalMalformed})!std.json.Parsed(std.json.Value) {
    return document_parser.parseStrict(allocator, document);
}

/// Parse UTF-8 JSON with the selected surrogate policy. Escape mode preserves
/// unpaired `\u` escapes as WTF-8 keys or values. Pairs decode to UTF-8 scalars.
pub fn parseDocumentWith(allocator: std.mem.Allocator, document: []const u8, options: Options) document_parser.Error!std.json.Parsed(std.json.Value) {
    return switch (options.lone_surrogates) {
        .reject => parseDocument(allocator, document),
        .escape => document_parser.parseLegacy(allocator, document),
    };
}

pub const LegacyDocumentProfile = document_parser.Profile;
pub const LegacyDocumentError = document_parser.ProfileError;

/// An owned or borrowed JSON string that may contain isolated UTF-16 units.
pub const LegacyString = struct {
    bytes: []const u8,

    pub fn jsonStringify(value: LegacyString, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginWriteRaw();
        try unicode.writeString(stream.writer, value.bytes, unicode.kind(value.bytes));
        stream.endWriteRaw();
    }
};

/// Accepts escaped UTF-16 code units under explicit bounds and lexical rules.
/// The input wire must be UTF-8. WTF-8 appears only inside the owned result.
pub fn parseLegacyDocument(allocator: std.mem.Allocator, document: []const u8, profile: LegacyDocumentProfile) LegacyDocumentError!std.json.Parsed(std.json.Value) {
    return document_parser.parseLegacyWith(allocator, document, profile);
}

const Container = union(enum) {
    array: []const std.json.Value,
    object: struct { map: std.json.ObjectMap, order: []usize, member_count: usize, legacy: bool },
};

const Frame = struct {
    container: Container,
    edge: ?issue_path.Segment,
    index: usize = 0,

    fn deinit(frame: Frame, allocator: std.mem.Allocator) void {
        switch (frame.container) {
            .array => {},
            .object => |object| allocator.free(object.order),
        }
    }
};

const Node = struct { value: std.json.Value, edge: ?issue_path.Segment = null };

const Identity = struct {
    kind: enum { array, object },
    address: usize,
};

/// The caller owns the returned canonical UTF-8 bytes.
pub fn serialize(allocator: std.mem.Allocator, value: std.json.Value) CanonicalError![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    write(allocator, &output.writer, value) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |other| return other,
    };
    return output.toOwnedSlice();
}

/// Serialize or retain the first located semantic refusal. The caller owns the result.
pub fn serializeWith(allocator: std.mem.Allocator, value: std.json.Value, options: Options) CanonicalError!Serialization {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    var diagnostic: ?Diagnostic = null;
    emit(allocator, &output.writer, value, options, &diagnostic) catch |err| {
        if (diagnostic) |issue| return .{ .refused = issue };
        return switch (err) {
            error.WriteFailed => error.OutOfMemory,
            else => err,
        };
    };
    return .{ .ok = try output.toOwnedSlice() };
}

/// Writes JSON incrementally. The caller must discard partial output on failure.
pub fn write(allocator: std.mem.Allocator, writer: *std.Io.Writer, root: std.json.Value) CanonicalError!void {
    return emit(allocator, writer, root, .{}, null);
}

/// Writes strict or legacy JSON incrementally under the selected Unicode policy.
pub fn writeWith(allocator: std.mem.Allocator, writer: *std.Io.Writer, root: std.json.Value, options: Options) CanonicalError!void {
    return emit(allocator, writer, root, options, null);
}

fn emit(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    root: std.json.Value,
    options: Options,
    diagnostic: ?*?Diagnostic,
) CanonicalError!void {
    var stack: std.ArrayList(Frame) = .empty;
    defer {
        for (stack.items) |frame| frame.deinit(allocator);
        stack.deinit(allocator);
    }
    var ancestors: std.AutoHashMapUnmanaged(Identity, void) = .empty;
    defer ancestors.deinit(allocator);

    const walk: Walk = .{ .allocator = allocator, .writer = writer, .options = options, .diagnostic = diagnostic, .stack = &stack };
    var next: ?Node = .{ .value = root };
    while (true) {
        if (next) |node| {
            if (stack.items.len > max_depth)
                return walk.refuse(error.CanonicalDepthExceeded, "depth 10,001 exceeds 10,000", node.edge, null);
            next = null;
            const container = switch (node.value) {
                .array => |array| blk: {
                    if (array.items.len > std.math.maxInt(u32)) return walk.refuse(
                        error.CanonicalUnsupportedValue,
                        "array length exceeds 4,294,967,295",
                        node.edge,
                        null,
                    );
                    break :blk Container{ .array = array.items };
                },
                .object => |object| try walk.sortObject(object, node.edge),
                else => {
                    try walk.writeScalar(node);
                    continue;
                },
            };
            const frame: Frame = .{ .container = container, .edge = node.edge };
            errdefer frame.deinit(allocator);
            if (identity(container)) |key| {
                const entry = try ancestors.getOrPut(allocator, key);
                if (entry.found_existing) return walk.refuse(error.CanonicalCircular, "circular reference", node.edge, null);
            }
            try writer.writeByte(if (container == .array) '[' else '{');
            try stack.append(allocator, frame);
        }

        if (stack.items.len == 0) return;
        const top = &stack.items[stack.items.len - 1];
        next = try take(writer, top);
        if (next == null) {
            const frame = top.*;
            stack.items.len -= 1;
            defer frame.deinit(allocator);
            if (identity(frame.container)) |key| _ = ancestors.remove(key);
            try writer.writeByte(if (frame.container == .array) ']' else '}');
        }
    }
}

fn identity(container: Container) ?Identity {
    return switch (container) {
        .array => |items| if (items.len > 0) .{ .kind = .array, .address = @intFromPtr(items.ptr) } else null,
        .object => |obj| if (obj.order.len > 0)
            .{ .kind = .object, .address = @intFromPtr(obj.map.keys().ptr) }
        else
            null,
    };
}

const Walk = struct {
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    options: Options,
    diagnostic: ?*?Diagnostic,
    stack: *const std.ArrayList(Frame),

    fn refuse(
        walk: Walk,
        err: Refusal,
        detail: []const u8,
        edge: ?issue_path.Segment,
        child: ?issue_path.Segment,
    ) CanonicalError {
        const diagnostic = walk.diagnostic orelse return err;
        var path: std.Io.Writer.Allocating = .init(walk.allocator);
        defer path.deinit();
        path.writer.writeByte('$') catch return error.OutOfMemory;
        for (walk.stack.items) |frame| {
            if (frame.edge) |segment| issue_path.writeSegment(&path.writer, segment) catch return error.OutOfMemory;
        }
        if (edge) |segment| issue_path.writeSegment(&path.writer, segment) catch return error.OutOfMemory;
        if (child) |segment| issue_path.writeSegment(&path.writer, segment) catch return error.OutOfMemory;
        const owned = path.toOwnedSlice() catch return error.OutOfMemory;
        diagnostic.* = .{
            .code = CanonicalErrorCode.fromError(err),
            .detail = detail,
            .path = owned,
        };
        return err;
    }

    fn sortObject(walk: Walk, object: std.json.ObjectMap, edge: ?issue_path.Segment) CanonicalError!Container {
        const keys = object.keys();
        const order = try walk.allocator.alloc(usize, keys.len);
        errdefer walk.allocator.free(order);
        var legacy = false;
        var count: usize = 0;
        for (keys, 0..) |key, i| {
            if (walk.options.include_member) |include| {
                if (!include(object, key)) continue;
            }
            switch (unicode.kind(key)) {
                .utf8 => {},
                .surrogate => legacy = true,
                .invalid => return walk.refuse(error.CanonicalLoneSurrogate, "lone surrogate in key", edge, .{ .key = key }),
            }
            order[count] = i;
            count += 1;
        }
        const selected = order[0..count];
        if (walk.options.object_order == .javascript) {
            std.mem.sortUnstable(usize, selected, keys, javascriptLessThan);
        } else if (walk.options.object_order == .javascript_insertion) {
            std.mem.sortUnstable(usize, selected, keys, javascriptInsertionLessThan);
        } else if (legacy) {
            std.mem.sortUnstable(usize, selected, keys, legacyLessThan);
        } else {
            std.mem.sortUnstable(usize, selected, keys, lessThan);
        }
        if (legacy) {
            if (walk.options.lone_surrogates == .reject) {
                var remaining = selected.len;
                // Upstream checks the keys in reverse sorted order while scheduling the value visits.
                while (remaining > 0) {
                    remaining -= 1;
                    const key = keys[order[remaining]];
                    if (unicode.kind(key) == .surrogate)
                        return walk.refuse(error.CanonicalLoneSurrogate, "lone surrogate in key", edge, .{ .key = key });
                }
            }
        }
        return .{ .object = .{ .map = object, .order = order, .member_count = count, .legacy = legacy } };
    }

    fn writeScalar(walk: Walk, node: Node) CanonicalError!void {
        switch (node.value) {
            .null => try walk.writer.writeAll("null"),
            .bool => |flag| try walk.writer.writeAll(if (flag) "true" else "false"),
            .integer => |number| try writeNumber(walk.writer, @floatFromInt(number)),
            .float => |number| try walk.writeFloat(number, node.edge),
            .number_string => |text| {
                var scanner = std.json.Scanner.initCompleteInput(walk.allocator, text);
                defer scanner.deinit();
                const token = scanner.next() catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return walk.refuse(error.CanonicalUnsupportedValue, "invalid number", node.edge, null),
                };
                if (token != .number or token.number.len != text.len)
                    return walk.refuse(error.CanonicalUnsupportedValue, "invalid number", node.edge, null);
                const number = std.fmt.parseFloat(f64, text) catch
                    return walk.refuse(error.CanonicalUnsupportedValue, "invalid number", node.edge, null);
                try walk.writeFloat(number, node.edge);
            },
            .string => |text| {
                const encoding = unicode.kind(text);
                if (encoding == .invalid or (encoding == .surrogate and walk.options.lone_surrogates == .reject))
                    return walk.refuse(error.CanonicalLoneSurrogate, "lone surrogate in value", node.edge, null);
                try unicode.writeString(walk.writer, text, encoding);
            },
            .array, .object => return walk.refuse(error.CanonicalUnsupportedValue, "unsupported value", node.edge, null),
        }
    }

    fn writeFloat(walk: Walk, number: f64, edge: ?issue_path.Segment) CanonicalError!void {
        if (walk.options.non_finite == .stringify_null and !std.math.isFinite(number)) return walk.writer.writeAll("null");
        if (std.math.isNan(number)) return walk.refuse(error.CanonicalNan, "NaN", edge, null);
        if (!std.math.isFinite(number)) return walk.refuse(error.CanonicalNonFinite, if (number < 0) "-Infinity" else "Infinity", edge, null);
        return writeNumber(walk.writer, number);
    }
};

fn lessThan(keys: []const []const u8, a: usize, b: usize) bool {
    return utf16LessThan(keys[a], keys[b]);
}

fn legacyLessThan(keys: []const []const u8, a: usize, b: usize) bool {
    return unicode.lessThan(keys[a], keys[b]);
}

fn javascriptLessThan(keys: []const []const u8, a: usize, b: usize) bool {
    const left = object_order.propertyIndex(keys[a]);
    const right = object_order.propertyIndex(keys[b]);
    if (left != right) return left < right;
    return legacyLessThan(keys, a, b);
}

fn javascriptInsertionLessThan(keys: []const []const u8, a: usize, b: usize) bool {
    const left = object_order.propertyIndex(keys[a]);
    const right = object_order.propertyIndex(keys[b]);
    return if (left == right) a < b else left < right;
}

/// Compares well-formed UTF-8 strings in UTF-16 code unit order.
pub fn utf16LessThan(first: []const u8, second: []const u8) bool {
    var left = (std.unicode.Utf8View.initUnchecked(first)).iterator();
    var right = (std.unicode.Utf8View.initUnchecked(second)).iterator();
    while (left.nextCodepoint()) |l| {
        const r = right.nextCodepoint() orelse return false;
        if (l != r) return utf16Rank(l) < utf16Rank(r);
    }
    return right.nextCodepoint() != null;
}

fn utf16Rank(point: u21) u22 {
    if (point >= 0x10000) return @as(u22, point) - 0x10000 + 0xd800;
    if (point >= 0xe000) return @as(u22, point) + 0x100000;
    return point;
}

fn take(writer: *std.Io.Writer, frame: *Frame) CanonicalError!?Node {
    const index = frame.index;
    switch (frame.container) {
        .array => |items| {
            if (index == items.len) return null;
            if (index != 0) try writer.writeByte(',');
            frame.index += 1;
            return .{ .value = items[index], .edge = .{ .index = index } };
        },
        .object => |object| {
            if (index == object.member_count) return null;
            if (index != 0) try writer.writeByte(',');
            const i = object.order[index];
            const key = object.map.keys()[i];
            try unicode.writeString(writer, key, if (object.legacy) unicode.kind(key) else .utf8);
            try writer.writeByte(':');
            frame.index += 1;
            return .{ .value = object.map.values()[i], .edge = .{ .key = key } };
        },
    }
}

pub fn writeNumber(writer: *std.Io.Writer, number: f64) CanonicalError!void {
    if (std.math.isNan(number)) return error.CanonicalNan;
    if (!std.math.isFinite(number)) return error.CanonicalNonFinite;
    if (number == 0) return writer.writeByte('0');
    var buffer: [64]u8 = undefined;
    const magnitude = @abs(number);
    if (magnitude >= 1e-6 and magnitude < 1e21) {
        return writer.writeAll(std.fmt.bufPrint(&buffer, "{d}", .{number}) catch return error.WriteFailed);
    }
    const formatted = std.fmt.bufPrint(&buffer, "{e}", .{number}) catch return error.WriteFailed;
    const exp = std.mem.indexOfScalar(u8, formatted, 'e') orelse return error.CanonicalUnsupportedValue;
    try writer.writeAll(formatted[0 .. exp + 1]);
    if (formatted[exp + 1] != '-') try writer.writeByte('+');
    try writer.writeAll(formatted[exp + 1 ..]);
}

test "RFC 8785 string, number, UTF-16 ordering and JSON punctuation" {
    const allocator = std.testing.allocator;
    const input =
        "{\"\\ue000\":false,\"\\ud83d\\ude00\":true,\"a\":[-0.0,1e+21,1e-6,1e-7,333333333.33333329,\"\\u000f\"]}";
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, input, .{});
    defer parsed.deinit();
    const result = try serialize(allocator, parsed.value);
    defer allocator.free(result);
    try std.testing.expectEqualStrings(
        "{\"a\":[0,1e+21,0.000001,1e-7,333333333.3333333,\"\\u000f\"],\"😀\":true,\"\u{e000}\":false}",
        result,
    );
}

test "canonical serialization refuses malformed and non-finite data" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.CanonicalLoneSurrogate, serialize(allocator, .{ .string = "\xed\xa0\x80" }));
    try std.testing.expectError(error.CanonicalNonFinite, serialize(allocator, .{ .number_string = "1e400" }));
    try std.testing.expectError(error.CanonicalUnsupportedValue, serialize(allocator, .{ .number_string = " 1" }));
    try std.testing.expectError(error.CanonicalNan, serialize(allocator, .{ .float = std.math.nan(f64) }));
}

test {
    _ = @import("canonical/collection_rank.zig");
    _ = @import("canonical/collection_ranker.zig");
    _ = @import("canonical/collection_value.zig");
    _ = collections;
    _ = @import("canonical/conformance.zig");
    _ = @import("canonical/document_conformance.zig");
}
