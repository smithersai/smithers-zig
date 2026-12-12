//! Bounded JSON Schema validation for system HumanTask answers.
const std = @import("std");
const bounded = @import("bounded_json.zig");
const canonical = @import("canonical.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Writer = std.Io.Writer;
pub const Error = canonical.CanonicalError || error{InvalidDiagnostic};

pub const max_schema_depth = 32;
pub const max_schema_nodes = 512;
pub const max_schema_value_nodes = 10_000;
pub const max_answer_nodes = 10_000;
pub const max_depth = 64;
pub const max_encoded_bytes = 256 * 1024;
pub const max_string_bytes = 128 * 1024;
pub const max_key_bytes = 4 * 1024;
pub const max_members = 10_000;
pub const max_diagnostic_chars = 512;

pub const answer_limits: bounded.Limits = .{
    .max_bytes = max_encoded_bytes,
    .max_depth = max_depth,
    .max_members = max_members,
    .max_nodes = max_answer_nodes,
    .max_string_bytes = max_string_bytes,
    .max_key_bytes = max_key_bytes,
};
pub const schema_limits: bounded.Limits = .{
    .max_bytes = max_encoded_bytes,
    .max_depth = max_depth,
    .max_members = max_members,
    .max_nodes = max_schema_value_nodes,
    .max_string_bytes = max_string_bytes,
    .max_key_bytes = max_key_bytes,
};

const Type = enum { object, array, string, number, integer, boolean, null };
const Keyword = enum { type, @"enum", properties, required, items, nullable, description, title };
const admission: bounded.Options = .{ .path_format = .bounded_dot };

/// Returns a complaint allocated by the caller, if the schema is invalid.
pub fn validate(allocator: Allocator, value: Json) Error!?[]const u8 {
    return validateAtPath(allocator, value, &.{});
}

pub fn validateAtPath(allocator: Allocator, value: Json, prefix: []const []const u8) Error!?[]const u8 {
    var schema = try bounded.admit(allocator, value, schema_limits, admission);
    defer schema.deinit();
    if (schema == .refused) return try describeRefusal(allocator, schema.refused, schema_limits);
    var path: Path = .empty;
    defer path.deinit(allocator);
    try path.appendSlice(allocator, prefix);
    var budget: usize = max_schema_nodes;
    return validateAt(allocator, schema.ok.value, &path, 0, &budget);
}

/// Refuses an invalid schema before inspecting the answer.
pub fn check(allocator: Allocator, value: Json, schema: Json) Error!?[]const u8 {
    var compiled = try bounded.admit(allocator, schema, schema_limits, admission);
    defer compiled.deinit();
    if (compiled == .refused) return try describeRefusal(allocator, compiled.refused, schema_limits);
    var path: Path = .empty;
    defer path.deinit(allocator);
    var budget: usize = max_schema_nodes;
    if (try validateAt(allocator, compiled.ok.value, &path, 0, &budget)) |issue| return issue;
    var answer = try admitAnswer(allocator, value);
    defer answer.deinit();
    if (answer == .refused) return try describeRefusal(allocator, answer.refused, answer_limits);
    return checkAt(allocator, answer.ok.value, compiled.ok.value.object, &path);
}

pub fn admitAnswer(allocator: Allocator, value: Json) Allocator.Error!bounded.Result {
    return bounded.admit(allocator, value, answer_limits, admission);
}

const Path = std.ArrayList([]const u8);

fn validateAt(arena: Allocator, schema: Json, path: *Path, depth: usize, budget: *usize) Error!?[]const u8 {
    if (depth > max_schema_depth) return report(arena, path.*, "exceeds the maximum JSON Schema depth of {d}.", .{max_schema_depth});
    if (budget.* == 0) return report(arena, path.*, "exceeds the maximum JSON Schema node count of {d}.", .{max_schema_nodes});
    budget.* -= 1;
    if (schema != .object) return report(arena, path.*, "is described by something that is not a JSON Schema object.", .{});
    const fields = schema.object;
    for (fields.keys()) |key| {
        if (std.meta.stringToEnum(Keyword, key) == null) {
            const keyword = try truncate(arena, key);
            defer if (keyword.ptr != key.ptr) arena.free(keyword);
            return report(arena, path.*, "uses the unsupported JSON Schema keyword \"{s}\".", .{keyword});
        }
    }
    if (fields.get("enum")) |values| {
        if (values != .array) return report(arena, path.*, "declares an \"enum\" that is not an array.", .{});
        if (values.array.items.len == 0) return report(arena, path.*, "declares an empty \"enum\".", .{});
    }
    if (fields.get("required")) |required| {
        if (try validateRequired(arena, path, required)) |issue| return issue;
    }
    if (fields.get("nullable")) |nullable| {
        if (nullable != .bool) return reportAt(arena, path, "nullable", "is not a boolean.", .{});
    }
    if (fields.get("type")) |declared| {
        if (declared != .string or std.meta.stringToEnum(Type, declared.string) == null) {
            const text = try render(arena, declared);
            defer arena.free(text);
            return report(arena, path.*, "declares the unsupported JSON Schema type {s}.", .{text});
        }
    }
    for ([_][]const u8{ "description", "title" }) |name| {
        if (fields.get(name)) |value| if (value != .string) return reportAt(arena, path, name, "is not a string.", .{});
    }
    if (fields.get("properties")) |properties| {
        if (properties != .object) return report(arena, path.*, "declares \"properties\" that is not an object.", .{});
        var iter = properties.object.iterator();
        while (iter.next()) |entry| {
            try path.append(arena, entry.key_ptr.*);
            defer _ = path.pop();
            if (try validateAt(arena, entry.value_ptr.*, path, depth + 1, budget)) |issue| return issue;
        }
    }
    if (fields.get("items")) |items| {
        try path.append(arena, "items");
        defer _ = path.pop();
        return validateAt(arena, items, path, depth + 1, budget);
    }
    return null;
}

fn validateRequired(allocator: Allocator, path: *Path, required: Json) Error!?[]const u8 {
    try path.append(allocator, "required");
    defer _ = path.pop();
    if (required != .array) return report(allocator, path.*, "is not an array.", .{});
    const values = required.array.items;
    for (values, 0..) |key, index| {
        if (key != .string) {
            var buf: [std.fmt.count("{d}", .{std.math.maxInt(usize)})]u8 = undefined;
            const label = std.fmt.bufPrint(&buf, "{d}", .{index}) catch return error.InvalidDiagnostic;
            return reportAt(allocator, path, label, "is not a string.", .{});
        }
    }
    var names: std.StringHashMapUnmanaged(void) = .empty;
    defer names.deinit(allocator);
    try names.ensureTotalCapacity(allocator, @intCast(values.len));
    for (values) |key| {
        if (names.contains(key.string)) return report(allocator, path.*, "contains a duplicate property name.", .{});
        names.putAssumeCapacityNoClobber(key.string, {});
    }
    return null;
}

fn checkAt(allocator: Allocator, value: Json, schema: std.json.ObjectMap, path: *Path) Error!?[]const u8 {
    if (schema.get("enum")) |enumeration| {
        for (enumeration.array.items) |allowed| {
            if (equal(allowed, value)) break;
        } else {
            const options = try renderList(allocator, enumeration.array.items);
            defer allocator.free(options);
            return report(allocator, path.*, "must be one of {s}.", .{options});
        }
    }
    const nullable = if (schema.get("nullable")) |field| field.bool else false;
    if (schema.get("type")) |declared| {
        const kind = std.meta.stringToEnum(Type, declared.string) orelse return error.InvalidDiagnostic;
        if (!(nullable and value == .null) and !matches(kind, value)) {
            return report(allocator, path.*, "must be {s}.", .{typeLabel(kind)});
        }
    }
    switch (value) {
        .object => |object| {
            if (schema.get("required")) |required| {
                for (required.array.items) |key| {
                    if (object.contains(key.string)) continue;
                    const name = try truncate(allocator, key.string);
                    defer if (name.ptr != key.string.ptr) allocator.free(name);
                    return report(allocator, path.*, "is missing the required property \"{s}\".", .{name});
                }
            }
            if (schema.get("properties")) |properties| {
                var iter = properties.object.iterator();
                while (iter.next()) |entry| {
                    const key = entry.key_ptr.*;
                    const child = object.get(key) orelse continue;
                    try path.append(allocator, key);
                    defer _ = path.pop();
                    if (try checkAt(allocator, child, entry.value_ptr.object, path)) |issue| return issue;
                }
            }
        },
        .array => |array| {
            if (schema.get("items")) |item| {
                for (array.items, 0..) |child, index| {
                    var buf: [std.fmt.count("{d}", .{std.math.maxInt(usize)})]u8 = undefined;
                    const label = std.fmt.bufPrint(&buf, "{d}", .{index}) catch return error.InvalidDiagnostic;
                    try path.append(allocator, label);
                    defer _ = path.pop();
                    if (try checkAt(allocator, child, item.object, path)) |issue| return issue;
                }
            }
        },
        else => {},
    }
    return null;
}

fn matches(kind: Type, value: Json) bool {
    return switch (kind) {
        .string => value == .string,
        .boolean => value == .bool,
        .number => number(value) != null,
        .integer => if (number(value)) |n| @trunc(n) == n else false,
        .object => value == .object,
        .array => value == .array,
        .null => value == .null,
    };
}

fn typeLabel(kind: Type) []const u8 {
    return switch (kind) {
        .object => "an object",
        .array => "an array",
        .string => "a string",
        .number => "a number",
        .integer => "an integer",
        .boolean => "a boolean",
        .null => "null",
    };
}

fn number(value: Json) ?f64 {
    return switch (value) {
        .float => |n| n,
        .integer => |n| @floatFromInt(n),
        .number_string => |n| std.fmt.parseFloat(f64, n) catch |err| switch (err) {
            error.InvalidCharacter => null,
        },
        else => null,
    };
}

fn equal(left: Json, right: Json) bool {
    if (number(left)) |n| return n == number(right);
    if (std.meta.activeTag(left) != std.meta.activeTag(right)) return false;
    return switch (left) {
        .null => true,
        .bool => |flag| flag == right.bool,
        .string => |value| std.mem.eql(u8, value, right.string),
        .array => |array| blk: {
            if (array.items.len != right.array.items.len) break :blk false;
            for (array.items, right.array.items) |first, second| {
                if (!equal(first, second)) break :blk false;
            }
            break :blk true;
        },
        .object => |object| blk: {
            if (object.count() != right.object.count()) break :blk false;
            var iter = object.iterator();
            while (iter.next()) |entry| {
                const other = right.object.get(entry.key_ptr.*) orelse break :blk false;
                if (!equal(entry.value_ptr.*, other)) break :blk false;
            }
            break :blk true;
        },
        .float, .integer, .number_string => false,
    };
}

fn report(allocator: Allocator, path: Path, comptime fmt: []const u8, args: anytype) Error!?[]const u8 {
    if (path.items.len == 0) return try std.fmt.allocPrint(allocator, "the answer " ++ fmt, args);
    const joined = try std.mem.join(allocator, ".", path.items);
    defer allocator.free(joined);
    const label = try truncate(allocator, joined);
    defer if (label.ptr != joined.ptr) allocator.free(label);
    return try std.fmt.allocPrint(allocator, "\"{s}\" " ++ fmt, .{label} ++ args);
}

fn reportAt(allocator: Allocator, path: *Path, field: []const u8, comptime fmt: []const u8, args: anytype) Error!?[]const u8 {
    try path.append(allocator, field);
    defer _ = path.pop();
    return report(allocator, path.*, fmt, args);
}

pub fn describeRefusal(allocator: Allocator, refusal: bounded.Refusal, limits: bounded.Limits) Allocator.Error![]u8 {
    return switch (refusal.code) {
        .string => std.fmt.allocPrint(allocator, "{s} is not well-formed text within {d} encoded bytes.", .{ refusal.path, limits.max_string_bytes orelse 0 }),
        .nodes => std.fmt.allocPrint(allocator, "{s} makes the value too large to check: it contains more than {d} JSON values.", .{ refusal.path, limits.max_nodes }),
        else => std.fmt.allocPrint(allocator, "{s} {s}.", .{ refusal.path, refusal.complaint }),
    };
}

const Prefix = struct { bytes: []const u8, dropped: usize };

fn scalarPrefix(value: []const u8, maximum: usize) Error!Prefix {
    const view = std.unicode.Utf8View.init(value) catch return error.InvalidDiagnostic;
    var chars = view.iterator();
    var units: usize = 0;
    var end: usize = 0;
    var used: usize = 0;
    while (chars.nextCodepointSlice()) |scalar| {
        units += if (scalar.len == 4) @as(usize, 2) else 1;
        if (units <= maximum) {
            end = chars.i;
            used = units;
        }
    }
    return .{ .bytes = value[0..end], .dropped = units - used };
}

fn renderString(writer: *Writer, value: []const u8) Error!void {
    const maximum = max_diagnostic_chars - 2;
    var checked: [max_diagnostic_chars * 4]u8 = undefined;
    const prefix = if (std.unicode.utf8ValidateSlice(value))
        try scalarPrefix(value, maximum)
    else
        replaceInvalidPrefix(&checked, value, maximum);
    try std.json.Stringify.encodeJsonString(prefix.bytes, .{}, writer);
    if (prefix.dropped != 0) try writer.print(" [{d} characters dropped]", .{prefix.dropped});
}

fn replaceInvalidPrefix(buffer: []u8, value: []const u8, maximum: usize) Prefix {
    var text = value;
    var used: usize = 0;
    var units: usize = 0;
    var total: usize = 0;
    while (text.len != 0) {
        const count = std.unicode.utf8ByteSequenceLength(text[0]) catch 0;
        const width = if (count != 0 and count <= text.len and std.unicode.wtf8ValidateSlice(text[0..count]))
            count
        else
            1;
        const size: usize = if (width == 4) 2 else 1;
        total += size;
        if (total <= maximum) {
            const scalar = if (std.unicode.utf8ValidateSlice(text[0..width])) text[0..width] else "�";
            @memcpy(buffer[used..][0..scalar.len], scalar);
            used += scalar.len;
            units += size;
        }
        text = text[width..];
    }
    return .{ .bytes = buffer[0..used], .dropped = total - units };
}

/// Returns the original text if it fits, or a caller-owned truncated copy.
pub fn truncate(allocator: Allocator, value: []const u8) Error![]const u8 {
    const prefix = try scalarPrefix(value, max_diagnostic_chars);
    if (prefix.dropped == 0) return value;
    return std.fmt.allocPrint(allocator, "{s} [{d} characters dropped]", .{ prefix.bytes, prefix.dropped });
}

pub fn render(allocator: Allocator, value: Json) Error![]u8 {
    var output: Writer.Allocating = .init(allocator);
    defer output.deinit();
    if (value == .string) {
        try renderString(&output.writer, value.string);
        return output.toOwnedSlice();
    }
    const limits: bounded.Limits = .{
        .max_nodes = 64,
        .max_depth = 6,
        .max_bytes = max_diagnostic_chars * 4,
        .max_string_bytes = max_diagnostic_chars * 4,
        .max_key_bytes = max_diagnostic_chars * 2,
        .max_members = 32,
    };
    var admitted = try bounded.admit(allocator, value, limits, admission);
    defer admitted.deinit();
    if (admitted == .refused) {
        const diagnostic = try describeRefusal(allocator, admitted.refused, limits);
        defer allocator.free(diagnostic);
        const bracketed = try std.fmt.allocPrint(allocator, "[{s}]", .{diagnostic});
        defer allocator.free(bracketed);
        const prefix = try scalarPrefix(bracketed, max_diagnostic_chars);
        return allocator.dupe(u8, prefix.bytes);
    }
    try writeAdmitted(&output.writer, admitted.ok.value);
    return finishDiagnostic(allocator, &output);
}

fn renderList(allocator: Allocator, values: []const Json) Error![]u8 {
    var output: Writer.Allocating = .init(allocator);
    defer output.deinit();
    for (values[0..@min(values.len, max_diagnostic_chars)], 0..) |value, index| {
        const item = try render(allocator, value);
        defer allocator.free(item);
        if (index != 0) try output.writer.writeAll(", ");
        try output.writer.writeAll(item);
    }
    return finishDiagnostic(allocator, &output);
}

fn finishDiagnostic(allocator: Allocator, output: *Writer.Allocating) Error![]u8 {
    const prefix = try scalarPrefix(output.written(), max_diagnostic_chars);
    if (prefix.dropped == 0) return output.toOwnedSlice();
    return std.fmt.allocPrint(allocator, "{s} [{d} characters dropped]", .{ prefix.bytes, prefix.dropped });
}

/// Writes already-admitted finite JSON in its native object iteration order.
pub fn writeAdmitted(writer: *Writer, value: Json) Error!void {
    switch (value) {
        .object => |object| {
            try writer.writeByte('{');
            var iter = object.iterator();
            while (iter.next()) |entry| {
                if (iter.index > 1) try writer.writeByte(',');
                try std.json.Stringify.encodeJsonString(entry.key_ptr.*, .{}, writer);
                try writer.writeByte(':');
                try writeAdmitted(writer, entry.value_ptr.*);
            }
            try writer.writeByte('}');
        },
        .array => |array| {
            try writer.writeByte('[');
            for (array.items, 0..) |item, index| {
                if (index != 0) try writer.writeByte(',');
                try writeAdmitted(writer, item);
            }
            try writer.writeByte(']');
        },
        .float, .integer, .number_string => try canonical.writeNumber(writer, number(value) orelse return error.InvalidDiagnostic),
        .string => |string| try std.json.Stringify.encodeJsonString(string, .{}, writer),
        .bool => |flag| try writer.writeAll(if (flag) "true" else "false"),
        .null => try writer.writeAll("null"),
    }
}

test "HumanTask treats required and properties as independent own-property constraints" {
    const allocator = std.testing.allocator;
    const schema = try std.json.parseFromSlice(Json, allocator,
        \\{"required":["constructor"],"properties":{"constructor":{"items":{"type":"integer"}}}}
    , .{});
    defer schema.deinit();
    const empty = try std.json.parseFromSlice(Json, allocator, "{}", .{});
    defer empty.deinit();
    const missing = (try check(allocator, empty.value, schema.value)).?;
    defer allocator.free(missing);
    try std.testing.expectEqualStrings("the answer is missing the required property \"constructor\".", missing);
    const present = try std.json.parseFromSlice(Json, allocator,
        \\{"constructor":[12.0,1.25]}
    , .{});
    defer present.deinit();
    const mismatch = (try check(allocator, present.value, schema.value)).?;
    defer allocator.free(mismatch);
    try std.testing.expectEqualStrings("\"constructor.1\" must be an integer.", mismatch);
    try std.testing.expectEqual(@as(?[]const u8, null), try check(allocator, .{ .bool = true }, schema.value));
}

test "HumanTask enums precede nullable type and compare IEEE numbers and object values" {
    const allocator = std.testing.allocator;
    const schema = try std.json.parseFromSlice(Json, allocator,
        \\{"type":"object","nullable":true,"enum":[{"z":2,"a":9007199254740993}]}
    , .{});
    defer schema.deinit();
    const issue = (try check(allocator, .null, schema.value)).?;
    defer allocator.free(issue);
    try std.testing.expectEqualStrings("the answer must be one of {\"z\":2,\"a\":9007199254740992}.", issue);
    const answer = try std.json.parseFromSlice(Json, allocator,
        \\{"a":9007199254740992,"z":2.0}
    , .{});
    defer answer.deinit();
    try std.testing.expectEqual(@as(?[]const u8, null), try check(allocator, answer.value, schema.value));
}

test "HumanTask checks schema order before admission and diagnoses located values" {
    const allocator = std.testing.allocator;
    const bad = try std.json.parseFromSlice(Json, allocator,
        \\{"properties":{"x":{"required":["y","y",3],"nullable":0}}}
    , .{});
    defer bad.deinit();
    const first = (try check(allocator, .{ .float = std.math.nan(f64) }, bad.value)).?;
    defer allocator.free(first);
    try std.testing.expectEqualStrings("\"x.required.2\" is not a string.", first);

    var object: std.json.ObjectMap = .{};
    defer object.deinit(allocator);
    try object.put(allocator, "new.field", .{ .string = "\xff" });
    const admission_issue = (try check(allocator, .{ .object = object }, .{ .object = .{} })).?;
    defer allocator.free(admission_issue);
    try std.testing.expectEqualStrings("\"new.field\" is not well-formed text within 131072 encoded bytes.", admission_issue);
}

test "HumanTask diagnostics truncate without splitting an astral scalar" {
    const allocator = std.testing.allocator;
    const prefix: [509]u8 = @splat('x');
    const text = prefix ++ "😀" ++ "z";
    const rendered = try render(allocator, .{ .string = text });
    defer allocator.free(rendered);
    try std.testing.expectEqualStrings("\"" ++ prefix ++ "\" [3 characters dropped]", rendered);
    const lone = try render(allocator, .{ .string = "\xed\xa0\x80" });
    defer allocator.free(lone);
    try std.testing.expectEqualStrings("\"�\"", lone);
}
