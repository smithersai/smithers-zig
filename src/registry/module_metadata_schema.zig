//! Pinned schemaIdentity projection for the literal ModuleMetadata payload subset.
const std = @import("std");
const syntax = @import("module_metadata_syntax.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Tokens = syntax.Tokens;
const Token = syntax.Token;
const is = syntax.is;
const at = syntax.at;
const constructors = [_][]const u8{ "Struct", "Array", "optional", "Literals" };

pub fn document(allocator: Allocator, source: []const u8, all: Tokens, payload: Tokens, field_limit: usize, schema_depth: usize) syntax.Error!?Json {
    var namespaces = try trusted(allocator, all);
    defer namespaces.deinit(allocator);
    var state: Projection = .{
        .allocator = allocator,
        .source = source,
        .bindings = namespaces,
        .field_limit = field_limit,
        .max_depth = @min(schema_depth, 8),
    };
    const root = if (is(at(payload, 0), "{"))
        try state.object(payload, 0)
    else if (is(at(payload, 2), "Struct"))
        try state.expression(payload, 0)
    else
        null;
    const schema = root orelse return null;
    var wire: std.json.ObjectMap = .empty;
    try wire.put(allocator, "dialect", .{ .string = "draft-2020-12" });
    try wire.put(allocator, "schema", schema.value);
    try wire.put(allocator, "definitions", .{ .object = .empty });
    return .{ .object = wire };
}

const Binding = struct { count: usize = 0, safe: bool = true };
const Bindings = std.StringHashMapUnmanaged(Binding);
fn trusted(allocator: Allocator, tokens: Tokens) syntax.Error!Bindings {
    var imported: Bindings = .empty;
    errdefer imported.deinit(allocator);
    var declarations = try std.DynamicBitSetUnmanaged.initEmpty(allocator, tokens.len);
    defer declarations.deinit(allocator);
    var depth: usize = 0;
    for (tokens, 0..) |token, i| {
        if (depth == 0 and is(token, "import") and !token.escaped and
            (is(at(tokens, i + 1), "*") or is(at(tokens, i + 1), "{")))
        {
            const start = i + 1;
            const end = if (is(tokens[start], "{")) syntax.closing(tokens, start) orelse {
                syntax.changeDepth(&depth, token);
                continue;
            } else start + 2;
            if (is(at(tokens, end + 1), "from") and end + 2 < tokens.len) {
                const module = (try syntax.string(allocator, tokens[end + 2 .. end + 3])) orelse "";
                if (std.mem.eql(u8, module, "effect/Schema") and is(tokens[start], "*") and
                    is(tokens[start + 1], "as") and nativeName(tokens[end]))
                {
                    try addBinding(allocator, &imported, tokens[end].value);
                    declarations.setRangeValue(.{ .start = i, .end = end + 3 }, true);
                } else if (std.mem.eql(u8, module, "effect") and is(tokens[start], "{")) {
                    var components: syntax.Parts = .{ .remaining = tokens[start + 1 .. end] };
                    while (components.next()) |part| {
                        if (part.len == 0 or !is(part[0], "Schema") or part[0].escaped) continue;
                        if (part.len == 1 or (part.len == 3 and is(part[1], "as") and nativeName(part[2]))) {
                            try addBinding(allocator, &imported, part[part.len - 1].value);
                            declarations.setRangeValue(.{ .start = i, .end = end + 3 }, true);
                        }
                    }
                }
            }
        }
        syntax.changeDepth(&depth, token);
    }
    for (tokens, 0..) |token, i| {
        if (token.kind != .identifier or declarations.isSet(i)) continue;
        const binding = imported.getPtr(token.value) orelse continue;
        if (!namespaceRead(tokens, i, imported)) binding.safe = false;
    }
    return imported;
}

fn namespaceRead(tokens: Tokens, i: usize, imported: Bindings) bool {
    if (tokens[i].escaped or !is(at(tokens, i + 1), ".") or i + 3 >= tokens.len or
        !nativeName(tokens[i + 2]) or !oneOf(tokens[i + 3].value, &.{ ",", "}", "]", ")", ";", "(" }))
        return false;
    if (i == 0) return true;
    const previous = tokens[i - 1].value;
    if (oneOf(previous, &.{ "delete", "+", "-" })) return false;
    if (!std.mem.eql(u8, previous, "(")) return true;
    return i >= 4 and imported.contains(tokens[i - 4].value) and is(tokens[i - 3], ".") and
        oneOf(tokens[i - 2].value, &constructors);
}

fn addBinding(allocator: Allocator, imported: *Bindings, name: []const u8) syntax.Error!void {
    const slot = try imported.getOrPut(allocator, name);
    if (!slot.found_existing) slot.value_ptr.* = .{};
    slot.value_ptr.count += 1;
}

fn nativeName(token: Token) bool {
    return token.kind == .identifier and !token.escaped;
}

const Schema = struct { value: Json, optional: bool = false };
const Projection = struct {
    allocator: Allocator,
    source: []const u8,
    bindings: Bindings,
    field_limit: usize,
    max_depth: usize,
    nodes: usize = 0,

    fn expression(p: *Projection, tokens: Tokens, depth: usize) syntax.Error!?Schema {
        if (depth > p.max_depth or tokens.len < 3 or !nativeName(tokens[0]) or !is(tokens[1], ".") or !nativeName(tokens[2])) return null;
        const binding = p.bindings.get(tokens[0].value) orelse return null;
        if (!binding.safe or binding.count != 1) return null;
        try p.count();
        const member = tokens[2].value;
        const a = p.allocator;
        if (tokens.len == 3) {
            for ([_][]const u8{ "String", "Boolean", "Null" }, [_][]const u8{ "string", "boolean", "null" }) |name, kind| {
                if (std.mem.eql(u8, member, name)) return .{ .value = try typed(a, kind) };
            }
            if (std.mem.eql(u8, member, "Number")) {
                return .{ .value = try tagged(a, "anyOf", try array(a, &.{
                    try typed(a, "number"),
                    try enumeration(a, "string", &.{ .{ .string = "Infinity" }, .{ .string = "-Infinity" }, .{ .string = "NaN" } }),
                })) };
            }
            return null;
        }
        if (!oneOf(member, &constructors)) return null;
        const body = syntax.unwrap(tokens[3..], "(") orelse return null;
        var args: syntax.Parts = .{ .remaining = body };
        const argument = args.next() orelse return null;
        if (argument.len == 0 or args.next() != null) return null;
        if (std.mem.eql(u8, member, "Struct")) return p.object(argument, depth + 1);
        if (std.mem.eql(u8, member, "Literals")) return p.literals(argument);
        const item = (try p.expression(argument, depth + 1)) orelse return null;
        if (std.mem.eql(u8, member, "Array")) {
            var value = try typed(a, "array");
            try value.object.put(a, "items", item.value);
            return .{ .value = value };
        }
        return .{ .value = try tagged(a, "anyOf", try array(a, &.{ item.value, try typed(a, "null") })), .optional = true };
    }

    fn object(p: *Projection, tokens: Tokens, depth: usize) syntax.Error!?Schema {
        if (depth > p.max_depth + 1) return null;
        const members = syntax.unwrap(tokens, "{") orelse return null;
        const a = p.allocator;
        const fields = try syntax.fields(a, members, p.field_limit);
        if (fields.unknown_at != null) return null;
        if (fields.rows.len == 0) return .{ .value = try tagged(a, "not", try typed(a, "null")) };
        const ordered = try a.dupe(syntax.Field, fields.rows);
        std.mem.sort(syntax.Field, ordered, {}, byIndexKey);
        var properties: std.json.ObjectMap = .empty;
        var required: std.json.Array = .init(a);
        for (ordered) |field| {
            const value = (try p.expression(field.tokens, depth)) orelse return null;
            const name = try a.dupe(u8, field.name);
            try properties.put(a, name, value.value);
            if (!value.optional) try required.append(.{ .string = name });
        }
        var value = try typed(a, "object");
        try value.object.put(a, "properties", .{ .object = properties });
        if (required.items.len != 0) try value.object.put(a, "required", .{ .array = required });
        try value.object.put(a, "additionalProperties", .{ .bool = true });
        return .{ .value = value };
    }

    fn literals(p: *Projection, argument: Tokens) syntax.Error!?Schema {
        const inside = syntax.unwrap(argument, "[") orelse return null;
        const a = p.allocator;
        var values = std.json.Array.init(a);
        var parts: syntax.Parts = .{ .remaining = inside };
        while (parts.next()) |part| {
            try p.count();
            if (values.items.len == p.field_limit) return error.MetadataLimit;
            const value: Json = if (try syntax.string(a, part)) |string|
                .{ .string = string }
            else if (syntax.boolean(part)) |boolean|
                .{ .bool = boolean }
            else if (syntax.number(p.source, part)) |number|
                .{ .float = number }
            else
                return null;
            try values.append(value);
        }
        if (values.items.len == 0) return .{ .value = try tagged(a, "not", .{ .object = .empty }) };
        const single = literalKind(values.items[0]);
        if (values.items.len > 1 and uniqueKind(values.items)) {
            return .{ .value = try enumeration(a, single, values.items) };
        }
        var cases = std.json.Array.init(a);
        for (values.items) |item| try cases.append(try enumeration(a, literalKind(item), &.{item}));
        return .{ .value = try tagged(a, "anyOf", .{ .array = cases }) };
    }

    fn count(p: *Projection) syntax.Error!void {
        if (p.nodes >= 4096) return error.MetadataLimit;
        p.nodes += 1;
    }
};

fn byIndexKey(_: void, left: syntax.Field, right: syntax.Field) bool {
    const lhs = arrayIndex(left.name) orelse return false;
    const rhs = arrayIndex(right.name) orelse return true;
    return lhs < rhs;
}

fn arrayIndex(name: []const u8) ?u32 {
    if (name.len == 0 or name.len > 10 or (name.len > 1 and name[0] == '0')) return null;
    for (name) |point| if (!std.ascii.isDigit(point)) return null;
    const value = std.fmt.parseInt(u32, name, 10) catch return null;
    return if (value == std.math.maxInt(u32)) null else value;
}

fn uniqueKind(values: []const Json) bool {
    const first = std.meta.activeTag(values[0]);
    for (values, 0..) |value, i| {
        if (std.meta.activeTag(value) != first) return false;
        for (values[0..i]) |prior| if (sameLiteral(value, prior)) return false;
    }
    return true;
}

fn sameLiteral(left: Json, right: Json) bool {
    if (std.meta.activeTag(left) != std.meta.activeTag(right)) return false;
    return switch (left) {
        .string => std.mem.eql(u8, left.string, right.string),
        .float => left.float == right.float,
        .bool => left.bool == right.bool,
        else => false,
    };
}

fn literalKind(value: Json) []const u8 {
    return switch (value) {
        .string => "string",
        .bool => "boolean",
        else => "number",
    };
}

fn oneOf(value: []const u8, alternatives: []const []const u8) bool {
    for (alternatives) |alternative| if (std.mem.eql(u8, value, alternative)) return true;
    return false;
}

fn typed(allocator: Allocator, name: []const u8) syntax.Error!Json {
    return tagged(allocator, "type", .{ .string = name });
}

fn tagged(allocator: Allocator, key: []const u8, value: Json) syntax.Error!Json {
    var result: std.json.ObjectMap = .empty;
    try result.put(allocator, key, value);
    return .{ .object = result };
}

fn array(allocator: Allocator, values: []const Json) syntax.Error!Json {
    var result = try std.json.Array.initCapacity(allocator, values.len);
    result.appendSliceAssumeCapacity(values);
    return .{ .array = result };
}

fn enumeration(allocator: Allocator, kind: []const u8, values: []const Json) syntax.Error!Json {
    var result = try typed(allocator, kind);
    try result.object.put(allocator, "enum", try array(allocator, values));
    return result;
}
