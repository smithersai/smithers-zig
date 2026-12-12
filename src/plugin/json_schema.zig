//! Bounded JSON Schema resolution over local definitions and closed keywords.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const manifest = @import("manifest.zig");
const shapes = @import("manifest_schema.zig");
const data = @import("json_data.zig");
const validation = @import("json_schema_validation.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Object = std.json.ObjectMap;

pub const maximum_bytes = 16_384;
pub const maximum_depth = 32;
pub const maximum_inlined_bytes = 65_536;
pub const Budget = struct { remaining: i64 = maximum_inlined_bytes };
pub const Error = Allocator.Error || Io.Cancelable;
pub const TypeName = validation.TypeName;
pub const Segment = validation.Segment;
pub const Schema = validation.Schema;

pub const Resolved = struct {
    storage: bounded.Admitted,

    pub fn schema(resolved: *const Resolved) Schema {
        return .{ .object = resolved.storage.value.object };
    }

    pub fn deinit(resolved: *Resolved) void {
        var admission: bounded.Result = .{ .ok = resolved.storage };
        admission.deinit();
        resolved.* = undefined;
    }
};

pub const Result = union(enum) { ok: Resolved, refused: manifest.Refusal };

const limits: bounded.Limits = .{
    .max_bytes = maximum_bytes,
    .max_depth = 2 * maximum_depth + 4,
    .max_members = maximum_bytes / 2,
    .max_nodes = maximum_bytes,
    .max_string_bytes = maximum_bytes,
    .max_key_bytes = maximum_bytes,
};

const Keyword = enum {
    type,
    properties,
    required,
    additionalProperties,
    items,
    @"enum",
    @"const",
    minimum,
    maximum,
    minLength,
    maxLength,
    minItems,
    maxItems,
    oneOf,
    anyOf,
    title,
    description,
    default,
    @"$ref",
};

/// The output owns the resolved tree. Refusals borrow the diagnostics arena.
/// Additional schemas in the same manifest can debit the same budget.
pub fn resolve(allocator: Allocator, diagnostics: Allocator, io: Io, input: Json, definitions: Object, at: []const u8, budget: *Budget) Error!Result {
    return resolveWithin(allocator, diagnostics, io, input, definitions, at, budget, false);
}

/// Definitions borrow a live, detached manifest admission.
pub fn resolveAdmitted(allocator: Allocator, diagnostics: Allocator, io: Io, input: Json, definitions: Object, at: []const u8, budget: *Budget) Error!Result {
    return resolveWithin(allocator, diagnostics, io, input, definitions, at, budget, true);
}

fn resolveWithin(allocator: Allocator, diagnostics: Allocator, io: Io, input: Json, definitions: Object, at: []const u8, budget: *Budget, admitted: bool) Error!Result {
    try io.checkCancel();
    var original = try bounded.admit(allocator, input, limits, .{});
    defer original.deinit();
    if (original == .refused) return refuse(diagnostics, .invalid, at, switch (original.refused.code) {
        .bytes, .string, .key, .members, .nodes => "the schema exceeds 16384 bytes",
        else => original.refused.complaint,
    });

    var copied: ?bounded.Result = null;
    defer if (copied) |*result| result.deinit();
    const defs = if (admitted) definitions else checked: {
        var definition_limits = limits;
        definition_limits.max_bytes = maximum_inlined_bytes;
        definition_limits.max_nodes = maximum_inlined_bytes;
        const result = try bounded.admit(allocator, .{ .object = definitions }, definition_limits, .{});
        copied = result;
        if (result == .refused) return refuse(diagnostics, .invalid, "$defs", result.refused.complaint);
        break :checked result.ok.value.object;
    };

    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    var walk: Walk = .{ .arena = scratch.allocator(), .io = io, .definitions = defs };
    const value = walk.node(original.ok.value, at, 0) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.Refused => {
            const failure = walk.failure.?;
            return refuse(diagnostics, failure.reason, failure.path.?, failure.detail);
        },
    };

    var output = try bounded.admit(allocator, value, limits, .{});
    var transferred = false;
    defer if (!transferred) output.deinit();
    if (output == .refused)
        return refuse(diagnostics, .invalid, at, "the schema exceeds 16384 bytes once its references are inlined");
    budget.remaining -|= @intCast(output.ok.bytes);
    if (budget.remaining < 0)
        return refuse(diagnostics, .invalid, at, "the schemas exceed 65536 bytes together once their references are inlined");
    transferred = true;
    return .{ .ok = .{ .storage = output.ok } };
}

fn refuse(diagnostics: Allocator, reason: manifest.Reason, at: []const u8, detail: []const u8) Allocator.Error!Result {
    return .{ .refused = .{
        .reason = reason,
        .path = try diagnostics.dupe(u8, at),
        .detail = try diagnostics.dupe(u8, detail),
    } };
}

const Walk = struct {
    const WalkError = Error || error{Refused};
    arena: Allocator,
    io: Io,
    definitions: Object,
    nodes: usize = 0,
    stack: [maximum_depth][]const u8 = undefined,
    count: usize = 0,
    failure: ?manifest.Refusal = null,

    fn stop(walk: *Walk, reason: manifest.Reason, path: []const u8, detail: []const u8) error{Refused} {
        walk.failure = .{ .reason = reason, .path = path, .detail = detail };
        return error.Refused;
    }

    fn node(walk: *Walk, value: Json, path: []const u8, depth: usize) WalkError!Json {
        if (value != .object) return walk.stop(.invalid, path, "a schema is a JSON object");
        walk.nodes += 1;
        if (walk.nodes > maximum_bytes / 2)
            return walk.stop(.invalid, path, "the schema exceeds 16384 bytes once its references are inlined");
        if (walk.nodes % 64 == 0) try walk.io.checkCancel();
        const object = value.object;
        if (data.hasText(object.get("format"), "password") or isTrue(object.get("writeOnly")))
            return walk.stop(.secret_field, path, "a plugin schema never collects a secret");
        var fields: [std.enums.values(Keyword).len]Keyword = undefined;
        for (object.keys(), 0..) |key, index| {
            if (std.meta.stringToEnum(Keyword, key)) |field| {
                fields[index] = field;
            } else {
                return walk.stop(.schema_unresolved, try data.fieldPath(walk.arena, path, key, index), "the keyword is outside the closed subset");
            }
        }
        if (depth == maximum_depth) return walk.stop(.invalid, path, "a schema nests at most 32 deep");
        if (object.get("$ref")) |value_ref| return walk.inlineRef(object, value_ref, path, depth + 1);

        var result: Object = .{};
        try result.ensureTotalCapacity(walk.arena, object.count());
        for (object.keys(), object.values(), fields[0..object.count()]) |key, member, field| {
            const member_path = try data.fieldPath(walk.arena, path, key, 0);
            result.putAssumeCapacity(key, try walk.keyword(field, member, member_path, depth + 1));
        }
        return .{ .object = result };
    }

    fn inlineRef(walk: *Walk, object: Object, target: Json, path: []const u8, depth: usize) WalkError!Json {
        const ref_path = try data.fieldPath(walk.arena, path, "$ref", 0);
        const prefix = "#/$defs/";
        if (target != .string or !std.mem.startsWith(u8, target.string, prefix) or !shapes.matches(.definition, target.string[prefix.len..]))
            return walk.stop(.schema_unresolved, ref_path, "a $ref names only this manifest's #/$defs/<Name>");
        for (object.keys()) |key| {
            if (!std.mem.eql(u8, key, "$ref") and !std.mem.eql(u8, key, "title") and !std.mem.eql(u8, key, "description"))
                return walk.stop(.schema_unresolved, ref_path, "a $ref stands alone, beside only title and description");
        }
        const name = target.string[prefix.len..];
        const resolved = walk.definitions.get(name) orelse
            return walk.stop(.schema_unresolved, ref_path, try std.fmt.allocPrint(walk.arena, "no $defs entry {s}", .{name}));
        for (walk.stack[0..walk.count]) |active| {
            if (std.mem.eql(u8, active, name))
                return walk.stop(.schema_unresolved, ref_path, try std.fmt.allocPrint(walk.arena, "the $defs entry {s} refers to itself", .{name}));
        }
        walk.stack[walk.count] = name;
        walk.count += 1;
        defer walk.count -= 1;
        return walk.node(resolved, try data.fieldPath(walk.arena, "$defs", name, 0), depth);
    }

    fn keyword(walk: *Walk, field: Keyword, value: Json, path: []const u8, depth: usize) WalkError!Json {
        switch (field) {
            .type => {
                const types: []const Json = if (value == .array) value.array.items else &.{value};
                if (types.len == 0) return walk.stop(.invalid, path, "expected a JSON type name or a non-empty array of them");
                for (types) |item| {
                    if (item != .string or std.meta.stringToEnum(TypeName, item.string) == null)
                        return walk.stop(.invalid, path, "expected a JSON type name or a non-empty array of them");
                }
            },
            .properties => {
                if (value != .object) return walk.stop(.invalid, path, "expected an object of schemas");
                var result: Object = .{};
                try result.ensureTotalCapacity(walk.arena, value.object.count());
                for (value.object.keys(), value.object.values(), 0..) |name, child, ordinal| {
                    const child_path = try data.fieldPath(walk.arena, path, name, ordinal);
                    for ([_][]const u8{ "secret", "password", "token", "credential" }) |secret| {
                        if (std.ascii.findIgnoreCase(name, secret) != null)
                            return walk.stop(.secret_field, child_path, "a plugin schema never collects a secret");
                    }
                    result.putAssumeCapacity(name, try walk.node(child, child_path, depth));
                }
                return .{ .object = result };
            },
            .required => {
                if (value != .array) return walk.stop(.invalid, path, "expected an array of property names");
                for (value.array.items) |item| {
                    if (item != .string) return walk.stop(.invalid, path, "expected an array of property names");
                }
            },
            .additionalProperties => {
                if (value != .bool) return walk.stop(.schema_unresolved, path, "additionalProperties is a boolean");
            },
            .items => {
                if (value == .array) return walk.stop(.schema_unresolved, path, "items is one schema, never a tuple");
                return walk.node(value, path, depth);
            },
            .@"enum" => {
                if (value != .array or value.array.items.len == 0) return walk.stop(.invalid, path, "expected a non-empty array");
            },
            .minimum, .maximum => {
                if (data.number(value) == null) return walk.stop(.invalid, path, "expected a number");
            },
            .minLength, .maxLength, .minItems, .maxItems => {
                const count = data.number(value) orelse return walk.stop(.invalid, path, "expected a non-negative integer");
                if (!std.math.isFinite(count) or count < 0 or count != @trunc(count))
                    return walk.stop(.invalid, path, "expected a non-negative integer");
            },
            .oneOf, .anyOf => {
                if (value != .array or value.array.items.len == 0)
                    return walk.stop(.invalid, path, "expected a non-empty array of schemas");
                var result = try std.json.Array.initCapacity(walk.arena, value.array.items.len);
                for (value.array.items, 0..) |child, index|
                    result.appendAssumeCapacity(try walk.node(child, try data.indexPath(walk.arena, path, index), depth));
                return .{ .array = result };
            },
            .title, .description => {
                if (value != .string) return walk.stop(.invalid, path, "expected a string");
            },
            .@"const", .default => {},
            .@"$ref" => return walk.stop(.schema_unresolved, path, "a $ref must resolve within the manifest"),
        }
        return value;
    }
};

fn isTrue(value: ?Json) bool {
    const present = value orelse return false;
    return present == .bool and present.bool;
}

test "plugin JSON Schema validates the resolved property tree and the first invalid value" {
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const input = try std.json.parseFromSlice(Json, allocator,
        \\{"schema":{"type":"object","properties":{"notes":{"type":"array","items":{"$ref":"#/$defs/Note","title":"ignored"}}},"required":["notes"],"additionalProperties":false},"defs":{"Note":{"type":"string","maxLength":1}}}
    , .{});
    defer input.deinit();
    var budget: Budget = .{};
    var resolved = (try resolve(allocator, arena, std.testing.io, input.value.object.get("schema").?, input.value.object.get("defs").?.object, "s", &budget)).ok;
    defer resolved.deinit();
    const root = resolved.schema();
    const item = (try root.at(arena, &.{ .{ .field = "notes" }, .{ .index = 19 } })).?;
    try std.testing.expect(!item.object.contains("title"));
    try std.testing.expect(budget.remaining < maximum_inlined_bytes);
    try std.testing.expectEqual(@as(?[]const u8, null), try item.validate(allocator, arena, .{ .string = "😀" }));
    const value = try std.json.parseFromSlice(Json, allocator,
        \\{"notes":["x","👩‍💻"],"private value":true}
    , .{});
    defer value.deinit();
    try std.testing.expectEqualStrings("$.notes[1]", (try root.validate(allocator, arena, value.value)).?);
    const disallowed = try std.json.parseFromSlice(Json, allocator,
        \\{"notes":[],"private value":true}
    , .{});
    defer disallowed.deinit();
    try std.testing.expectEqualStrings("$[key:1]", (try root.validate(allocator, arena, disallowed.value)).?);
    try std.testing.expectEqualStrings("$.notes", (try root.validate(allocator, arena, .{ .object = .{} })).?);
}

test "plugin JSON Schema refuses local cycles, unsafe keys and out-of-subset syntax" {
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const input = try std.json.parseFromSlice(Json, allocator,
        \\{
        \\  "cycle":{"$ref":"#/$defs/A"},
        \\  "defs":{"A":{"items":{"$ref":"#/$defs/B"}},"B":{"$ref":"#/$defs/A"}},
        \\  "secret":{"properties":{"safe":{},"password value":{}}},
        \\  "outside":{"type":"object","private value":0},
        \\  "pattern":{"type":"string","pattern":"^(a+)+$"},
        \\  "sibling":{"$ref":"#/$defs/A","type":"string"},
        \\  "malformed":{"minLength":0.5}
        \\}
    , .{});
    defer input.deinit();
    const cases = [_]struct { key: []const u8, reason: manifest.Reason, path: []const u8 }{
        .{ .key = "cycle", .reason = .schema_unresolved, .path = "$defs.B.$ref" },
        .{ .key = "secret", .reason = .secret_field, .path = "s.properties[key:1]" },
        .{ .key = "outside", .reason = .schema_unresolved, .path = "s[key:1]" },
        .{ .key = "pattern", .reason = .schema_unresolved, .path = "s.pattern" },
        .{ .key = "sibling", .reason = .schema_unresolved, .path = "s.$ref" },
        .{ .key = "malformed", .reason = .invalid, .path = "s.minLength" },
    };
    var budget: Budget = .{};
    for (cases) |case| {
        const refused = (try resolve(allocator, arena, std.testing.io, input.value.object.get(case.key).?, input.value.object.get("defs").?.object, "s", &budget)).refused;
        try std.testing.expectEqual(case.reason, refused.reason);
        try std.testing.expectEqualStrings(case.path, refused.path.?);
    }
    try std.testing.expectEqual(@as(i64, maximum_inlined_bytes), budget.remaining);
}

test "plugin JSON Schema shares byte budgets and walks discriminated alternatives" {
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const input = try std.json.parseFromSlice(Json, allocator,
        \\{"oneOf":[{"properties":{"kind":{"const":"a"},"n":{"type":"integer"}}},{"properties":{"kind":{"const":"b"},"n":{"type":"number"}}}],"anyOf":[{"properties":{"extra":{}}}]}
    , .{});
    defer input.deinit();
    var budget: Budget = .{};
    var resolved = (try resolve(allocator, arena, std.testing.io, input.value, .{}, "s", &budget)).ok;
    defer resolved.deinit();
    const root = resolved.schema();
    const names = try root.properties(arena);
    try std.testing.expectEqual(@as(usize, 3), names.len);
    for (names, [_][]const u8{ "kind", "n", "extra" }) |name, expected| try std.testing.expectEqualStrings(expected, name);
    const kind = (try root.property(arena, "kind")).?;
    try std.testing.expectEqual(@as(?[]const u8, null), try kind.validate(allocator, arena, .{ .string = "b" }));
    try std.testing.expectEqualStrings("$", (try kind.validate(allocator, arena, .{ .string = "c" })).?);
    try std.testing.expectEqual(@as(?Schema, null), try root.property(arena, "constructor"));

    var text: [15_000]u8 = @splat('x');
    var large: Object = .{};
    try large.put(arena, "description", .{ .string = &text });
    var shared: Budget = .{};
    for (0..4) |_| {
        var admitted = (try resolve(allocator, arena, std.testing.io, .{ .object = large }, .{}, "s", &shared)).ok;
        admitted.deinit();
    }
    try std.testing.expectEqual(@as(i64, 5464), shared.remaining);
    const refused = (try resolve(allocator, arena, std.testing.io, .{ .object = large }, .{}, "t", &shared)).refused;
    try std.testing.expectEqual(.invalid, refused.reason);
    try std.testing.expectEqualStrings("t", refused.path.?);
    try std.testing.expect(shared.remaining < 0);
}
