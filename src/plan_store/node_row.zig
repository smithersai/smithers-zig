//! Decodes `flows_plan_nodes.node_json` as the pinned PlanNode schema reads it.
//! A member the schema does not name is dropped, the last duplicate member
//! wins, and an opaque value keeps every member it holds. Rebuilding the plan
//! afterwards decides whether the declared fields are authentic.
const std = @import("std");
const canonical = @import("../canonical.zig");
const files = @import("../plan/file_set.zig");
const keys = @import("../keys.zig");
const planning = @import("../plan/model.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const Error = Allocator.Error || error{InvalidRow};

/// The arena owns the returned node and everything it refers to.
pub fn decode(arena: Allocator, text: []const u8) Error!Json {
    const parsed = canonical.parseDocumentWith(arena, text, .{ .lone_surrogates = .escape }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.CanonicalMalformed => return error.InvalidRow,
    };
    return node(arena, parsed.value);
}

const Field = struct {
    name: []const u8,
    decode: *const fn (Allocator, Json) Error!Json,
    optional: bool = false,
};

const node = record(&.{
    .{ .name = "id", .decode = nonEmpty },
    .{ .name = "kind", .decode = literal(planning.NodeKind) },
    .{ .name = "key", .decode = storedKey },
    .{ .name = "material", .decode = record(&.{
        .{ .name = "version", .decode = materialVersion },
        .{ .name = "kind", .decode = literal(planning.Tier) },
        .{ .name = "nondeterministic", .decode = declared, .optional = true },
        .{ .name = "body", .decode = any },
        .{ .name = "inputs", .decode = list(input) },
        .{ .name = "layers", .decode = list(string) },
        .{ .name = "capabilities", .decode = list(string) },
        .{ .name = "effects", .decode = any, .optional = true },
        .{ .name = "placement", .decode = any, .optional = true },
    }) },
    .{ .name = "effects", .decode = record(&.{
        .{ .name = "reads", .decode = list(readDeclaration) },
        .{ .name = "writes", .decode = list(writeDeclaration) },
        .{ .name = "removes", .decode = list(pattern), .optional = true },
        .{ .name = "boundaryMode", .decode = literal(files.BoundaryMode) },
    }) },
    .{ .name = "dependsOn", .decode = list(nonEmpty) },
    .{ .name = "conflicts", .decode = list(record(&.{
        .{ .name = "with", .decode = nonEmpty },
        .{ .name = "paths", .decode = list(string) },
        .{ .name = "strategy", .decode = literal(planning.ConflictStrategy) },
        .{ .name = "runtime", .decode = literal(planning.RuntimeStrategy) },
    })) },
    .{ .name = "strategy", .decode = literal(planning.ConflictStrategy) },
    .{ .name = "runtime", .decode = literal(planning.RuntimeStrategy) },
    .{ .name = "priority", .decode = safeInteger },
    .{ .name = "generation", .decode = safeInteger },
});

fn record(comptime fields: []const Field) fn (Allocator, Json) Error!Json {
    return struct {
        fn decodeRecord(arena: Allocator, value: Json) Error!Json {
            if (value != .object) return error.InvalidRow;
            var out: std.json.ObjectMap = .empty;
            try out.ensureTotalCapacity(arena, fields.len);
            inline for (fields) |field| {
                if (value.object.get(field.name)) |member| {
                    out.putAssumeCapacity(field.name, try field.decode(arena, member));
                } else if (!field.optional) return error.InvalidRow;
            }
            return .{ .object = out };
        }
    }.decodeRecord;
}

fn list(comptime item: fn (Allocator, Json) Error!Json) fn (Allocator, Json) Error!Json {
    return struct {
        fn decodeList(arena: Allocator, value: Json) Error!Json {
            if (value != .array) return error.InvalidRow;
            var out = try std.json.Array.initCapacity(arena, value.array.items.len);
            for (value.array.items) |member| out.appendAssumeCapacity(try item(arena, member));
            return .{ .array = out };
        }
    }.decodeList;
}

fn literal(comptime T: type) fn (Allocator, Json) Error!Json {
    return struct {
        fn decodeLiteral(_: Allocator, value: Json) Error!Json {
            if (value != .string or std.meta.stringToEnum(T, value.string) == null) return error.InvalidRow;
            return value;
        }
    }.decodeLiteral;
}

fn input(arena: Allocator, value: Json) Error!Json {
    const tag = Json{ .string = try tagOf(value) };
    const Tag = enum { Literal, Ref, Pending };
    const decoder = switch (std.meta.stringToEnum(Tag, tag.string) orelse return error.InvalidRow) {
        .Literal => &record(&.{ .{ .name = "_tag", .decode = string }, .{ .name = "value", .decode = any, .optional = true } }),
        .Ref => &record(&.{ .{ .name = "_tag", .decode = string }, .{ .name = "from", .decode = nonEmpty }, .{ .name = "path", .decode = list(string) } }),
        .Pending => &record(&.{ .{ .name = "_tag", .decode = string }, .{ .name = "from", .decode = nonEmpty } }),
    };
    return decoder(arena, value);
}

fn readDeclaration(arena: Allocator, value: Json) Error!Json {
    return declaration(arena, value, true, readEntry);
}

fn writeDeclaration(arena: Allocator, value: Json) Error!Json {
    return declaration(arena, value, false, writeEntry);
}

fn declaration(arena: Allocator, value: Json, comptime read: bool, comptime member: fn (Allocator, Json) Error!Json) Error!Json {
    if (value == .object and std.mem.eql(u8, try tagOf(value), "Filegroup")) return record(&.{
        .{ .name = "_tag", .decode = string },
        .{ .name = "name", .decode = nonEmpty },
        .{ .name = "entries", .decode = list(member) },
    })(arena, value);
    return entry(arena, value, read);
}

fn readEntry(arena: Allocator, value: Json) Error!Json {
    return entry(arena, value, true);
}

fn writeEntry(arena: Allocator, value: Json) Error!Json {
    return entry(arena, value, false);
}

fn entry(arena: Allocator, value: Json, read: bool) Error!Json {
    if (value == .string) return pattern(arena, value);
    const tag = try tagOf(value);
    if (std.mem.eql(u8, tag, "Glob")) {
        const glob = try record(&.{
            .{ .name = "_tag", .decode = string },
            .{ .name = "include", .decode = list(pattern) },
            .{ .name = "exclude", .decode = list(pattern), .optional = true },
        })(arena, value);
        if (glob.object.get("include").?.array.items.len == 0) return error.InvalidRow;
        return glob;
    }
    if (read or !std.mem.eql(u8, tag, "TreeArtifact")) return error.InvalidRow;
    return record(&.{ .{ .name = "_tag", .decode = string }, .{ .name = "path", .decode = pattern } })(arena, value);
}

fn tagOf(value: Json) Error![]const u8 {
    if (value != .object) return error.InvalidRow;
    const tag = value.object.get("_tag") orelse return error.InvalidRow;
    return if (tag == .string) tag.string else error.InvalidRow;
}

fn any(_: Allocator, value: Json) Error!Json {
    return value;
}

fn string(_: Allocator, value: Json) Error!Json {
    return if (value == .string) value else error.InvalidRow;
}

fn nonEmpty(_: Allocator, value: Json) Error!Json {
    return if (value == .string and value.string.len != 0) value else error.InvalidRow;
}

fn pattern(_: Allocator, value: Json) Error!Json {
    return if (value == .string and files.workspaceRelative(value.string)) value else error.InvalidRow;
}

fn storedKey(_: Allocator, value: Json) Error!Json {
    if (value != .string) return error.InvalidRow;
    _ = keys.StoredKey.parse(value.string) catch return error.InvalidRow;
    return value;
}

fn materialVersion(_: Allocator, value: Json) Error!Json {
    return if (value == .string and std.mem.eql(u8, value.string, planning.material_version)) value else error.InvalidRow;
}

fn declared(_: Allocator, value: Json) Error!Json {
    return if (value == .bool and value.bool) value else error.InvalidRow;
}

fn safeInteger(_: Allocator, value: Json) Error!Json {
    const safe = switch (value) {
        .integer => |number| @abs(number) <= planning.max_safe_integer,
        .float => |number| @abs(number) <= planning.max_safe_integer and @trunc(number) == number,
        else => false,
    };
    return if (safe) value else error.InvalidRow;
}
