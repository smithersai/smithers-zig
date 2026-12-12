//! JSON projection used by the upstream Effect 4.1.1 ExecutionSnapshot codec.
const std = @import("std");
const crypto = @import("../crypto.zig");
const descriptor = @import("descriptor.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = Allocator.Error || error{InvalidSnapshotSchema};
const Decode = *const fn (Allocator, Json) Error!Json;

pub fn decodeDescriptor(allocator: Allocator, wire: Json) Error!descriptor.Descriptor {
    const value = try project(allocator, wire, .{
        .{ "name", string },
        .{ "description", string },
        .{ "body", body },
        .{ "input", schemaRef },
        .{ "output", schemaRef },
        .{ "model", option(modelSelection) },
        .{ "flows", arrayOf(string) },
        .{ "capabilities", arrayOf(string) },
        .{ "effects", object(.{
            .{ "reads", arrayOf(string) },
            .{ "writes", arrayOf(string) },
            .{ "mode", literals(&.{ "hermetic", "expected" }) },
            .{ "onConflict", literals(&.{ "serialize", "lane", "fail" }) },
            .{ "tier", literals(&.{ "sealed", "compensable", "irreversible" }) },
        }) },
        .{ "placement", option(literals(&.{ "client", "local", "sandbox", "remote" })) },
        .{ "sandbox", sandbox, true },
        .{ "modelInvocable", boolean },
        .{ "budget", budget, true },
        .{ "activity", literals(&.{ "reads", "writes", "checks", "tests", "other" }), true },
        .{ "presentation", presentation, true },
        .{ "path", string },
        .{ "frontmatter", record },
        .{ "provenance", object(.{
            .{ "source", string },
            .{ "root", string },
            .{ "pack", object(.{
                .{ "name", nonempty }, .{ "version", nonempty }, .{ "origin", literals(&.{ "local", "installed" }) },
            }), true },
        }) },
        .{ "lockfiles", object(.{ .{ "root", string }, .{ "digest", address } }), true },
    });
    const decoded_body = value.object.get("body").?.object;
    const provenance = value.object.get("provenance").?.object;
    return .{
        .value = value,
        .name = value.object.get("name").?.string,
        .path = value.object.get("path").?.string,
        .source = provenance.get("source").?.string,
        .root = provenance.get("root").?.string,
        .body_path = decoded_body.get("path").?.string,
        .body_kind = if (std.mem.eql(u8, decoded_body.get("_tag").?.string, "Module")) .Module else .Markdown,
        .content_digest = if (decoded_body.get("contentDigest")) |digest| digest.string[0..64].* else null,
        .model_invocable = value.object.get("modelInvocable").?.bool,
    };
}

pub fn executionDigest(value: descriptor.Descriptor, allocator: Allocator, digester: crypto.Digest) descriptor.Error!?[64]u8 {
    var encoded = value;
    encoded.value.object = try value.value.object.clone(allocator);
    defer encoded.value.object.deinit(allocator);
    // Effect's ordinary Schema encoder keeps its Option values. Their inherited
    // toJSON emits `_id`, unlike the tagged union used in the persisted codec.
    var model = try encodeOption(allocator, value.value.object.get("model").?);
    defer model.deinit(allocator);
    var placement = try encodeOption(allocator, value.value.object.get("placement").?);
    defer placement.deinit(allocator);
    encoded.value.object.getPtr("model").?.* = .{ .object = model };
    encoded.value.object.getPtr("placement").?.* = .{ .object = placement };
    return encoded.executionDigest(allocator, digester);
}

fn encodeOption(allocator: Allocator, value: Json) Allocator.Error!std.json.ObjectMap {
    var encoded = try value.object.clone(allocator);
    errdefer encoded.deinit(allocator);
    try encoded.put(allocator, "_id", .{ .string = "Option" });
    return encoded;
}

pub fn validateCompiled(value: Json) Error!void {
    if (value != .object) return error.InvalidSnapshotSchema;
    for (value.object.values()) |compiled| {
        if (compiled != .object) return error.InvalidSnapshotSchema;
        const source = compiled.object.get("source") orelse return error.InvalidSnapshotSchema;
        const links = compiled.object.get("links") orelse return error.InvalidSnapshotSchema;
        if (source != .string or links != .array) return error.InvalidSnapshotSchema;
        for (links.array.items) |link| {
            if (link != .object) return error.InvalidSnapshotSchema;
            const target = link.object.get("target") orelse return error.InvalidSnapshotSchema;
            if (target != .string or !codecNumber(link.object.get("start")) or !codecNumber(link.object.get("end")))
                return error.InvalidSnapshotSchema;
        }
    }
}

fn codecNumber(maybe: ?Json) bool {
    const value = maybe orelse return false;
    return switch (value) {
        .integer => true,
        .float => std.math.isFinite(value.float),
        .string => std.mem.eql(u8, value.string, "NaN") or std.mem.eql(u8, value.string, "Infinity") or
            std.mem.eql(u8, value.string, "-Infinity"),
        else => false,
    };
}

fn body(allocator: Allocator, value: Json) Error!Json {
    const tag = try tagOf(value);
    if (std.mem.eql(u8, tag, "Markdown")) return project(allocator, value, .{
        .{ "_tag", string }, .{ "path", string }, .{ "baseDirectory", string }, .{ "contentDigest", address, true },
    });
    if (std.mem.eql(u8, tag, "Module")) return project(allocator, value, .{
        .{ "_tag", string },
        .{ "path", string },
        .{ "contentDigest", address, true },
        .{ "prompt", literalTrue, true },
        .{ "imports", arrayOf(object(.{
            .{ "path", string }, .{ "contentDigest", address, true }, .{ "computed", literalTrue, true },
        })), true },
        .{ "hostImports", arrayOf(string), true },
    });
    return error.InvalidSnapshotSchema;
}

fn schemaRef(allocator: Allocator, value: Json) Error!Json {
    const tag = try tagOf(value);
    if (std.mem.eql(u8, tag, "Module")) return project(allocator, value, .{
        .{ "_tag", string }, .{ "path", string }, .{ "field", literals(&.{ "input", "output" }) }, .{ "document", any, true },
    });
    if (std.mem.eql(u8, tag, "Inline")) return project(allocator, value, .{ .{ "_tag", string }, .{ "document", any } });
    _ = try literals(&.{ "None", "MarkdownArgs", "MarkdownOutput" })(allocator, .{ .string = tag });
    return project(allocator, value, .{.{ "_tag", string }});
}

fn budget(allocator: Allocator, value: Json) Error!Json {
    return project(allocator, value, .{
        .{ "tokens", safeInt, true },
        .{ "milliseconds", safeInt, true },
        .{ "usd", positive, true },
        .{ "onExceeded", literals(&.{ "fail", "warn", "skip-remaining", "park" }), true },
        .{ "deadline", safeInt, true },
    });
}

fn sandbox(allocator: Allocator, value: Json) Error!Json {
    return project(allocator, value, .{
        .{ "provider", literals(&.{
            "aws", "cloudflare", "command", "container", "daytona", "directory", "just-bash", "kubernetes", "microsandbox", "vercel",
        }) },
        .{ "network", network, true },
        .{ "cpus", positive, true },
        .{ "memoryMib", safeInt, true },
        .{ "timeoutSecs", safeInt, true },
    });
}

fn network(allocator: Allocator, value: Json) Error!Json {
    if (value == .string) return literals(&.{ "none", "open" })(allocator, value);
    return project(allocator, value, .{.{ "allow", arrayOf(string) }});
}

fn presentation(allocator: Allocator, value: Json) Error!Json {
    return project(allocator, value, .{
        .{ "verb", object(.{ .{ "pending", string }, .{ "success", string }, .{ "failure", string } }) },
        .{ "subject", literals(&.{ "path", "command", "patch", "selection", "pattern", "none" }) },
        .{ "result", literals(&.{
            "text", "diff", "write", "edit", "tests", "command", "matches", "paths", "entries", "none",
        }) },
    });
}

fn tagOf(value: Json) Error![]const u8 {
    if (value != .object) return error.InvalidSnapshotSchema;
    const tag = value.object.get("_tag") orelse return error.InvalidSnapshotSchema;
    return if (tag == .string) tag.string else error.InvalidSnapshotSchema;
}

fn option(comptime inner: Decode) Decode {
    return &struct {
        fn decode(allocator: Allocator, value: Json) Error!Json {
            const tag = try tagOf(value);
            if (std.mem.eql(u8, tag, "None")) return project(allocator, value, .{.{ "_tag", string }});
            if (!std.mem.eql(u8, tag, "Some")) return error.InvalidSnapshotSchema;
            return project(allocator, value, .{ .{ "_tag", string }, .{ "value", inner } });
        }
    }.decode;
}

fn modelSelection(allocator: Allocator, value: Json) Error!Json {
    if (value == .string) return value;
    if (value != .array or value.array.items.len == 0) return error.InvalidSnapshotSchema;
    return arrayOf(string)(allocator, value);
}

fn object(comptime fields: anytype) Decode {
    return &struct {
        fn decode(allocator: Allocator, value: Json) Error!Json {
            return project(allocator, value, fields);
        }
    }.decode;
}

fn project(allocator: Allocator, value: Json, comptime fields: anytype) Error!Json {
    if (value != .object) return error.InvalidSnapshotSchema;
    var result: std.json.ObjectMap = .empty;
    inline for (fields) |field| {
        if (value.object.get(field[0])) |member| {
            try result.put(allocator, field[0], try field[1](allocator, member));
        } else if (field.len == 2 or !field[2]) return error.InvalidSnapshotSchema;
    }
    return .{ .object = result };
}

fn literals(comptime choices: []const []const u8) Decode {
    return &struct {
        fn decode(_: Allocator, value: Json) Error!Json {
            if (value != .string) return error.InvalidSnapshotSchema;
            for (choices) |candidate| if (std.mem.eql(u8, value.string, candidate)) return value;
            return error.InvalidSnapshotSchema;
        }
    }.decode;
}

fn arrayOf(comptime inner: Decode) Decode {
    return &struct {
        fn decode(allocator: Allocator, value: Json) Error!Json {
            if (value != .array) return error.InvalidSnapshotSchema;
            var result = try std.json.Array.initCapacity(allocator, value.array.items.len);
            for (value.array.items) |item| result.appendAssumeCapacity(try inner(allocator, item));
            return .{ .array = result };
        }
    }.decode;
}

fn any(_: Allocator, value: Json) Error!Json {
    return value;
}

fn string(_: Allocator, value: Json) Error!Json {
    return if (value == .string) value else error.InvalidSnapshotSchema;
}

fn nonempty(_: Allocator, value: Json) Error!Json {
    return if (value == .string and value.string.len != 0) value else error.InvalidSnapshotSchema;
}

fn address(_: Allocator, value: Json) Error!Json {
    if (value != .string) return error.InvalidSnapshotSchema;
    _ = crypto.parseDigest(value.string) catch return error.InvalidSnapshotSchema;
    return value;
}

fn record(_: Allocator, value: Json) Error!Json {
    return if (value == .object) value else error.InvalidSnapshotSchema;
}

fn boolean(_: Allocator, value: Json) Error!Json {
    return if (value == .bool) value else error.InvalidSnapshotSchema;
}

fn literalTrue(_: Allocator, value: Json) Error!Json {
    return if (value == .bool and value.bool) value else error.InvalidSnapshotSchema;
}

fn positive(_: Allocator, value: Json) Error!Json {
    return switch (value) {
        .integer => if (value.integer > 0) value else error.InvalidSnapshotSchema,
        .float => if (std.math.isFinite(value.float) and value.float > 0) value else error.InvalidSnapshotSchema,
        else => error.InvalidSnapshotSchema,
    };
}

fn safeInt(_: Allocator, value: Json) Error!Json {
    const max = 9007199254740991;
    return switch (value) {
        .integer => if (value.integer > 0 and value.integer <= max) value else error.InvalidSnapshotSchema,
        .float => if (value.float > 0 and value.float <= max and value.float == @trunc(value.float)) value else error.InvalidSnapshotSchema,
        else => error.InvalidSnapshotSchema,
    };
}
