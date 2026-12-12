//! Projection of the pinned Effect FlowDescriptor JSON codec.
const std = @import("std");
const crypto = @import("../crypto.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = Allocator.Error || error{InvalidDescriptor};
const Decode = *const fn (Allocator, Json) Error!Json;

pub fn decode(allocator: Allocator, wire: Json) Error!Json {
    return project(allocator, wire, .{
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
    return error.InvalidDescriptor;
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
    if (value != .object) return error.InvalidDescriptor;
    const tag = value.object.get("_tag") orelse return error.InvalidDescriptor;
    return if (tag == .string) tag.string else error.InvalidDescriptor;
}

fn option(comptime inner: Decode) Decode {
    return &struct {
        fn decode(allocator: Allocator, value: Json) Error!Json {
            const tag = try tagOf(value);
            if (std.mem.eql(u8, tag, "None")) return project(allocator, value, .{.{ "_tag", string }});
            if (!std.mem.eql(u8, tag, "Some")) return error.InvalidDescriptor;
            return project(allocator, value, .{ .{ "_tag", string }, .{ "value", inner } });
        }
    }.decode;
}

fn modelSelection(allocator: Allocator, value: Json) Error!Json {
    if (value == .string) return value;
    if (value != .array or value.array.items.len == 0) return error.InvalidDescriptor;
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
    if (value != .object) return error.InvalidDescriptor;
    var result: std.json.ObjectMap = .empty;
    inline for (fields) |field| {
        if (value.object.get(field[0])) |member| {
            try result.put(allocator, field[0], try field[1](allocator, member));
        } else if (field.len == 2 or !field[2]) return error.InvalidDescriptor;
    }
    return .{ .object = result };
}

fn literals(comptime choices: []const []const u8) Decode {
    return &struct {
        fn decode(_: Allocator, value: Json) Error!Json {
            if (value != .string) return error.InvalidDescriptor;
            for (choices) |candidate| if (std.mem.eql(u8, value.string, candidate)) return value;
            return error.InvalidDescriptor;
        }
    }.decode;
}

fn arrayOf(comptime inner: Decode) Decode {
    return &struct {
        fn decode(allocator: Allocator, value: Json) Error!Json {
            if (value != .array) return error.InvalidDescriptor;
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
    return if (value == .string) value else error.InvalidDescriptor;
}

fn nonempty(_: Allocator, value: Json) Error!Json {
    return if (value == .string and value.string.len != 0) value else error.InvalidDescriptor;
}

fn address(_: Allocator, value: Json) Error!Json {
    if (value != .string) return error.InvalidDescriptor;
    _ = crypto.parseDigest(value.string) catch return error.InvalidDescriptor;
    return value;
}

fn record(_: Allocator, value: Json) Error!Json {
    return if (value == .object) value else error.InvalidDescriptor;
}

fn boolean(_: Allocator, value: Json) Error!Json {
    return if (value == .bool) value else error.InvalidDescriptor;
}

fn literalTrue(_: Allocator, value: Json) Error!Json {
    return if (value == .bool and value.bool) value else error.InvalidDescriptor;
}

fn positive(_: Allocator, value: Json) Error!Json {
    return switch (value) {
        .integer => if (value.integer > 0) value else error.InvalidDescriptor,
        .float => if (std.math.isFinite(value.float) and value.float > 0) value else error.InvalidDescriptor,
        else => error.InvalidDescriptor,
    };
}

fn safeInt(_: Allocator, value: Json) Error!Json {
    const max = 9007199254740991;
    return switch (value) {
        .integer => if (value.integer > 0 and value.integer <= max) value else error.InvalidDescriptor,
        .float => if (value.float > 0 and value.float <= max and value.float == @trunc(value.float)) value else error.InvalidDescriptor,
        else => error.InvalidDescriptor,
    };
}
