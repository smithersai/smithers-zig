//! Bounded, detached plugin manifests and privacy-preserving refusal paths.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const schema = @import("manifest_schema.zig");
const data = @import("json_data.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Error = Allocator.Error || Io.Cancelable;
pub const plugin_api = "1.0.0";
pub const reserved: []const []const u8 = &.{ "app", "chat", "repo", "run", "flow", "ui", "view", "system", "auth", "secret", "github", "issue", "plugin", "core" };
pub const maximum_manifest_bytes = 65_536;
pub const maximum_entries_per_point = schema.maximum_entries_per_point;
pub const maximum_schema_bytes = 16 * 1024;
pub const maximum_depth = 32;

pub const Reason = enum {
    invalid,
    incompatible,
    range_unreadable,
    schema_unresolved,
    missing_dependency,
    cycle,
    undeclared_use,
    capability_exceeded,
    conflict,
    unsupported_point,
    stale_head,
    reserved,
    minimum_below_flow,
    credential_input,
    secret_field,
};

pub const Refusal = struct {
    _tag: []const u8 = "plugin/Refusal",
    reason: Reason = .invalid,
    plugin: ?[]const u8 = null,
    path: ?[]const u8 = null,
    detail: []const u8,
};

pub const Manifest = struct {
    admitted: bounded.Admitted,

    pub fn value(manifest: *const Manifest) Json {
        return manifest.admitted.value;
    }

    pub fn deinit(manifest: *Manifest) void {
        var result: bounded.Result = .{ .ok = manifest.admitted };
        result.deinit();
        manifest.* = undefined;
    }
};

pub const Result = union(enum) { ok: Manifest, refused: Refusal };

const limits: bounded.Limits = .{
    .max_bytes = maximum_manifest_bytes,
    .max_depth = maximum_depth,
    .max_members = 4_096,
    .max_nodes = 16_384,
    .max_string_bytes = maximum_manifest_bytes,
    .max_key_bytes = 256,
};

pub fn parse(allocator: Allocator, diagnostics: Allocator, io: Io, text: []const u8) Error!Result {
    try io.checkCancel();
    if (text.len > maximum_manifest_bytes) return .{ .refused = .{ .detail = "the manifest exceeds 65536 bytes" } };
    var parsed = std.json.parseFromSlice(Json, allocator, text, .{ .duplicate_field_behavior = .use_last }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .refused = .{ .detail = "the manifest is not JSON" } },
    };
    defer parsed.deinit();
    return decode(allocator, diagnostics, io, parsed.value);
}

pub fn decode(allocator: Allocator, diagnostics: Allocator, io: Io, input: Json) Error!Result {
    try io.checkCancel();
    var result = try bounded.admit(allocator, input, limits, .{ .path_format = .redacted_segments });
    var transferred = false;
    defer if (!transferred) result.deinit();
    switch (result) {
        .refused => |failure| return .{ .refused = .{
            .path = if (failure.path.len == 0) null else try diagnostics.dupe(u8, failure.path),
            .detail = try diagnostics.dupe(u8, failure.complaint),
        } },
        .ok => |admitted| {
            var path: Path = .{};
            if (check(&schema.root, admitted.value, &path)) |failure|
                return .{ .refused = .{ .path = try failure.path.write(diagnostics), .detail = failure.detail } };
            transferred = true;
            return .{ .ok = .{ .admitted = admitted } };
        },
    }
}

const Segment = union(enum) { field: []const u8, index: usize };
const Path = struct {
    // The bounded JSON admission counts containers from the root. Allow a
    // final scalar or missing field beyond the last admitted container.
    segments: [maximum_depth + 2]Segment = undefined,
    len: usize = 0,

    fn push(path: *Path, segment: Segment) void {
        path.segments[path.len] = segment;
        path.len += 1;
    }

    fn pop(path: *Path) void {
        path.len -= 1;
    }

    fn write(path: Path, allocator: Allocator) Allocator.Error!?[]const u8 {
        if (path.len == 0) return null;
        var output: Io.Writer.Allocating = .init(allocator);
        defer output.deinit();
        for (path.segments[0..path.len], 0..) |segment, depth| switch (segment) {
            .index => |index| output.writer.print("[{d}]", .{index}) catch return error.OutOfMemory,
            .field => |field| {
                if (data.pathIdentifier(field)) {
                    if (depth != 0) output.writer.writeByte('.') catch return error.OutOfMemory;
                    output.writer.writeAll(field) catch return error.OutOfMemory;
                } else {
                    output.writer.print("[key:{d}]", .{depth}) catch return error.OutOfMemory;
                }
            },
        };
        return try output.toOwnedSlice();
    }
};

const Problem = struct { path: Path, detail: []const u8 };

fn problem(path: *const Path, detail: []const u8) Problem {
    return .{ .path = path.*, .detail = detail };
}

fn check(rule: *const schema.Schema, value: Json, path: *Path) ?Problem {
    return switch (rule.*) {
        .json => null,
        .text => |text| checkText(text, value, path),
        .integer => integer: {
            const number = data.number(value) orelse break :integer problem(path, "Expected number");
            if (!std.math.isFinite(number) or @abs(number) > 9_007_199_254_740_991 or number != @trunc(number))
                break :integer problem(path, "Expected an integer");
            break :integer null;
        },
        .boolean => if (value == .bool) null else problem(path, "Expected boolean"),
        .literal_true => if (value == .bool and value.bool) null else problem(path, "Expected true"),
        .literal_one => if (data.number(value) == 1) null else problem(path, "Expected 1"),
        .choose => |choices| if (isChoice(choices, value)) null else problem(path, "Expected a permitted value"),
        .object => |fields| checkObject(fields, value, path),
        .record => |record| checkRecord(record.key, record.value, value, path),
        .array => |array| checkArray(array.item, array.max, value, path),
        .union_of => |branches| checkUnion(branches, value, path),
    };
}

fn checkText(text: schema.Text, value: Json, path: *const Path) ?Problem {
    if (value != .string) return problem(path, "Expected string");
    const width = std.unicode.calcUtf16LeLen(value.string) catch return problem(path, "Expected valid text");
    if (width < text.min) return problem(path, "String is shorter than the allowed minimum");
    if (width > text.max) return problem(path, "String exceeds the allowed length");
    if (!schema.matches(text.pattern, value.string)) return problem(path, "String does not match the required format");
    return null;
}

fn checkObject(fields: []const schema.Field, value: Json, path: *Path) ?Problem {
    if (value != .object) return problem(path, "Expected object");
    for (value.object.keys()) |key| {
        for (fields) |field| {
            if (std.mem.eql(u8, field.name, key)) break;
        } else {
            path.push(.{ .field = key });
            defer path.pop();
            return problem(path, "Expected no excess property");
        }
    }
    for (fields) |field| {
        const present = value.object.get(field.name);
        if (present == null and field.optional) continue;
        path.push(.{ .field = field.name });
        defer path.pop();
        const item = present orelse return problem(path, "Missing key");
        if (check(field.rule, item, path)) |failure| return failure;
    }
    return null;
}

fn checkArray(item: *const schema.Schema, max: usize, value: Json, path: *Path) ?Problem {
    if (value != .array) return problem(path, "Expected an array");
    for (value.array.items, 0..) |entry, index| {
        path.push(.{ .index = index });
        defer path.pop();
        if (check(item, entry, path)) |failure| return failure;
    }
    if (value.array.items.len > max) return problem(path, "Array exceeds the allowed length");
    return null;
}

fn checkRecord(pattern: schema.Pattern, item: *const schema.Schema, value: Json, path: *Path) ?Problem {
    if (value != .object) return problem(path, "Expected object");
    for (value.object.keys()) |key| {
        if (schema.matches(pattern, key)) continue;
        path.push(.{ .field = key });
        defer path.pop();
        return problem(path, "Expected no excess property");
    }
    for (value.object.keys(), value.object.values()) |key, entry| {
        path.push(.{ .field = key });
        defer path.pop();
        if (check(item, entry, path)) |failure| return failure;
    }
    return null;
}

fn isChoice(choices: []const []const u8, value: Json) bool {
    if (value != .string) return false;
    for (choices) |choice| if (std.mem.eql(u8, value.string, choice)) return true;
    return false;
}

fn checkUnion(branches: []const *const schema.Schema, value: Json, path: *Path) ?Problem {
    if (value != .object) return problem(path, "Expected a contribution variant");
    var first: ?Problem = null;
    for (branches) |branch| {
        if (!isCandidate(branch, value)) continue;
        if (check(branch, value, path)) |invalid| {
            if (first == null) first = invalid;
        } else {
            return null;
        }
    }
    return first orelse problem(path, "Expected a contribution variant");
}

fn isCandidate(branch: *const schema.Schema, value: Json) bool {
    if (branch.* != .object) return false;
    for (branch.object) |field| {
        if (field.optional) continue;
        switch (field.rule.*) {
            .choose => |choices| if (choices.len == 1) return isChoice(choices, value.object.get(field.name) orelse .null),
            .literal_true => {
                const provided = value.object.get(field.name) orelse return false;
                return provided == .bool and provided.bool;
            },
            else => {},
        }
    }
    return true;
}

test "plugin manifest keeps admitted contributions detached and checks closed nested data" {
    const allocator = std.testing.allocator;
    var diagnostics: std.heap.ArenaAllocator = .init(allocator);
    defer diagnostics.deinit();
    const head =
        \\{"apiVersion":1,"id":"queue","version":"1.2.3","title":"Queue","description":"Queue fixtures","requires":{"api":"^1.0"},"capabilities":[]
    ;
    const valid = head ++
        \\,"flows":["flows/check.vibe"],"egress":{"secrets":["public-id"],"origins":["https://example.invalid"]},"contributes":{"views":[{"id":"queue/view1","title":"Work","scope":"repository","path":"","sizes":["inline","side","full"],"minimum":"member","render":{"kind":"view","module":"ui/index.js"}}],"records":[{"collection":"queue/events","scope":"repository","schema":{"type":"object"}}]}}
    ;
    var admitted = (try parse(allocator, diagnostics.allocator(), std.testing.io, valid)).ok;
    defer admitted.deinit();
    const value = admitted.value();
    try std.testing.expectEqualStrings("queue", value.object.get("id").?.string);
    const wrong = head ++
        \\,"contributes":{"views":[{"id":"queue/view1","title":"Work","scope":"repository","path":"","sizes":["side"],"minimum":"member","render":{"kind":"view","module":"../private"}}]}}
    ;
    const refused = (try parse(allocator, diagnostics.allocator(), std.testing.io, wrong)).refused;
    try std.testing.expectEqualStrings("plugin/Refusal", refused._tag);
    try std.testing.expectEqualStrings("contributes.views[0].render.module", refused.path.?);
    try std.testing.expect(!std.mem.containsAtLeast(u8, refused.detail, 1, "private"));
}

test "plugin manifest refuses dual alternatives and redacts untrusted property names" {
    const allocator = std.testing.allocator;
    var diagnostics: std.heap.ArenaAllocator = .init(allocator);
    defer diagnostics.deinit();
    const head =
        \\{"apiVersion":1,"id":"queue","version":"1.2.3","title":"Queue","description":"Queue fixtures","requires":{"api":"*"},"capabilities":[]
    ;
    const binding = head ++
        \\,"contributes":{"keybindings":[{"key":"q","when":"","command":"queue/run","event":"run"}]}}
    ;
    const refused = (try parse(allocator, diagnostics.allocator(), std.testing.io, binding)).refused;
    try std.testing.expectEqualStrings("contributes.keybindings[0].event", refused.path.?);
    const private_key = head ++
        \\,"userOnly":{"@diagnostic-must-hide":"reason"}}
    ;
    const hidden = (try parse(allocator, diagnostics.allocator(), std.testing.io, private_key)).refused;
    try std.testing.expectEqualStrings("userOnly[key:1]", hidden.path.?);
    const large = try allocator.alloc(u8, maximum_manifest_bytes + 1);
    defer allocator.free(large);
    @memset(large, 'x');
    const over = (try parse(allocator, diagnostics.allocator(), std.testing.io, large)).refused;
    try std.testing.expectEqualStrings("the manifest exceeds 65536 bytes", over.detail);
    try std.testing.expectEqual(null, over.path);
}

test "plugin manifest reports excess fields before decoding and redacts structural budget paths" {
    const allocator = std.testing.allocator;
    var diagnostics: std.heap.ArenaAllocator = .init(allocator);
    defer diagnostics.deinit();
    const arena = diagnostics.allocator();
    const absent = (try parse(allocator, arena, std.testing.io,
        \\{"version":null,"nonsense":true}
    )).refused;
    try std.testing.expectEqualStrings("nonsense", absent.path.?);
    try std.testing.expectEqualStrings("Expected no excess property", absent.detail);
    var key: [260]u8 = @splat('%');
    const oversized = try std.fmt.allocPrint(arena, "{{\"userOnly\":{{\"{s}\":true}}}}", .{&key});
    const structural = (try parse(allocator, arena, std.testing.io, oversized)).refused;
    try std.testing.expectEqualStrings("userOnly[key:1]", structural.path.?);
    try std.testing.expect(!std.mem.containsAtLeast(u8, structural.detail, 1, "%"));
}
