//! Agent Skills frontmatter admission and host YAML parser boundary.
const std = @import("std");
const bounded_json = @import("../bounded_json.zig");
const canonical = @import("../canonical.zig");

pub const MarkdownErrorCode = enum {
    skill_missing_frontmatter,
    skill_invalid_frontmatter,
    skill_missing_name,
    skill_invalid_name,
    skill_missing_description,
    skill_invalid_description,
    skill_invalid_allowed_tools,
    skill_invalid_compatibility,
    skill_invalid_metadata,
    skill_invalid_license,
};

pub const MarkdownError = struct {
    pub const tag = "flows/core/MarkdownError";

    code: MarkdownErrorCode,
    message: []const u8,

    pub fn jsonStringify(err: MarkdownError, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.write(.{ ._tag = tag, .code = err.code, .message = err.message });
    }
};

pub fn Result(comptime T: type) type {
    return union(enum) { ok: T, refused: MarkdownError };
}

pub const Split = struct { frontmatter: ?[]const u8 = null, body: []const u8 };

/// Returns slices into `text` and preserves the body as supplied.
pub fn splitFrontmatter(text: []const u8) Split {
    const start = if (std.mem.startsWith(u8, text, "\u{feff}")) "\u{feff}".len else 0;
    const opener = lineAt(text, start);
    if (!std.mem.eql(u8, opener.text, "---")) return .{ .body = text };
    var index = opener.after;
    while (index < text.len) {
        const line = lineAt(text, index);
        if (std.mem.eql(u8, std.mem.trimEnd(u8, line.text, " \t"), "---")) {
            return .{ .frontmatter = text[opener.after..index], .body = text[line.after..] };
        }
        index = line.after;
    }
    return .{ .body = text };
}

fn lineAt(text: []const u8, start: usize) struct { text: []const u8, after: usize } {
    const relative = std.mem.findScalar(u8, text[start..], '\n') orelse
        return .{ .text = text[start..], .after = text.len };
    const end = start + relative;
    const content = if (end > start and text[end - 1] == '\r') end - 1 else end;
    return .{ .text = text[start..content], .after = end + 1 };
}

pub const SkillFrontmatter = struct {
    name: []const u8,
    description: []const u8,
    allowed_tools: []const []const u8,
    extra: std.json.ObjectMap,
};

pub const SkillDocument = struct {
    frontmatter: SkillFrontmatter,
    body: []const u8,
    admitted: bounded_json.Result,

    pub fn deinit(document: *SkillDocument) void {
        document.admitted.deinit();
        document.* = undefined;
    }
};

pub const ParserError = std.mem.Allocator.Error || std.Io.Cancelable || error{InvalidFrontmatter};
pub const FrontmatterParser = struct {
    context: ?*anyopaque,
    /// Uses the supplied arena for output. The adapter parses YAML using the
    /// failsafe schema, requiring scalar string keys and unique mapping keys.
    /// It bounds aliases during conversion and reports parse failures silently.
    parse: *const fn (?*anyopaque, std.mem.Allocator, std.Io, []const u8) ParserError!std.json.Value,
    /// Describes the latest `InvalidFrontmatter` without quoting source text.
    /// The message belongs to `context` and lasts until its next parse.
    explain: ?*const fn (?*anyopaque) ?[]const u8 = null,
};

pub fn isSkillName(name: []const u8) bool {
    if (name.len == 0 or name.len > 64 or name[0] == '-' or name[name.len - 1] == '-') return false;
    var hyphen = false;
    for (name) |c| {
        switch (c) {
            '-' => if (hyphen) return false,
            'a'...'z', '0'...'9' => {},
            else => return false,
        }
        hyphen = c == '-';
    }
    return true;
}

/// Uses a caller-owned arena for the output map and slices. Values borrow from `fields`.
pub fn validateSkillFrontmatter(
    arena: std.mem.Allocator,
    fields: std.json.ObjectMap,
) std.mem.Allocator.Error!Result(SkillFrontmatter) {
    const invalid_name = failure(.skill_invalid_name, "SKILL.md name must be 1 to 64 lowercase ASCII letters, " ++
        "digits, or single hyphens, and cannot start or end with a hyphen");
    const missing_name = failure(.skill_missing_name, "SKILL.md requires a non-empty frontmatter name");
    const raw_name = fields.get("name") orelse return .{ .refused = missing_name };
    if (raw_name != .string) return .{ .refused = invalid_name };
    if (allWhitespace(raw_name.string)) return .{ .refused = missing_name };
    if (!isSkillName(raw_name.string)) return .{ .refused = invalid_name };

    const invalid_description = failure(
        .skill_invalid_description,
        "SKILL.md description must be a scalar of 1 to 1024 characters",
    );
    const missing_description = failure(
        .skill_missing_description,
        "SKILL.md requires a non-empty frontmatter description",
    );
    const raw_description = fields.get("description") orelse return .{ .refused = missing_description };
    if (raw_description != .string) return .{ .refused = invalid_description };
    if (allWhitespace(raw_description.string)) return .{ .refused = missing_description };
    if (!inLength(raw_description.string, 1024)) return .{ .refused = invalid_description };

    const raw_tools = fields.get("allowed-tools") orelse std.json.Value{ .string = "" };
    if (raw_tools != .string or !std.unicode.utf8ValidateSlice(raw_tools.string)) {
        return .{ .refused = failure(
            .skill_invalid_allowed_tools,
            "SKILL.md allowed-tools must be a space-separated scalar",
        ) };
    }
    if (fields.get("license")) |license| {
        if (license != .string or !std.unicode.utf8ValidateSlice(license.string))
            return .{ .refused = failure(.skill_invalid_license, "SKILL.md license must be a scalar") };
    }
    if (fields.get("compatibility")) |compatibility| {
        if (compatibility != .string or !inLength(compatibility.string, 500)) return .{ .refused = failure(
            .skill_invalid_compatibility,
            "SKILL.md compatibility must be a scalar of 1 to 500 characters",
        ) };
    }
    if (fields.get("metadata")) |metadata| {
        if (!scalarMap(metadata)) return .{ .refused = failure(
            .skill_invalid_metadata,
            "SKILL.md metadata must be a mapping from string keys to scalar values",
        ) };
    }

    var extra: std.json.ObjectMap = .empty;
    var iter = fields.iterator();
    while (iter.next()) |entry| {
        const key = entry.key_ptr.*;
        if (std.mem.eql(u8, key, "name") or std.mem.eql(u8, key, "description") or
            std.mem.eql(u8, key, "allowed-tools")) continue;
        try extra.put(arena, key, entry.value_ptr.*);
    }
    return .{ .ok = .{
        .name = raw_name.string,
        .description = raw_description.string,
        .allowed_tools = try splitWords(arena, raw_tools.string),
        .extra = extra,
    } };
}

pub fn parseSkill(
    allocator: std.mem.Allocator,
    io: std.Io,
    parser: FrontmatterParser,
    text: []const u8,
) (std.mem.Allocator.Error || std.Io.Cancelable)!Result(SkillDocument) {
    const split = splitFrontmatter(text);
    const source = split.frontmatter orelse return .{ .refused = failure(
        .skill_missing_frontmatter,
        "SKILL.md requires leading frontmatter",
    ) };
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const fields = parser.parse(parser.context, scratch.allocator(), io, source) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |host_error| return host_error,
        error.InvalidFrontmatter => {
            const message = if (parser.explain) |explain| explain(parser.context) else null;
            return .{ .refused = failure(.skill_invalid_frontmatter, message orelse invalid_yaml.message) };
        },
    };
    if (fields != .object) return .{ .refused = failure(
        .skill_invalid_frontmatter,
        "Skill frontmatter must be a YAML mapping",
    ) };

    var admitted = try bounded_json.admit(allocator, fields, .{
        .max_depth = canonical.max_depth,
        .max_members = std.math.maxInt(usize),
        .max_nodes = std.math.maxInt(usize),
    }, .{});
    errdefer admitted.deinit();
    if (admitted == .refused) {
        const code = admitted.refused.code;
        admitted.deinit();
        return .{ .refused = if (code == .cycle) failure(
            .skill_invalid_frontmatter,
            "Skill frontmatter must not contain a recursive alias",
        ) else invalid_yaml };
    }
    if (try validateTree(scratch.allocator(), admitted.ok.value)) |reason| {
        admitted.deinit();
        return .{ .refused = reason };
    }
    const arena = admitted.ok.arena.allocator();
    const validated = try validateSkillFrontmatter(arena, admitted.ok.value.object);
    if (validated == .refused) {
        admitted.deinit();
        return .{ .refused = validated.refused };
    }
    return .{ .ok = .{
        .frontmatter = validated.ok,
        .body = try arena.dupe(u8, split.body),
        .admitted = admitted,
    } };
}

const invalid_yaml = MarkdownError{
    .code = .skill_invalid_frontmatter,
    .message = "Skill frontmatter could not be parsed or converted from YAML",
};

fn validateTree(arena: std.mem.Allocator, root: std.json.Value) std.mem.Allocator.Error!?MarkdownError {
    var pending: std.ArrayList(std.json.Value) = .empty;
    try pending.append(arena, root);
    while (pending.pop()) |value| switch (value) {
        .object => |map| {
            for (map.keys(), map.values()) |key, nested| {
                for ([_][]const u8{ "__proto__", "constructor", "prototype" }) |reserved| {
                    if (std.mem.eql(u8, key, reserved)) return failure(
                        .skill_invalid_frontmatter,
                        "Skill frontmatter must not use a reserved mapping key",
                    );
                }
                try pending.append(arena, nested);
            }
        },
        .array => |array| try pending.appendSlice(arena, array.items),
        .string, .null => {},
        else => return invalid_yaml,
    };
    return null;
}

fn scalarMap(value: std.json.Value) bool {
    if (value != .object) return false;
    for (value.object.keys(), value.object.values()) |key, member| {
        if (!std.unicode.utf8ValidateSlice(key) or member != .string or !std.unicode.utf8ValidateSlice(member.string))
            return false;
    }
    return true;
}

fn failure(code: MarkdownErrorCode, message: []const u8) MarkdownError {
    return .{ .code = code, .message = message };
}

fn inLength(text: []const u8, maximum: usize) bool {
    if (text.len == 0) return false;
    const count = std.unicode.utf8CountCodepoints(text) catch return false;
    return count <= maximum;
}

fn allWhitespace(text: []const u8) bool {
    const view = std.unicode.Utf8View.init(text) catch return false;
    var iterator = view.iterator();
    while (iterator.nextCodepoint()) |point| if (!whitespace(point)) return false;
    return true;
}

/// Splits validated UTF-8 using the upstream frontmatter whitespace grammar.
pub fn splitWords(arena: std.mem.Allocator, text: []const u8) std.mem.Allocator.Error![]const []const u8 {
    var output: std.ArrayList([]const u8) = .empty;
    errdefer output.deinit(arena);
    var iterator = std.unicode.Utf8View.initUnchecked(text).iterator();
    var start: ?usize = null;
    while (iterator.i < text.len) {
        const current = iterator.i;
        if (whitespace(iterator.nextCodepoint().?)) {
            if (start) |index| try output.append(arena, text[index..current]);
            start = null;
        } else if (start == null) {
            start = current;
        }
    }
    if (start) |index| try output.append(arena, text[index..]);
    return output.toOwnedSlice(arena);
}

pub fn trimWhitespace(text: []const u8) []const u8 {
    const view = std.unicode.Utf8View.init(text) catch return text;
    var iterator = view.iterator();
    var first: ?usize = null;
    var last: usize = 0;
    while (iterator.nextCodepointSlice()) |part| {
        const point = std.unicode.utf8Decode(part) catch unreachable;
        if (whitespace(point)) continue;
        if (first == null) first = iterator.i - part.len;
        last = iterator.i;
    }
    return text[(first orelse last)..last];
}

fn whitespace(point: u21) bool {
    return switch (point) {
        9...13, 32, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

test "frontmatter splitting preserves a BOM and CRLF body layout" {
    const source = "\u{feff}---\r\nname: fixture\r\n--- \t\r\n\r\nBody\r\n";
    const split = splitFrontmatter(source);
    try std.testing.expectEqualStrings("name: fixture\r\n", split.frontmatter.?);
    try std.testing.expectEqualStrings("\r\nBody\r\n", split.body);
    for ([_][]const u8{ "---", "text\n---\nname: fixture\n---", "--- \nname: fixture\n---" }) |malformed| {
        const retained = splitFrontmatter(malformed);
        try std.testing.expect(retained.frontmatter == null);
        try std.testing.expectEqualStrings(malformed, retained.body);
    }
}

test "skill intrinsic fields distinguish missing and invalid values and count code points" {
    var storage: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer storage.deinit();
    const arena = storage.allocator();
    var values: std.json.ObjectMap = .empty;
    try values.put(arena, "name", .{ .string = "a-skill9" });
    try values.put(arena, "description", .{ .string = "\u{2003}" });
    try std.testing.expectEqual(.skill_missing_description, (try validateSkillFrontmatter(arena, values)).refused.code);

    const emoji = "\u{1f600}".*;
    var description: [4 * 1024]u8 = undefined;
    for (0..1024) |i| @memcpy(description[i * 4 ..][0..4], &emoji);
    try values.put(arena, "description", .{ .string = &description });
    try values.put(arena, "allowed-tools", .{ .string = "  Read\u{feff}Write\nExec(zig) " });
    try values.put(arena, "license", .{ .string = "fixture license" });
    const accepted = (try validateSkillFrontmatter(arena, values)).ok;
    try std.testing.expectEqual(@as(usize, 3), accepted.allowed_tools.len);
    try std.testing.expectEqualStrings("Exec(zig)", accepted.allowed_tools[2]);
    try std.testing.expect(accepted.extra.get("license") != null);
    try std.testing.expect(accepted.extra.get("allowed-tools") == null);
    const too_long = try std.mem.concat(arena, u8, &.{ &description, "a" });
    try values.put(arena, "description", .{ .string = too_long });
    try std.testing.expectEqual(.skill_invalid_description, (try validateSkillFrontmatter(arena, values)).refused.code);
    try std.testing.expect(isSkillName(&@as([64]u8, @splat('a'))));
    try std.testing.expect(!isSkillName(&@as([65]u8, @splat('a'))));
    try std.testing.expect(!isSkillName("double--hyphen"));
}

test "skill parser accepts shared maps and refuses reserved keys and recursive aliases" {
    const Fixture = struct {
        fn parse(_: ?*anyopaque, arena: std.mem.Allocator, _: std.Io, source: []const u8) ParserError!std.json.Value {
            var fields: std.json.ObjectMap = .empty;
            try fields.put(arena, "name", .{ .string = "fixture" });
            try fields.put(arena, "description", .{ .string = "Parsed by the injected host" });
            try fields.put(arena, "allowed-tools", .{ .string = "Read Grep" });
            var nested: std.json.ObjectMap = .empty;
            if (std.mem.eql(u8, source, "cycle\n")) {
                try nested.put(arena, "child", .null);
                nested.getPtr("child").?.* = .{ .object = nested };
            } else {
                const key = if (std.mem.eql(u8, source, "reserved\n")) "constructor" else "owner";
                try nested.put(arena, key, .{ .string = "fixture" });
            }
            try fields.put(arena, "first", .{ .object = nested });
            try fields.put(arena, "second", .{ .object = nested });
            return .{ .object = fields };
        }
    };
    const allocator = std.testing.allocator;
    const parser: FrontmatterParser = .{ .context = null, .parse = Fixture.parse };
    var accepted = (try parseSkill(allocator, std.testing.io, parser, "---\nshared\n---\nBody\n")).ok;
    defer accepted.deinit();
    try std.testing.expectEqualStrings("Body\n", accepted.body);
    try std.testing.expect(accepted.frontmatter.extra.get("second") != null);
    const reserved = try parseSkill(allocator, std.testing.io, parser, "---\nreserved\n---\n");
    try std.testing.expectEqual(.skill_invalid_frontmatter, reserved.refused.code);
    const cycle = try parseSkill(allocator, std.testing.io, parser, "---\ncycle\n---\n");
    try std.testing.expectEqual(.skill_invalid_frontmatter, cycle.refused.code);
    try std.testing.expectEqualStrings("Skill frontmatter must not contain a recursive alias", cycle.refused.message);
}
