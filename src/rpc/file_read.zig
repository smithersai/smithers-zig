//! File command argument grammar shared by Smithers hosts.
const std = @import("std");
const json = @import("json.zig");

pub const command = .{
    .name = "file",
    .summary = "Open and co-edit a file",
    .args = "<path>[:<line>[:<col>]] [owner/repo] [--ref <revision>]",
    .agent = "run",
};
pub const card_content_cap = 16 * 1024;
pub const Error = std.mem.Allocator.Error || error{
    MalformedText,
    UnclosedArgument,
    InvalidEscape,
    MissingRevision,
    MissingPath,
    TooManyArguments,
    InvalidAnchor,
};

pub const Input = struct {
    path: []const u8,
    repo: ?[]const u8 = null,
    line: ?u64 = null,
    column: ?u64 = null,
    ref: ?[]const u8 = null,
};

pub const Parsed = struct {
    arena: std.heap.ArenaAllocator,
    value: Input,

    pub fn deinit(parsed: *Parsed) void {
        parsed.arena.deinit();
        parsed.* = undefined;
    }
};

pub fn quote(writer: *std.Io.Writer, token: []const u8) (std.Io.Writer.Error || error{MalformedText})!void {
    const view = std.unicode.Utf8View.init(token) catch return error.MalformedText;
    var points = view.iterator();
    var quoted = token.len == 0;
    while (points.nextCodepoint()) |unit| {
        if (whitespace(unit) or unit == '"' or unit == '\'' or unit == '\\') {
            quoted = true;
            break;
        }
    }
    if (quoted) return std.json.Stringify.encodeJsonString(token, .{}, writer);
    try writer.writeAll(token);
}

pub fn writeArgs(
    writer: *std.Io.Writer,
    parts: []const ?[]const u8,
) (std.Io.Writer.Error || error{MalformedText})!void {
    var first = true;
    for (parts) |part| if (part) |token| {
        if (!first) try writer.writeByte(' ');
        try quote(writer, token);
        first = false;
    };
}

/// Returns owned tokens using the supplied arena. Input must remain valid.
pub fn parseFileArgs(arena: std.mem.Allocator, input: []const u8) Error![]const []const u8 {
    if (!std.unicode.utf8ValidateSlice(input)) return error.MalformedText;
    var tokens: std.ArrayList([]const u8) = .empty;
    var index: usize = 0;
    while (index < input.len) {
        if (whitespaceBytes(input[index..])) |width| {
            index += width;
            continue;
        }
        const delimiter = input[index];
        const start = index;
        if (delimiter == '"' or delimiter == '\'') {
            index += 1;
            while (index < input.len and input[index] != delimiter) : (index += 1) {
                if (delimiter == '"' and input[index] == '\\' and index + 1 < input.len) index += 1;
            }
            if (index == input.len) return error.UnclosedArgument;
            index += 1;
            if (index < input.len and whitespaceBytes(input[index..]) == null) return error.UnclosedArgument;
            const token = if (delimiter == '\'')
                input[start + 1 .. index - 1]
            else
                try decodeDoubleQuoted(arena, input[start..index]);
            try tokens.append(arena, token);
        } else {
            while (index < input.len and whitespaceBytes(input[index..]) == null) {
                index += std.unicode.utf8ByteSequenceLength(input[index]) catch return error.MalformedText;
            }
            try tokens.append(arena, input[start..index]);
        }
    }
    return tokens.toOwnedSlice(arena);
}

fn decodeDoubleQuoted(arena: std.mem.Allocator, input: []const u8) Error![]const u8 {
    const options: std.json.ParseOptions = .{ .allocate = .alloc_always };
    return std.json.parseFromSliceLeaky([]const u8, arena, input, options) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidEscape,
    };
}

pub fn parseFileReadArgs(allocator: std.mem.Allocator, input: ?[]const u8) Error!Parsed {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    const args = try scratch.dupe(u8, input orelse "");
    var tokens = try parseFileArgs(scratch, args);
    var ref: ?[]const u8 = null;
    for (tokens, 0..) |token, index| {
        if (!std.mem.eql(u8, token, "--ref")) continue;
        if (index + 2 != tokens.len or tokens[index + 1].len == 0) return error.MissingRevision;
        ref = tokens[index + 1];
        tokens = tokens[0..index];
        break;
    }
    if (tokens.len == 0) return error.MissingPath;
    if (tokens.len > 2) return error.TooManyArguments;
    var value = try parseAnchor(tokens[0]);
    if (value.path.len == 0) return error.MissingPath;
    value.repo = if (tokens.len == 2) tokens[1] else null;
    value.ref = ref;
    return .{ .arena = arena, .value = value };
}

fn parseAnchor(token: []const u8) Error!Input {
    const tail = std.mem.lastIndexOfScalar(u8, token, ':') orelse return .{ .path = token };
    const last = token[tail + 1 ..];
    if (!decimal(last)) return .{ .path = token };
    const first = token[0..tail];
    if (std.mem.indexOfAny(u8, first, "\r\n") != null or
        std.mem.indexOf(u8, first, "\u{2028}") != null or std.mem.indexOf(u8, first, "\u{2029}") != null)
        return .{ .path = token };
    const prior = std.mem.lastIndexOfScalar(u8, first, ':');
    if (prior) |index| {
        if (decimal(first[index + 1 ..])) {
            if (index == 0) return error.MissingPath;
            return .{
                .path = first[0..index],
                .line = try ordinal(first[index + 1 ..]),
                .column = try ordinal(last),
            };
        }
    }
    if (first.len == 0) return error.MissingPath;
    return .{ .path = first, .line = try ordinal(last) };
}

fn decimal(token: []const u8) bool {
    if (token.len == 0) return false;
    for (token) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

fn ordinal(token: []const u8) Error!u64 {
    const n = std.fmt.parseInt(u64, token, 10) catch return error.InvalidAnchor;
    if (n == 0 or n > json.max_safe_integer) return error.InvalidAnchor;
    return n;
}

fn whitespaceBytes(text: []const u8) ?usize {
    const length = std.unicode.utf8ByteSequenceLength(text[0]) catch return null;
    const unit = std.unicode.utf8Decode(text[0..length]) catch return null;
    return if (whitespace(unit)) length else null;
}

fn whitespace(unit: u21) bool {
    return switch (unit) {
        0x9...0xD, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

pub const ModelContent = struct {
    content: []const u8,
    truncated: bool = false,
    binary: bool = false,
};

/// `content` is the bounded text supplied by the file reader.
pub fn writeValue(
    writer: *std.Io.Writer,
    repo: []const u8,
    path: []const u8,
    payload: ModelContent,
) std.Io.Writer.Error!void {
    try writer.print("{s} in {s}", .{ path, repo });
    if (payload.binary) return writer.writeAll(" is a binary file; its bytes are not shown.");
    if (payload.truncated) try writer.writeAll(" (truncated at the card cap; the rest stays in the repository)");
    try writer.writeAll(":\n");
    try writer.writeAll(payload.content);
}

test "file command accepts quoted paths and safe anchors with an optional repository and revision" {
    const allocator = std.testing.allocator;
    var parsed = try parseFileReadArgs(allocator, "\"some file.ts:2:3\"\u{2003}owner/repo --ref fix");
    defer parsed.deinit();
    try std.testing.expectEqualStrings("some file.ts", parsed.value.path);
    try std.testing.expectEqualStrings("owner/repo", parsed.value.repo.?);
    try std.testing.expectEqualStrings("fix", parsed.value.ref.?);
    try std.testing.expectEqual(@as(u64, 2), parsed.value.line.?);
    try std.testing.expectEqual(@as(u64, 3), parsed.value.column.?);
    try std.testing.expectError(error.InvalidAnchor, parseFileReadArgs(allocator, "a.ts:9007199254740992"));
    try std.testing.expectError(error.InvalidAnchor, parseFileReadArgs(allocator, "a.ts:0"));
    try std.testing.expectError(error.MissingPath, parseFileReadArgs(allocator, ":0"));
    try std.testing.expectError(error.MissingPath, parseFileReadArgs(allocator, null));
    try std.testing.expectError(error.UnclosedArgument, parseFileReadArgs(allocator, "'a'b"));
    try std.testing.expectError(error.InvalidEscape, parseFileReadArgs(allocator, "\"a\\z\""));
    var newline = try parseFileReadArgs(allocator, "\"a\\nb:2\"");
    defer newline.deinit();
    try std.testing.expectEqualStrings("a\nb:2", newline.value.path);
    try std.testing.expect(newline.value.line == null);
}

test "file model text reports binary and truncation without exposing binary bytes" {
    var buffer: [180]u8 = undefined;
    var output = std.Io.Writer.fixed(&buffer);
    try writeValue(&output, "org/repo", "a.bin", .{ .content = "ignored", .binary = true });
    const binary = "a.bin in org/repo is a binary file; its bytes are not shown.";
    try std.testing.expectEqualStrings(binary, output.buffered());
    output.end = 0;
    try writeValue(&output, "org/repo", "a.txt", .{ .content = "ok", .truncated = true });
    const expected = "a.txt in org/repo (truncated at the card cap; the rest stays in the repository):\nok";
    try std.testing.expectEqualStrings(expected, output.buffered());
}
