//! Git patch pathname normalization using metadata from the same Jujutsu operation.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || error{ InvalidPathMetadata, IncompletePathMetadata, PatchHeadersDisagree, UnexpectedPatchOutput };

pub const Paths = struct {
    arena: std.heap.ArenaAllocator,
    entries: [][]const u8,

    pub fn deinit(paths: *Paths) void {
        paths.arena.deinit();
        paths.* = undefined;
    }
};

pub fn decodePaths(allocator: Allocator, metadata: []const u8) Error!Paths {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owned = arena.allocator();
    var entries: std.ArrayList([]const u8) = .empty;
    const trimmed = std.mem.trimEnd(u8, metadata, " \t\r\n");
    if (trimmed.len == 0) return .{ .arena = arena, .entries = &.{} };
    var lines = std.mem.splitScalar(u8, trimmed, '\n');
    while (lines.next()) |line| {
        const path = std.json.parseFromSliceLeaky([]const u8, owned, line, .{ .allocate = .alloc_always }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidPathMetadata,
        };
        if (path.len == 0 or std.mem.findScalar(u8, path, 0) != null) return error.InvalidPathMetadata;
        try entries.append(owned, path);
    }
    return .{ .arena = arena, .entries = entries.items };
}

pub fn normalize(allocator: Allocator, patch: []const u8, metadata: []const u8) Error![]u8 {
    var paths = try decodePaths(allocator, metadata);
    defer paths.deinit();
    if (paths.entries.len % 2 != 0) return error.IncompletePathMetadata;
    var output = std.Io.Writer.Allocating.init(allocator);
    defer output.deinit();
    var input = patch;
    const writer = &output.writer;
    var pairs = std.mem.window([]const u8, paths.entries, 2, 2);
    while (pairs.next()) |pair| {
        const source = pair[0];
        const target = pair[1];
        try pathField(allocator, writer, &input, "diff --git ", "a/", source, " ");
        try pathField(allocator, writer, &input, "", "b/", target, "\n");
        while (std.mem.findScalar(u8, input, '\n')) |end| {
            if (!isMetadata(input[0..end])) {
                if (std.mem.startsWith(u8, input, "rename from ")) {
                    try pathField(allocator, writer, &input, "rename from ", "", source, "\n");
                    try pathField(allocator, writer, &input, "rename to ", "", target, "\n");
                    continue;
                }
                if (std.mem.startsWith(u8, input, "copy from ")) {
                    try pathField(allocator, writer, &input, "copy from ", "", source, "\n");
                    try pathField(allocator, writer, &input, "copy to ", "", target, "\n");
                    continue;
                }
                break;
            }
            writer.writeAll(input[0 .. end + 1]) catch return error.OutOfMemory;
            input = input[end + 1 ..];
        }
        if (std.mem.startsWith(u8, input, "--- ")) {
            try optionalPath(allocator, writer, &input, "--- ", "a/", source, "\n");
            try optionalPath(allocator, writer, &input, "+++ ", "b/", target, "\n");
        } else if (std.mem.startsWith(u8, input, "Binary files ")) {
            try optionalPath(allocator, writer, &input, "Binary files ", "a/", source, " and ");
            try optionalPath(allocator, writer, &input, "", "b/", target, " differ\n");
        }
        const next = if (std.mem.startsWith(u8, input, "diff --git "))
            0
        else if (std.mem.find(u8, input, "\ndiff --git ")) |at| at + 1 else input.len;
        writer.writeAll(input[0..next]) catch return error.OutOfMemory;
        input = input[next..];
    }
    if (input.len != 0) return error.UnexpectedPatchOutput;
    return output.toOwnedSlice();
}

fn optionalPath(
    allocator: Allocator,
    writer: *std.Io.Writer,
    input: *[]const u8,
    prefix: []const u8,
    namespace: []const u8,
    path: []const u8,
    suffix: []const u8,
) Error!void {
    const null_fields = [_][]const u8{ prefix, "/dev/null", suffix };
    if (consume(input, &null_fields)) {
        for (null_fields) |field| writer.writeAll(field) catch return error.OutOfMemory;
        return;
    }
    return pathField(allocator, writer, input, prefix, namespace, path, suffix);
}

fn pathField(
    allocator: Allocator,
    writer: *std.Io.Writer,
    input: *[]const u8,
    prefix: []const u8,
    namespace: []const u8,
    path: []const u8,
    suffix: []const u8,
) Error!void {
    var quoted = std.Io.Writer.Allocating.init(allocator);
    defer quoted.deinit();
    writePath(&quoted.writer, namespace, path) catch return error.OutOfMemory;
    const fields = [_][]const u8{ prefix, quoted.written(), suffix };
    if (!consume(input, &.{ prefix, namespace, path, suffix }) and !consume(input, &fields))
        return error.PatchHeadersDisagree;
    for (fields) |field| writer.writeAll(field) catch return error.OutOfMemory;
}

fn consume(input: *[]const u8, fields: []const []const u8) bool {
    var remaining = input.*;
    for (fields) |field| {
        if (!std.mem.startsWith(u8, remaining, field)) return false;
        remaining = remaining[field.len..];
    }
    input.* = remaining;
    return true;
}

fn writePath(writer: *std.Io.Writer, namespace: []const u8, path: []const u8) std.Io.Writer.Error!void {
    var needs_quote = false;
    for (path) |c| {
        if (c <= ' ' or c == 0x7f or c == '"' or c == '\\') {
            needs_quote = true;
            break;
        }
    }
    if (!needs_quote) {
        try writer.writeAll(namespace);
        return writer.writeAll(path);
    }
    try writer.writeByte('"');
    try writer.writeAll(namespace);
    for (path) |c| switch (c) {
        '\n' => try writer.writeAll("\\n"),
        '\r' => try writer.writeAll("\\r"),
        '\t' => try writer.writeAll("\\t"),
        '"' => try writer.writeAll("\\\""),
        '\\' => try writer.writeAll("\\\\"),
        0...8, 11, 12, 14...31, 0x7f => try writer.print("\\{o:0>3}", .{c}),
        else => try writer.writeByte(c),
    };
    try writer.writeByte('"');
}

fn isMetadata(line: []const u8) bool {
    inline for (.{ "new file mode ", "deleted file mode ", "old mode ", "new mode " }) |prefix| {
        if (std.mem.startsWith(u8, line, prefix)) return digits(line[prefix.len..], 8);
    }
    if (!std.mem.startsWith(u8, line, "index ")) return false;
    const content = line["index ".len..];
    const divider = std.mem.find(u8, content, "..") orelse return false;
    if (!digits(content[0..divider], 16)) return false;
    const rest = content[divider + 2 ..];
    const mode = std.mem.findScalar(u8, rest, ' ') orelse return digits(rest, 16);
    return digits(rest[0..mode], 16) and digits(rest[mode + 1 ..], 8);
}

fn digits(value: []const u8, radix: u8) bool {
    if (value.len == 0) return false;
    for (value) |c| {
        if (c >= '0' and c <= '7') continue;
        if (radix == 16 and ((c >= '8' and c <= '9') or (c >= 'a' and c <= 'f'))) continue;
        return false;
    }
    return true;
}

test "patch paths with whitespace and header-like filenames are quoted idempotently" {
    const allocator = std.testing.allocator;
    const actual = "diff --git a/old\n--- path b/new space\nrename from old\n--- path\nrename to new space\nindex ab..dc 100644\n--- a/old\n--- path\n+++ b/new space\n@@ -1 +1 @@\n- diff --git untouched\n+ --- untouched\n";
    const expected = "diff --git \"a/old\\n--- path\" \"b/new space\"\nrename from \"old\\n--- path\"\nrename to \"new space\"\nindex ab..dc 100644\n--- \"a/old\\n--- path\"\n+++ \"b/new space\"\n@@ -1 +1 @@\n- diff --git untouched\n+ --- untouched\n";
    const metadata = "\"old\\n--- path\"\n\"new space\"\n";
    const result = try normalize(allocator, actual, metadata);
    defer allocator.free(result);
    try std.testing.expectEqualStrings(expected, result);
    const again = try normalize(allocator, expected, metadata);
    defer allocator.free(again);
    try std.testing.expectEqualStrings(expected, again);
}

test "patch metadata mismatch and an unaccounted file fail closed" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.IncompletePathMetadata, normalize(allocator, "", "\"a\"\n"));
    try std.testing.expectError(error.InvalidPathMetadata, normalize(allocator, "", "42\n"));
    try std.testing.expectError(error.PatchHeadersDisagree, normalize(allocator, "diff --git a/a b/a\n", "\"a\"\n\"b\"\n"));
    try std.testing.expectError(error.UnexpectedPatchOutput, normalize(allocator, "diff --git a/a b/a\n", ""));
}
