//! Jujutsu status and Git-format diff text over already materialized tree changes.
const std = @import("std");
const lines = @import("lines.zig");
const repo_path = @import("simple/repo_path.zig");
const Allocator = std.mem.Allocator;

pub const Error = lines.Error || error{ InvalidTreeDiff, DiffOutputLimit };
pub const max_output_bytes = 64 * 1024 * 1024;
const max_entries = 100_000;
const context_lines = 3;
const null_hash = "0000000000";

pub const StatusChange = struct {
    path: []const u8,
    kind: enum { added, deleted, modified },
};

pub const Mode = enum {
    file,
    executable,
    symlink,
    submodule,

    fn text(mode: Mode) []const u8 {
        return switch (mode) {
            .file => "100644",
            .executable => "100755",
            .symlink => "120000",
            .submodule => "040000",
        };
    }
};

pub const Side = struct {
    mode: Mode,
    object: []const u8,
    bytes: []const u8,
    binary: bool = false,

    fn hash(side: Side) Error![]const u8 {
        if (side.object.len < null_hash.len or side.object.len > 128 or side.bytes.len > max_output_bytes)
            return error.InvalidTreeDiff;
        for (side.object) |byte| if (!std.ascii.isHex(byte)) return error.InvalidTreeDiff;
        return side.object[0..null_hash.len];
    }

    fn isBinary(side: Side) bool {
        return side.binary or !std.unicode.utf8ValidateSlice(side.bytes) or
            (side.mode == .file or side.mode == .executable) and
                std.mem.findScalar(u8, side.bytes[0..@min(side.bytes.len, 8000)], 0) != null;
    }
};

pub const DiffEntry = struct {
    source: []const u8,
    target: []const u8,
    before: ?Side,
    after: ?Side,
    copy: ?enum { copy, rename } = null,
};

/// The caller owns the returned status. Rows sort by the rendered sigil and path.
pub fn status(allocator: Allocator, changes: []const StatusChange, change_id: []const u8) Error![]u8 {
    if (changes.len > max_entries or change_id.len == 0 or change_id.len > 128) return error.InvalidTreeDiff;
    for (change_id) |byte| if (!std.ascii.isAlphanumeric(byte)) return error.InvalidTreeDiff;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const rows = try arena.alloc([]const u8, changes.len);
    var rendered: usize = 0;
    for (changes, rows) |change, *row| {
        var line: Output = .{ .allocator = arena, .limit = max_output_bytes - rendered };
        const sigil = switch (change.kind) {
            .added => "A ",
            .deleted => "D ",
            .modified => "M ",
        };
        try line.write(sigil);
        try line.quote("", change.path);
        try line.write("\n");
        row.* = line.bytes.items;
        rendered += row.len;
    }
    std.mem.sortUnstable([]const u8, rows, {}, rowLess);
    var out: Output = .{ .allocator = allocator, .limit = max_output_bytes };
    defer out.bytes.deinit(allocator);
    try out.write(if (changes.len == 0) "The working copy has no changes.\n" else "Working copy changes:\n");
    for (rows) |row| try out.write(row);
    try out.write("Working copy  (@) : ");
    try out.write(change_id);
    try out.write("\n");
    return out.bytes.toOwnedSlice(allocator);
}

/// Entries arrive in the order chosen by the materialized tree reader.
pub fn gitDiff(allocator: Allocator, entries: []const DiffEntry, byte_limit: usize) Error![]u8 {
    if (entries.len > max_entries) return error.InvalidTreeDiff;
    var out: Output = .{ .allocator = allocator, .limit = @min(byte_limit, max_output_bytes) };
    defer out.bytes.deinit(allocator);
    for (entries) |entry| try out.diff(entry);
    return out.bytes.toOwnedSlice(allocator);
}

const Output = struct {
    allocator: Allocator,
    limit: usize,
    bytes: std.ArrayList(u8) = .empty,

    fn write(out: *Output, value: []const u8) Error!void {
        if (value.len > out.limit - out.bytes.items.len) return error.DiffOutputLimit;
        try out.bytes.appendSlice(out.allocator, value);
    }

    fn quote(out: *Output, prefix: []const u8, path: []const u8) Error!void {
        if (!validPath(path)) return error.InvalidTreeDiff;
        const view = std.unicode.Utf8View.init(path) catch return error.InvalidTreeDiff;
        var search = view.iterator();
        while (search.nextCodepoint()) |point| {
            if (control(point) or point == '"' or point == '\\') break;
        } else {
            try out.write(prefix);
            return out.write(path);
        }
        try out.write("\"");
        try out.write(prefix);
        var points = view.iterator();
        while (points.nextCodepointSlice()) |bytes| {
            const point = std.unicode.utf8Decode(bytes) catch return error.InvalidTreeDiff;
            switch (point) {
                7 => try out.write("\\a"),
                8 => try out.write("\\b"),
                '\t' => try out.write("\\t"),
                '\n' => try out.write("\\n"),
                11 => try out.write("\\v"),
                12 => try out.write("\\f"),
                '\r' => try out.write("\\r"),
                '"' => try out.write("\\\""),
                '\\' => try out.write("\\\\"),
                else => if (control(point)) {
                    for (bytes) |byte| try out.write(&.{ '\\', '0' + (byte >> 6), '0' + ((byte >> 3) & 7), '0' + (byte & 7) });
                } else try out.write(bytes),
            }
        }
        try out.write("\"");
    }

    fn diff(out: *Output, entry: DiffEntry) Error!void {
        if (entry.before == null and entry.after == null) return error.InvalidTreeDiff;
        if (entry.copy != null and (entry.before == null or entry.after == null)) return error.InvalidTreeDiff;
        const old_hash = if (entry.before) |side| try side.hash() else null_hash;
        const new_hash = if (entry.after) |side| try side.hash() else null_hash;
        try out.write("diff --git ");
        try out.quote("a/", entry.source);
        try out.write(" ");
        try out.quote("b/", entry.target);
        try out.write("\n");
        const old_mode: ?Mode = if (entry.before) |side| side.mode else null;
        const new_mode: ?Mode = if (entry.after) |side| side.mode else null;
        if (entry.copy) |operation| {
            try out.write(@tagName(operation));
            try out.write(" from ");
            try out.quote("", entry.source);
            try out.write("\n");
            try out.write(@tagName(operation));
            try out.write(" to ");
            try out.quote("", entry.target);
            try out.write("\n");
        }
        if (old_mode == null) {
            try out.modeLine("new file mode ", new_mode.?);
            try out.indexLine(old_hash, new_hash, null);
        } else if (new_mode == null) {
            try out.modeLine("deleted file mode ", old_mode.?);
            try out.indexLine(old_hash, new_hash, null);
        } else if (old_mode != new_mode) {
            try out.modeLine("old mode ", old_mode.?);
            try out.modeLine("new mode ", new_mode.?);
            if (!std.mem.eql(u8, old_hash, new_hash)) try out.indexLine(old_hash, new_hash, null);
        } else if (!std.mem.eql(u8, old_hash, new_hash)) {
            try out.indexLine(old_hash, new_hash, old_mode);
        }

        const left = if (entry.before) |side| side.bytes else "";
        const right = if (entry.after) |side| side.bytes else "";
        if (std.mem.eql(u8, left, right)) return;
        const left_binary = if (entry.before) |side| side.isBinary() else false;
        const right_binary = if (entry.after) |side| side.isBinary() else false;
        if (left_binary or right_binary) {
            try out.write("Binary files ");
            try out.label("a/", entry.source, old_mode != null);
            try out.write(" and ");
            try out.label("b/", entry.target, new_mode != null);
            return out.write(" differ\n");
        }
        try out.write("--- ");
        try out.label("a/", entry.source, old_mode != null);
        try out.write("\n+++ ");
        try out.label("b/", entry.target, new_mode != null);
        try out.write("\n");
        const script = try lines.edits(out.allocator, left, right);
        defer out.allocator.free(script);
        try out.hunks(script);
    }

    fn label(out: *Output, prefix: []const u8, path: []const u8, present: bool) Error!void {
        if (present) return out.quote(prefix, path);
        return out.write("/dev/null");
    }

    fn indexLine(out: *Output, old: []const u8, new: []const u8, mode: ?Mode) Error!void {
        try out.write("index ");
        try out.write(old);
        try out.write("..");
        try out.write(new);
        if (mode) |current| {
            try out.write(" ");
            try out.write(current.text());
        }
        try out.write("\n");
    }

    fn modeLine(out: *Output, heading: []const u8, mode: Mode) Error!void {
        try out.write(heading);
        try out.write(mode.text());
        try out.write("\n");
    }

    fn hunks(out: *Output, script: []const lines.Edit) Error!void {
        var cursor: usize = 0;
        var old: usize = 0;
        var new: usize = 0;
        while (findChange(script, cursor)) |first| {
            var last = first;
            // Two changes share a hunk when the two three-line windows touch.
            while (findChange(script, last + 1)) |next| {
                if (next - last > 2 * context_lines + 1) break;
                last = next;
            }
            const begin = @max(cursor, first -| context_lines);
            const end = @min(script.len, last + context_lines + 1);
            old += begin - cursor;
            new += begin - cursor;
            var old_count: usize = 0;
            var new_count: usize = 0;
            for (script[begin..end]) |edit| {
                old_count += @intFromBool(edit.kind != .add);
                new_count += @intFromBool(edit.kind != .remove);
            }
            var header: [128]u8 = undefined;
            const bytes = std.fmt.bufPrint(&header, "@@ -{d},{d} +{d},{d} @@\n", .{
                old + @intFromBool(old_count != 0), old_count, new + @intFromBool(new_count != 0), new_count,
            }) catch return error.InvalidTreeDiff;
            try out.write(bytes);
            try out.editLines(script[begin..end]);
            cursor = end;
            old += old_count;
            new += new_count;
        }
    }

    fn editLines(out: *Output, script: []const lines.Edit) Error!void {
        var at: usize = 0;
        while (at < script.len) {
            if (script[at].kind == .keep) {
                try out.editLine(" ", script[at].line);
                at += 1;
                continue;
            }
            var end = at;
            while (end < script.len and script[end].kind != .keep) end += 1;
            for (script[at..end]) |edit| if (edit.kind == .remove) try out.editLine("-", edit.line);
            for (script[at..end]) |edit| if (edit.kind == .add) try out.editLine("+", edit.line);
            at = end;
        }
    }

    fn editLine(out: *Output, sigil: []const u8, line: []const u8) Error!void {
        try out.write(sigil);
        try out.write(line);
        if (line[line.len - 1] != '\n') try out.write("\n\\ No newline at end of file\n");
    }
};

fn findChange(edits: []const lines.Edit, start: usize) ?usize {
    for (edits[start..], start..) |edit, index| if (edit.kind != .keep) return index;
    return null;
}

fn validPath(path: []const u8) bool {
    if (path.len == 0 or path.len > 65_536) return false;
    var components = std.mem.splitScalar(u8, path, '/');
    while (components.next()) |part| {
        if (!repo_path.isCanonicalComponent(part) or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    }
    return true;
}

fn control(point: u21) bool {
    return point < 32 or (point >= 127 and point <= 159);
}

fn rowLess(_: void, left: []const u8, right: []const u8) bool {
    return std.mem.order(u8, left, right) == .lt;
}

test "Jujutsu status sorts quoted add delete and modification rows" {
    const allocator = std.testing.allocator;
    const result = try status(allocator, &.{
        .{ .path = "m-modify.txt", .kind = .modified },
        .{ .path = "a-delete.txt", .kind = .deleted },
        .{ .path = "z-add 雪.txt", .kind = .added },
        .{ .path = "trouble\nline\u{0085}.txt", .kind = .added },
    }, "kxy");
    defer allocator.free(result);
    try std.testing.expectEqualStrings(
        "Working copy changes:\nA \"trouble\\nline\\302\\205.txt\"\nA z-add 雪.txt\nD a-delete.txt\nM m-modify.txt\nWorking copy  (@) : kxy\n",
        result,
    );
    try std.testing.expectError(error.InvalidTreeDiff, status(allocator, &.{.{ .path = "inside/../elsewhere", .kind = .added }}, "top"));
}

test "Jujutsu git diff matches the pinned materialized add delete and modification fixture" {
    const allocator = std.testing.allocator;
    const entries = [_]DiffEntry{
        .{ .source = "added 雪.txt", .target = "added 雪.txt", .before = null, .after = .{ .mode = .file, .object = "87085db9d1", .bytes = "fresh\n" } },
        .{ .source = "old.txt", .target = "old.txt", .before = .{ .mode = .file, .object = "cfb6327021", .bytes = "bye\n" }, .after = null },
        .{ .source = "same.txt", .target = "same.txt", .before = .{ .mode = .file, .object = "826666ae63", .bytes = "before\n" }, .after = .{ .mode = .file, .object = "e349b46ad1", .bytes = "after\n" } },
    };
    const result = try gitDiff(allocator, &entries, max_output_bytes);
    defer allocator.free(result);
    try std.testing.expectEqualStrings(
        "diff --git a/added 雪.txt b/added 雪.txt\nnew file mode 100644\nindex 0000000000..87085db9d1\n--- /dev/null\n+++ b/added 雪.txt\n@@ -0,0 +1,1 @@\n+fresh\n" ++
            "diff --git a/old.txt b/old.txt\ndeleted file mode 100644\nindex cfb6327021..0000000000\n--- a/old.txt\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-bye\n" ++
            "diff --git a/same.txt b/same.txt\nindex 826666ae63..e349b46ad1 100644\n--- a/same.txt\n+++ b/same.txt\n@@ -1,1 +1,1 @@\n-before\n+after\n",
        result,
    );
    try std.testing.expectError(error.DiffOutputLimit, gitDiff(allocator, &entries, result.len - 1));
    const exact = try gitDiff(allocator, &entries, result.len);
    defer allocator.free(exact);
    try std.testing.expectEqualStrings(result, exact);
}

test "Jujutsu diff preserves separated context, no final newline, and binary labels" {
    const allocator = std.testing.allocator;
    const entries = [_]DiffEntry{
        .{
            .source = "lines.txt",
            .target = "lines.txt",
            .before = .{ .mode = .file, .object = "0123456789", .bytes = "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n14\n15\n16\n17\n18\n19\n20\n" },
            .after = .{ .mode = .file, .object = "a123456789", .bytes = "1\nTWO\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n14\n15\n16\n17\n18\nNINETEEN\n20\n" },
        },
        .{
            .source = "s\n",
            .target = "s\n",
            .before = .{ .mode = .symlink, .object = "0123456789", .bytes = "old" },
            .after = .{ .mode = .symlink, .object = "a123456789", .bytes = "new" },
        },
        .{ .source = "bin", .target = "bin", .before = null, .after = .{ .mode = .file, .object = "a123456789", .bytes = "\xff" } },
    };
    const result = try gitDiff(allocator, &entries, max_output_bytes);
    defer allocator.free(result);
    try std.testing.expect(std.mem.find(u8, result, "@@ -1,5 +1,5 @@\n 1\n-2\n+TWO\n 3\n 4\n 5\n@@ -16,5 +16,5 @@\n 16\n 17\n 18\n-19\n+NINETEEN\n 20\n") != null);
    try std.testing.expect(std.mem.find(u8, result, "--- \"a/s\\n\"\n+++ \"b/s\\n\"\n@@ -1,1 +1,1 @@\n-old\n\\ No newline at end of file\n+new\n\\ No newline at end of file\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, result, "Binary files /dev/null and b/bin differ\n"));
}
