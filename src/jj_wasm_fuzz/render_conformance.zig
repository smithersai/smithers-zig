//! Renderer fixtures from `fuzz_targets/diff_and_status.rs` and `test_abi_generated.rs`.
const std = @import("std");
const render = @import("../jj_wasm.zig").render;
const testing = std.testing;

const names = [_]struct { path: []const u8, label: []const u8 }{
    .{ .path = "plain.txt", .label = "plain.txt" },
    .{ .path = "has spaces.txt", .label = "has spaces.txt" },
    .{ .path = "has\"quote.txt", .label = "\"has\\\"quote.txt\"" },
    .{ .path = "has\\backslash.txt", .label = "\"has\\\\backslash.txt\"" },
    .{ .path = "has\ttab.txt", .label = "\"has\\ttab.txt\"" },
    .{ .path = "nested/deep/file.bin", .label = "nested/deep/file.bin" },
    .{ .path = "unicode-日本語-🚀.md", .label = "unicode-日本語-🚀.md" },
    .{ .path = "line\rbreak.txt", .label = "\"line\\rbreak.txt\"" },
};

test "Jujutsu materialized renderer preserves one status row for each punctuation and Unicode fixture" {
    const allocator = testing.allocator;
    for (names) |case| {
        const status = try render.status(allocator, &.{.{ .path = case.path, .kind = .modified }}, "fixtureid");
        defer allocator.free(status);
        const expected = try std.fmt.allocPrint(allocator, "Working copy changes:\nM {s}\nWorking copy  (@) : fixtureid\n", .{case.label});
        defer allocator.free(expected);
        try testing.expectEqualStrings(expected, status);
        try testing.expectEqual(@as(usize, 3), std.mem.count(u8, status, "\n"));
        try testing.expect(std.mem.indexOfScalar(u8, status, '\r') == null);
    }
}

test "Jujutsu generated text diff preserves full unified output and exact caller budget" {
    const allocator = testing.allocator;
    const fixtures = [_]render.DiffEntry{.{
        .source = "generated.txt",
        .target = "generated.txt",
        .before = .{ .mode = .file, .object = "ed59192085", .bytes = "recorded\n" },
        .after = .{ .mode = .file, .object = "eec010d3e8", .bytes = "recorded\nchanged\n" },
    }};
    const expected =
        "diff --git a/generated.txt b/generated.txt\n" ++
        "index ed59192085..eec010d3e8 100644\n" ++
        "--- a/generated.txt\n+++ b/generated.txt\n" ++
        "@@ -1,1 +1,2 @@\n recorded\n+changed\n";
    const diff = try render.gitDiff(allocator, &fixtures, expected.len);
    defer allocator.free(diff);
    try testing.expectEqualStrings(expected, diff);
    try testing.expectError(error.DiffOutputLimit, render.gitDiff(allocator, &fixtures, expected.len - 1));
    // Identical snapshots produce no materialized changes.
    const self_diff = try render.gitDiff(allocator, &.{}, 0);
    defer allocator.free(self_diff);
    try testing.expectEqualStrings("", self_diff);
}

test "Jujutsu binary change with a quoted filename emits a single binary notice" {
    const allocator = testing.allocator;
    const diff = try render.gitDiff(allocator, &.{.{
        .source = "has\ttab.txt",
        .target = "has\ttab.txt",
        .before = .{ .mode = .file, .object = "ed34ea0d60", .bytes = "plain\x00old" },
        .after = .{ .mode = .file, .object = "7faec58db5", .bytes = "plain\x00new" },
    }}, 4096);
    defer allocator.free(diff);
    try testing.expectEqualStrings(
        "diff --git \"a/has\\ttab.txt\" \"b/has\\ttab.txt\"\n" ++
            "index ed34ea0d60..7faec58db5 100644\n" ++
            "Binary files \"a/has\\ttab.txt\" and \"b/has\\ttab.txt\" differ\n",
        diff,
    );
}
