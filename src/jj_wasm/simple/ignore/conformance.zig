// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const ignore = @import("../ignore.zig");

test "Jujutsu GitIgnoreFile exact matching, precedence and excluded parents" {
    const allocator = std.testing.allocator;
    var root = try ignore.GitIgnoreFile.chain(allocator, null, "", "/foo/\n*.o\nfoo/bar.*\n/a/\n!/a/\n/a/*.tmp\n");
    defer root.deinit();
    var branch = try ignore.GitIgnoreFile.chain(allocator, &root, "foo", "!/bar.o\n/local.bin\npublic.out\n");
    defer branch.deinit();
    var grandchild = try ignore.GitIgnoreFile.chain(allocator, &branch, "foo/bar", "/baz\n!public.out\n");
    defer grandchild.deinit();

    try std.testing.expectEqual(.unmatched, try grandchild.matchPath("", .directory));
    try std.testing.expectEqual(.unmatched, try grandchild.matchPath("foo", .file));
    try std.testing.expectEqual(.excluded, try grandchild.matchPath("foo", .directory));
    try std.testing.expectEqual(.included, try grandchild.matchPath("foo/bar.o", .file));
    try std.testing.expect(try grandchild.isIgnored("foo/bar.o", .file));
    try std.testing.expectEqual(.excluded, try grandchild.matchPath("foo/local.bin", .file));
    try std.testing.expectEqual(.unmatched, try grandchild.matchPath("foo/a/local.bin", .file));
    try std.testing.expectEqual(.unmatched, try grandchild.matchPath("foods/local.bin", .file));
    try std.testing.expectEqual(.excluded, try grandchild.matchPath("foo/bar/baz", .file));
    try std.testing.expectEqual(.unmatched, try grandchild.matchPath("foo/bar/qux/baz", .file));
    try std.testing.expectEqual(.excluded, try grandchild.matchPath("foo/outside/public.out", .file));
    try std.testing.expectEqual(.included, try grandchild.matchPath("foo/bar/sub/public.out", .file));
    try std.testing.expect(try grandchild.isIgnored("foo/bar/sub/public.out", .file));
    try std.testing.expectEqual(.included, try grandchild.matchPath("a", .directory));
    try std.testing.expect(!try grandchild.isIgnored("a/new.txt", .file));
    try std.testing.expect(try grandchild.isIgnored("a/new.tmp", .file));
    try std.testing.expect(try grandchild.isIgnored("folder/app.o", .file));
}

test "Jujutsu GitIgnoreFile rooted and slash-less patterns use distinct scopes" {
    const allocator = std.testing.allocator;
    var matcher = try ignore.GitIgnoreFile.chain(allocator, null, "", "/root\nplain\ninside/name\n/root-dir/\n*/abc\n/*/\n");
    defer matcher.deinit();

    try std.testing.expectEqual(.excluded, try matcher.matchPath("root", .file));
    try std.testing.expectEqual(.unmatched, try matcher.matchPath("sub/root", .file));
    try std.testing.expectEqual(.excluded, try matcher.matchPath("sub/deep/plain", .file));
    try std.testing.expectEqual(.excluded, try matcher.matchPath("inside/name", .file));
    try std.testing.expectEqual(.unmatched, try matcher.matchPath("sub/inside/name", .file));
    try std.testing.expectEqual(.excluded, try matcher.matchPath("root-dir", .directory));
    try std.testing.expectEqual(.unmatched, try matcher.matchPath("root-dir", .file));
    try std.testing.expectEqual(.unmatched, try matcher.matchPath("root-dir/subdir", .directory));
    try std.testing.expectEqual(.excluded, try matcher.matchPath("a/abc", .file));
    try std.testing.expectEqual(.unmatched, try matcher.matchPath("a/b/abc", .file));
    try std.testing.expectEqual(.unmatched, try matcher.matchPath("sub\\root", .file));
}

test "Jujutsu GitIgnoreFile line endings, BOM, escaped spaces, comments and negation" {
    const allocator = std.testing.allocator;
    var bytes = ("\xef\xbb\xbfbase\n#comment\n\\#comment\n\\!bang\nfoo\n!foo\nfoo\n!foo\n" ++
        "word   \nspaced\\ \\  \nspace\\\\ \n a\n\\ \n\t\n\\*\n\\?\n\\w\n\\\\\n\\\n" ++
        "line\r\ncr\r\r\n\ra\n\xef\xbb\xbfafter\n$asset\n!$asset\n\\$asset\nfinal\r").*;
    var matcher = try ignore.GitIgnoreFile.chain(allocator, null, "", &bytes);
    defer matcher.deinit();
    @memset(&bytes, 0);
    const excluded = [_][]const u8{
        "base", "#comment", "!bang", "word", "spaced  ", "space\\", " a",                " ",      "*",
        "?",    "w",        "\\",    "line", "cr\r",     "\ra",     "\xef\xbb\xbfafter", "$asset", "final\r",
    };
    for (excluded) |path| {
        try std.testing.expectEqual(.excluded, try matcher.matchPath(path, .file));
    }
    const unmatched = [_][]const u8{ "comment", "bang", "word ", "spaced ", "\t", "line\r", "cr", "cr\r\r", "after", "asset", "final" };
    for (unmatched) |path| {
        try std.testing.expectEqual(.unmatched, try matcher.matchPath(path, .file));
    }
    try std.testing.expectEqual(.included, try matcher.matchPath("foo", .file));
}

test "Jujutsu GitIgnoreFile globstars, literals, bracket classes and POSIX classes" {
    const allocator = std.testing.allocator;
    var matcher = try ignore.GitIgnoreFile.chain(
        allocator,
        null,
        "",
        "**/seek\n/anchored/**\na/**/b\n/y/**/x**z/t\n/a/***/tail\n/bracket-[a-z0-9]\n" ++
            "/digit-[[:digit:]]\n/neg-[^az]\n/except-[!abc]\n/closed-[]a]\n/space-[[:space:]]\n" ++
            "/escaped-[-\\]]\n/unknown-[[:what:]]\n/malformed-[\n/two-??\n/one-?\n/dir/*/file\n",
    );
    defer matcher.deinit();
    const excluded = [_][]const u8{
        "seek",      "nested/deeper/seek", "anchored/deep/entry", "a/b",        "a/nested/deeper/b",
        "y/xz/t",    "y/f/xlongz/t",       "a/tail",              "a/sub/tail", "bracket-f",
        "bracket-7", "digit-1",            "neg-x",               "except-z",   "closed-]",
        "closed-a",  "space- ",            "space-\t",            "escaped-]",  "escaped--",
        "two-é",
        "one-\xff",  "dir/sub/file",
    };
    for (excluded) |path| {
        try std.testing.expectEqual(.excluded, try matcher.matchPath(path, .file));
    }
    const unmatched = [_][]const u8{
        "seek/file",           "anchored",  "unanchored/anchored/content", "a/nested/bb", "a/nested/b/x",
        "y/xx/z/t",            "bracket-Z",
        "digit-ª",
        "neg-z",               "except-b",  "closed-y",                    "space-\x0b",  "unknown-a",
        "malformed-[",
        "one-é",
        "dir/sub/deeper/file",
    };
    for (unmatched) |path| {
        try std.testing.expectEqual(.unmatched, try matcher.matchPath(path, .file));
    }
}

test "Jujutsu GitIgnoreFile matches original raw names and canonical internal paths" {
    const allocator = std.testing.allocator;
    var root = try ignore.GitIgnoreFile.chain(allocator, null, "", "raw-?.ts\n!raw-\xff.ts\nliteral-\xfe.ts\n/scoped-\xff/\n");
    defer root.deinit();
    var scoped = try ignore.GitIgnoreFile.chainRepoPath(allocator, &root, "scoped-\x00FF", "/entry-\xfe\n");
    defer scoped.deinit();
    try std.testing.expectEqual(.included, try root.matchPath("raw-\xff.ts", .file));
    try std.testing.expectEqual(.excluded, try root.matchPath("raw-\xfe.ts", .file));
    try std.testing.expectEqual(.excluded, try root.matchRepoPath("literal-\x00FE.ts", .file));
    try std.testing.expectEqual(.unmatched, try root.matchRepoPath("literal-\x00FF.ts", .file));
    try std.testing.expectEqual(.excluded, try scoped.matchRepoPath("scoped-\x00FF/entry-\x00FE", .file));
    try std.testing.expect(try scoped.isIgnoredRepoPath("scoped-\x00FF/other", .file));
    try std.testing.expectError(error.InvalidRepoPath, root.matchRepoPath("literal-\x00fe.ts", .file));
    try std.testing.expectError(error.InvalidRepoPath, root.matchRepoPath("literal-\xff.ts", .file));
    try std.testing.expectError(error.InvalidRepoPath, root.matchPath("dir//file", .file));
    try std.testing.expectError(error.InvalidRepoPath, root.matchPath("dir/../file", .file));
    try std.testing.expectError(error.InvalidRepoPath, root.matchPath("file/", .directory));
}

test "Jujutsu GitIgnoreFile refuses inputs beyond its bounds" {
    const allocator = std.testing.allocator;
    const path = try allocator.alloc(u8, ignore.max_path_bytes);
    defer allocator.free(path);
    @memset(path, 'a');
    const pattern = try allocator.alloc(u8, ignore.max_pattern_bytes + 1);
    defer allocator.free(pattern);
    @memset(pattern, '?');
    try std.testing.expectError(error.IgnoreLimit, ignore.GitIgnoreFile.chain(allocator, null, "", pattern));
    var matcher = try ignore.GitIgnoreFile.chain(allocator, null, "", pattern[0 .. pattern.len - 1]);
    defer matcher.deinit();
    try std.testing.expectError(error.MatchLimit, matcher.matchPath(path, .file));

    const input = try allocator.alloc(u8, (ignore.max_patterns + 1) * 2);
    defer allocator.free(input);
    var index: usize = 0;
    while (index < input.len) : (index += 2) @memcpy(input[index..][0..2], "a\n");
    try std.testing.expectError(error.IgnoreLimit, ignore.GitIgnoreFile.chain(allocator, null, "", input));
    const path_limit = try allocator.alloc(u8, ignore.max_path_bytes + 1);
    defer allocator.free(path_limit);
    @memset(path_limit, 'a');
    try std.testing.expectError(error.IgnoreLimit, matcher.matchPath(path_limit, .file));
}
