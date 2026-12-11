// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const working = @import("working_copy.zig");
const registry = @import("workspace_index_write.zig");
const testing = std.testing;
const allocator = testing.allocator;
const empty: working.WorkspaceIndex = .{ .workspaces = &.{} };

test "SimpleWorkspaceStore default registry matches pinned WASI init bytes" {
    // Captured from repo/workspace_store/index after init of a disposable
    // repository by Smithers 22e35152356d's bundled flows_jj.wasm.
    const oracle = "\x0a\x10\x0a\x07default\x12\x05../..";
    const encoded = try registry.add(allocator, empty, .default, "/checkout/.jj/repo", "/checkout");
    defer allocator.free(encoded);
    try testing.expectEqualSlices(u8, oracle, encoded);
    var decoded = try working.decodeWorkspaceIndex(allocator, encoded);
    defer decoded.deinit();
    const root = (try decoded.value.resolvePosix(allocator, "/checkout/.jj/repo", .default)).?;
    defer allocator.free(root);
    try testing.expectEqualStrings("/checkout", root);
    const rewritten = try registry.encode(allocator, decoded.value);
    defer allocator.free(rewritten);
    try testing.expectEqualStrings(encoded, rewritten);
    const removed = try registry.forget(allocator, decoded.value, .default);
    defer allocator.free(removed);
    try testing.expectEqualStrings("", removed);
}

test "SimpleWorkspaceStore registry mutations keep raw POSIX bytes and canonical names across shifts" {
    const raw = "../../data//.././\xffname\\end";
    const existing = [_]working.Workspace{
        .{ .name = .{ .value = "wést" }, .path = raw },
        .{ .name = .default, .path = "../.." },
        .{ .name = .{ .value = "alpha" }, .path = "" },
    };
    const bytes = try registry.add(allocator, .{ .workspaces = &existing }, .{ .value = "beta" }, "/home/repo/.jj/repo", "raw//./relative");
    defer allocator.free(bytes);
    var all = try working.decodeWorkspaceIndex(allocator, bytes);
    defer all.deinit();
    try testing.expectEqual(@as(usize, 4), all.value.workspaces.len);
    try testing.expectEqualStrings("alpha", all.value.workspaces[0].name.value);
    try testing.expectEqualStrings("beta", all.value.workspaces[1].name.value);
    try testing.expectEqualStrings("default", all.value.workspaces[2].name.value);
    try testing.expectEqualStrings("wést", all.value.workspaces[3].name.value);
    try testing.expectEqualStrings("", all.value.workspaces[0].path);
    try testing.expectEqualStrings("raw//./relative", all.value.workspaces[1].path);
    try testing.expectEqualStrings(raw, all.value.workspaces[3].path);
    try testing.expectEqualStrings("wést", existing[0].name.value);

    const removed = try registry.forget(allocator, all.value, .{ .value = "beta" });
    defer allocator.free(removed);
    const canonical = try registry.encode(allocator, .{ .workspaces = &existing });
    defer allocator.free(canonical);
    try testing.expectEqualSlices(u8, canonical, removed);
    try testing.expect(std.mem.startsWith(u8, canonical, "\x0a\x07\x0a\x05alpha"));
    const reordered = [_]working.Workspace{ existing[2], existing[0], existing[1] };
    const reshuffled = try registry.encode(allocator, .{ .workspaces = &reordered });
    defer allocator.free(reshuffled);
    try testing.expectEqualSlices(u8, canonical, reshuffled);
}

test "SimpleWorkspaceStore relative workspace paths agree with pinned Unix path component rules" {
    // Normalized cases are from jj_core::file_util::tests::test_relative_path.
    // Unnormalized suffix cases were run through the same pinned Rust routine.
    const cases = [_]struct { from: []const u8, to: []const u8, expected: []const u8 }{
        .{ .from = "/foo/bar", .to = "/foo/bar", .expected = "." },
        .{ .from = "/foo/bar/baz", .to = "/foo/bar", .expected = ".." },
        .{ .from = "/foo/baz/qux", .to = "/foo/bar", .expected = "../../bar" },
        .{ .from = "/baz/qux", .to = "/foo/bar", .expected = "../../foo/bar" },
        .{ .from = "/foo/bar", .to = "foo/bar", .expected = "foo/bar" },
        .{ .from = "foo/bar", .to = "/foo/bar", .expected = "/foo/bar" },
        .{ .from = "/foo", .to = "", .expected = "" },
        .{ .from = "/./foo/./bar", .to = "/foo/bar", .expected = "." },
        .{ .from = "/foo", .to = "/foo/./bar//baz/.", .expected = "bar//baz" },
        .{ .from = "/foo", .to = "/foo/./bar//baz/./qux//", .expected = "bar//baz/./qux" },
        .{ .from = "/a/b", .to = "/a/../raw", .expected = "../../raw" },
        .{ .from = "./same/a", .to = "./same/b", .expected = "../b" },
        .{ .from = "/", .to = "///var//a/.", .expected = "var//a" },
        .{ .from = "/p/.jj/repo", .to = "/p/\xff sibling", .expected = "../../\xff sibling" },
    };
    for (cases) |case| {
        const path = try registry.relativePath(allocator, case.from, case.to);
        defer allocator.free(path);
        try testing.expectEqualStrings(case.expected, path);
    }
}

test "SimpleWorkspaceStore audited mutation errors retain duplicate and missing names" {
    const west: working.WorkspaceName = .{ .value = "west" };
    const row: working.Workspace = .{ .name = west, .path = "relative" };
    const current: working.WorkspaceIndex = .{ .workspaces = &.{row} };
    const duplicates: working.WorkspaceIndex = .{ .workspaces = &.{ row, row } };
    try testing.expectError(error.WorkspaceAlreadyExists, registry.encode(allocator, duplicates));
    try testing.expectError(error.WorkspaceAlreadyExists, registry.forget(allocator, duplicates, west));
    try testing.expectError(error.WorkspaceAlreadyExists, registry.add(allocator, current, west, "/repo", "/checkout"));
    try testing.expectError(error.WorkspaceNotFound, registry.forget(allocator, empty, west));
    for ([_][]const u8{ "", ".hidden", "a/b", "trailing\n", "a\x00b", "néw" }) |name| {
        try testing.expectError(error.InvalidWorkspaceName, registry.add(allocator, current, .{ .value = name }, "/repo", "/checkout"));
        try testing.expectError(error.InvalidWorkspaceName, registry.forget(allocator, current, .{ .value = name }));
    }
    try testing.expectError(error.BadPathEncoding, registry.add(allocator, empty, west, "repo", "/checkout"));
    try testing.expectError(error.BadPathEncoding, registry.add(allocator, empty, west, "/repo", "/co\x00py"));
    try testing.expectError(error.BadPathEncoding, registry.encode(allocator, .{
        .workspaces = &.{.{ .name = west, .path = "bad\x00path" }},
    }));
    try testing.expectError(error.InvalidWorkspaceName, registry.encode(allocator, .{
        .workspaces = &.{.{ .name = .{ .value = "\xff" }, .path = "ok" }},
    }));
    var failing = testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, registry.add(failing.allocator(), empty, west, "/repo", "/checkout"));
}
