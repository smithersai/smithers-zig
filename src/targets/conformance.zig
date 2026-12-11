const std = @import("std");
const targets = @import("../targets.zig");
const unicode = @import("unicode_lower.zig");

const allocator = std.testing.allocator;

test "labels preserve exact, default, package wildcard, and named recursive semantics" {
    var relative = try targets.label.parse(allocator, ":lint", "/apps\\web/");
    defer relative.deinit(allocator);
    try std.testing.expectEqualStrings("apps/web", relative.package_path);
    try std.testing.expectEqualStrings("lint", relative.target.?);
    try std.testing.expect(relative.kind == .exact and !relative.isWildcard());
    var narrowed = try targets.label.parse(allocator, "//packages/...:bunTest", "");
    defer narrowed.deinit(allocator);
    try std.testing.expectEqualStrings("packages", narrowed.package_path);
    try std.testing.expectEqualStrings("bunTest", narrowed.target.?);
    try std.testing.expect(narrowed.kind == .subtree and !narrowed.isWildcard());
    var all = try targets.label.parse(allocator, "//:*", "other");
    defer all.deinit(allocator);
    try std.testing.expect(all.isWildcard() and all.package_path.len == 0);
    var root = try targets.label.parse(allocator, "//", "other");
    defer root.deinit(allocator);
    try std.testing.expect(root.target == null and root.package_path.len == 0 and !root.isWildcard());

    try std.testing.expectError(error.LabelPrefixRequired, targets.label.parse(allocator, "apps/web:lint", ""));
    try std.testing.expectError(error.InvalidTargetLabel, targets.label.parse(allocator, ":", ""));
    try std.testing.expectError(error.InvalidTargetLabel, targets.label.parse(allocator, "//apps:web:lint", ""));
    try std.testing.expectError(error.EmptyTargetName, targets.label.parse(allocator, "//apps/...:", ""));
    try std.testing.expectError(error.InvalidPackagePath, targets.label.parse(allocator, "//apps//web:lint", ""));
    try std.testing.expectError(error.InvalidPackagePath, targets.label.parse(allocator, "//apps/./web/...", ""));
    try std.testing.expectError(error.InvalidPackagePath, targets.label.parse(allocator, ":lint", "apps/.."));

    const formatted = try targets.label.format(allocator, "/apps/web/", "lint");
    defer allocator.free(formatted);
    try std.testing.expectEqualStrings("//apps/web:lint", formatted);
}

test "current package is resolved lexically by path component" {
    const windows = @import("builtin").os.tag == .windows;
    const workspace = if (windows) "C:\\workspace" else "/workspace";
    const child = if (windows) "c:\\WORKSPACE\\..foo\\pkg" else "/workspace/..foo/pkg";
    const sibling = if (windows) "C:\\workspace-other\\root" else "/workspace-other/root";
    const parent = if (windows) "C:\\workspace\\..\\other" else "/workspace/../other";
    const root = try targets.label.currentPackage(allocator, workspace, workspace);
    defer allocator.free(root);
    try std.testing.expectEqualStrings("", root);
    const nested = try targets.label.currentPackage(allocator, workspace, child);
    defer allocator.free(nested);
    try std.testing.expectEqualStrings("..foo/pkg", nested);
    try std.testing.expect((try targets.label.currentPackageOrUndefined(allocator, workspace, sibling)) == null);
    try std.testing.expectError(error.OutsideWorkspace, targets.label.currentPackage(allocator, workspace, parent));
}

test "package index uses exact default keys and sparse recursive selection with stable label order" {
    var index = try targets.PackageIndex.init(allocator, &.{
        .{ .path = "pkg/plugin", .targets = &.{.{ .name = "test" }} },
        .{ .path = "pkg-other", .targets = &.{.{ .name = "test" }} },
        .{ .path = "pkg", .targets = &.{ .{ .name = "test" }, .{ .name = "default" } } },
        .{ .path = "empty", .targets = &.{} },
        .{ .path = "", .targets = &.{.{ .name = "root" }} },
    });
    defer index.deinit();
    const explicit = try index.resolve(allocator, "//pkg", null);
    defer allocator.free(explicit);
    try std.testing.expectEqual(@as(usize, 1), explicit.len);
    try std.testing.expectEqualStrings("//pkg:default", explicit[0].label);
    const rows = try index.resolve(allocator, "//pkg/...:test", null);
    defer allocator.free(rows);
    try std.testing.expectEqual(@as(usize, 2), rows.len);
    try std.testing.expectEqualStrings("//pkg/plugin:test", rows[0].label);
    try std.testing.expectEqualStrings("//pkg:test", rows[1].label);
    const local = try index.resolve(allocator, ":*", "pkg");
    defer allocator.free(local);
    try std.testing.expectEqual(@as(usize, 2), local.len);
    try std.testing.expectEqualStrings("//pkg:default", local[0].label);
    const empty = try index.resolve(allocator, "//empty:*", null);
    defer allocator.free(empty);
    try std.testing.expectEqual(@as(usize, 0), empty.len);
    const absent = try index.resolve(allocator, "//missing/...", null);
    defer allocator.free(absent);
    try std.testing.expectEqual(@as(usize, 0), absent.len);
    try std.testing.expectError(error.UnknownLabel, index.resolve(allocator, "//missing/...:test", null));
    try std.testing.expectError(error.UnknownLabel, index.resolve(allocator, ":test", null));
    try std.testing.expectError(error.UnknownLabel, index.resolve(allocator, "//pkg/...:*", null));
    try std.testing.expectError(error.NoDefaultTarget, index.resolve(allocator, "//", null));
}

test "package indexing refuses collisions, reused identities, and invalid target keys" {
    try std.testing.expectError(error.InvalidTargetKey, targets.PackageIndex.init(allocator, &.{.{
        .path = "pkg",
        .targets = &.{.{ .name = "not/key" }},
    }}));
    try std.testing.expectError(error.DuplicatePackagePath, targets.PackageIndex.init(allocator, &.{
        .{ .path = "pkg/", .targets = &.{} },
        .{ .path = "pkg", .targets = &.{} },
    }));
    try std.testing.expectError(error.CaseCollision, targets.PackageIndex.init(allocator, &.{
        .{ .path = "Démo", .targets = &.{.{ .name = "Check" }} },
        .{ .path = "déMO", .targets = &.{.{ .name = "check" }} },
    }));
    try std.testing.expectError(error.TargetMultipleLabels, targets.PackageIndex.init(allocator, &.{.{
        .path = "pkg",
        .targets = &.{ .{ .name = "first", .identity = 1 }, .{ .name = "second", .identity = 1 } },
    }}));
    const lowercase = try unicode.lower(allocator, "İ ΟΣ ΟΣΑ 𐐀");
    defer allocator.free(lowercase);
    try std.testing.expectEqualStrings("i\u{307} ος οσα 𐐨", lowercase);

    var ordering = try targets.PackageIndex.init(allocator, &.{
        .{ .path = "\u{e000}", .targets = &.{.{ .name = "check" }} },
        .{ .path = "𐀀", .targets = &.{.{ .name = "check" }} },
    });
    defer ordering.deinit();
    try std.testing.expectEqualStrings("//𐀀:check", ordering.rows[0].label);
}

test "graph plans dependency selectors, key-only work and services in deterministic dependency order" {
    var index = try targets.PackageIndex.init(allocator, &.{
        .{ .path = "work", .targets = &.{
            .{ .name = "begin", .dependencies = &.{.{ .pattern = "//deps:key", .kind = .key_only }} },
            .{ .name = "entry", .kinds = &.{.@"test"}, .dependencies = &.{
                .{ .pattern = "//deps/...", .target = "test", .kind = .gates },
                .{ .pattern = ":begin" },
                .{ .pattern = "//deps:service", .kind = .services },
                .{ .pattern = ":begin" },
            } },
        } },
        .{ .path = "deps/child", .targets = &.{.{ .name = "test" }} },
        .{ .path = "deps", .targets = &.{
            .{ .name = "key", .hosts = &.{"darwin"} },
            .{ .name = "service" },
            .{ .name = "test" },
        } },
    });
    defer index.deinit();
    var result = try index.plan(allocator, &.{ "//work:entry", "//work:entry" }, .{ .verb = .@"test", .platform = "linux" }, null);
    defer result.deinit();
    try std.testing.expectEqual(@as(usize, 1), result.roots.len);
    try std.testing.expectEqual(@as(usize, 6), result.nodes.len);
    for (result.nodes, [_][]const u8{ "//deps/child:test", "//deps:service", "//deps:test", "//deps:key", "//work:begin", "//work:entry" }) |node, name| {
        try std.testing.expectEqualStrings(name, node.target.label);
        try std.testing.expectEqual(!std.mem.eql(u8, name, "//deps:key"), node.scheduled);
    }
    const edge = result.nodes[result.nodes.len - 1].edges;
    try std.testing.expectEqual(@as(usize, 4), edge.len);
    try std.testing.expectEqual(targets.EdgeKind.gates, edge[0].kind);
    try std.testing.expectEqual(targets.EdgeKind.services, edge[1].kind);
}

test "graph validation reports reachable cycles, verb gates and selector misses" {
    var index = try targets.PackageIndex.init(allocator, &.{.{ .path = "pkg", .targets = &.{
        .{ .name = "good", .kinds = &.{.@"test"} },
        .{ .name = "cycleA", .kinds = &.{.@"test"}, .dependencies = &.{.{ .pattern = ":cycleB", .kind = .key_only }} },
        .{ .name = "cycleB", .dependencies = &.{.{ .pattern = ":cycleA" }} },
        .{ .name = "blocked", .kinds = &.{.@"test"}, .dependencies = &.{.{ .pattern = ":gated" }} },
        .{ .name = "gated", .verb_gate = &.{.build} },
        .{ .name = "missing", .kinds = &.{.@"test"}, .dependencies = &.{.{ .pattern = "//pkg/...", .target = "typo" }} },
        .{ .name = "invalid", .kinds = &.{.@"test"}, .dependencies = &.{.{ .pattern = "//pkg:*", .target = "good" }} },
    } }});
    defer index.deinit();
    const opts: targets.SelectionOptions = .{ .verb = .@"test", .platform = "linux" };
    try std.testing.expectError(error.NoTargetPattern, index.plan(allocator, &.{}, opts, null));
    var detail: targets.Diagnostic = .{};
    var good = try index.plan(allocator, &.{"//pkg:good"}, opts, &detail);
    defer good.deinit();
    try std.testing.expectEqual(@as(usize, 1), good.nodes.len);
    try std.testing.expectError(error.DependencyCycle, index.plan(allocator, &.{"//pkg:cycleA"}, opts, &detail));
    try std.testing.expectEqualStrings("//pkg:cycleB", detail.label.?);
    try std.testing.expectEqualStrings("//pkg:cycleA", detail.dependency.?);
    try std.testing.expectError(error.VerbGate, index.plan(allocator, &.{"//pkg:blocked"}, opts, &detail));
    try std.testing.expectError(error.DependencySelectorEmpty, index.plan(allocator, &.{"//pkg:missing"}, opts, &detail));
    try std.testing.expectError(error.InvalidDependency, index.plan(allocator, &.{"//pkg:invalid"}, opts, &detail));
}

test "wildcard omission distinguishes named roots and validates their execution closure" {
    var index = try targets.PackageIndex.init(allocator, &.{
        .{ .path = "pkg", .targets = &.{
            .{ .name = "unit", .kinds = &.{.@"test"}, .dependencies = &.{.{ .pattern = ":slow" }} },
            .{ .name = "slow", .kinds = &.{.@"test"}, .exclusive = true },
            .{ .name = "outward", .kinds = &.{.@"test"}, .manual = true },
            .{ .name = "agent", .kinds = &.{.@"test"}, .attended = true },
            .{ .name = "artifact", .kinds = &.{.@"test"}, .lifecycle = .artifact },
            .{ .name = "mac", .kinds = &.{.@"test"}, .hosts = &.{"darwin"} },
        } },
        .{ .path = "refused", .targets = &.{
            .{ .name = "job", .kinds = &.{.@"test"}, .refused = true, .dependencies = &.{
                .{ .pattern = "//pkg:mac", .kind = .gates },
                .{ .pattern = "//pkg:unit" },
                .{ .pattern = "//pkg:outward", .kind = .services },
            } },
        } },
    });
    defer index.deinit();
    const opts: targets.SelectionOptions = .{ .verb = .@"test", .platform = "linux", .unattended = true, .artifact_run = .never };
    var detail: targets.Diagnostic = .{};
    try std.testing.expectError(error.ExclusiveDependency, index.plan(allocator, &.{"//pkg:*"}, opts, &detail));
    try std.testing.expectEqualStrings("//pkg:slow", detail.label.?);
    var explicit = try index.plan(allocator, &.{"//pkg:unit"}, opts, null);
    defer explicit.deinit();
    try std.testing.expectEqual(@as(usize, 2), explicit.nodes.len);
    var both = try index.plan(allocator, &.{ "//pkg:*", "//pkg:slow" }, opts, null);
    defer both.deinit();
    try std.testing.expectEqual(@as(usize, 2), both.roots.len);
    try std.testing.expectEqualStrings("//pkg:unit", both.roots[0].label);
    try std.testing.expectEqualStrings("//pkg:slow", both.roots[1].label);
    try std.testing.expectError(error.UnsupportedHost, index.plan(allocator, &.{"//pkg:mac"}, opts, &detail));
    try std.testing.expectError(error.UnsupportedVerb, index.plan(allocator, &.{"//pkg:agent"}, opts, &detail));
    var refused = try index.plan(allocator, &.{"//refused:job"}, opts, null);
    defer refused.deinit();
    try std.testing.expectEqual(@as(usize, 5), refused.nodes.len);
    for (refused.nodes[0..4]) |node| try std.testing.expect(!node.scheduled);
    try std.testing.expect(refused.nodes[4].scheduled);
}
