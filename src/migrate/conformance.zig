//! Conformance examples grounded in pinned Detect, Units, and Scan behavior.
const std = @import("std");
const migrate = @import("../migrate.zig");
const model = migrate.inventory;
const detect = migrate.detect;
const commands = migrate.commands;
const planner = migrate.planner;

test "dependency detection separates legacy-only names, aliases, and modern shared names" {
    const cases = .{
        .{ "smthrs", "latest", .@"old-name" },
        .{ "@smithers/agent", "1.0.0", .@"old-scope" },
        .{ "@smthrs/components", "workspace:*", .@"deleted-package" },
        .{ "@smthrs/memory", "^0.35", .@"old-version" },
        .{ "@smthrs/testing", ">=0.35 <1.0.0", .@"old-version" },
        .{ "@smthrs/engine", "<1", .@"old-version" },
        .{ "@smthrs/engine", "<=1", null },
        .{ "@smthrs/engine", "1.0.0-rc.0", null },
        .{ "@smthrs/engine", "workspace:*", null },
        .{ "@smthrs/memory", "link:../../smithers", .@"old-version" },
        .{ "@smthrs/engine", "catalog:", null },
        .{ "smithers", "file:../../smithers", .@"old-name" },
        .{ "smithers", "workspace:^", .@"old-name" },
        .{ "smithers", "npm:smithers-orchestrator@^0.35", .@"old-name" },
        .{ "smithers", "npm:left-pad@0.1.0", null },
        .{ "@smthrs/engine", "npm:@smthrs/memory@0.9.0", .@"old-version" },
        .{ "@smthrs/engine", "npm:@smthrs/memory@1.0.0", null },
        .{ "@smthrs/testing", "9007199254740992.0.0", null },
    };
    inline for (cases) |entry| {
        try std.testing.expectEqual(entry[2], detect.classifyPackage(entry[0], entry[1]));
    }
    try std.testing.expect(!detect.isOldSpecifier("smithers/jsx-runtime", .{}));
    try std.testing.expect(!detect.isOldSpecifier("@smthrs/engine", .{}));
    try std.testing.expect(!detect.isOldSpecifier("smthrs-extra", .{}));
    try std.testing.expect(detect.isOldSpecifier("smithers/jsx-runtime", .{ .local_facade = true }));
    try std.testing.expect(detect.isOldSpecifier("@smthrs/engine/Engine", .{ .old_scoped = &.{"engine"} }));
    try std.testing.expect(detect.isOldSpecifier("@smthrs/components/Component", .{}));
}

test "manifest discovery retains field provenance and restricts injected reads to admitted paths" {
    const Reader = struct {
        fn read(_: ?*anyopaque, _: model.Allocator, _: std.Io, path: []const u8, maximum: usize) model.Error!?[]const u8 {
            if (!std.mem.eql(u8, "package.json", path) or maximum != detect.maximum_manifest_bytes) {
                return error.InvalidLayout;
            }
            return
            \\{"name":"example","packageManager":"pnpm@10.0.0","workspaces":{"packages":["packages/*",16]},
            \\ "dependencies":{"smithers":"file:../smithers","effect":"4.1.1","left-pad":"0.1.0"},
            \\ "overrides":{"@smthrs/engine":"^0.30.0"},
            \\ "scripts":{"test":"vitest run","nested":{"test":"ignored"}}}
            ;
        }
    };
    const reader: detect.ManifestReader = .{ .context = null, .read = Reader.read };
    const allocator = std.testing.allocator;
    var result = (try detect.readManifest(allocator, std.testing.io, reader, "package.json")).?;
    defer result.deinit();
    const found = result.manifest;
    try std.testing.expectEqualStrings("pnpm@10.0.0", found.package_manager.?);
    try std.testing.expectEqualStrings("packages/*", found.workspaces[0]);
    try std.testing.expectEqual(@as(usize, 2), found.old_packages.len);
    try std.testing.expectEqual(model.ManifestField.overrides, found.old_packages[1].field);
    try std.testing.expectEqualStrings("effect", found.companions[0].name);
    try std.testing.expectEqualStrings("vitest run", found.scripts[0].command);
    try std.testing.expectError(error.InvalidLayout, detect.readManifest(allocator, std.testing.io, reader, "../package.json"));
    try std.testing.expectError(error.UnsupportedProject, detect.parseManifest(allocator, "package.json", "{,}"));
}

test "verification plans retain argv boundaries and explicit override provenance" {
    var scratch = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const derived = try commands.derive(arena, .{
        .manifests = &.{.{
            .path = "package.json",
            .kind = .root,
            .package_manager = "yarn@4.10.0",
            .scripts = &.{.{ .name = "test", .command = "vitest run" }},
        }},
        .files = &.{ "pnpm-lock.yaml", ".prettierrc.js", "dprint.json" },
        .tsconfigs = &.{ "z/tsconfig.json", "a/;literal/tsconfig.json", "tsconfig.test.json" },
        .configured_test = "vitest && printf rejected",
    }, .{}, commands.default_flows_dir);
    try std.testing.expectEqualStrings("yarn", derived.install.?.argv.executable);
    try std.testing.expectEqualStrings("check", derived.format.?.argv.args[0]);
    try std.testing.expectEqual(@as(usize, 2), derived.typecheck.len);
    try std.testing.expectEqualStrings("a/;literal/tsconfig.json", derived.typecheck[0].argv.args[2]);
    try std.testing.expectEqualSlices([]const u8, &.{"test"}, derived.@"test".?.argv.args);
    try std.testing.expectEqual(@as(usize, 1), derived.notes.len);

    const approved = try commands.derive(arena, .{}, .{ .@"test" = "vitest && printf approved" }, commands.default_flows_dir);
    try std.testing.expectEqualStrings("vitest && printf approved", approved.@"test".?.shell);
    try std.testing.expectEqual(@as(usize, 0), approved.notes.len);
    for ([_][]const u8{ "", "-x", "go\nrun", "go\trun", "go;run", "printf 'shell'", "run *.tsx", "run $VAR" }) |line| {
        try std.testing.expect((try commands.simpleCommand(arena, line)) == null);
    }
    const plain = (try commands.simpleCommand(arena, "  pnpm  test  --filter @smthrs/migrate ")).?;
    try std.testing.expectEqualStrings("pnpm", plain.executable);
    try std.testing.expectEqualStrings("@smthrs/migrate", plain.args[2]);
}

test "workflow planning uses dependency order and first claim of shared source and prompt paths" {
    const allocator = std.testing.allocator;
    var manifest = try detect.parseManifest(allocator, "package.json", "{\"dependencies\":{\"@smthrs/engine\":\"0.35.0\"}}");
    defer manifest.deinit();
    var legacy_path = "examples/a-first.tsx".*;
    var result = try planner.build(allocator, .{
        .manifests = &.{manifest.manifest},
        .workflows = &.{
            .{ .path = &legacy_path, .api = .smthrs },
            .{ .path = ".smithers/flows/upgraded/flow.ts", .api = .flows },
            .{ .path = ".smithers/workflows/pipelines/z-last.tsx", .api = .smthrs },
        },
        .imports = &.{
            .{ .file = &legacy_path, .specifier = ".smithers/workflows/pipelines/z-last.tsx", .kind = .relative },
            .{ .file = &legacy_path, .specifier = "shared/leaf.ts", .kind = .relative },
            .{ .file = ".smithers/workflows/pipelines/z-last.tsx", .specifier = "marks/note.mdx", .kind = .mdx },
            .{ .file = ".smithers/workflows/pipelines/z-last.tsx", .specifier = "shared/entry.ts", .kind = .relative },
            .{ .file = "shared/entry.ts", .specifier = "shared/leaf.ts", .kind = .relative },
        },
        .libraries = &.{ "shared/leaf.ts", "shared/entry.ts" },
        .prompts = &.{"marks/note.mdx"},
        .inventory = &.{
            .{ .construct = "Task", .file = &legacy_path, .line = 3, .mapping = .{ .class = .automatic, .rule = "Task" } },
            .{ .construct = "Task", .file = "shared/leaf.ts", .line = 10, .mapping = .{
                .class = .unsafe,
                .rule = "Task",
                .reason = "dynamic props; aliased id; dynamic props",
            } },
        },
        .integrations = &.{
            .{ .file = "a.ts", .name = "gateway" },
            .{ .file = "a.ts", .name = "gateway" },
        },
    }, .{}, null);
    defer result.deinit();
    legacy_path[0] = 'X';
    try std.testing.expectEqual(@as(usize, 5), result.units.len);
    try std.testing.expectEqualStrings("dependencies", result.units[0].id);
    try std.testing.expectEqualStrings("workflow:pipelines/z-last", result.units[1].id);
    try std.testing.expectEqualStrings(".smithers/flows/pipelines/z-last/flow.ts", result.units[1].targets[0]);
    try std.testing.expectEqualStrings("shared/entry.ts", result.units[1].sources[1]);
    try std.testing.expectEqualStrings("shared/leaf.ts", result.units[1].sources[2]);
    try std.testing.expectEqualStrings("marks/note.mdx", result.units[1].sources[3]);
    try std.testing.expectEqualStrings("Task", result.units[1].unsafe[0]);
    try std.testing.expectEqualStrings("examples/a-first.tsx", result.units[2].sources[0]);
    try std.testing.expectEqual(@as(usize, 1), result.units[2].sources.len);
    try std.testing.expectEqualStrings("integration:gateway", result.units[3].id);
    try std.testing.expectEqual(@as(usize, 1), result.units[3].sources.len);
    try std.testing.expectEqualStrings(".gitignore", result.units[4].targets[0]);
    try std.testing.expectEqualStrings("engine", result.specifiers.old_scoped[0]);
    try std.testing.expectEqual(model.Class.unsafe, result.mapping[0].class);
    try std.testing.expectEqual(@as(usize, 2), result.mapping[0].occurrences);
    try std.testing.expectEqualStrings("aliased id; dynamic props", result.mapping[0].reason.?);
}

test "workflow cycles produce deterministic notes and unknown selections and collisions are refused" {
    const allocator = std.testing.allocator;
    var outcome = try planner.build(allocator, .{
        .workflows = &.{
            .{ .path = "b.tsx", .api = .smthrs },
            .{ .path = "a.tsx", .api = .smthrs },
        },
        .imports = &.{
            .{ .file = "a.tsx", .specifier = "b.tsx", .kind = .relative },
            .{ .file = "a.tsx", .specifier = "b.tsx", .kind = .relative },
            .{ .file = "b.tsx", .specifier = "a.tsx", .kind = .relative },
        },
    }, .{ .units = &.{ "workflow:a", "workflow:b" } }, null);
    defer outcome.deinit();
    try std.testing.expectEqualStrings("workflow:b", outcome.units[0].id);
    try std.testing.expectEqualStrings("workflow:a", outcome.units[1].id);
    try std.testing.expectEqual(@as(usize, 1), outcome.units[0].notes.len);
    try std.testing.expectEqualStrings(
        "a.tsx -> b.tsx -> a.tsx import each other, so no dependency order exists",
        outcome.units[0].notes[0].reason,
    );

    var issue: ?planner.Issue = null;
    try std.testing.expectError(error.UnsupportedProject, planner.build(allocator, .{}, .{ .units = &.{"missing"} }, &issue));
    try std.testing.expectEqualStrings("missing", issue.?.unknown_unit);
    try std.testing.expectError(error.UnsupportedProject, planner.build(allocator, .{ .workflows = &.{
        .{ .path = "same.tsx", .api = .smthrs },
        .{ .path = ".smithers/workflows/same.jsx", .api = .smthrs },
    } }, .{ .units = &.{"project"} }, &issue));
    try std.testing.expectEqualStrings("same", issue.?.duplicate_workflow);
    try std.testing.expectError(error.InvalidLayout, planner.build(allocator, .{}, .{ .flows_dir = "../generated" }, null));
}

test "whole-tree receipts exclude declared subtrees, never follow links, and report undeclared writes" {
    const receipt = migrate.receipts;
    const digest = @import("../crypto.zig").Digest.standard;
    const Fixture = struct {
        after: bool,
        follow_attempts: usize = 0,

        fn list(context: ?*anyopaque, _: model.Allocator, _: std.Io, path: []const u8, _: usize) model.Error![]const []const u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Io));
            if (path.len == 0) return if (fixture.after)
                &.{ "src", "pnpm-lock.yaml", "node_modules", "docs", ".git", ".flows" }
            else
                &.{ "docs", ".flows", ".git", "old.ts", "src" };
            if (std.mem.eql(u8, path, "docs")) return &.{"latest"};
            if (std.mem.eql(u8, path, "src")) return if (fixture.after) &.{ "pnpm-lock.yaml", "kept.ts" } else &.{"kept.ts"};
            fixture.follow_attempts += 1;
            return error.Io;
        }

        fn inspect(
            context: ?*anyopaque,
            _: model.Allocator,
            _: std.Io,
            path: []const u8,
        ) model.Error!receipt.Observation {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Io));
            if (std.mem.eql(u8, path, "docs") or std.mem.eql(u8, path, "src")) return .directory;
            if (std.mem.eql(u8, path, "docs/latest")) {
                return if (fixture.after) .{ .file = "symlink:/outside".len } else .{ .link = "/outside" };
            }
            if (std.mem.eql(u8, path, "old.ts")) return .{ .file = 1 };
            if (std.mem.eql(u8, path, "src/kept.ts")) return .{ .file = 1 };
            if (std.mem.endsWith(u8, path, "pnpm-lock.yaml")) return .{ .file = 1 };
            fixture.follow_attempts += 1;
            return error.Io;
        }

        fn read(
            context: ?*anyopaque,
            _: model.Allocator,
            _: std.Io,
            path: []const u8,
            _: usize,
        ) model.Error![]const u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Io));
            if (std.mem.eql(u8, path, "docs/latest")) {
                if (fixture.after) return "symlink:/outside";
                fixture.follow_attempts += 1;
                return error.Io;
            }
            return "x";
        }
    };
    const gpa = std.testing.allocator;
    var fixture: Fixture = .{ .after = false };
    const injected: receipt.Reader = .{
        .context = &fixture,
        .list = Fixture.list,
        .inspect = Fixture.inspect,
        .read = Fixture.read,
    };
    var before = try receipt.capture(gpa, std.testing.io, injected, digest, &.{".flows"}, .{});
    defer before.deinit();
    fixture.after = true;
    var after = try receipt.capture(gpa, std.testing.io, injected, digest, &.{".flows"}, .{});
    defer after.deinit();
    try std.testing.expectEqual(@as(usize, 0), fixture.follow_attempts);

    var changes = try receipt.diff(gpa, before, after);
    defer changes.deinit();
    try std.testing.expectEqual(@as(usize, 4), changes.files.len);
    try std.testing.expectEqualStrings("docs/latest", changes.files[0].path);
    try std.testing.expectEqual(.modified, changes.files[0].change);
    try std.testing.expectEqualStrings("old.ts", changes.files[1].path);
    try std.testing.expectEqual(.deleted, changes.files[1].change);
    try std.testing.expectEqual(@as(u64, 0), changes.files[1].bytes);
    try std.testing.expect(changes.files[2].allowed(&.{}, &.{}));
    try std.testing.expectEqualStrings("src/pnpm-lock.yaml", changes.files[3].path);
    try std.testing.expect(!changes.files[3].allowed(&.{}, &.{}));
    try std.testing.expect(changes.files[3].allowed(&.{}, &.{"src/pnpm-lock.yaml"}));

    try std.testing.expectError(error.CheckpointFailed, receipt.capture(
        gpa,
        std.testing.io,
        injected,
        digest,
        &.{".flows"},
        .{ .max_paths = 2 },
    ));
}
