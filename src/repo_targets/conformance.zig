//! Synthetic workspace and declaration conformance for the pinned repository macros.
const std = @import("std");
const targets = @import("../targets.zig");
const model = @import("model.zig");
const workspace = @import("workspace.zig");
const defaults = @import("defaults.zig");
const review = @import("review.zig");
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

const Files = struct {
    reads: usize = 0,
    package_patterns: []const []const u8 = &.{ "packages/*/", "!packages/no", "." },
    bad: enum { none, duplicate, traversal } = .none,

    fn service(files: *@This()) workspace.Files {
        return .{ .context = files, .workspace_patterns = patterns, .manifests = manifests, .read = read, .exists = exists };
    }

    fn patterns(context: ?*anyopaque, _: Allocator, _: std.Io, path: []const u8) model.Error![]const []const u8 {
        if (!eql(u8, path, "pnpm-workspace.yaml")) return error.Filesystem;
        const self: *@This() = @ptrCast(@alignCast(context.?));
        return self.package_patterns;
    }

    fn manifests(context: ?*anyopaque, _: Allocator, _: std.Io, globs: []const []const u8, ignore: []const []const u8) model.Error![]const []const u8 {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        if (globs.len != 3 or !eql(u8, globs[0], "packages/*/package.json") or
            !eql(u8, globs[1], "!packages/no/package.json") or !eql(u8, globs[2], "package.json") or
            ignore.len != 2 or !eql(u8, ignore[0], "**/node_modules/**")) return error.Filesystem;
        if (self.bad == .traversal) return &.{"../../package.json"};
        return &.{
            "packages/root/package.json",
            "packages/d/package.json",
            "package.json",
            "packages/hidden/package.json",
            "packages/a/package.json",
            "packages/c/package.json",
            "packages/b/package.json",
            "packages/a/package.json",
            "packages/node_modules/package.json",
        };
    }

    const Payload = struct { path: []const u8, json: []const u8 };
    const documents = [_]Payload{
        .{ .path = "package.json", .json = "{\"name\":\"host\"}" },
        .{ .path = "!packages/keep/package.json", .json = "{\"name\":\"kept\"}" },
        .{ .path = "packages/root/package.json", .json =
        \\{"name":"pkg-root","optionalDependencies":{"pkg-b":"*"},
        \\"devDependencies":{"pkg-a":"*"},"peerDependencies":{"pkg-c":"*","outside":"1.0.0"}}
        },
        .{ .path = "packages/a/package.json", .json =
        \\{"name":"pkg-a","dependencies":{"pkg-d":"*"},"devDependencies":{"hidden":"*"}}
        },
        .{ .path = "packages/b/package.json", .json =
        \\{"name":"pkg-b","exports":{"main":["./src/main.ts","./bin/cli.js","./dist/main.js"],
        \\"wasm":{"import":"./wasm/core.wasm","types":"./wasm/core.wasm"},
        \\"fixtures":"./test/fixtures/*.ts","missing":"./missing.js"}}
        },
        .{ .path = "packages/c/package.json", .json = "{\"name\":\"pkg-c\"}" },
        .{ .path = "packages/d/package.json", .json = "{\"name\":\"pkg-d\",\"peerDependencies\":{\"pkg-root\":\"*\"}}" },
        .{ .path = "packages/hidden/package.json", .json = "{\"name\":\"hidden\"}" },
    };

    fn read(context: ?*anyopaque, arena: Allocator, _: std.Io, path: []const u8, limit: usize) model.Error![]const u8 {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        self.reads += 1;
        if (self.bad == .duplicate and eql(u8, path, "packages/d/package.json"))
            return arena.dupe(u8, "{\"name\":\"pkg-root\"}");
        for (documents) |document| {
            if (eql(u8, path, document.path) and document.json.len <= limit) return arena.dupe(u8, document.json);
        }
        return error.Filesystem;
    }

    fn exists(_: ?*anyopaque, _: std.Io, path: []const u8) model.Error!bool {
        for ([_][]const u8{ "packages/b/src", "packages/b/vibe.config.json", "packages/b/test/fixtures", "packages/b/wasm/core.wasm" }) |present| {
            if (eql(u8, present, path)) return true;
        }
        return false;
    }
};

test "declared members and reached source groups preserve ordering, exports and dependency scope" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var files: Files = .{};
    const fs = files.service();
    var snapshot = try workspace.discover(allocator, io, fs, .{});
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 7), files.reads);
    try std.testing.expectEqual(@as(usize, 7), snapshot.members.len);
    try std.testing.expectEqualStrings("host", snapshot.get(".").?.name);
    try std.testing.expectEqualStrings("packages/a", snapshot.members[1].directory);
    try std.testing.expect(snapshot.get("packages/node_modules") == null);
    var groups = try workspace.collect(allocator, io, fs, &snapshot, .{ .cwd = "packages/root" });
    defer groups.deinit();
    try std.testing.expectEqual(@as(usize, 4), groups.groups.len);
    for (groups.groups, [_][]const u8{ "sources-packages-a", "sources-packages-b", "sources-packages-c", "sources-packages-d" }) |group, name| {
        try std.testing.expectEqualStrings(name, group.name);
    }
    const b = groups.groups[1];
    try std.testing.expectEqualStrings("packages/b", b.cwd);
    const b_inputs = [_][]const u8{ "src/**", "package.json", "{tsconfig,jsconfig,vibe.config}.json", "test/fixtures/*.ts", "wasm/core.wasm" };
    try std.testing.expectEqual(b_inputs.len, b.inputs.len);
    for (b_inputs, b.inputs) |expected, actual| try std.testing.expectEqualStrings(expected, actual.path());
    try std.testing.expect(b.inputs[3] == .glob);
    try std.testing.expect(b.inputs[4] == .file);
    try std.testing.expectEqual(@as(usize, 1), groups.groups[0].inputs.len);
    try std.testing.expect((try workspace.reached(allocator, io, fs, &snapshot, .{ .cwd = "packages/missing" })) == null);
    try std.testing.expectError(error.UnknownWorkspacePackage, workspace.collect(allocator, io, fs, &snapshot, .{ .cwd = "packages/missing" }));
}

test "discovery refuses an escaping adapter path before reading and reports duplicate package names" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var escaping: Files = .{ .bad = .traversal };
    try std.testing.expectError(error.InvalidPath, workspace.discover(allocator, io, escaping.service(), .{}));
    try std.testing.expectEqual(@as(usize, 0), escaping.reads);
    var duplicate: Files = .{ .bad = .duplicate };
    try std.testing.expectError(error.DuplicateMember, workspace.discover(allocator, io, duplicate.service(), .{}));
}

test "workspace discovery normalizes leading dot segments before manifest selection" {
    // The same adapter checks canonical manifest patterns for both spellings.
    var fixture: Files = .{ .package_patterns = &.{ "./packages/*/", "!./packages/no", "./" } };
    var snapshot = try workspace.discover(std.testing.allocator, std.testing.io, fixture.service(), .{});
    defer snapshot.deinit();
    try std.testing.expect(snapshot.get(".") != null);
    try std.testing.expect(snapshot.get("packages/a") != null);
}

test "workspace discovery preserves escaped leading bangs for inclusion and exclusion" {
    const Adapter = struct {
        fn manifests(_: ?*anyopaque, _: Allocator, _: std.Io, globs: []const []const u8, _: []const []const u8) model.Error![]const []const u8 {
            if (globs.len != 2 or !eql(u8, globs[0], "\\!packages/**/package.json") or
                !eql(u8, globs[1], "!\\!packages/skip/package.json")) return error.Filesystem;
            return &.{"!packages/keep/package.json"};
        }
    };
    var fixture: Files = .{ .package_patterns = &.{ "\\!packages/**", "!\\!packages/skip" } };
    var files = fixture.service();
    files.manifests = Adapter.manifests;
    var snapshot = try workspace.discover(std.testing.allocator, std.testing.io, files, .{});
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("kept", snapshot.get("!packages/keep").?.name);
}

test "workspace discovery rejects traversal and other backslashes with escaped bangs" {
    for ([_][]const u8{ "\\!packages/../outside", "!\\!packages/../outside", "\\!packages\\bad", "packages/\\!bad", "\\\\!packages" }) |pattern| {
        var fixture: Files = .{ .package_patterns = &.{pattern} };
        try std.testing.expectError(error.InvalidPath, workspace.discover(std.testing.allocator, std.testing.io, fixture.service(), .{}));
        try std.testing.expectEqual(@as(usize, 0), fixture.reads);
    }
}

test "workspace dot prefixes do not admit traversal or noncanonical paths" {
    for ([_][]const u8{ "./../outside", "!./../outside", "./packages/../outside", ".//absolute", "./C:/packages/*", ".\\packages\\*" }) |pattern| {
        var fixture: Files = .{ .package_patterns = &.{pattern} };
        try std.testing.expectError(error.InvalidPath, workspace.discover(std.testing.allocator, std.testing.io, fixture.service(), .{}));
        try std.testing.expectEqual(@as(usize, 0), fixture.reads);
    }
}

test "package defaults turn detected sources into native graph input edges" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Files = .{};
    const fs = fixture.service();
    var snapshot = try workspace.discover(allocator, io, fs, .{});
    defer snapshot.deinit();
    const context: defaults.Context = .{ .workspace = .{ .snapshot = &snapshot, .filesystem = fs }, .toolchain = .{ .manager = .pnpm, .runtime = .node } };
    var package = try defaults.declare(allocator, io, context, .{
        .cwd = "packages/root",
        .tests = .{ .glob = .{ .pattern = "test/default/*.test.vibe" } },
        .test_data = &.{"test/fixtures/**"},
        .test_timeout_ms = 30_000,
        .test_tools = &.{"zig"},
        .test_env = &.{.{ .name = "CACHE", .value = "{smthrs:cache-directory}" }},
        .examples = &.{.{ .page = "docs/api.md", .example = "examples/demo.vibe", .@"test" = "test/demo.test.vibe" }},
    });
    defer package.deinit();
    const build = package.get("lib").?;
    try std.testing.expectEqualStrings("dist/esm", build.outputs[0]);
    try std.testing.expectEqualStrings("dist/cjs", build.outputs[1]);
    try std.testing.expectEqualStrings("src/index.ts", build.entry.?);
    try std.testing.expectEqualStrings("scripts/build.mjs", build.program.?);
    try std.testing.expectEqual(.pnpm, build.resolveTools(context).manager.?);
    try std.testing.expect(build.manager_override == null);
    try std.testing.expectEqual(@as(usize, 4), build.declaration.dependencies.len);
    const checks = package.get("check").?;
    try std.testing.expectEqualStrings(":lib", checks.declaration.dependencies[0].pattern);
    try std.testing.expectEqualStrings("test/**/*.{ts,vibe}", checks.sources[1].path());
    try std.testing.expect(checks.sources[2].glob.allow_empty);
    try std.testing.expect(!checks.build_mode.? and !checks.incremental.?);
    const tests = package.get("test").?;
    try std.testing.expectEqualStrings("test/default/*.test.vibe", tests.suite.?.path());
    try std.testing.expectEqualStrings("test/fixtures/**", tests.sources[tests.sources.len - 1].path());
    try std.testing.expectEqualStrings("zig", tests.tools[0]);
    try std.testing.expectEqual(@as(u64, 30_000), tests.timeout_ms.?);
    const bun = package.get("bunTest").?;
    try std.testing.expectEqual(.pnpm, bun.resolveTools(context).manager.?);
    try std.testing.expectEqual(.bun, bun.resolveTools(context).runtime.?);
    try std.testing.expectEqualStrings(">=1.4.0", bun.resolveTools(context).runtime_requirement.?);
    try std.testing.expect(!bun.coverage.?);
    try std.testing.expectEqual(@as(usize, 0), bun.tools.len);
    const lint = package.get("lint").?;
    try std.testing.expectEqual(@as(usize, 4), lint.declaration.dependencies.len);
    try std.testing.expectEqualStrings("//eslint.invariants.js", lint.configs[2]);
    try std.testing.expectEqual(@as(u32, 0), lint.max_warnings.?);
    try std.testing.expectEqual(@as(usize, 0), package.get("fmt").?.declaration.dependencies.len);
    try std.testing.expectEqualStrings("**/*", package.get("fmt").?.sources[0].path());
    try std.testing.expectEqualStrings("packages/b", package.get("sources-packages-b").?.cwd);
    const circular = package.get("circular").?;
    try std.testing.expectEqualStrings("//packages/repo-targets/scripts/circular.mjs", circular.program.?);
    try std.testing.expectEqual(.node, circular.resolveTools(context).runtime.?);

    var index = try targets.PackageIndex.init(allocator, &.{package.graph});
    defer index.deinit();
    var graph = try index.plan(allocator, &.{"//packages/root:docs"}, .{ .verb = .docs, .platform = "linux" }, null);
    defer graph.deinit();
    const docs_target = package.get("docs").?;
    try std.testing.expectEqualStrings(":check", docs_target.declaration.dependencies[0].pattern);
    try std.testing.expectEqualStrings(":test", docs_target.declaration.dependencies[1].pattern);
    try std.testing.expect(graph.nodes.len >= 8);
}

test "package overrides keep split suites exclusive and isolate runtime test and benchmark options" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var split = try defaults.declare(allocator, io, .{}, .{
        .cwd = ".",
        .reads = &.{},
        .vitest_config = null,
        .test_parts = &.{ .{ .name = "testA", .config = "vitest.a.ts" }, .{ .name = "testB", .config = "vitest.b.ts" } },
        .test_hosts = &.{.linux},
    });
    defer split.deinit();
    try std.testing.expectEqualStrings("", split.graph.path);
    const suite = split.get("test").?;
    try std.testing.expect(suite.declaration.exclusive);
    try std.testing.expectEqualStrings("Suite", suite.declaration.rule.?);
    try std.testing.expectEqualStrings(":testA", suite.declaration.dependencies[0].pattern);
    try std.testing.expectEqualStrings("vitest.b.ts", split.get("testB").?.configs[0]);
    try std.testing.expectEqualStrings("linux", split.get("testB").?.declaration.hosts.?[0]);
    try std.testing.expectEqual(@as(usize, 0), split.get("bench").?.configs.len);

    var override = try defaults.declare(allocator, io, .{}, .{
        .cwd = "packages/demo",
        .package_manager = .{ .manager = .bun, .runtime = .bun },
        .entry = "lib/api.ts",
        .build_program = "scripts/distribution.mjs",
        .test_program = "test/run.mjs",
        .vitest_config = null,
        .bench_program = "bench/main.mjs",
        .bench_args = &.{"--sample"},
        .bench_cache = false,
        .circular_script = "scripts/check-cycles.mjs",
    });
    defer override.deinit();
    try std.testing.expectEqualStrings("lib/api.ts", override.get("lib").?.entry.?);
    try std.testing.expectEqualStrings("scripts/distribution.mjs", override.get("lib").?.program.?);
    try std.testing.expectEqualStrings("NodeTest", override.get("test").?.declaration.rule.?);
    try std.testing.expectEqual(.bun, override.get("test").?.resolveTools(.{}).runtime.?);
    const bench = override.get("bench").?;
    try std.testing.expectEqualStrings("NodeBench", bench.declaration.rule.?);
    try std.testing.expectEqualStrings("--sample", bench.program_args[0]);
    try std.testing.expect(!bench.cacheable.?);
    try std.testing.expectEqualStrings("scripts/check-cycles.mjs", override.get("circular").?.program.?);
    try std.testing.expectEqual(@as(usize, 2), override.get("circular").?.sources.len);
    try std.testing.expectError(error.InvalidTargetOptions, defaults.declare(allocator, io, .{}, .{ .cwd = ".", .test_timeout_ms = 0 }));
}

test "review rules front-load rooted paths and retain the review-only graph gate" {
    const allocator = std.testing.allocator;
    var tags = try review.declare(allocator, .tags_migrations_and_keys, "reviewTagsMigrationsAndKeys", .{
        .cwd = "packages/persistence",
        .include = &.{
            .{ .glob = .{ .pattern = "src/schema/**", .exclude = &.{"src/schema/generated/**"} } },
            .{ .file = "//scripts/migrate.mjs" },
        },
        .context = &.{.{ .file = "./README.md" }},
        .featured = true,
    });
    defer tags.deinit();
    try std.testing.expectEqualStrings("//packages/persistence/src/schema/**", tags.include[0].path());
    try std.testing.expectEqualStrings("//packages/persistence/src/schema/generated/**", tags.include[0].glob.exclude[0]);
    try std.testing.expectEqualStrings("//scripts/migrate.mjs", tags.include[1].path());
    try std.testing.expectEqualStrings("packages/persistence/src/schema/**", tags.changes.paths[0]);
    try std.testing.expectEqualStrings("scripts/migrate.mjs", tags.changes.paths[1]);
    try std.testing.expectEqualStrings("//packages/persistence/README.md", tags.context[0].path());
    try std.testing.expectEqualStrings("origin/main", tags.changes.base);
    try std.testing.expectEqualStrings("gpt-6-luna", tags.model);
    try std.testing.expectEqual(.codex, tags.engine);
    try std.testing.expectEqual(.@"error", tags.fail_on);
    try std.testing.expectEqual(@as(usize, 2), tags.batch_size);
    try std.testing.expect(!tags.cacheable and tags.declaration.featured);

    var docs = try review.declare(allocator, .docs_against_code, "reviewDocs", .{
        .cwd = ".",
        .engine = .claude,
        .model = "claude-model",
    });
    defer docs.deinit();
    try std.testing.expectEqualStrings("//docs/reference/*.md", docs.context[2].path());
    try std.testing.expectEqualStrings("claude-model", docs.model);
    try std.testing.expectEqual(.warning, docs.fail_on);
    try std.testing.expectEqual(@as(usize, 3), docs.batch_size);
    var jsdoc = try review.declare(allocator, .jsdoc_against_code, "reviewJsdoc", .{ .cwd = "packages/tooling" });
    defer jsdoc.deinit();
    try std.testing.expectEqualStrings("packages/tooling/src/**/*.{ts,vibe}", jsdoc.changes.paths[0]);
    try std.testing.expectEqual(@as(usize, 0), jsdoc.context.len);

    const gated: targets.Declaration = .{
        .name = "lintWithReview",
        .kinds = &.{.lint},
        .dependencies = &.{.{ .pattern = ":reviewTagsMigrationsAndKeys" }},
    };
    var index = try targets.PackageIndex.init(allocator, &.{.{ .path = tags.cwd, .targets = &.{ tags.declaration, gated } }});
    defer index.deinit();
    const path = "//packages/persistence:reviewTagsMigrationsAndKeys";
    var plan = try index.plan(allocator, &.{path}, .{ .verb = .review, .platform = "linux" }, null);
    defer plan.deinit();
    try std.testing.expectEqual(@as(usize, 1), plan.nodes.len);
    try std.testing.expectError(error.UnsupportedVerb, index.plan(allocator, &.{path}, .{ .verb = .lint, .platform = "linux" }, null));
    try std.testing.expectError(error.VerbGate, index.plan(allocator, &.{"//packages/persistence:lintWithReview"}, .{ .verb = .lint, .platform = "linux" }, null));

    try std.testing.expectError(error.InvalidReviewOptions, review.declare(allocator, .docs_against_code, "reviewDocs", .{
        .cwd = ".",
        .engine = .claude,
    }));
    try std.testing.expectError(error.InvalidPath, review.declare(allocator, .docs_against_code, "reviewDocs", .{
        .cwd = "packages/demo",
        .context = &.{.{ .file = "../../../README.md" }},
    }));
}
