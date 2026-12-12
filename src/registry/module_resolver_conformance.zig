const std = @import("std");
const builtin = @import("builtin");
const resolver = @import("module_resolver.zig");
const filesystem = @import("../platform_node/filesystem.zig");
const kernel = @import("../kernel.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;

fn native() !void {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
}

fn fixture(dir: std.Io.Dir, name: []const u8, bytes: []const u8) !void {
    if (std.fs.path.dirname(name)) |parent| try dir.createDirPath(io, parent);
    try dir.writeFile(io, .{ .sub_path = name, .data = bytes });
}

fn targets(port: resolver.Resolver, importer: []const u8, specifier: []const u8, expected: []const []const u8) !void {
    var result = try port.resolve(allocator, io, importer, specifier);
    defer result.deinit();
    try std.testing.expectEqual(expected.len, result.targets.len);
    for (expected, result.targets) |left, right| try std.testing.expectEqualStrings(left, right);
    try std.testing.expectEqual(@as(usize, 0), result.problems.len);
    try std.testing.expectEqual(expected.len == 0, result.host_import);
}

fn refusal(port: resolver.Resolver, importer: []const u8, specifier: []const u8, reason: resolver.Refusal) !void {
    var result = try port.resolve(allocator, io, importer, specifier);
    defer result.deinit();
    for (result.problems) |problem| if (problem.reason == reason) return;
    try std.testing.expectEqualSlices(resolver.Problem, &.{.{ .reason = reason, .detail = specifier }}, result.problems);
}

test "module resolver selects exact, NodeNext source, suffix and directory index in pinned order" {
    try native();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    for ([_][]const u8{
        "flows/exact.mjs",       "flows/exact.mts",        "flows/emitted.ts",  "flows/emitted.tsx",
        "flows/module.mts",      "flows/common.cts",       "flows/hidden.ts",   "flows/hidden.tsx",
        "flows/folder/index.ts", "flows/folder/index.mjs", "flows/locale#2.js",
    }) |name| try fixture(scratch.dir, name, "test source");
    var pinned: resolver.PinnedFiles = .{ .root = scratch.dir };
    const port: resolver.Resolver = .{ .files = pinned.files(), .root_label = "/repo" };
    try targets(port, "flows/flow.ts", "./exact.mjs", &.{"flows/exact.mjs"});
    try targets(port, "flows/flow.ts", "./emitted.js", &.{"flows/emitted.ts"});
    try targets(port, "flows/flow.ts", "./module.mjs", &.{"flows/module.mts"});
    try targets(port, "flows/flow.ts", "./common.cjs", &.{"flows/common.cts"});
    try targets(port, "flows/flow.ts", "./hidden", &.{"flows/hidden.ts"});
    try targets(port, "flows/flow.ts", "./folder", &.{"flows/folder/index.ts"});
    try targets(port, "flows/folder/flow.ts", "../locale#2.js", &.{"flows/locale#2.js"});
    try refusal(port, "flows/flow.ts", "./missing", .missing_relative_file);
    try refusal(port, "flows/flow.ts", "../../outside.ts", .outside_authority);
    for ([_][]const u8{ "/outside.ts", "FILE:///outside.ts", "C:\\outside.ts" }) |path| {
        try refusal(port, "flows/flow.ts", path, .absolute_specifier);
    }
}

test "module resolver chooses VibeLang suffix and index order independently of NodeNext" {
    try native();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    for ([_][]const u8{
        "flows/schema.vibe",    "flows/schema.ts",       "flows/group/index.vibe", "flows/group/index.mts",
        "flows/expressive.jsx", "flows/literal.ts.json",
    }) |name| try fixture(scratch.dir, name, "test source");
    var pinned: resolver.PinnedFiles = .{ .root = scratch.dir };
    const port: resolver.Resolver = .{ .files = pinned.files(), .root_label = "/repo" };
    try targets(port, "flows/flow.vibe", "./schema.js", &.{"flows/schema.vibe"});
    try targets(port, "flows/flow.ts", "./schema.js", &.{"flows/schema.ts"});
    try targets(port, "flows/flow.vibe", "./group", &.{"flows/group/index.vibe"});
    try targets(port, "flows/flow.ts", "./group", &.{"flows/group/index.mts"});
    try targets(port, "flows/flow.vibe", "./expressive", &.{"flows/expressive.jsx"});
    try targets(port, "flows/flow.ts", "./literal.ts", &.{"flows/literal.ts.json"});
}

test "module resolver follows nearest package imports through condition and array leaves" {
    try native();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try fixture(scratch.dir, "package.json",
        \\{"name":"@smthrs/fixture","exports":{},"imports":{
        \\  "#impl": ["./shared/basic", {"dev":"./shared/a.ts","prod":["./shared/b.ts",null,"./shared/a.ts"]}],
        \\  "#lib/*/src": {"bun":"./lib/*.ts","other":"./lib/fallback.js"},
        \\  "#external": "remote-package",
        \\  "#unsafe": "./../outside.ts",
        \\  "#none": null
        \\}}
    );
    try fixture(scratch.dir, "nearest/package.json", "{}");
    try fixture(scratch.dir, "malformed/package.json", "{ not json");
    for ([_][]const u8{ "shared/basic.ts", "shared/a.ts", "shared/b.ts", "lib/tools.ts", "lib/fallback.js" }) |name| {
        try fixture(scratch.dir, name, "test source");
    }
    var pinned: resolver.PinnedFiles = .{ .root = scratch.dir };
    const port: resolver.Resolver = .{ .files = pinned.files(), .root_label = "/repo" };
    try targets(port, "malformed/flow.ts", "#impl", &.{ "shared/basic.ts", "shared/a.ts", "shared/b.ts" });
    try targets(port, "flow.ts", "#lib/tools/src", &.{ "lib/tools.ts", "lib/fallback.js" });
    try targets(port, "flow.ts", "#none", &.{});
    try targets(port, "flow.ts", "node:fs", &.{});
    try targets(port, "flow.ts", "effect/Effect", &.{});
    try refusal(port, "nearest/flow.ts", "#impl", .unmapped_package_import);
    try refusal(port, "flow.ts", "#external", .external_package_target);
    try refusal(port, "flow.ts", "#unsafe", .outside_authority);
    try refusal(port, "flow.ts", "@smthrs/fixture/helpers", .package_self_import);
}

test "module resolver inherits JSONC paths and baseUrl from every confined ancestor" {
    try native();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try fixture(scratch.dir, "tsconfig.json",
        \\{"extends":[42,"./missing","./base/shared","shared-config"]}
    );
    try fixture(scratch.dir, "base/shared.json",
        \\{// shared options
        \\ "compilerOptions": {"paths": {"@x/*": [false,"./src/*",],"@punct":["./file,}.ts"]},},
        \\ "raw": "a \" // b",
        \\}
    );
    try fixture(scratch.dir, "node_modules/shared-config/tsconfig.json", "{\"extends\":\"../../tsconfig.json\"}");
    try fixture(scratch.dir, "flows/echo/jsconfig.json",
        \\/* project options */ {"compilerOptions":{"baseUrl":"/repo/flows/echo","paths":{"@x/*":["./alt/*"]}}}
    );
    for ([_][]const u8{ "base/src/other.ts", "flows/echo/alt/other.ts", "flows/echo/helper.ts", "base/file,}.ts" }) |name| {
        try fixture(scratch.dir, name, "test source");
    }
    var pinned: resolver.PinnedFiles = .{ .root = scratch.dir };
    const port: resolver.Resolver = .{ .files = pinned.files(), .root_label = "/repo" };
    try targets(port, "flows/echo/flow.ts", "@x/other", &.{ "flows/echo/alt/other.ts", "base/src/other.ts" });
    try targets(port, "flows/echo/flow.ts", "helper", &.{"flows/echo/helper.ts"});
    try targets(port, "flows/echo/flow.ts", "@punct", &.{"base/file,}.ts"});
}

test "module resolver distinguishes oversized and truncated config from host mapping" {
    try native();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try fixture(scratch.dir, "tsconfig.json", "{\"extends\":\"./base\"}");
    try fixture(scratch.dir, "base.json", "{\"compilerOptions\":{\"paths\":{\"@x\":[\"./src.ts\"]}}}");
    try fixture(scratch.dir, "src.ts", "");
    var pinned: resolver.PinnedFiles = .{ .root = scratch.dir };
    var port: resolver.Resolver = .{ .files = pinned.files(), .root_label = "/repo", .options = .{ .config_bytes = 48 } };
    try refusal(port, "flow.ts", "@x", .oversized_config);
    port.options.config_bytes = 1024;
    port.options.config_depth = 1;
    try refusal(port, "flow.ts", "@x", .config_inheritance_limit);
    port.options.config_depth = 2;
    try targets(port, "flow.ts", "@x", &.{"src.ts"});
    port.options.candidates = 1;
    try std.testing.expectError(error.ModuleResolutionLimit, port.resolve(allocator, io, "flow.ts", "@x"));
}

test "module resolver pinned files refuse symlinks, hard links, and root substitution" {
    try native();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try fixture(scratch.dir, "original/real/module.ts", "retained");
    try fixture(scratch.dir, "other/real/module.ts", "external");
    const root = try scratch.dir.openDir(io, "original", .{ .follow_symlinks = false });
    defer root.close(io);
    try root.symLink(io, "real/module.ts", "leaf.ts", .{});
    try root.symLink(io, "real", "alias", .{ .is_directory = true });
    try root.symLink(io, "../other", "escape", .{ .is_directory = true });
    try scratch.dir.hardLink("other/real/module.ts", root, "hard.ts", io, .{});
    try scratch.dir.rename("original", scratch.dir, "retained", io);
    try scratch.dir.symLink(io, "other", "original", .{ .is_directory = true });
    var pinned: resolver.PinnedFiles = .{ .root = root };
    const files = pinned.files();
    const port: resolver.Resolver = .{ .files = files, .root_label = "/repo/original" };
    try targets(port, "flow.ts", "./real/module.ts", &.{"real/module.ts"});
    const bytes = (try files.read(files.context, allocator, io, "real/module.ts", 8)).?;
    defer allocator.free(bytes);
    try std.testing.expectEqualStrings("retained", bytes);
    try std.testing.expectError(error.ModuleFileTooLarge, files.read(files.context, allocator, io, "real/module.ts", 7));
    try std.testing.expectError(error.InvalidModulePath, files.read(files.context, allocator, io, "../other/real/module.ts", 8));
    for ([_][]const u8{ "./leaf.ts", "./alias/module.ts", "./escape/real/module.ts", "./hard.ts" }) |name| {
        try std.testing.expectError(error.UnsafeModulePath, port.resolve(allocator, io, "flow.ts", name));
    }
}

test "module resolver pinned files refuse a leaf replaced before nonblocking open" {
    try native();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try fixture(scratch.dir, "inside/entry.ts", "first");
    try fixture(scratch.dir, "inside/replacement.ts", "other");
    const Race = struct {
        fn open(_: ?*anyopaque, host_io: std.Io, dir: std.Io.Dir, leaf: []const u8, access: kernel.FileSystem.Access) filesystem.LeafOpener.OpenError!std.Io.File {
            dir.rename("replacement.ts", dir, leaf, host_io) catch return error.Unsupported;
            const opener = filesystem.LeafOpener.native;
            return opener.open(opener.context, host_io, dir, leaf, access);
        }
    };
    var pinned: resolver.PinnedFiles = .{ .root = scratch.dir, .leaf_opener = .{ .context = null, .open = Race.open } };
    const files = pinned.files();
    try std.testing.expectError(error.ModuleFileChanged, files.read(files.context, allocator, io, "inside/entry.ts", 5));
}

test "module resolver pinned files refuse nonregular candidates before opening" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    const posix = std.os.linux;
    const result = posix.mknodat(scratch.dir.handle, "named.ts", posix.S.IFIFO | 0o600, 0);
    try std.testing.expectEqual(posix.E.SUCCESS, posix.errno(result));
    var pinned: resolver.PinnedFiles = .{ .root = scratch.dir };
    const files = pinned.files();
    try std.testing.expectError(error.UnsafeModulePath, files.kind(files.context, io, "named.ts"));
    try std.testing.expectError(error.UnsafeModulePath, files.read(files.context, allocator, io, "named.ts", 9));
}

test "module resolver injected ports keep lexical refusal off I/O and expose package leaf count before deduplication" {
    const Fixture = struct {
        kinds: usize = 0,
        reads: usize = 0,

        fn kind(context: ?*anyopaque, _: std.Io, path: []const u8) @import("module_resolver_files.zig").Error!@import("module_resolver_files.zig").Kind {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.UnsupportedModuleFileSystem));
            self.kinds += 1;
            return if (std.mem.eql(u8, path, "impl.ts")) .file else .missing;
        }

        fn read(context: ?*anyopaque, a: std.mem.Allocator, _: std.Io, path: []const u8, maximum: usize) @import("module_resolver_files.zig").Error!?[]u8 {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.UnsupportedModuleFileSystem));
            self.reads += 1;
            if (!std.mem.eql(u8, path, "package.json")) return null;
            const bytes = "{\"imports\":{\"#alias\":[\"./impl.ts\",\"./impl.ts\"]}}";
            if (bytes.len > maximum) return error.ModuleFileTooLarge;
            return try a.dupe(u8, bytes);
        }
    };
    var fixture_data: Fixture = .{};
    const port: resolver.Resolver = .{
        .files = .{ .context = &fixture_data, .kind = Fixture.kind, .read = Fixture.read },
        .root_label = "/repo",
    };
    try refusal(port, "flow.ts", "../outside", .outside_authority);
    try std.testing.expectEqual(@as(usize, 0), fixture_data.kinds + fixture_data.reads);
    var result = try port.resolve(allocator, io, "flow.ts", "#alias");
    defer result.deinit();
    try std.testing.expectEqual(@as(usize, 2), result.package_targets);
    try std.testing.expectEqual(@as(usize, 1), result.targets.len);
    try std.testing.expectEqualStrings("impl.ts", result.targets[0]);
    try std.testing.expectEqual(@as(usize, 1), fixture_data.kinds);
    try std.testing.expectEqual(@as(usize, 1), fixture_data.reads);
}
