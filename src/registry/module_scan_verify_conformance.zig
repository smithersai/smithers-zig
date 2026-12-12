const std = @import("std");
const builtin = @import("builtin");
const closure = @import("module_closure.zig");
const resolver = @import("module_resolver.zig");
const scanner = @import("module_scan.zig");
const verify = @import("module_scan_verify.zig");
const model = @import("execution_snapshot_publish_model.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;

test "native module verifier checks every link span and replays relative target precedence from retained membership" {
    const path = "/repo/flows/main.ts";
    const source = "/* 🌱 */\nimport \"./helper.js\";\nexport * from \"./pkg\";";
    const adapter: verify.Verifier = .{};
    var first = [_]model.Link{
        .{ .start = 16, .end = 29, .target = "/repo/flows/helper.ts" },
        .{ .start = 45, .end = 52, .target = "/repo/flows/pkg/index.ts" },
    };
    var modules = [_]model.Module{
        .{ .path = path, .source = source, .bytes = "\xef\xbb\xbf" ++ source, .links = &first },
        .{ .path = "/repo/flows/helper.ts", .source = "", .bytes = "" },
        .{ .path = "/repo/flows/helper.tsx", .source = "", .bytes = "" },
        .{ .path = "/repo/flows/pkg/index.ts", .source = "", .bytes = "" },
        .{ .path = "/repo/flows/helper.js", .source = "", .bytes = "" },
    };
    try adapter.verify(allocator, io, true, path, modules[0..4]);
    try std.testing.expectError(error.CompilationChanged, adapter.verify(allocator, io, true, path, &modules));
    first[0].target = "/repo/flows/helper.js";
    try adapter.verify(allocator, io, true, path, &modules);
    first[0].start -= 1;
    try std.testing.expectError(error.CompilationChanged, adapter.verify(allocator, io, true, path, &modules));
    first[0].start += 1;
    first[0].target = "/repo/flows/helper.tsx";
    try std.testing.expectError(error.CompilationChanged, adapter.verify(allocator, io, true, path, modules[0..4]));
    first[0].target = "/repo/flows/helper.ts";
    modules[0].links = first[0..1];
    try std.testing.expectError(error.CompilationChanged, adapter.verify(allocator, io, true, path, modules[0..4]));
    modules[0].links = &first;
    try std.testing.expectError(error.CompilationChanged, adapter.verify(allocator, io, true, "/repo/absent.ts", modules[0..4]));
}

test "native module verifier requires mapped links at the static sites and only to verified membership" {
    const entry = "/repo/flow.ts";
    const body = "import \"#alias\"; import \"effect\"; import \"./not-retained.ts\";";
    const helper = "/repo/helper.ts";
    const adapter: verify.Verifier = .{};
    var links = [_]model.Link{
        .{ .start = 7, .end = 15, .target = helper },
        .{ .start = 24, .end = 32, .target = helper },
    };
    var modules = [_]model.Module{
        .{ .path = entry, .bytes = body, .source = body, .links = links[0..1] },
        .{ .path = helper, .bytes = "", .source = "" },
    };
    // The snapshot never consults package.json. The retained target and exact
    // span are the evidence for #alias. Missing relative membership has no link.
    try adapter.verify(allocator, io, true, entry, &modules);
    links[0].target = "/repo/absent.ts";
    try std.testing.expectError(error.CompilationChanged, adapter.verify(allocator, io, true, entry, &modules));
    links[0].target = helper;
    modules[0].links = &links;
    try std.testing.expectError(error.CompilationChanged, adapter.verify(allocator, io, true, entry, &modules));
    modules[0].links = &.{};
    try std.testing.expectError(error.CompilationChanged, adapter.verify(allocator, io, true, entry, &modules));
}

test "native module verifier requires injected MDX evidence for module records and preserves raw Markdown text" {
    const entry = "/repo/help.mdx";
    const raw = "# Example 🌱\n";
    const source = "import Item from './item.ts'; export default Item;";
    const helper = "/repo/item.ts";
    const Compiler = struct {
        calls: usize = 0,
        replacement: ?[]const u8 = null,

        fn compile(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, name: []const u8, bytes: []const u8) anyerror![]const u8 {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.MissingStaticCompiler));
            try std.testing.expectEqualStrings(entry, name);
            try std.testing.expectEqualStrings(raw, bytes);
            self.calls += 1;
            return self.replacement orelse source;
        }
    };
    var compiler: Compiler = .{};
    var adapter: verify.Verifier = .{};
    var modules = [_]model.Module{
        .{ .path = entry, .bytes = "\xef\xbb\xbf" ++ raw, .source = source, .links = &.{.{ .start = 17, .end = 28, .target = helper }} },
        .{ .path = helper, .bytes = "", .source = "" },
    };
    try std.testing.expectError(error.MissingStaticCompiler, adapter.verify(allocator, io, true, entry, &modules));
    adapter.scan_source.mdx = .{ .context = &compiler, .compile = Compiler.compile };
    try adapter.verify(allocator, io, true, entry, &modules);
    try std.testing.expectEqual(@as(usize, 1), compiler.calls);
    compiler.replacement = "export const changed = true;";
    try std.testing.expectError(error.CompilationChanged, adapter.verify(allocator, io, true, entry, &modules));
    modules[0].source = raw;
    try std.testing.expectError(error.CompilationChanged, adapter.verify(allocator, io, false, entry, modules[0..1]));
    modules[0].links = &.{};
    try adapter.verify(allocator, io, false, entry, modules[0..1]);
    try std.testing.expectEqual(@as(usize, 2), compiler.calls);
}

test "native module verifier validates canonical bounded member labels and decoded source" {
    const entry = "/repo/help.ts";
    var adapter: verify.Verifier = .{};
    var modules = [_]model.Module{
        .{ .path = entry, .bytes = "// \xf0\x9f\n", .source = "// \xef\xbf\xbd\n" },
        .{ .path = "/repo/mirror/../help.ts", .bytes = "", .source = "" },
    };
    try adapter.verify(allocator, io, true, entry, modules[0..1]);
    try std.testing.expectError(error.CompilationChanged, adapter.verify(allocator, io, true, entry, &modules));
    modules[0].source = "// forged";
    try std.testing.expectError(error.CompilationChanged, adapter.verify(allocator, io, true, entry, modules[0..1]));
    adapter.limits.raw_bytes = 3;
    try std.testing.expectError(error.SnapshotLimit, adapter.verify(allocator, io, true, entry, modules[0..1]));
}

test "native module verifier composes native scanner through physical snapshot publication and restore" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const artifacts = @import("../artifacts.zig");
    const publication = @import("execution_snapshot_publish.zig");
    const restore = @import("execution_snapshot_restore.zig");
    const lease = @import("snapshot_lease.zig");
    const entry = "/repo/flow.ts";
    const entry_source = "import \"./helper.ts\";";
    const helper = "export const demo = 1;";
    const Lockfiles = struct {
        fn measure(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io) anyerror![64]u8 {
            return "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945".*;
        }
    };
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.writeFile(io, .{ .sub_path = "flow.ts", .data = entry_source });
    try scratch.dir.writeFile(io, .{ .sub_path = "helper.ts", .data = helper });
    try scratch.dir.createDir(io, "executions", .default_dir);
    const indexes = try scratch.dir.openDir(io, "executions", .{ .follow_symlinks = false });
    defer indexes.close(io);
    const runtime = artifacts.runtime(io, .standard);
    var objects = try artifacts.filesystem.FileStore.open(runtime, scratch.dir, "objects", .{});
    defer objects.deinit(runtime);
    var fs: resolver.PinnedFiles = .{ .root = scratch.dir };
    var analyzer: scanner.Scanner = .{};
    const service: closure.Service = .{
        .resolver = .{ .files = fs.files(), .root_label = "/repo" },
        .analyzer = analyzer.analyzer(),
        .digest = .standard,
    };
    var captured = try service.measure(allocator, io, "flow.ts", null);
    defer captured.deinit();
    const declaration =
        \\{{"name":"task","description":"Detached verification fixture",
        \\ "body":{{"_tag":"Module","path":"{s}","contentDigest":"{s}","imports":[{{"path":"{s}","contentDigest":"{s}"}}]}},
        \\ "input":{{"_tag":"None"}},"output":{{"_tag":"None"}},"model":{{"_tag":"None"}},"flows":[],"capabilities":[],
        \\ "effects":{{"reads":[],"writes":[],"mode":"hermetic","onConflict":"serialize","tier":"sealed"}},
        \\ "placement":{{"_tag":"None"}},"modelInvocable":true,"path":"{s}","frontmatter":{{}},
        \\ "provenance":{{"source":"project","root":"/repo"}}}}
    ;
    const json = try std.fmt.allocPrint(allocator, declaration, .{
        entry, &captured.entry_digest, captured.imports[0].path, &captured.imports[0].digest, entry,
    });
    defer allocator.free(json);
    const wire = try std.json.parseFromSlice(std.json.Value, allocator, json, .{});
    defer wire.deinit();
    var held: lease.Service = .{ .root = indexes, .entropy = .system };
    var verify_detached: verify.Verifier = .{};
    const writer: publication.Publisher = .{
        .executions = indexes,
        .store = objects.store(),
        .runtime = runtime,
        .digest = .standard,
        .lockfiles = .{ .context = null, .measure = Lockfiles.measure },
        .validator = verify_detached.validator(),
        .lease = held.asPublisherLease(),
        .random = .system,
    };
    const receipt = switch (try writer.pin(allocator, try captured.detached(wire.value))) {
        .ok => |stored| stored,
        .failure => |failure| return failure.cause orelse error.UnexpectedPublicationFailure,
    };
    try scratch.dir.deleteFile(io, "flow.ts");
    try scratch.dir.deleteFile(io, "helper.ts");
    const reader: restore.Restorer = .{
        .reader = .{ .executions = indexes, .store = objects.store(), .runtime = runtime, .digest = .standard },
        .lockfiles = writer.lockfiles,
        .validator = writer.validator,
    };
    var restored = switch (try reader.restore(allocator, &receipt.execution)) {
        .ok => |value| value,
        .failure => |failure| return failure.cause orelse error.UnexpectedRestoreFailure,
    };
    defer restored.deinit();
    try std.testing.expectEqualStrings(entry_source, restored.bytes);
    try std.testing.expectEqualStrings("/repo/helper.ts", restored.modules[0].links[0].target);
}
