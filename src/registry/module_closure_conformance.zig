const std = @import("std");
const builtin = @import("builtin");
const closure = @import("module_closure.zig");
const resolver = @import("module_resolver.zig");
const files = @import("module_resolver_files.zig");
const crypto = @import("../crypto.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;

const Fixture = struct {
    const File = struct { path: []const u8, bytes: []const u8 };
    const Parsed = struct { path: []const u8, bytes: []const u8, compile: bool = false, analysis: closure.Analysis };
    entries: []const File,
    responses: []const Parsed,
    cursor: usize = 0,
    reads: usize = 0,
    kinds: usize = 0,

    fn service(self: *Fixture) closure.Service {
        return .{
            .resolver = .{ .root_label = "/repo", .files = .{ .context = self, .kind = kind, .read = read } },
            .analyzer = .{ .context = self, .inspect = inspect },
            .digest = .standard,
        };
    }

    fn kind(context: ?*anyopaque, _: std.Io, path: []const u8) files.Error!files.Kind {
        const self: *Fixture = @ptrCast(@alignCast(context orelse return error.UnsupportedModuleFileSystem));
        self.kinds += 1;
        for (self.entries) |file| {
            if (std.mem.eql(u8, path, file.path)) return .file;
            if (std.mem.startsWith(u8, file.path, path) and file.path.len > path.len and file.path[path.len] == '/') return .directory;
        }
        return .missing;
    }

    fn read(context: ?*anyopaque, a: std.mem.Allocator, _: std.Io, path: []const u8, limit: usize) files.Error!?[]u8 {
        const self: *Fixture = @ptrCast(@alignCast(context orelse return error.UnsupportedModuleFileSystem));
        self.reads += 1;
        for (self.entries) |file| {
            if (!std.mem.eql(u8, path, file.path)) continue;
            if (file.bytes.len > limit) return error.ModuleFileTooLarge;
            return try a.dupe(u8, file.bytes);
        }
        return null;
    }

    fn inspect(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, path: []const u8, bytes: []const u8, compile: bool) anyerror!closure.Analysis {
        const self: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidFixture));
        if (self.cursor >= self.responses.len) return error.UnexpectedCompilerCall;
        const response = self.responses[self.cursor];
        self.cursor += 1;
        try std.testing.expectEqualStrings(response.path, path);
        try std.testing.expectEqualStrings(response.bytes, bytes);
        try std.testing.expectEqual(response.compile, compile);
        return response.analysis;
    }
};

test "static module closure retains measured graph in BFS order with exact UTF-16 links and sorted digest pins" {
    const entry = "/* 🌱 */\nimport \"./alpha.js\";\nimport \"#shared\";\nimport \"node:fs\";";
    const alpha = "import \"../shared/tool.ts\"; export {};";
    const tool = "export { value } from \"../flows/task.ts\";";
    var state: Fixture = .{
        .entries = &.{
            .{ .path = "flows/task.ts", .bytes = "\xef\xbb\xbf" ++ entry },
            .{ .path = "flows/alpha.ts", .bytes = alpha },
            .{ .path = "shared/tool.ts", .bytes = tool },
            .{ .path = "package.json", .bytes = "{\"imports\":{\"#shared\":\"./shared/tool.ts\"}}" },
        },
        .responses = &.{
            .{ .path = "/repo/flows/task.ts", .bytes = entry, .analysis = .{ .sites = &.{
                .{ .literal = "./alpha.js", .load = .{ .static = .{ .start = 16, .end = 28 } } },
                .{ .literal = "#shared", .load = .{ .static = .{ .start = 37, .end = 46 } } },
                .{ .literal = "node:fs", .load = .{ .static = .{ .start = 55, .end = 64 } } },
            } } },
            .{ .path = "/repo/flows/alpha.ts", .bytes = alpha, .analysis = .{ .sites = &.{
                .{ .literal = "../shared/tool.ts", .load = .{ .static = .{ .start = 7, .end = 26 } } },
            } } },
            .{ .path = "/repo/shared/tool.ts", .bytes = tool, .analysis = .{ .sites = &.{
                .{ .literal = "../flows/task.ts", .load = .{ .static = .{ .start = 22, .end = 40 } } },
            } } },
        },
    };
    const expected = try crypto.Digest.standard.digest("\xef\xbb\xbf" ++ entry);
    var snapshot = try state.service().measure(allocator, io, "flows/task.ts", expected);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 3), state.cursor);
    try std.testing.expectEqual(expected, snapshot.entry_digest);
    try std.testing.expectEqualStrings(entry, snapshot.modules[0].source);
    try std.testing.expectEqualStrings("\xef\xbb\xbf" ++ entry, snapshot.modules[0].bytes);
    try std.testing.expectEqualStrings("/repo/flows/alpha.ts", snapshot.modules[0].links[0].target);
    try std.testing.expectEqualStrings("/repo/shared/tool.ts", snapshot.modules[0].links[1].target);
    try std.testing.expectEqualStrings("/repo/flows/task.ts", snapshot.modules[2].links[0].target);
    try std.testing.expectEqual(@as(usize, 2), snapshot.imports.len);
    try std.testing.expectEqualStrings("../shared/tool.ts", snapshot.imports[0].path);
    try std.testing.expectEqualStrings("alpha.ts", snapshot.imports[1].path);
    try std.testing.expectEqualStrings("b9560449c6efacdf260df52f50d40d6b87597f13f2a91117abb666e5647f2cee", &snapshot.imports[0].digest);
    try std.testing.expectEqualStrings("7c6ad49c43e3db8e0ce2b3f7e90c9a8ac16cc94a9a6823b21ea9efecddee7f6d", &snapshot.imports[1].digest);
    try std.testing.expectEqualStrings("node:fs", snapshot.host_imports[0]);
    try std.testing.expectEqual(@as(usize, 0), snapshot.issues.len);
    const detached = try snapshot.detached(.null);
    try std.testing.expectEqualStrings("/repo/flows/task.ts", detached.entry);
    try std.testing.expectEqual(@as(usize, 3), detached.modules.len);
}

test "static module closure retains source but withholds ambiguous maps and computed or runtime project loads" {
    const text = "import \"#multi\"; import \"alias\"; import(\"./part.ts\");";
    const part = "export const n=1;";
    var state: Fixture = .{
        .entries = &.{
            .{ .path = "flow.ts", .bytes = text },
            .{ .path = "part.ts", .bytes = part },
            .{ .path = "package.json", .bytes = "{\"imports\":{\"#multi\":[\"./part.ts\",\"./part.ts\"]}}" },
            .{ .path = "tsconfig.json", .bytes = "{\"compilerOptions\":{\"paths\":{\"alias\":[\"./part.ts\"]}}}" },
        },
        .responses = &.{
            .{ .path = "/repo/flow.ts", .bytes = text, .analysis = .{ .computed = 1, .sites = &.{
                .{ .literal = "#multi", .load = .{ .static = .{ .start = 7, .end = 15 } } },
                .{ .literal = "alias", .load = .{ .static = .{ .start = 24, .end = 31 } } },
                .{ .literal = "./part.ts", .load = .runtime },
            } } },
            .{ .path = "/repo/part.ts", .bytes = part, .analysis = .{} },
        },
    };
    var snapshot = try state.service().measure(allocator, io, "flow.ts", null);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 2), snapshot.modules.len);
    try std.testing.expectEqual(@as(usize, 0), snapshot.modules[0].links.len);
    try std.testing.expectEqual(@as(usize, 4), snapshot.issues.len);
    try std.testing.expectEqual(@as(usize, 1), snapshot.issues[0].reason.computed);
    try std.testing.expect(snapshot.issues[1].reason == .ambiguous_package_import);
    try std.testing.expect(snapshot.issues[2].reason == .mapped_static_alias);
    try std.testing.expect(snapshot.issues[3].reason == .runtime_project_module);
    try std.testing.expectError(error.UnpinnableModuleClosure, snapshot.detached(.null));
}

test "static module closure verifies approved hash before inspection and bounds total probing" {
    const text = "import \"missing\"";
    var state: Fixture = .{
        .entries = &.{.{ .path = "flow.ts", .bytes = text }},
        .responses = &.{.{ .path = "/repo/flow.ts", .bytes = text, .analysis = .{ .sites = &.{
            .{ .literal = "missing", .load = .{ .static = .{ .start = 7, .end = 16 } } },
        } } }},
    };
    var service = state.service();
    try std.testing.expectError(error.EntryDigestChanged, service.measure(allocator, io, "flow.ts", @splat('0')));
    try std.testing.expectEqual(@as(usize, 0), state.cursor);
    try std.testing.expectError(error.EntryUnavailable, service.measure(allocator, io, "absent.ts", null));
    try std.testing.expectEqual(@as(usize, 0), state.cursor);
    service.limits.io_operations = 1;
    const previous = state.reads;
    try std.testing.expectError(error.ModuleClosureLimit, service.measure(allocator, io, "flow.ts", null));
    try std.testing.expectEqual(previous + 1, state.reads);
    try std.testing.expectEqual(@as(usize, 0), state.kinds);
}

test "static module closure hands trusted MDX compiler text and captures optional declaration from real files" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    const entry = "import \"./prompt.mdx\";\n";
    const prompt = "# Greeting\n";
    const compiled = "export default \"Greeting\";\n";
    const declaration = "export declare const language: string;";
    try scratch.dir.writeFile(io, .{ .sub_path = "flow.ts", .data = entry });
    try scratch.dir.writeFile(io, .{ .sub_path = "prompt.mdx", .data = prompt });
    try scratch.dir.writeFile(io, .{ .sub_path = "prompt.d.mdx.ts", .data = declaration });
    var pinned: resolver.PinnedFiles = .{ .root = scratch.dir };
    var state: Fixture = .{ .entries = &.{}, .responses = &.{
        .{ .path = "/repo/flow.ts", .bytes = entry, .analysis = .{ .sites = &.{
            .{ .literal = "./prompt.mdx", .load = .{ .static = .{ .start = 7, .end = 21 } } },
        } } },
        .{ .path = "/repo/prompt.mdx", .bytes = prompt, .compile = true, .analysis = .{ .compiled = compiled } },
        .{ .path = "/repo/prompt.d.mdx.ts", .bytes = declaration, .analysis = .{} },
    } };
    var service = state.service();
    service.resolver.files = pinned.files();
    var snapshot = try service.measure(allocator, io, "flow.ts", null);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 3), state.cursor);
    try std.testing.expectEqualStrings(prompt, snapshot.modules[1].bytes);
    try std.testing.expectEqualStrings(compiled, snapshot.modules[1].source);
    try std.testing.expectEqualStrings("prompt.d.mdx.ts", snapshot.imports[0].path);
    try std.testing.expectEqual(try crypto.Digest.standard.digest(prompt), snapshot.imports[1].digest);
}

test "static module closure uses TextDecoder replacement without changing digest and rejects split surrogate ranges" {
    const invalid = "\xef\xbb\xbf\xe0\xa0.\xed\xa0\x80\xf0\x9f";
    const decoded = "\xef\xbf\xbd.\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd";
    const split = "🌱\"./a\"";
    var state: Fixture = .{ .entries = &.{
        .{ .path = "flow.ts", .bytes = invalid },
        .{ .path = "other.ts", .bytes = split },
    }, .responses = &.{
        .{ .path = "/repo/flow.ts", .bytes = decoded, .analysis = .{} },
        .{ .path = "/repo/other.ts", .bytes = split, .analysis = .{ .sites = &.{
            .{ .literal = "./a", .load = .{ .static = .{ .start = 1, .end = 7 } } },
        } } },
    } };
    var snapshot = try state.service().measure(allocator, io, "flow.ts", null);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings(decoded, snapshot.modules[0].source);
    try std.testing.expectEqual(try crypto.Digest.standard.digest(invalid), snapshot.entry_digest);
    try std.testing.expectError(error.InvalidStaticAnalysis, state.service().measure(allocator, io, "other.ts", null));
}

test "static module closure publishes measured modules to physical CAS and restores exact detached source" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const artifacts = @import("../artifacts.zig");
    const descriptor = @import("descriptor.zig");
    const publisher = @import("execution_snapshot_publish.zig");
    const leases = @import("snapshot_lease.zig");
    const restorer = @import("execution_snapshot_restore.zig");
    const source = "/* 🌱 */\nimport \"./helper.ts\";\n";
    const body = "export const n = 7;\n";
    const locks = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945".*;
    const absolute_entry = "/repo/flows/task/flow.ts";
    const absolute_helper = "/repo/flows/task/helper.ts";
    const Adapters = struct {
        fn lockfiles(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io) anyerror![64]u8 {
            return locks;
        }

        fn validate(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: descriptor.Descriptor, path: []const u8, modules: []const publisher.Module) anyerror!void {
            try std.testing.expectEqualStrings(absolute_entry, path);
            try std.testing.expectEqual(@as(usize, 2), modules.len);
            for (modules) |record| {
                if (std.mem.eql(u8, record.path, absolute_entry)) {
                    try std.testing.expectEqualStrings(source, record.source);
                    try std.testing.expectEqual(@as(usize, 1), record.links.len);
                    try std.testing.expectEqual(@as(u32, 16), record.links[0].start);
                    try std.testing.expectEqual(@as(u32, 29), record.links[0].end);
                    try std.testing.expectEqualStrings(absolute_helper, record.links[0].target);
                } else {
                    try std.testing.expectEqualStrings(absolute_helper, record.path);
                    try std.testing.expectEqualStrings(body, record.source);
                    try std.testing.expectEqual(@as(usize, 0), record.links.len);
                }
            }
        }
    };
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDirPath(io, "flows/task");
    try scratch.dir.createDir(io, "executions", .default_dir);
    try scratch.dir.writeFile(io, .{ .sub_path = "flows/task/flow.ts", .data = source });
    try scratch.dir.writeFile(io, .{ .sub_path = "flows/task/helper.ts", .data = body });
    const execution_dir = try scratch.dir.openDir(io, "executions", .{ .follow_symlinks = false });
    defer execution_dir.close(io);
    const runtime = artifacts.runtime(io, .standard);
    var objects = try artifacts.filesystem.FileStore.open(runtime, scratch.dir, "objects", .{});
    defer objects.deinit(runtime);
    var pinned: resolver.PinnedFiles = .{ .root = scratch.dir };
    var fixture: Fixture = .{ .entries = &.{}, .responses = &.{
        .{ .path = absolute_entry, .bytes = source, .analysis = .{ .sites = &.{
            .{ .literal = "./helper.ts", .load = .{ .static = .{ .start = 16, .end = 29 } } },
        } } },
        .{ .path = absolute_helper, .bytes = body, .analysis = .{} },
    } };
    var measurement = fixture.service();
    measurement.resolver.files = pinned.files();
    var measured = try measurement.measure(allocator, io, "flows/task/flow.ts", null);
    defer measured.deinit();
    const declaration =
        \\{{"name":"task","description":"Pinned loader fixture",
        \\ "body":{{"_tag":"Module","path":"{s}","contentDigest":"{s}","imports":[{{"path":"{s}","contentDigest":"{s}"}}]}},
        \\ "input":{{"_tag":"None"}},"output":{{"_tag":"None"}},"model":{{"_tag":"None"}},"flows":[],"capabilities":[],
        \\ "effects":{{"reads":[],"writes":[],"mode":"hermetic","onConflict":"serialize","tier":"sealed"}},
        \\ "placement":{{"_tag":"None"}},"modelInvocable":true,"path":"{s}","frontmatter":{{}},
        \\ "provenance":{{"source":"project","root":"/repo/flows"}},
        \\ "lockfiles":{{"root":"..","digest":"{s}"}}}}
    ;
    const json = try std.fmt.allocPrint(allocator, declaration, .{
        absolute_entry,              &measured.entry_digest, measured.imports[0].path,
        &measured.imports[0].digest, absolute_entry,         &locks,
    });
    defer allocator.free(json);
    const wire = try std.json.parseFromSlice(std.json.Value, allocator, json, .{});
    defer wire.deinit();
    var lease: leases.Service = .{ .root = execution_dir, .entropy = .system };
    const write: publisher.Publisher = .{
        .executions = execution_dir,
        .store = objects.store(),
        .runtime = runtime,
        .digest = .standard,
        .lockfiles = .{ .context = null, .measure = Adapters.lockfiles },
        .validator = .{ .context = null, .verify = Adapters.validate },
        .lease = lease.asPublisherLease(),
        .random = .system,
    };
    const result = try write.pin(allocator, try measured.detached(wire.value));
    switch (result) {
        .ok => |receipt| {
            const read: restorer.Restorer = .{
                .reader = .{ .executions = execution_dir, .store = objects.store(), .runtime = runtime, .digest = .standard },
                .lockfiles = write.lockfiles,
                .validator = write.validator,
            };
            var restored = (try read.restore(allocator, &receipt.execution)).ok;
            defer restored.deinit();
            try std.testing.expectEqualStrings(source, restored.bytes);
            try std.testing.expectEqualStrings(absolute_entry, restored.entry);
        },
        .failure => |failure| return failure.cause orelse error.UnexpectedPublicationFailure,
    }
}
