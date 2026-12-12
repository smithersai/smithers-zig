const std = @import("std");
const scanner = @import("module_scan.zig");
const tokens = @import("module_scan_tokens.zig");
const closure = @import("module_closure.zig");
const files = @import("module_resolver_files.zig");

const io = std.testing.io;

test "native module scanner preserves static token offsets and ignores comments and ordinary property names" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const source = "/* 🌱 */\nimport \"./alpha.js\";\nimport \"#shared\";\nimport \"node:fs\";";
    const native: scanner.Scanner = .{};
    const scanned = try native.scan(arena.allocator(), io, "/repo/flow.ts", source, false);
    try std.testing.expectEqual(@as(usize, 3), scanned.sites.len);
    try std.testing.expectEqual(@as(usize, 0), scanned.computed);
    try std.testing.expect(!scanned.unparsed);
    try std.testing.expectEqualStrings("./alpha.js", scanned.sites[0].literal);
    try std.testing.expectEqual(closure.Span{ .start = 16, .end = 28 }, scanned.sites[0].load.static);
    try std.testing.expectEqual(closure.Span{ .start = 37, .end = 46 }, scanned.sites[1].load.static);
    try std.testing.expectEqual(closure.Span{ .start = 55, .end = 64 }, scanned.sites[2].load.static);
    const other = try native.scan(arena.allocator(), io, "/repo/flow.ts",
        \\import type {T} from "./types.ts";
        \\export { sample } from "../tools.ts";
        \\const ignored = { from: "./metadata.ts", require: true };
        \\const retained = options?.require;
        \\const located = require.resolve("./path.ts");
        \\// import "./ignored.ts";
        \\const s = 'import "./also-ignored.ts"';
    , false);
    try std.testing.expectEqual(@as(usize, 2), other.sites.len);
    try std.testing.expectEqual(@as(usize, 0), other.computed);
    try std.testing.expectEqualStrings("./types.ts", other.sites[0].literal);
    try std.testing.expectEqualStrings("../tools.ts", other.sites[1].literal);
}

test "native module scanner reads regex and division across both pinned slash readings" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const native: scanner.Scanner = .{};
    for ([_][]const u8{
        "for(;;){ if (ready) break\n/'/.test(s); import(\"./helper.ts\"); /'/ }",
        "repeat: for(;;){ if (ready) continue repeat\n/'/.test(s); import(\"./helper.ts\"); /'/ }",
        "debugger\n/'/.test(s); import(\"./helper.ts\"); /'/",
        "if ((ready)) /'/.test(s); import(\"./helper.ts\"); /'/",
        "let temp: string\n/'/.test(s); import(\"./helper.ts\"); /'/",
        "const o = fn()\n/'/.test(s); import(\"./helper.ts\"); /'/",
        "const o = {}\n/'/.test(s); import(\"./helper.ts\"); /'/",
        "const half = total / 2; const s = \"import(x)\"; import(\"./helper.ts\");",
    }) |source| {
        const scan = try native.scan(arena.allocator(), io, "/repo/flow.ts", source, false);
        try std.testing.expectEqual(@as(usize, 0), scan.computed);
        try std.testing.expect(!scan.unparsed);
        try std.testing.expectEqual(@as(usize, 1), scan.sites.len);
        try std.testing.expectEqualStrings("./helper.ts", scan.sites[0].literal);
        try std.testing.expect(scan.sites[0].load == .runtime);
    }
    for ([_][]const u8{
        "const value = fn() / 2 / import(name);",
        "let count = 0; count++ / 2; import(name);",
        "class X { #return = 1; run(name) { return this.#return / import(name) / 1 } }",
        "const o = { return: 1 }; o?.return / import(name) / 1",
        "const éreturn = 2; éreturn / import(name) / 1",
        "const 𝑥return = 2; 𝑥return / import(name) / 1",
        "const \\u{65}return = 2; \\u{65}return / import(name) / 1",
        "const a\\u200Dreturn = 2; a\\u200Dreturn / import(name) / 1",
    }) |source| {
        const scan = try native.scan(arena.allocator(), io, "/repo/flow.ts", source, false);
        try std.testing.expectEqual(@as(usize, 1), scan.computed);
        try std.testing.expectEqual(@as(usize, 0), scan.sites.len);
        try std.testing.expect(!scan.unparsed);
    }
}

test "native module scanner records template interpolation and opaque loader aliases without evaluation" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const native: scanner.Scanner = .{};
    const source = "const render = `label ${inject(`inner ${require('./template.ts')}`)}`; " ++
        "const late = import(`./${name}.ts`); import(`./plain.ts`); globalThis[\"require\"]";
    const scanned = try native.scan(arena.allocator(), io, "/repo/flow.ts", source, false);
    try std.testing.expect(!scanned.unparsed);
    try std.testing.expectEqual(@as(usize, 2), scanned.computed);
    try std.testing.expectEqual(@as(usize, 2), scanned.sites.len);
    try std.testing.expectEqualStrings("./template.ts", scanned.sites[0].literal);
    try std.testing.expectEqualStrings("./plain.ts", scanned.sites[1].literal);
    const escaped = try native.scan(arena.allocator(), io, "/repo/flow.ts",
        \\import "./\uD83C\uDF31.ts";
        \\const fixed = \u{72}equire("\u002e/extra.ts")
        \\const loader = import.meta.require
        \\import mod from "node:module"
    , false);
    try std.testing.expectEqual(@as(usize, 2), escaped.computed);
    try std.testing.expectEqual(@as(usize, 3), escaped.sites.len);
    try std.testing.expectEqualStrings("./🌱.ts", escaped.sites[0].literal);
    try std.testing.expectEqualStrings("./extra.ts", escaped.sites[1].literal);
    try std.testing.expectEqualStrings("node:module", escaped.sites[2].literal);
    const bad = try native.scan(arena.allocator(), io, "/repo/flow.ts", "import './well.ts'; const open = `started ${1", false);
    try std.testing.expect(bad.unparsed);
    try std.testing.expectEqual(@as(usize, 1), bad.sites.len);
}

test "native module scanner trusts only explicit TSImportType evidence and requires an MDX compiler" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const Ports = struct {
        fn verify(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, source: []const u8) anyerror![]const u32 {
            try std.testing.expect(std.mem.startsWith(u8, source, "type T = "));
            return &.{9};
        }

        fn invalid(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, _: []const u8) anyerror![]const u32 {
            return &.{0};
        }

        fn compile(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, path: []const u8, source: []const u8) anyerror![]const u8 {
            try std.testing.expectEqualStrings("/repo/help.mdx", path);
            try std.testing.expectEqualStrings("# Example", source);
            return "import Example from './sample.ts'; export default Example;";
        }
    };
    const source = "type T = import(\"./types.ts\").Shape; const live = typeof import(\"./impl.ts\");";
    var native: scanner.Scanner = .{};
    const without = try native.scan(arena.allocator(), io, "/repo/flow.ts", source, false);
    try std.testing.expect(without.sites[0].load == .runtime);
    native.types = .{ .context = null, .erased_imports = Ports.verify };
    const approved = try native.scan(arena.allocator(), io, "/repo/flow.ts", source, false);
    try std.testing.expect(approved.sites[0].load == .pin);
    try std.testing.expect(approved.sites[1].load == .runtime);
    const js = try native.scan(arena.allocator(), io, "/repo/flow.mjs", "function f() { return flag < import(\"./sample.ts\") > 0 }", false);
    try std.testing.expect(js.sites[0].load == .runtime);
    native.types = .{ .context = null, .erased_imports = Ports.invalid };
    try std.testing.expectError(error.InvalidStaticEvidence, native.scan(arena.allocator(), io, "/repo/flow.ts", source, false));
    try std.testing.expectError(error.MissingStaticCompiler, native.scan(arena.allocator(), io, "/repo/help.mdx", "# Example", true));
    native.mdx = .{ .context = null, .compile = Ports.compile };
    const mdx = try native.scan(arena.allocator(), io, "/repo/help.mdx", "# Example", true);
    try std.testing.expect(mdx.compiled != null);
    try std.testing.expectEqualStrings("./sample.ts", mdx.sites[0].literal);
}

test "native module scanner retains source replacement and detects dynamic load through ordinary closure entry" {
    const data = "\xef\xbb\xbf/*\xf0\x9f*/\nimport \"./a.ts\"; const late = import(name);";
    const F = struct {
        fn kind(_: ?*anyopaque, _: std.Io, path: []const u8) files.Error!files.Kind {
            return if (std.mem.eql(u8, path, "a.ts")) .file else .missing;
        }

        fn read(_: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io, path: []const u8, max: usize) files.Error!?[]u8 {
            const bytes = if (std.mem.eql(u8, path, "a.ts")) "export const a = 1" else if (std.mem.eql(u8, path, "flow.ts")) data else return null;
            if (bytes.len > max) return error.ModuleFileTooLarge;
            return try allocator.dupe(u8, bytes);
        }
    };
    var native: scanner.Scanner = .{};
    const service: closure.Service = .{
        .resolver = .{ .files = .{ .context = null, .kind = F.kind, .read = F.read }, .root_label = "/repo" },
        .analyzer = native.analyzer(),
        .digest = .standard,
    };
    var snapshot = try service.measure(std.testing.allocator, io, "flow.ts", null);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings(data, snapshot.modules[0].bytes);
    try std.testing.expectEqualStrings("/*\xef\xbf\xbd*/\nimport \"./a.ts\"; const late = import(name);", snapshot.modules[0].source);
    try std.testing.expectEqual(@as(u32, 13), snapshot.modules[0].links[0].start);
    try std.testing.expectEqual(@as(u32, 21), snapshot.modules[0].links[0].end);
    try std.testing.expectEqual(@as(usize, 1), snapshot.issues[0].reason.computed);
    try std.testing.expectError(error.UnpinnableModuleClosure, snapshot.detached(.null));
}

test "native module scanner bounds tokens and reports unsupported string evidence explicitly" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const native: scanner.Scanner = .{ .max_tokens = 6 };
    try std.testing.expectError(error.ScannerLimit, native.scan(arena.allocator(), io, "flow.ts", "const a = 1; const b = 2;", false));
    try std.testing.expectError(error.InvalidStaticSource, native.scan(arena.allocator(), io, "flow.ts", "\xff", false));
    const invalid = try native.scan(arena.allocator(), io, "flow.ts", "import './\\uD800.ts'", false);
    try std.testing.expect(invalid.unparsed);
    try std.testing.expectEqual(@as(usize, 0), invalid.sites.len);
    const private = try tokens.tokenize(arena.allocator(), io, "#p a\\u0062", .likely, 6);
    try std.testing.expectEqualStrings("#p", private.items[0].value);
    try std.testing.expectEqualStrings("ab", private.items[1].value);
    try std.testing.expect(private.items[1].escaped);
}

test "native module scanner marks mixed JSX grammar unparsed and preserves preceding static evidence" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const native: scanner.Scanner = .{};
    const combined = try native.scan(arena.allocator(), io, "/repo/flow.tsx", "import './view.ts'; const view = <Card>{title}</Card>;", false);
    try std.testing.expect(combined.unparsed);
    try std.testing.expectEqualStrings("./view.ts", combined.sites[0].literal);
    const plain_tsx = try native.scan(arena.allocator(), io, "/repo/flow.tsx", "import './view.ts';", false);
    try std.testing.expect(!plain_tsx.unparsed);
}
