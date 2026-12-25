//! Build graph and index projections from native package declarations.
const std = @import("std");
const targets = @import("targets.zig");
const json = @import("rpc/json.zig");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

pub const max_manifest_bytes = 4 * 1024 * 1024;
pub const Command = enum { graph, index };
pub const Format = enum { text, mermaid, json, json_mermaid };

const Manifest = struct { version: u8 = 1, current_package: ?[]const u8 = null, packages: []const targets.Package };
const Edge = struct { from: []const u8, to: []const u8, kind: []const u8 };
const Row = struct {
    label: []const u8,
    target: []const u8,
    kinds: []const targets.Kind,
    summary: ?[]const u8,
    featured: bool,
    refusal: ?[]const u8,

    pub fn jsonStringify(row: Row, stream: *std.json.Stringify) Writer.Error!void {
        try stream.beginObject();
        try stream.objectField("label");
        try stream.write(row.label);
        try stream.objectField("target");
        try stream.write(row.target);
        try stream.objectField("kinds");
        try stream.write(row.kinds);
        if (row.summary) |summary| {
            try stream.objectField("summary");
            try stream.write(summary);
        }
        if (row.featured) {
            try stream.objectField("featured");
            try stream.write(true);
        }
        if (row.refusal) |refusal| {
            try stream.objectField("refusal");
            try stream.write(refusal);
        }
        try stream.endObject();
    }
};

pub fn write(allocator: Allocator, output: *Writer, bytes: []const u8, command: Command, pattern: []const u8, format: Format) !void {
    try json.preflight(allocator, bytes, .{ .max_frame = max_manifest_bytes, .max_depth = 24, .max_tokens = 200_000 });
    const manifest = try std.json.parseFromSlice(Manifest, allocator, bytes, .{});
    defer manifest.deinit();
    if (manifest.value.version != 1) return error.UnsupportedManifestVersion;
    try validateManifest(manifest.value);

    var index = try targets.PackageIndex.init(allocator, manifest.value.packages);
    defer index.deinit();
    const selected = try index.resolve(allocator, pattern, manifest.value.current_package);
    defer allocator.free(selected);
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const rows = try scratch.alloc(Row, selected.len);
    const roots = try scratch.alloc([]const u8, selected.len);
    var edges: std.ArrayList(Edge) = .empty;

    for (selected, rows, roots) |target, *row, *root| {
        row.* = try projection(scratch, target);
        root.* = target.label;
        if (command == .index) continue;
        const dependencies = try index.edgesFor(allocator, target, null);
        defer allocator.free(dependencies);
        if (dependencies.len > 200_000 - edges.items.len) return error.ResourceLimit;
        for (dependencies) |dependency| {
            if (dependency.kind == .key_only) continue;
            try edges.append(scratch, .{ .from = target.label, .to = dependency.target.label, .kind = @tagName(dependency.kind) });
        }
    }
    if (command == .index) {
        if (format == .mermaid or format == .json_mermaid) return error.InvalidFormat;
        if (format == .json) {
            try std.json.Stringify.value(.{ .pattern = pattern, .targets = rows }, .{}, output);
            return output.writeByte('\n');
        }
        for (rows) |row| {
            try output.print("{s}\t{s}", .{ row.label, row.target });
            if (row.summary) |summary| try output.print("\t{s}", .{summary});
            try output.writeByte('\n');
        }
        return;
    }

    const mermaid = format == .mermaid or format == .json_mermaid;
    if (format == .text or format == .mermaid) {
        try render(scratch, output, rows, edges.items, mermaid);
        return output.writeByte('\n');
    }
    var graph: Writer.Allocating = .init(scratch);
    defer graph.deinit();
    try render(scratch, &graph.writer, rows, edges.items, mermaid);
    try std.json.Stringify.value(.{
        .pattern = pattern,
        .format = if (mermaid) "mermaid" else "text",
        .graph = graph.written(),
        .roots = roots,
        .targets = rows,
        .edges = edges.items,
        .warnings = @as([]const []const u8, &.{}),
    }, .{}, output);
    try output.writeByte('\n');
}

fn validateManifest(manifest: Manifest) error{InvalidManifest}!void {
    if (manifest.current_package) |value| if (!displayable(value)) return error.InvalidManifest;
    for (manifest.packages) |package| {
        if (!displayable(package.path)) return error.InvalidManifest;
        for (package.targets) |target| {
            if (target.rule) |rule| if (rule.len == 0 or !displayable(rule)) return error.InvalidManifest;
            if (target.summary) |summary| if (!displayable(summary)) return error.InvalidManifest;
        }
    }
}

fn displayable(value: []const u8) bool {
    const view = std.unicode.Utf8View.init(value) catch return false;
    var cursor = view.iterator();
    while (cursor.nextCodepoint()) |point| {
        switch (point) {
            0...31, 0x7f...0x9f, 0x061c, 0x200e, 0x200f, 0x202a...0x202e, 0x2066...0x2069 => return false,
            else => {},
        }
    }
    return true;
}

fn projection(allocator: Allocator, target: *const targets.IndexedTarget) Allocator.Error!Row {
    const kinds = try allocator.alloc(targets.Kind, target.kinds.count());
    var iterator = target.kinds.iterator();
    for (kinds) |*kind| kind.* = iterator.next().?;
    return .{
        .label = target.label,
        .target = target.rule,
        .kinds = kinds,
        .summary = target.summary,
        .featured = target.featured,
        .refusal = if (target.refused) "Target refused by its declaration" else null,
    };
}

fn render(allocator: Allocator, output: *Writer, rows: []const Row, edges: []const Edge, mermaid: bool) (Allocator.Error || Writer.Error)!void {
    if (mermaid) {
        var named: std.StringHashMapUnmanaged(void) = .empty;
        defer named.deinit(allocator);
        try output.writeAll("flowchart LR");
        for (rows) |row| {
            try named.put(allocator, row.label, {});
            try output.writeAll("\n  ");
            try mermaidId(output, row.label);
            try output.writeAll("[\"");
            try caption(output, row.label);
            try output.writeAll("\\n");
            try caption(output, row.target);
            if (row.refusal) |refusal| {
                try output.writeAll("\\nrefused: ");
                try caption(output, refusal);
            }
            try output.writeAll("\"]");
        }
        // Name dependencies outside the selection. The pinned renderer leaves them undeclared,
        // and a diagram then shows their encoded ids.
        for (edges) |edge| {
            if ((try named.getOrPut(allocator, edge.to)).found_existing) continue;
            try output.writeAll("\n  ");
            try mermaidId(output, edge.to);
            try output.writeAll("[\"");
            try caption(output, edge.to);
            try output.writeAll("\"]");
        }
        for (edges) |edge| {
            try output.writeAll("\n  ");
            try mermaidId(output, edge.from);
            try output.print(" -->|{s}| ", .{edge.kind});
            try mermaidId(output, edge.to);
        }
        return;
    }
    var next: usize = 0;
    for (rows, 0..) |row, position| {
        if (position > 0) try output.writeByte('\n');
        try output.writeAll(row.label);
        if (row.refusal) |refusal| try output.print(" (refused: {s})", .{refusal});
        while (next < edges.len and std.mem.eql(u8, edges[next].from, row.label)) : (next += 1) {
            const edge = edges[next];
            try output.print("\n  -{s}-> {s}", .{ edge.kind, edge.to });
        }
    }
}

fn mermaidId(output: *Writer, label: []const u8) Writer.Error!void {
    try output.writeAll("n_");
    for (label) |byte| try output.writeAll(&std.fmt.hex(byte));
}

fn caption(output: *Writer, text: []const u8) Writer.Error!void {
    for (text) |byte| switch (byte) {
        '&' => try output.writeAll("&amp;"),
        '"' => try output.writeAll("&quot;"),
        '<' => try output.writeAll("&lt;"),
        '>' => try output.writeAll("&gt;"),
        '\\' => try output.writeAll("&#92;"),
        else => try output.writeByte(byte),
    };
}

test "target graph projects ordered data and gate edges without executing declarations" {
    const allocator = std.testing.allocator;
    const manifest =
        \\{"version":1,"current_package":"app","packages":[
        \\  {"path":"app","targets":[{"name":"test","rule":"ZigTest","kinds":["test"],"dependencies":[
        \\    {"pattern":"//lib:compile"},{"pattern":":lint","kind":"gates"},{"pattern":":lint","kind":"key_only"}
        \\  ]},{"name":"lint","rule":"ZigFmt","kinds":["lint"]}]},
        \\  {"path":"lib","targets":[{"name":"compile","rule":"ZigBuild","kinds":["build"]}]}]}
    ;
    var output: Writer.Allocating = .init(allocator);
    defer output.deinit();
    try write(allocator, &output.writer, manifest, .graph, ":test", .json_mermaid);
    const parsed = try json.parse(allocator, output.written(), .{});
    defer parsed.deinit();
    const value = parsed.value.object;
    try std.testing.expectEqualStrings("mermaid", value.get("format").?.string);
    try std.testing.expect(std.mem.find(u8, value.get("graph").?.string, "n_2f2f6170703a74657374") != null);
    try std.testing.expectEqual(@as(usize, 2), value.get("edges").?.array.items.len);
    try std.testing.expectEqualStrings("//app:lint", value.get("edges").?.array.items[0].object.get("to").?.string);
    try std.testing.expectEqualStrings("ZigTest", value.get("targets").?.array.items[0].object.get("target").?.string);
}

test "mermaid graph names a shared dependency outside the selection once" {
    const allocator = std.testing.allocator;
    const manifest =
        \\{"version":1,"packages":[
        \\  {"path":"app","targets":[
        \\    {"name":"build","rule":"ZigBuild","dependencies":[{"pattern":"//lib:core"}]},
        \\    {"name":"test","rule":"ZigTest","dependencies":[{"pattern":":build"},{"pattern":"//lib:core","kind":"gates"}]}]},
        \\  {"path":"lib","targets":[{"name":"core","rule":"ZigBuild"}]}]}
    ;
    var output: Writer.Allocating = .init(allocator);
    defer output.deinit();
    try write(allocator, &output.writer, manifest, .graph, "//app:*", .mermaid);
    try std.testing.expectEqualStrings(
        \\flowchart LR
        \\  n_2f2f6170703a6275696c64["//app:build\nZigBuild"]
        \\  n_2f2f6170703a74657374["//app:test\nZigTest"]
        \\  n_2f2f6c69623a636f7265["//lib:core"]
        \\  n_2f2f6170703a6275696c64 -->|data| n_2f2f6c69623a636f7265
        \\  n_2f2f6170703a74657374 -->|data| n_2f2f6170703a6275696c64
        \\  n_2f2f6170703a74657374 -->|gates| n_2f2f6c69623a636f7265
        \\
    , output.written());
}
