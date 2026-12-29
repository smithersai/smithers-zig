//! Build graph and index projections from native package declarations.
const std = @import("std");
const targets = @import("targets.zig");
const json = @import("rpc/json.zig");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

pub const max_manifest_bytes = 4 * 1024 * 1024;
pub const Command = enum { graph, index, query };
pub const Format = enum { text, mermaid, json, json_mermaid };

const owners = @import("targets/owners.zig");
const Manifest = struct {
    version: u8 = 1,
    current_package: ?[]const u8 = null,
    packages: []const targets.Package,
    ownership: ?owners.Snapshot = null,
};
const query = @import("targets/query.zig");
const Edge = query.Edge;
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
    var metadata = std.heap.ArenaAllocator.init(allocator);
    defer metadata.deinit();
    const ownership: ?owners.Index = switch (manifest.value.version) {
        1 => if (manifest.value.ownership == null) null else return error.InvalidManifest,
        2 => try owners.Index.init(metadata.allocator(), manifest.value.ownership orelse return error.MissingOwnership, manifest.value.packages),
        else => return error.UnsupportedManifestVersion,
    };
    try validateManifest(manifest.value);

    var index = try targets.PackageIndex.init(allocator, manifest.value.packages);
    defer index.deinit();
    const mermaid = format == .mermaid or format == .json_mermaid;
    if (mermaid and command != .graph) return error.InvalidFormat;
    const request = if (command == .query) try query.Request.parse(pattern) else null;
    if (command == .query and request == null and !displayable(pattern)) return error.InvalidQuery;
    const selected = try index.resolve(allocator, if (request) |r| r.label else pattern, manifest.value.current_package);
    defer allocator.free(selected);
    if (request) |r| {
        if (selected.len != 1) return error.ExpectedSingleTarget;
        if (r.direction == .owners) {
            if (!displayable(pattern)) return error.InvalidQuery;
            const info = ownership orelse return error.MissingOwnership;
            return info.write(metadata.allocator(), output, selected[0].package_path, pattern, format == .json);
        }
        return query.write(allocator, output, &index, selected[0], pattern, r, format == .json);
    }
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const roots = try scratch.alloc([]const u8, selected.len);
    // Reserve the first positions for selected targets. Additional diagram
    // nodes have captions but are neither roots nor new sources of edges.
    var nodes: std.ArrayList(Row) = .empty;
    try nodes.ensureTotalCapacity(scratch, selected.len);
    var declared = try std.DynamicBitSetUnmanaged.initEmpty(scratch, if (mermaid) index.rows.len else 0);
    for (selected, roots) |target, *root| {
        nodes.appendAssumeCapacity(projection(target));
        root.* = target.label;
        if (mermaid) declared.set(target.id);
    }

    var edges: std.ArrayList(Edge) = .empty;
    if (command == .graph) for (selected) |target| {
        const dependencies = try index.edgesFor(allocator, target, null);
        defer allocator.free(dependencies);
        if (dependencies.len > query.max_edges - edges.items.len) return error.ResourceLimit;
        for (dependencies) |dependency| {
            if (dependency.kind == .key_only) continue;
            if (mermaid and !declared.isSet(dependency.target.id)) {
                try nodes.append(scratch, projection(dependency.target));
                declared.set(dependency.target.id);
            }
            try edges.append(scratch, .{ .from = target.label, .to = dependency.target.label, .kind = @tagName(dependency.kind) });
        }
    };
    const rows = nodes.items[0..selected.len];
    if (command == .query) return writeQuery(output, pattern, rows, format);
    if (command == .index) {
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

    if (format == .text or format == .mermaid) {
        try render(output, nodes.items, edges.items, mermaid);
        return output.writeByte('\n');
    }
    var graph: Writer.Allocating = .init(scratch);
    defer graph.deinit();
    try render(&graph.writer, nodes.items, edges.items, mermaid);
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

fn writeQuery(output: *Writer, expression: []const u8, rows: []const Row, format: Format) !void {
    if (format == .json) {
        try std.json.Stringify.value(.{ .query = expression, .targets = rows }, .{}, output);
        return output.writeByte('\n');
    }
    if (rows.len == 0) return output.print("no targets match {s}\n", .{expression});
    var labels: usize = "LABEL".len;
    var rules: usize = "TARGET".len;
    for (rows) |row| {
        labels = @max(labels, json.utf16Length(row.label).?);
        rules = @max(rules, json.utf16Length(row.target).?);
    }
    // A single unusually long name must not amplify into gigabytes of padding.
    if ((labels + rules) > (16 * 1024 * 1024) / (rows.len + 1)) return error.ResourceLimit;
    try column(output, "LABEL", labels);
    try column(output, "TARGET", rules);
    try output.writeAll("KINDS\n");
    for (rows) |row| {
        try column(output, row.label, labels);
        try column(output, row.target, rules);
        for (row.kinds, 0..) |kind, i| {
            if (i != 0) try output.writeByte(' ');
            try output.writeAll(@tagName(kind));
        }
        if (row.refusal) |refusal| try output.print("  (refused: {s})", .{refusal});
        try output.writeByte('\n');
    }
}

// The CLI pads by JavaScript string length, including two units per astral character.
fn column(output: *Writer, value: []const u8, width: usize) Writer.Error!void {
    try output.writeAll(value);
    try output.splatByteAll(' ', width - json.utf16Length(value).? + 2);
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

const displayable = targets.label.displayable;

fn projection(target: *const targets.IndexedTarget) Row {
    return .{
        .label = target.label,
        .target = target.rule,
        .kinds = target.kind_order,
        .summary = target.summary,
        .featured = target.featured,
        .refusal = if (target.refused) "Target refused by its declaration" else null,
    };
}

fn render(output: *Writer, rows: []const Row, edges: []const Edge, mermaid: bool) Writer.Error!void {
    if (mermaid) {
        try output.writeAll("flowchart LR");
        for (rows) |row| {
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

test "index and graph keep the first occurrence of each declared kind" {
    const manifest =
        \\{"packages":[{"path":"","targets":[
        \\  {"name":"z","kinds":["lint","run"]},
        \\  {"name":"a","kinds":["run","lint","run"]},
        \\  {"name":"empty"}
        \\]}]}
    ;
    for ([_]Command{ .index, .graph }) |command| {
        var out: Writer.Allocating = .init(std.testing.allocator);
        defer out.deinit();
        try write(std.testing.allocator, &out.writer, manifest, command, "//...", .json);
        const parsed = try json.parse(std.testing.allocator, out.written(), .{});
        defer parsed.deinit();
        const rows = parsed.value.object.get("targets").?.array.items;
        try std.testing.expectEqual(3, rows.len);
        const expected = [_][]const []const u8{ &.{ "run", "lint" }, &.{}, &.{ "lint", "run" } };
        for (rows, expected) |row, names| {
            const actual = row.object.get("kinds").?.array.items;
            try std.testing.expectEqual(names.len, actual.len);
            for (actual, names) |value, name| try std.testing.expectEqualStrings(name, value.string);
        }
    }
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

// Include shared, hidden, refused and transitive dependencies in one fixture.
// The selected package deliberately differs from the dependency package.
const diagram_fixture =
    \\{"current_package":"app","packages":[
    \\  {"path":"app","targets":[
    \\    {"name":"a","dependencies":[{"pattern":"//lib:build"},{"pattern":":b","kind":"gates"},
    \\      {"pattern":"//lib:api","kind":"services"},{"pattern":"//lib:hidden","kind":"key_only"}]},
    \\    {"name":"b","dependencies":[{"pattern":"//lib:build"},{"pattern":"//lib:build","kind":"gates"}]}]},
    \\  {"path":"lib","targets":[
    \\    {"name":"build","rule":"Build <X> & \"Y\"","dependencies":[{"pattern":":transitive"}]},
    \\    {"name":"api","refused":true},{"name":"hidden"},{"name":"transitive"}]}]}
;

fn checkDiagram(pattern: []const u8, fragment: []const u8, expected: usize) !void {
    var out: Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try write(std.testing.allocator, &out.writer, diagram_fixture, .graph, pattern, .mermaid);
    try std.testing.expectEqual(expected, std.mem.count(u8, out.written(), fragment));
}

test "mermaid captions the other endpoint of a relative gate" {
    try checkDiagram(":a", "[\"//app:b\\nb\"]", 1);
}

test "mermaid escapes external rule captions" {
    try checkDiagram(":a", "Build &lt;X&gt; &amp; &quot;Y&quot;", 1);
}

test "mermaid displays refusal on a direct service" {
    try checkDiagram(":a", "//lib:api\\napi\\nrefused: Target refused by its declaration", 1);
}

test "mermaid declares shared dependencies only once" {
    try checkDiagram("//app:*", "[\"//lib:build\\n", 1);
}

test "mermaid includes each kind of edge to the same destination" {
    try checkDiagram(":b", " -->|", 2);
    try checkDiagram(":b", "[\"//lib:build\\n", 1);
}

test "mermaid skips a key-only dependency" {
    try checkDiagram(":a", "//lib:hidden", 0);
}

test "mermaid does not expand an unselected dependency" {
    try checkDiagram(":a", "//lib:transitive", 0);
    try checkDiagram(":a", " -->|", 3);
}

test "mermaid declares a later selected root only once" {
    try checkDiagram("//app:*", "[\"//app:b\\n", 1);
}

test "mermaid leaves a fully selected graph free of duplicate declarations" {
    try checkDiagram("//...", "[\"", 6);
}

test "mermaid retains root-only metadata in the JSON envelope" {
    const allocator = std.testing.allocator;
    var out: Writer.Allocating = .init(allocator);
    defer out.deinit();
    try write(allocator, &out.writer, diagram_fixture, .graph, ":a", .json_mermaid);
    const parsed = try json.parse(allocator, out.written(), .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expectEqual(@as(usize, 1), obj.get("roots").?.array.items.len);
    try std.testing.expectEqual(@as(usize, 1), obj.get("targets").?.array.items.len);
    try std.testing.expectEqual(@as(usize, 3), obj.get("edges").?.array.items.len);
    try std.testing.expectEqual(@as(usize, 4), std.mem.count(u8, obj.get("graph").?.string, "[\""));
}

test "query validates a single root before writing results" {
    const allocator = std.testing.allocator;
    var out: Writer.Allocating = .init(allocator);
    defer out.deinit();
    try std.testing.expectError(error.InvalidFormat, write(allocator, &out.writer, diagram_fixture, .query, ":b", .mermaid));
    try std.testing.expectError(error.ExpectedSingleTarget, write(allocator, &out.writer, diagram_fixture, .query, "deps(//app:*)", .json));
    try std.testing.expectError(error.ExpectedSingleTarget, write(allocator, &out.writer, diagram_fixture, .query, "rdeps(//none/...)", .json));
    try std.testing.expectError(error.InvalidQuery, write(allocator, &out.writer, diagram_fixture, .query, "rdeps(  )", .text));
    try std.testing.expectError(error.InvalidQuery, write(allocator, &out.writer, diagram_fixture, .query, "deps(:a", .text));
    try std.testing.expectError(error.UnknownLabel, write(allocator, &out.writer, diagram_fixture, .query, "deps(:absent)", .text));
    try std.testing.expectEqual(0, out.written().len);
}

test "dependency queries include transitives and omit key-only links" {
    const allocator = std.testing.allocator;
    var out: Writer.Allocating = .init(allocator);
    defer out.deinit();
    try write(allocator, &out.writer, diagram_fixture, .query, "deps(\u{feff}:a )", .text);
    try std.testing.expectEqualStrings("//app:a depends on 4 targets\n  //app:b\n  //lib:api\n  //lib:build\n  //lib:transitive\n", out.written());
    out.clearRetainingCapacity();
    try write(allocator, &out.writer, diagram_fixture, .query, "rdeps(//lib:transitive)", .text);
    try std.testing.expectEqualStrings("//lib:transitive is depended on by 3 targets\n  //app:a\n  //app:b\n  //lib:build\n", out.written());
    out.clearRetainingCapacity();
    try write(allocator, &out.writer, diagram_fixture, .query, "rdeps(//lib:hidden)", .text);
    try std.testing.expectEqualStrings("//lib:hidden is depended on by 0 targets\n", out.written());
}

test "query matches JavaScript column widths and empty subtree output" {
    const allocator = std.testing.allocator;
    var out: Writer.Allocating = .init(allocator);
    defer out.deinit();
    const manifest =
        \\{"packages":[{"path":"🙂","targets":[{"name":"a","rule":"中🙂","kinds":["run","lint"]}]}]}
    ;
    try write(allocator, &out.writer, manifest, .query, "//...", .text);
    try std.testing.expectEqualStrings("LABEL   TARGET  KINDS\n//🙂:a  中🙂     run lint\n", out.written());
    out.clearRetainingCapacity();
    try write(allocator, &out.writer, manifest, .query, "//absent/...", .text);
    try std.testing.expectEqualStrings("no targets match //absent/...\n", out.written());
}

const ownership_fixture =
    \\{"version":2,"packages":[{"path":"tools/runner","targets":[{"name":"runner"},{"name":"build"}]}],
    \\ "ownership":{"workspaceOwners":["fallback"],"packages":[
    \\   {"path":"","owners":["alice"],"noparent":false,"agentPolicy":"deny","upstream":[]},
    \\   {"path":"tools","owners":["team:kit","alice"],"noparent":false,"agentPolicy":"deny","upstream":[]},
    \\   {"path":"tools/runner","owners":["alice"],"noparent":false,"agentPolicy":"auto-land","upstream":["","tools"]}
    \\ ]}}
;

test "owners aggregate nearest first, include targetless parents and retain the package policy" {
    const allocator = std.testing.allocator;
    var out: Writer.Allocating = .init(allocator);
    defer out.deinit();
    try write(allocator, &out.writer, ownership_fixture, .query, "owners( //tools/runner:build )", .text);
    try std.testing.expectEqualStrings(
        "//tools/runner agents: auto-land\n" ++
            "  alice                     approve  direct, inherited from //tools, inherited from //\n" ++
            "  team:kit                  approve  inherited from //tools\n" ++
            "depends on // //tools\n",
        out.written(),
    );
    out.clearRetainingCapacity();
    try write(allocator, &out.writer, ownership_fixture, .query, "owners(//tools/runner:runner)", .json);
    try std.testing.expectEqualStrings(
        \\{"query":"owners(//tools/runner:runner)","package":"//tools/runner","owners":[{"owner":"alice","role":"approve","reasons":["direct","inherited from //tools","inherited from //"]},{"owner":"team:kit","role":"approve","reasons":["inherited from //tools"]}],"agentPolicy":"auto-land","upstream":["//","//tools"]}
    ++ "\n", out.written());
}

test "missing ownership, ambiguous labels and invalid metadata fail before output" {
    const allocator = std.testing.allocator;
    var out: Writer.Allocating = .init(allocator);
    defer out.deinit();
    try std.testing.expectError(error.MissingOwnership, write(allocator, &out.writer, diagram_fixture, .query, "owners(:b)", .text));
    try std.testing.expectError(error.MissingOwnership, write(allocator, &out.writer, "{\"version\":2,\"packages\":[]}", .query, "//...", .json));
    try std.testing.expectError(error.ExpectedSingleTarget, write(allocator, &out.writer, ownership_fixture, .query, "owners(//...)", .text));
    try std.testing.expectError(error.InvalidQuery, write(allocator, &out.writer, ownership_fixture, .query, "owners()", .text));
    try std.testing.expectError(error.UnknownLabel, write(allocator, &out.writer, ownership_fixture, .query, "owners(//tools/runner:absent)", .text));
    for ([_][2][]const u8{
        .{ "\"version\":2", "\"version\":1" },
        .{ "\"auto-land\"", "\"unknown\"" },
        .{ "\"alice\"", "\"team:\"" },
        .{ "\"alice\"", "\"alice\",\"alice\"" },
        .{ "\"team:kit\"", "\"team:bad\\nname\"" },
        .{ "\"tools\"", "\"tools/runner\"" },
        .{ "\"tools\"", "\"tools\\u001b\"" },
        .{ "\"tools\"", "\"/tools/\"" },
        .{ "\"tools\"", "\"../tools\"" },
        .{ "[\"\",\"tools\"]", "[\"tools\",\"\"]" },
        .{ "[\"\",\"tools\"]", "[\"tools\",\"tools\"]" },
        .{ "[\"\",\"tools\"]", "[\"unknown\"]" },
        .{ "[\"\",\"tools\"]", "[\"tools/runner\"]" },
    }) |bad| {
        const input = try std.mem.replaceOwned(u8, allocator, ownership_fixture, bad[0], bad[1]);
        defer allocator.free(input);
        try std.testing.expectError(error.InvalidManifest, write(allocator, &out.writer, input, .query, "owners(//tools/runner:build)", .json));
    }
    try std.testing.expectEqualStrings("", out.written());
}

fn checkOwners(allocator: Allocator) !void {
    // Separate allocator failures from a writer running out of space.
    var buffer: [1024]u8 = undefined;
    var writer = Writer.fixed(&buffer);
    try write(allocator, &writer, ownership_fixture, .query, "owners(//tools/runner:build)", .json);
}

test "ownership queries clean up after allocation and output failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, checkOwners, .{});
    var buffer: [8]u8 = undefined;
    var writer = Writer.fixed(&buffer);
    try std.testing.expectError(error.WriteFailed, write(std.testing.allocator, &writer, ownership_fixture, .query, "owners(//tools/runner:build)", .text));
}
