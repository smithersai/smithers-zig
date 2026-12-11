//! The step graph in Zig 0.17's printed build configuration.
const std = @import("std");
const zon = @import("zon.zig");
const Allocator = std.mem.Allocator;
const Arena = std.heap.ArenaAllocator;
const Text = []const u8;

pub const GraphError = Allocator.Error || error{ConfigureFailed};

pub const Step = struct {
    index: usize,
    name: Text,
    kind: Text,
    deps: []const usize,
    paths: []const Text,
    open: []const Text,
    @"test": bool,

    pub fn compiles(step: Step) bool {
        return equal(step.kind, "compile") or equal(step.kind, "translate_c");
    }
};

pub const Graph = struct {
    arena: Arena,
    steps: []const Step,
    named: std.StringArrayHashMapUnmanaged(usize),

    pub fn deinit(graph: *Graph) void {
        graph.arena.deinit();
        graph.* = undefined;
    }

    pub fn find(graph: Graph, name: Text) ?*const Step {
        if (graph.named.get(name)) |index| return &graph.steps[index];
        var match: ?*const Step = null;
        for (graph.steps) |*step| {
            if (!equal(step.name, name)) continue;
            if (match != null) return null;
            match = step;
        }
        return match;
    }

    /// The requested step and its prerequisites in configuration index order.
    pub fn reach(graph: Graph, allocator: Allocator, index: usize) Allocator.Error![]usize {
        const visited = try allocator.alloc(bool, graph.steps.len);
        defer allocator.free(visited);
        var pending: std.ArrayList(usize) = .empty;
        defer pending.deinit(allocator);
        try graph.markReached(allocator, index, visited, &pending);
        var reached: std.ArrayList(usize) = .empty;
        errdefer reached.deinit(allocator);
        for (visited, 0..) |seen, at| {
            if (seen) try reached.append(allocator, at);
        }
        return reached.toOwnedSlice(allocator);
    }

    /// A named, work-free group can be opened only when its named leaves
    /// share no run or source-mutating step. Returned names borrow this graph.
    pub fn grouped(graph: Graph, allocator: Allocator, index: usize) Allocator.Error![]Text {
        if (index >= graph.steps.len) return allocator.alloc(Text, 0);
        var scratch: Arena = .init(allocator);
        defer scratch.deinit();
        const temp = scratch.allocator();
        const names = try temp.alloc(?Text, graph.steps.len);
        @memset(names, null);
        for (graph.named.keys(), graph.named.values()) |name, step| names[step] = name;
        const roots = graph.groupDeps(names, index) orelse return allocator.alloc(Text, 0);
        var pending: std.ArrayList(usize) = .empty;
        const visited = try temp.alloc(bool, graph.steps.len);
        try graph.markReached(temp, index, visited, &pending);
        for (visited, graph.steps) |seen, step| {
            if (!seen) continue;
            for (step.open) |reason| {
                if (!equal(reason, reruns)) return allocator.alloc(Text, 0);
            }
        }

        @memset(visited, false);
        var leaves: std.ArrayList(Text) = .empty;
        visited[index] = true;
        try appendReverse(temp, &pending, roots);
        while (pending.pop()) |at| {
            if (visited[at]) continue;
            visited[at] = true;
            if (graph.groupDeps(names, at)) |deps| {
                try appendReverse(temp, &pending, deps);
            } else {
                try leaves.append(temp, names[at] orelse return allocator.alloc(Text, 0));
            }
        }
        if (leaves.items.len < 2) return allocator.alloc(Text, 0);

        const exclusive = try temp.alloc(bool, graph.steps.len);
        @memset(exclusive, false);
        for (leaves.items) |name| {
            const at = graph.named.get(name) orelse return allocator.alloc(Text, 0);
            try graph.markReached(temp, at, visited, &pending);
            for (visited, graph.steps, exclusive) |seen, step, *used| {
                if (!seen or !(equal(step.kind, "run") or equal(step.kind, "update_source_files"))) continue;
                if (used.*) return allocator.alloc(Text, 0);
                used.* = true;
            }
        }
        return allocator.dupe(Text, leaves.items);
    }

    fn groupDeps(graph: Graph, names: []const ?Text, index: usize) ?[]const usize {
        const step = graph.steps[index];
        if (!equal(step.kind, "top_level") or names[index] == null or step.deps.len == 0) return null;
        for (step.deps) |dep| {
            if (dep >= names.len or names[dep] == null) return null;
        }
        return step.deps;
    }

    fn markReached(graph: Graph, allocator: Allocator, index: usize, visited: []bool, pending: *std.ArrayList(usize)) Allocator.Error!void {
        @memset(visited, false);
        pending.clearRetainingCapacity();
        if (index >= graph.steps.len) return;
        visited[index] = true;
        try pending.append(allocator, index);
        while (pending.pop()) |next| {
            for (graph.steps[next].deps) |dep| {
                if (dep >= visited.len or visited[dep]) continue;
                visited[dep] = true;
                try pending.append(allocator, dep);
            }
        }
    }
};

const reruns = "a command Zig reruns every time";

const Kind = enum {
    check_file,
    compile,
    config_header,
    fail,
    find_program,
    fmt,
    install_artifact,
    install_dir,
    install_file,
    objcopy,
    options,
    run,
    top_level,
    translate_c,
    update_source_files,
    write_file,
};

pub fn parse(allocator: Allocator, bytes: Text, limits: zon.Limits) GraphError!Graph {
    var document = switch (try zon.parse(allocator, bytes, limits)) {
        .ok => |document| document,
        .invalid => return error.ConfigureFailed,
    };
    defer document.deinit();
    return read(allocator, document.root());
}

pub fn read(allocator: Allocator, configuration: zon.Value) GraphError!Graph {
    const values = asTuple(configuration.field("steps")) orelse return error.ConfigureFailed;
    if (values.range.len == 0) return error.ConfigureFailed;
    var arena: Arena = .init(allocator);
    errdefer arena.deinit();
    const owned = arena.allocator();
    const steps = try owned.alloc(Step, values.range.len);
    for (steps, 0..) |*step, index| {
        const value = values.at(@intCast(index)) orelse return error.ConfigureFailed;
        step.* = try readStep(owned, value, index, steps.len);
    }
    var named: std.StringArrayHashMapUnmanaged(usize) = .empty;
    if (configuration.field("top_level_steps")) |names| {
        if (names.fields()) |fields| {
            for (0..fields.names.len) |at| {
                const index = fields.children.at(@intCast(at)) orelse return error.ConfigureFailed;
                const target = asIndex(index) orelse return error.ConfigureFailed;
                if (target >= steps.len) return error.ConfigureFailed;
                const key = fields.key(@intCast(at));
                if (!validText(key) or key.len == 0 or named.contains(key)) return error.ConfigureFailed;
                try named.put(owned, try owned.dupe(u8, key), target);
            }
        } else if (names.node() != .empty_literal) return error.ConfigureFailed;
    }
    return .{ .arena = arena, .steps = steps, .named = named };
}

fn readStep(owned: Allocator, value: zon.Value, index: usize, count: usize) GraphError!Step {
    const name = asText(value.field("name")) orelse return error.ConfigureFailed;
    if (name.len == 0) return error.ConfigureFailed;
    const extended = value.field("extended") orelse return error.ConfigureFailed;
    const flags = extended.field("flags") orelse return error.ConfigureFailed;
    const kind = asText(flags.field("tag")) orelse return error.ConfigureFailed;
    var paths: std.ArrayList(Text) = .empty;
    var open: std.ArrayList(Text) = .empty;
    var deps: std.ArrayList(usize) = .empty;
    const known = std.meta.stringToEnum(Kind, kind);
    if (known == null) try open.append(owned, try std.fmt.allocPrint(owned, "a step of a kind this strategy does not know: {s}", .{kind}));
    if (known == .run) {
        if (commandReason(extended, flags)) |reason| try open.append(owned, reason);
    }
    var missing = false;
    var unreadable = false;
    if (asTuple(value.field("deps"))) |tuple| {
        for (0..tuple.range.len) |at| {
            const raw = tuple.at(@intCast(at)) orelse return error.ConfigureFailed;
            if (asIndex(raw)) |dependency| {
                try deps.append(owned, dependency);
                missing = missing or dependency >= count;
            } else if (raw.number() != null) {
                missing = true;
            } else {
                unreadable = true;
            }
        }
    } else unreadable = true;
    if (unreadable) try open.append(owned, "the step has unreadable dependencies");
    try collect(owned, extended, &paths, &open);
    if (missing) try open.append(owned, "a dependency has no step");
    return .{
        .index = index,
        .name = try owned.dupe(u8, name),
        .kind = try owned.dupe(u8, kind),
        .deps = try deps.toOwnedSlice(owned),
        .paths = try paths.toOwnedSlice(owned),
        .open = try open.toOwnedSlice(owned),
        .@"test" = known == .run and equal(asText(flags.field("stdio")) orelse "", "zig_test"),
    };
}

fn collect(owned: Allocator, value: zon.Value, paths: *std.ArrayList(Text), open: *std.ArrayList(Text)) Allocator.Error!void {
    if (fieldText(value, "flags", "tag")) |tag| {
        if (equal(tag, "source_path") or equal(tag, "relative")) {
            const path = asText(value.field("sub_path")) orelse {
                try open.append(owned, "a step declares an unreadable path");
                return;
            };
            if (equal(tag, "source_path") and equal(asText(value.field("owner")) orelse "", "root")) {
                try paths.append(owned, try owned.dupe(u8, path));
            } else {
                const prefix = if (equal(tag, "relative")) "a path outside the build: " else "a path in another package: ";
                try open.append(owned, try std.mem.concat(owned, u8, &.{ prefix, path }));
            }
            return;
        }
    }
    const children = value.tuple() orelse if (value.fields()) |fields| fields.children else return;
    for (0..children.range.len) |at| {
        const child = children.at(@intCast(at)) orelse continue;
        try collect(owned, child, paths, open);
    }
}

fn commandReason(extended: zon.Value, flags: zon.Value) ?Text {
    const unknown = "a command Zig reports with unreadable execution options";
    if (flags.field("has_side_effects")) |field| {
        if (field.node() == .true) return reruns;
        if (field.node() != .false) return unknown;
    }
    const stdio = asText(flags.field("stdio")) orelse return unknown;
    if (equal(stdio, "inherit")) return reruns;
    if (equal(stdio, "check") or equal(stdio, "zig_test") or equal(stdio, "protocol")) return null;
    if (!equal(stdio, "infer_from_args")) return unknown;
    const args = asTuple(extended.field("args")) orelse return unknown;
    for (0..args.range.len) |at| {
        const arg = args.at(@intCast(at)) orelse continue;
        const tag = fieldText(arg, "flags", "tag") orelse continue;
        if (std.mem.startsWith(u8, tag, "output_")) return null;
    }
    const stdout = extended.field("captured_stdout") orelse return unknown;
    const stderr = extended.field("captured_stderr") orelse return unknown;
    if (stdout.node() == .null and stderr.node() == .null) return reruns;
    return if (asIndex(stdout) != null or asIndex(stderr) != null) null else unknown;
}

fn fieldText(value: zon.Value, parent: Text, key: Text) ?Text {
    const nested = value.field(parent) orelse return null;
    return asText(nested.field(key));
}

fn asText(value: ?zon.Value) ?Text {
    const some = value orelse return null;
    const text = some.text() orelse return null;
    return if (validText(text)) text else null;
}

fn validText(text: Text) bool {
    return std.unicode.utf8ValidateSlice(text) and std.mem.findScalar(u8, text, 0) == null;
}

fn asTuple(value: ?zon.Value) ?zon.Children {
    return if (value) |some| some.tuple() else null;
}

fn asIndex(value: zon.Value) ?usize {
    const index = value.number() orelse return null;
    if (!std.math.isFinite(index) or index < 0 or index > std.math.maxInt(u32) or @trunc(index) != index) return null;
    return @intFromFloat(index);
}

fn equal(left: Text, right: Text) bool {
    return std.mem.eql(u8, left, right);
}

fn appendReverse(allocator: Allocator, list: *std.ArrayList(usize), values: []const usize) Allocator.Error!void {
    var cursor = values.len;
    while (cursor > 0) {
        cursor -= 1;
        try list.append(allocator, values[cursor]);
    }
}
