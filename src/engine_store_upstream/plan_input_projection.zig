//! Validates committed source observations against verified plan declarations.
const std = @import("std");
const plan = @import("../plan.zig");
const observed_path = @import("../plan/observed_path.zig");
const snapshot_wire = @import("plan_input_snapshot.zig");

const Allocator = std.mem.Allocator;
const files = plan.file_set;

pub const Pins = std.StringHashMapUnmanaged([]const u8);
pub const Error = Allocator.Error || std.Io.Cancelable || error{CorruptState};

pub const Writers = struct {
    context: ?*const anyopaque,
    /// Only transitive predecessors contribute writer scopes.
    before: *const fn (?*const anyopaque, Allocator, std.Io, *const plan.PlanNode) Error![]const files.Entry,
};

/// The returned map borrows its strings from the snapshot and existing pins.
/// Callers retain both across the validated observation's lifetime.
pub fn validate(
    allocator: Allocator,
    io: std.Io,
    snapshot: snapshot_wire.Snapshot,
    nodes: []const plan.PlanNode,
    previous: Pins,
    writers: Writers,
) Error!Pins {
    if (snapshot.nodes.len != nodes.len) return error.CorruptState;
    var pins = try previous.clone(allocator);
    errdefer pins.deinit(allocator);
    var added: std.StringHashMapUnmanaged(void) = .empty;
    defer added.deinit(allocator);
    for (snapshot.pins) |pin| {
        try io.checkCancel();
        const new = try pins.getOrPut(allocator, pin.path);
        if (new.found_existing) return error.CorruptState;
        new.value_ptr.* = pin.digest;
        try added.put(allocator, pin.path, {});
    }
    for (nodes, snapshot.nodes) |*node, observed| {
        try io.checkCancel();
        if (!same(node.id, observed.id) or !same(&node.key.text(), observed.key)) return error.CorruptState;
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const scopes: []const files.Entry = if (node.effects.reads.len != 0)
            try writers.before(writers.context, arena, io, node)
        else
            &.{};
        var index: usize = 0;
        for (node.effects.reads) |declaration| {
            var singleton: [1]files.Entry = undefined;
            for (declaration.expand(&singleton)) |entry| {
                if (index == observed.reads.len) return error.CorruptState;
                const read = observed.reads[index];
                index += 1;
                if (!sameEntry(entry, read.entry)) return error.CorruptState;
                if (entry == .path) {
                    const source = !try produced(arena, scopes, entry.path);
                    const expected: usize = if (source) 1 else 0;
                    if (read.sourcePaths.len != expected) return error.CorruptState;
                }
                for (read.sourcePaths) |path| {
                    try io.checkCancel();
                    if (!pins.contains(path) or try produced(arena, scopes, path)) return error.CorruptState;
                    _ = added.remove(path);
                }
            }
        }
        if (index != observed.reads.len) return error.CorruptState;
    }
    if (added.count() != 0) return error.CorruptState;
    return pins;
}

fn produced(arena: Allocator, scopes: []const files.Entry, path: []const u8) Error!bool {
    for (scopes) |scope| {
        const overlap = observed_path.overlapsPath(arena, scope, path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidText => return error.CorruptState,
        };
        if (overlap) return true;
    }
    return false;
}

fn sameEntry(expected: files.Entry, actual: snapshot_wire.ReadEntry) bool {
    return switch (expected) {
        .path => |path| actual == .path and same(path, actual.path),
        .tree_artifact => false,
        .glob => |glob| glob_match: {
            if (actual != .glob or !sameStrings(glob.include, actual.glob.include)) break :glob_match false;
            const excludes = glob.exclude orelse break :glob_match actual.glob.exclude == null;
            break :glob_match sameStrings(excludes, actual.glob.exclude orelse break :glob_match false);
        },
    };
}

fn sameStrings(left: []const []const u8, right: []const []const u8) bool {
    if (left.len != right.len) return false;
    for (left, right) |a, b| if (!same(a, b)) return false;
    return true;
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

test "plan observations pin sources and exclude the preceding writer's version" {
    const Setup = struct {
        fn before(_: ?*const anyopaque, _: Allocator, _: std.Io, _: *const plan.PlanNode) Error![]const files.Entry {
            return &.{.{ .path = "generated/STRASSE.zig" }};
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const glob: files.Glob = .{ .include = &.{"src/**"} };
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "plan",
        .flow = "fixture",
        .nodes = &.{.{
            .id = "read",
            .material = .{ .body = .null },
            .effects = .{ .reads = &.{ .{ .path = "generated/Straße.zig" }, .{ .glob = glob } } },
        }},
    });
    defer compiled.deinit();
    const key = compiled.nodes[0].key.text();
    var reads = [_]snapshot_wire.Read{
        .{ .entry = .{ .path = "generated/Straße.zig" }, .sourcePaths = &.{} },
        .{ .entry = .{ .glob = glob }, .sourcePaths = &.{ "src/a", "src/b" } },
    };
    var prior: Pins = .empty;
    defer prior.deinit(allocator);
    try prior.put(allocator, "src/a", "already-captured");
    const observation: snapshot_wire.Node = .{ .id = "read", .key = &key, .reads = &reads };
    var saved: snapshot_wire.Snapshot = .{
        .version = 1,
        .generation = 0,
        .nodes = &.{observation},
        .pins = &.{.{ .path = "src/b", .digest = "new-file" }},
    };
    const writers: Writers = .{ .context = null, .before = Setup.before };
    var pinned = try validate(allocator, io, saved, compiled.nodes, prior, writers);
    defer pinned.deinit(allocator);
    try std.testing.expectEqualStrings("already-captured", pinned.get("src/a").?);
    try std.testing.expectEqualStrings("new-file", pinned.get("src/b").?);
    try std.testing.expect(!prior.contains("src/b"));
    reads[0].sourcePaths = &.{"generated/Straße.zig"};
    try std.testing.expectError(error.CorruptState, validate(allocator, io, saved, compiled.nodes, prior, writers));
    reads[0].sourcePaths = &.{};
    reads[1].entry.glob.exclude = &.{};
    try std.testing.expectError(error.CorruptState, validate(allocator, io, saved, compiled.nodes, prior, writers));
    reads[1].entry.glob.exclude = null;
    saved.pins = &.{.{ .path = "src/a", .digest = "unexpected-change" }};
    try std.testing.expectError(error.CorruptState, validate(allocator, io, saved, compiled.nodes, prior, writers));
    saved.pins = &.{ .{ .path = "src/b", .digest = "new-file" }, .{ .path = "src/c", .digest = "unreferenced" } };
    try std.testing.expectError(error.CorruptState, validate(allocator, io, saved, compiled.nodes, prior, writers));
}
