//! Candidate producers for a set of file declarations, so sparse plans never compare every pair.
const std = @import("std");
const file_set = @import("file_set.zig");
const model = @import("model.zig");
const Allocator = std.mem.Allocator;

/// A declaration with the folded form every comparison uses.
pub const Scope = struct {
    declared: file_set.Entry,
    folded: file_set.Entry,

    pub fn init(arena: Allocator, entry: file_set.Entry) (Allocator.Error || model.PlanError)!Scope {
        return .{ .declared = entry, .folded = entry.fold(arena) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidText => return error.InvalidNode,
        } };
    }
};

pub fn any(scratch: Allocator, left: []const Scope, right: []const Scope) Allocator.Error!bool {
    for (left) |a| for (right) |b| {
        if (try file_set.overlapsFolded(scratch, a.folded, b.folded)) return true;
    };
    return false;
}

/// Exact paths and tree roots by folded name. A glob has no single name, so it is always a candidate.
pub const Index = struct {
    arena: Allocator,
    names: []const Name,
    globs: []const usize,
    producers: []const usize,
    marks: []u32,
    stamp: u32 = 0,
    found: std.ArrayList(usize) = .empty,

    const Name = struct {
        text: []const u8,
        owner: usize,
        tree: bool,

        fn lessThan(_: void, left: Name, right: Name) bool {
            return std.mem.lessThan(u8, left.text, right.text);
        }

        fn compare(text: []const u8, name: Name) std.math.Order {
            return std.mem.order(u8, text, name.text);
        }

        /// Orders `root/` against a name without building it.
        fn compareChild(root: []const u8, name: Name) std.math.Order {
            if (name.text.len <= root.len) {
                const order = std.mem.order(u8, root[0..name.text.len], name.text);
                return if (order == .eq) .gt else order;
            }
            const order = std.mem.order(u8, root, name.text[0..root.len]);
            return if (order == .eq) std.math.order('/', name.text[root.len]) else order;
        }
    };

    /// The arena owns the index and the results of `select`.
    pub fn init(arena: Allocator, produced: []const []const Scope) Allocator.Error!Index {
        var names: std.ArrayList(Name) = .empty;
        var globs: std.ArrayList(usize) = .empty;
        var producers: std.ArrayList(usize) = .empty;
        for (produced, 0..) |scopes, owner| {
            if (scopes.len != 0) try producers.append(arena, owner);
            var pattern = false;
            for (scopes) |scope| switch (scope.folded) {
                .path => |text| try names.append(arena, .{ .text = text, .owner = owner, .tree = false }),
                .tree_artifact => |text| try names.append(arena, .{ .text = text, .owner = owner, .tree = true }),
                .glob => pattern = true,
            };
            if (pattern) try globs.append(arena, owner);
        }
        std.mem.sortUnstable(Name, names.items, {}, Name.lessThan);
        const marks = try arena.alloc(u32, produced.len);
        @memset(marks, 0);
        return .{
            .arena = arena,
            .names = names.items,
            .globs = globs.items,
            .producers = producers.items,
            .marks = marks,
        };
    }

    /// Possible producers in ascending order. The result is valid until the next call.
    pub fn select(index: *Index, scopes: []const Scope) Allocator.Error![]const usize {
        for (scopes) |scope| if (scope.folded == .glob) return index.producers;
        index.stamp += 1;
        index.found.clearRetainingCapacity();
        for (index.globs) |owner| try index.add(owner);
        for (scopes) |scope| switch (scope.folded) {
            .path => |text| try index.selectNamed(text),
            .tree_artifact => |root| {
                try index.selectNamed(root);
                const first = std.sort.lowerBound(Name, index.names, root, Name.compareChild);
                for (index.names[first..]) |name| {
                    if (name.text.len <= root.len or name.text[root.len] != '/' or
                        !std.mem.startsWith(u8, name.text, root)) break;
                    try index.add(name.owner);
                }
            },
            .glob => unreachable,
        };
        std.mem.sortUnstable(usize, index.found.items, {}, std.sort.asc(usize));
        return index.found.items;
    }

    /// Adds the producers of a name and of every tree above it.
    fn selectNamed(index: *Index, text: []const u8) Allocator.Error!void {
        var from: usize = 0;
        while (true) {
            const end = std.mem.findScalarPos(u8, text, from, '/') orelse text.len;
            const first, const last = std.sort.equalRange(Name, index.names, text[0..end], Name.compare);
            for (index.names[first..last]) |name| {
                if (name.tree or end == text.len) try index.add(name.owner);
            }
            if (end == text.len) return;
            from = end + 1;
        }
    }

    fn add(index: *Index, owner: usize) Allocator.Error!void {
        if (index.marks[owner] == index.stamp) return;
        index.marks[owner] = index.stamp;
        try index.found.append(index.arena, owner);
    }
};
