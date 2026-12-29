//! Immutable declaration indexing and deterministic, host-aware graph planning.
const std = @import("std");
const label = @import("label.zig");
const unicode = @import("unicode_lower.zig");

const Allocator = std.mem.Allocator;

pub const Kind = enum { build, @"test", lint, run, docs, review, bench };
pub const Kinds = std.EnumSet(Kind);
pub const EdgeKind = enum { data, gates, services, key_only };
pub const Lifecycle = enum { evergreen, artifact };

pub const PackageError = error{ DuplicatePackagePath, InvalidTargetKey, TargetMultipleLabels, CaseCollision, UnknownLabel, NoDefaultTarget };
pub const GraphError = label.Error || PackageError || error{
    UnsupportedVerb,
    NoTargetPattern,
    NoTargetsSelected,
    DependencySelectorEmpty,
    InvalidDependency,
    DependencyCycle,
    VerbGate,
    UnsupportedHost,
    ExclusiveDependency,
};

pub const Diagnostic = struct {
    /// Borrows the index's label, or the request's pattern text.
    label: ?[]const u8 = null,
    dependency: ?[]const u8 = null,
};

pub const Dependency = struct {
    pattern: []const u8,
    /// A dependency selector matches this key within an absolute subtree pattern.
    target: ?[]const u8 = null,
    kind: EdgeKind = .data,
};

pub const Declaration = struct {
    name: []const u8,
    rule: ?[]const u8 = null,
    summary: ?[]const u8 = null,
    featured: bool = false,
    kinds: []const Kind = &.{},
    dependencies: []const Dependency = &.{},
    hosts: ?[]const []const u8 = null,
    verb_gate: ?[]const Kind = null,
    lifecycle: Lifecycle = .evergreen,
    exclusive: bool = false,
    manual: bool = false,
    attended: bool = false,
    refused: bool = false,
    /// A loader can preserve the identity of one authored value across references.
    identity: ?u64 = null,
};

pub const Package = struct { path: []const u8, targets: []const Declaration };

pub const IndexedTarget = struct {
    id: usize,
    label: []const u8,
    package_path: []const u8,
    name: []const u8,
    rule: []const u8,
    summary: ?[]const u8,
    featured: bool,
    kinds: Kinds,
    /// Unique kinds in first-declared order. The index owns the slice.
    kind_order: []const Kind = &.{},
    dependencies: []const Dependency,
    hosts: ?[]const []const u8,
    verb_gate: ?Kinds,
    lifecycle: Lifecycle,
    exclusive: bool,
    manual: bool,
    attended: bool,
    refused: bool,

    fn supportsHost(target: *const IndexedTarget, host: []const u8) bool {
        const list = target.hosts orelse return true;
        for (list) |name| if (std.mem.eql(u8, name, host)) return true;
        return false;
    }
};

pub const SelectionOptions = struct {
    current_package: ?[]const u8 = null,
    /// An absent verb uses the target's own default execution mode.
    verb: ?Kind = null,
    platform: []const u8,
    unattended: bool = false,
    include_exclusive: bool = false,
    skip_other_hosts: bool = false,
    artifact_run: enum { ci, never } = .ci,
    lifecycle: ?Lifecycle = null,
    root_labels: ?[]const []const u8 = null,
};

pub const Edge = struct { target: *const IndexedTarget, kind: EdgeKind };

pub const PlannedNode = struct {
    target: *const IndexedTarget,
    edges: []const Edge,
    scheduled: bool,
};

/// The arrays are owned. Target references borrow the PackageIndex.
pub const Plan = struct {
    arena: std.heap.ArenaAllocator,
    roots: []const *const IndexedTarget,
    /// Dependencies appear before the targets that consume them.
    nodes: []const PlannedNode,

    pub fn deinit(plan: *Plan) void {
        plan.arena.deinit();
        plan.* = undefined;
    }
};

pub const PackageIndex = struct {
    arena: std.heap.ArenaAllocator,
    rows: []const IndexedTarget,
    packages: std.StringHashMapUnmanaged(void),
    by_label: std.StringHashMapUnmanaged(usize),

    pub fn init(allocator: Allocator, packages: []const Package) GraphError!PackageIndex {
        var memory: std.heap.ArenaAllocator = .init(allocator);
        errdefer memory.deinit();
        const arena = memory.allocator();
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const temporary = scratch.allocator();
        var paths: std.StringHashMapUnmanaged(void) = .empty;
        var by_label: std.StringHashMapUnmanaged(usize) = .empty;
        var folded: std.StringHashMapUnmanaged(void) = .empty;
        var identities: std.AutoHashMapUnmanaged(u64, void) = .empty;
        var rows: std.ArrayList(IndexedTarget) = .empty;
        for (packages) |package| {
            const path = try label.normalizePackage(arena, package.path);
            if (std.mem.indexOfScalar(u8, path, ':') != null) return error.InvalidPackagePath;
            if ((try paths.getOrPut(arena, path)).found_existing) return error.DuplicatePackagePath;
            for (package.targets) |target| {
                if (!label.validKey(target.name)) return error.InvalidTargetKey;
                if (target.identity) |id| if ((try identities.getOrPut(temporary, id)).found_existing) return error.TargetMultipleLabels;
                const name = try arena.dupe(u8, target.name);
                const display = try std.mem.concat(arena, u8, &.{ "//", path, ":", name });
                const folded_label = try unicode.lower(temporary, display);
                if ((try folded.getOrPut(temporary, folded_label)).found_existing) return error.CaseCollision;
                const dependencies = try arena.alloc(Dependency, target.dependencies.len);
                for (target.dependencies, dependencies) |source, *copy| {
                    copy.* = .{
                        .pattern = try arena.dupe(u8, source.pattern),
                        .target = if (source.target) |narrow| try arena.dupe(u8, narrow) else null,
                        .kind = source.kind,
                    };
                }
                // The planner needs constant-time membership. Presentation follows
                // the declaration's insertion order, including after label sorting.
                var kinds: Kinds = .empty;
                var order: [std.enums.values(Kind).len]Kind = undefined;
                for (target.kinds) |kind| {
                    if (kinds.contains(kind)) continue;
                    order[kinds.count()] = kind;
                    kinds.insert(kind);
                }
                try rows.append(arena, .{
                    .id = 0,
                    .label = display,
                    .package_path = path,
                    .name = name,
                    .rule = if (target.rule) |rule| try arena.dupe(u8, rule) else name,
                    .summary = if (target.summary) |summary| try arena.dupe(u8, summary) else null,
                    .featured = target.featured,
                    .kinds = kinds,
                    .kind_order = try arena.dupe(Kind, order[0..kinds.count()]),
                    .dependencies = dependencies,
                    .hosts = try cloneHosts(arena, target.hosts),
                    .verb_gate = if (target.verb_gate) |allowed| kindsOf(allowed) else null,
                    .lifecycle = target.lifecycle,
                    .exclusive = target.exclusive,
                    .manual = target.manual,
                    .attended = target.attended,
                    .refused = target.refused,
                });
            }
        }
        std.mem.sortUnstable(IndexedTarget, rows.items, {}, rowLess);
        for (rows.items, 0..) |*row, id| {
            row.id = id;
            try by_label.put(arena, row.label, id);
        }
        return .{ .arena = memory, .rows = rows.items, .packages = paths, .by_label = by_label };
    }

    pub fn deinit(index: *PackageIndex) void {
        index.arena.deinit();
        index.* = undefined;
    }

    /// The returned slice is owned by the caller and its entries borrow this index.
    pub fn resolve(index: *const PackageIndex, allocator: Allocator, input: []const u8, current_package: ?[]const u8) GraphError![]const *const IndexedTarget {
        var pattern = try parseRequested(allocator, input, current_package);
        defer pattern.deinit(allocator);
        return index.resolvePattern(allocator, pattern);
    }

    /// Returns a declared target's deduplicated edges for introspection.
    pub fn edgesFor(index: *const PackageIndex, allocator: Allocator, target: *const IndexedTarget, detail: ?*Diagnostic) GraphError![]const Edge {
        if (target.id >= index.rows.len or target != &index.rows[target.id]) return error.UnknownLabel;
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        return index.expand(allocator, scratch.allocator(), target, detail);
    }

    fn resolvePattern(index: *const PackageIndex, allocator: Allocator, pattern: label.Pattern) GraphError![]const *const IndexedTarget {
        if (pattern.kind == .exact and !pattern.isWildcard()) {
            const name = pattern.target orelse "default";
            const key = try std.mem.concat(allocator, u8, &.{ "//", pattern.package_path, ":", name });
            defer allocator.free(key);
            const id = index.by_label.get(key) orelse {
                if (pattern.target == null and index.packages.contains(pattern.package_path)) return error.NoDefaultTarget;
                return error.UnknownLabel;
            };
            return allocator.dupe(*const IndexedTarget, &.{&index.rows[id]});
        }
        if (pattern.kind == .exact and !index.packages.contains(pattern.package_path)) return error.UnknownLabel;
        var rows: std.ArrayList(*const IndexedTarget) = .empty;
        defer rows.deinit(allocator);
        for (index.rows) |*row| {
            const matches = switch (pattern.kind) {
                .exact => std.mem.eql(u8, row.package_path, pattern.package_path),
                .subtree => inSubtree(row.package_path, pattern.package_path) and
                    (pattern.target == null or std.mem.eql(u8, row.name, pattern.target.?)),
            };
            if (matches) try rows.append(allocator, row);
        }
        if (pattern.kind == .subtree and pattern.target != null and rows.items.len == 0) return error.UnknownLabel;
        return rows.toOwnedSlice(allocator);
    }

    pub fn plan(index: *const PackageIndex, allocator: Allocator, patterns: []const []const u8, options: SelectionOptions, detail: ?*Diagnostic) GraphError!Plan {
        if (detail) |out| out.* = .{};
        if (patterns.len == 0) return error.NoTargetPattern;
        var storage: std.heap.ArenaAllocator = .init(allocator);
        errdefer storage.deinit();
        const arena = storage.allocator();
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const temporary = scratch.allocator();
        const roots = try index.select(arena, temporary, patterns, options, detail);
        const graph = try index.walk(arena, temporary, roots.rows, options.verb, detail);
        const work = try closure(temporary, graph.edges, roots.rows);
        const wildcard_work = try closure(temporary, graph.edges, roots.wildcard_rows);

        const nodes = try arena.alloc(PlannedNode, graph.order.len);
        for (graph.order, nodes) |target, *node| {
            const scheduled = work[target.id];
            if (scheduled and !target.supportsHost(options.platform)) {
                if (detail) |out| out.label = target.label;
                return error.UnsupportedHost;
            }
            node.* = .{ .target = target, .edges = graph.edges[target.id], .scheduled = scheduled };
        }
        for (graph.order) |target| {
            if (wildcard_work[target.id] and !roots.selected[target.id] and target.exclusive) {
                if (detail) |out| out.label = target.label;
                return error.ExclusiveDependency;
            }
        }
        return .{ .arena = storage, .roots = roots.rows, .nodes = nodes };
    }

    const Selection = struct { rows: []const *const IndexedTarget, wildcard_rows: []const *const IndexedTarget, selected: []const bool };

    fn select(index: *const PackageIndex, arena: Allocator, temporary: Allocator, patterns: []const []const u8, options: SelectionOptions, detail: ?*Diagnostic) GraphError!Selection {
        const seen = try temporary.alloc(bool, index.rows.len);
        @memset(seen, false);
        const guarded = try temporary.alloc(bool, index.rows.len);
        @memset(guarded, false);
        var roots: std.ArrayList(*const IndexedTarget) = .empty;
        var wildcard_roots: std.ArrayList(*const IndexedTarget) = .empty;
        var restricted: std.StringHashMapUnmanaged(void) = .empty;
        if (options.root_labels) |names| for (names) |name| try restricted.put(temporary, name, {});
        const omit_exclusive = (options.verb == .@"test" or options.unattended) and !options.include_exclusive;
        for (patterns) |input| {
            if (detail) |out| out.label = input;
            var pattern = try parseRequested(temporary, input, options.current_package);
            defer pattern.deinit(temporary);
            const rows = try index.resolvePattern(temporary, pattern);
            defer temporary.free(rows);
            const wildcard = pattern.isWildcard();
            var lifecycle_count: usize = 0;
            var eligible: usize = 0;
            for (rows) |row| {
                if (wildcard and wildcardOmits(row, options, omit_exclusive)) continue;
                if (!wildcard and options.skip_other_hosts and !row.supportsHost(options.platform)) continue;
                if (options.lifecycle) |selected| if (row.lifecycle != selected) continue;
                lifecycle_count += 1;
                if (options.verb) |verb| if (!row.kinds.contains(verb)) continue;
                if (options.unattended and row.attended) continue;
                eligible += 1;
                if (options.root_labels != null and !restricted.contains(row.label)) continue;
                if (!seen[row.id]) {
                    try roots.append(arena, row);
                    seen[row.id] = true;
                }
                if (wildcard and omit_exclusive and !guarded[row.id]) {
                    try wildcard_roots.append(temporary, row);
                    guarded[row.id] = true;
                }
            }
            if (eligible == 0 and options.verb == null) return error.NoTargetsSelected;
            if (eligible == 0 and !wildcard and lifecycle_count > 0) return error.UnsupportedVerb;
        }
        if (detail) |out| out.* = .{};
        return .{ .rows = roots.items, .wildcard_rows = wildcard_roots.items, .selected = seen };
    }

    const Walk = struct { order: []const *const IndexedTarget, edges: []const []const Edge };
    const Visit = struct { target: *const IndexedTarget, next: usize = 0 };

    fn walk(index: *const PackageIndex, arena: Allocator, temporary: Allocator, roots: []const *const IndexedTarget, verb: ?Kind, detail: ?*Diagnostic) GraphError!Walk {
        const marks = try temporary.alloc(enum { unseen, open, closed }, index.rows.len);
        @memset(marks, .unseen);
        const edges = try temporary.alloc([]const Edge, index.rows.len);
        @memset(edges, &.{});
        var stack: std.ArrayList(Visit) = .empty;
        var order: std.ArrayList(*const IndexedTarget) = .empty;
        for (roots) |root| {
            if (marks[root.id] == .closed) continue;
            try stack.append(temporary, .{ .target = root });
            while (stack.items.len != 0) {
                const item = &stack.items[stack.items.len - 1];
                const target = item.target;
                if (marks[target.id] == .unseen) {
                    marks[target.id] = .open;
                    if (verb) |requested| if (target.verb_gate) |gate| {
                        if (!gate.contains(requested)) {
                            if (detail) |out| out.label = target.label;
                            return error.VerbGate;
                        }
                    };
                    edges[target.id] = try index.expand(arena, temporary, target, detail);
                }
                const deps = edges[target.id];
                if (item.next == deps.len) {
                    marks[target.id] = .closed;
                    try order.append(temporary, target);
                    _ = stack.pop();
                    continue;
                }
                const next = deps[item.next].target;
                item.next += 1;
                switch (marks[next.id]) {
                    .unseen => try stack.append(temporary, .{ .target = next }),
                    .closed => {},
                    .open => {
                        if (detail) |out| out.* = .{ .label = target.label, .dependency = next.label };
                        return error.DependencyCycle;
                    },
                }
            }
        }
        return .{ .order = order.items, .edges = edges };
    }

    fn expand(index: *const PackageIndex, arena: Allocator, temporary: Allocator, target: *const IndexedTarget, detail: ?*Diagnostic) GraphError![]const Edge {
        var edges: std.ArrayList(Edge) = .empty;
        defer edges.deinit(temporary);
        for (target.dependencies) |dependency| {
            if (detail) |out| out.* = .{ .label = target.label, .dependency = dependency.pattern };
            var pattern = try label.parse(temporary, dependency.pattern, target.package_path);
            defer pattern.deinit(temporary);
            if (dependency.target == null and (pattern.kind != .exact or pattern.isWildcard())) return error.InvalidDependency;
            if (dependency.target) |name| {
                if (!label.validDependencySelector(dependency.pattern, name)) return error.InvalidDependency;
            }
            const matches = try index.resolvePattern(temporary, pattern);
            defer temporary.free(matches);
            const previous = edges.items.len;
            for (matches) |row| {
                if (dependency.target) |name| if (!std.mem.eql(u8, row.name, name)) continue;
                try edges.append(temporary, .{ .target = row, .kind = dependency.kind });
            }
            if (previous == edges.items.len) return error.DependencySelectorEmpty;
        }
        if (detail) |out| out.* = .{};
        std.mem.sortUnstable(Edge, edges.items, {}, edgeLess);
        var count: usize = 0;
        for (edges.items) |edge| {
            if (count != 0 and edges.items[count - 1].target == edge.target and edges.items[count - 1].kind == edge.kind) continue;
            edges.items[count] = edge;
            count += 1;
        }
        return arena.dupe(Edge, edges.items[0..count]);
    }
};

fn parseRequested(allocator: Allocator, input: []const u8, current: ?[]const u8) GraphError!label.Pattern {
    if (current == null and std.mem.startsWith(u8, input, ":")) return error.UnknownLabel;
    return label.parse(allocator, input, current orelse "");
}

fn wildcardOmits(target: *const IndexedTarget, options: SelectionOptions, omit_exclusive: bool) bool {
    return (target.lifecycle == .artifact and options.artifact_run == .never) or
        (target.exclusive and omit_exclusive) or !target.supportsHost(options.platform) or target.manual or
        (target.attended and options.unattended);
}

fn closure(allocator: Allocator, edges: []const []const Edge, roots: []const *const IndexedTarget) Allocator.Error![]const bool {
    const reached = try allocator.alloc(bool, edges.len);
    @memset(reached, false);
    var queue: std.ArrayList(*const IndexedTarget) = .empty;
    defer queue.deinit(allocator);
    for (roots) |row| {
        reached[row.id] = true;
        try queue.append(allocator, row);
    }
    while (queue.pop()) |row| {
        if (row.refused) continue;
        for (edges[row.id]) |edge| {
            if (edge.kind == .key_only or reached[edge.target.id]) continue;
            reached[edge.target.id] = true;
            try queue.append(allocator, edge.target);
        }
    }
    return reached;
}

fn cloneHosts(allocator: Allocator, hosts: ?[]const []const u8) Allocator.Error!?[]const []const u8 {
    const source = hosts orelse return null;
    const copy = try allocator.alloc([]const u8, source.len);
    for (source, copy) |host, *out| out.* = try allocator.dupe(u8, host);
    return copy;
}

fn kindsOf(kinds: []const Kind) Kinds {
    var set: Kinds = .empty;
    for (kinds) |kind| set.insert(kind);
    return set;
}

fn inSubtree(path: []const u8, root: []const u8) bool {
    if (root.len == 0 or std.mem.eql(u8, path, root)) return true;
    return path.len > root.len and path[root.len] == '/' and std.mem.startsWith(u8, path, root);
}

fn rowLess(_: void, left: IndexedTarget, right: IndexedTarget) bool {
    return label.order(left.label, right.label) == .lt;
}

fn edgeLess(_: void, left: Edge, right: Edge) bool {
    if (left.target.id != right.target.id) return left.target.id < right.target.id;
    return std.mem.lessThan(u8, @tagName(left.kind), @tagName(right.kind));
}
