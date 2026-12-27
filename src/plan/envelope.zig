//! Containment and shared writes between effect declarations, in the pinned prefix-pattern grammar.
const std = @import("std");
const declared = @import("../core/effects.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
pub const Declaration = declared.Declaration;
pub const Mode = declared.Mode;
pub const Error = declared.Error;

/// The first rule a step breaks. Tags are the matching `GraphBuildError.Code` names.
pub const Narrowing = union(enum) {
    ok,
    /// Uncovered reads and writes together, sorted and without duplicates.
    effect_outside_envelope: []const []const u8,
    effect_mode_widening,
    effect_tier_widening,
};

/// A declaration prepared once for every step it encloses.
pub const Envelope = struct {
    reads: Coverage,
    writes: Coverage,
    mode: Mode,
    tier: model.Tier,

    /// Uses a caller-owned arena and borrows the declared paths.
    pub fn init(arena: Allocator, declaration: Declaration) Allocator.Error!Envelope {
        return .{
            .reads = try .init(arena, declaration.reads),
            .writes = try .init(arena, declaration.writes),
            .mode = declaration.mode,
            .tier = declaration.tier orelse .sealed,
        };
    }

    /// The arena owns the returned paths. A step may tighten the mode and the tier but never widen them.
    pub fn narrow(envelope: Envelope, arena: Allocator, step: Declaration) Error!Narrowing {
        var outside: std.ArrayList([]const u8) = .empty;
        for (step.reads) |path| if (!envelope.reads.covers(path)) try outside.append(arena, path);
        for (step.writes) |path| if (!envelope.writes.covers(path)) try outside.append(arena, path);
        if (outside.items.len != 0) {
            return .{ .effect_outside_envelope = try declared.sortedUnique(arena, outside.items) };
        }
        if (envelope.mode == .hermetic and step.mode == .expected) return .effect_mode_widening;
        const tier = step.tier orelse .sealed;
        if (@backingInt(tier) > @backingInt(envelope.tier)) return .effect_tier_widening;
        return .ok;
    }
};

/// The writes both declarations claim, naming the narrower side of each match. Uses a caller-owned arena.
/// Two writers of one unnormalized path still share it, although no pattern covers such a path.
pub fn overlaps(arena: Allocator, left: Declaration, right: Declaration) Error![]const []const u8 {
    const first: Coverage = try .init(arena, left.writes);
    const second: Coverage = try .init(arena, right.writes);
    var shared: std.ArrayList([]const u8) = .empty;
    for (right.writes) |path| {
        if (first.exact.contains(path) or first.covers(path)) try shared.append(arena, path);
    }
    for (left.writes) |path| {
        if (second.exact.contains(path) or !second.covers(path)) continue;
        // A pattern that also covers its cover is the wider side, which the first pass left out.
        if (patternPrefix(path)) |prefix| {
            if (std.mem.startsWith(u8, second.outermost(path).?.entry, prefix)) continue;
        }
        try shared.append(arena, path);
    }
    return declared.sortedUnique(arena, shared.items);
}

/// One path list with patterns nested under another folded into the outermost. The kept prefixes are
/// disjoint and sorted, so one binary search finds the only one that can cover a path.
const Coverage = struct {
    exact: std.StringHashMapUnmanaged(void) = .empty,
    patterns: []const Pattern,

    const Pattern = struct {
        prefix: []const u8,
        entry: []const u8,

        fn lessThan(_: void, left: Pattern, right: Pattern) bool {
            return switch (std.mem.order(u8, left.prefix, right.prefix)) {
                .lt => true,
                .gt => false,
                .eq => std.mem.lessThan(u8, left.entry, right.entry),
            };
        }

        fn compare(path: []const u8, pattern: Pattern) std.math.Order {
            return std.mem.order(u8, path, pattern.prefix);
        }
    };

    fn init(arena: Allocator, paths: []const []const u8) Allocator.Error!Coverage {
        var exact: std.StringHashMapUnmanaged(void) = .empty;
        var patterns: std.ArrayList(Pattern) = .empty;
        for (paths) |path| {
            if ((try exact.getOrPut(arena, path)).found_existing or hasDotSegment(path)) continue;
            const prefix = patternPrefix(path) orelse continue;
            try patterns.append(arena, .{ .prefix = prefix, .entry = path });
        }
        std.mem.sortUnstable(Pattern, patterns.items, {}, Pattern.lessThan);
        var kept: usize = 0;
        for (patterns.items) |pattern| {
            if (kept != 0 and std.mem.startsWith(u8, pattern.prefix, patterns.items[kept - 1].prefix)) continue;
            patterns.items[kept] = pattern;
            kept += 1;
        }
        return .{ .exact = exact, .patterns = patterns.items[0..kept] };
    }

    fn covers(coverage: Coverage, path: []const u8) bool {
        if (hasDotSegment(path)) return false;
        return coverage.exact.contains(path) or coverage.outermost(path) != null;
    }

    fn outermost(coverage: Coverage, path: []const u8) ?Pattern {
        const end = std.sort.upperBound(Pattern, coverage.patterns, path, Pattern.compare);
        if (end == 0) return null;
        const pattern = coverage.patterns[end - 1];
        return if (std.mem.startsWith(u8, path, pattern.prefix)) pattern else null;
    }
};

/// Such a path can leave the directory its spelling suggests, so nothing covers it.
fn hasDotSegment(path: []const u8) bool {
    var segments = std.mem.splitScalar(u8, path, '/');
    while (segments.next()) |segment| {
        if (std.mem.eql(u8, segment, ".") or std.mem.eql(u8, segment, "..")) return true;
    }
    return false;
}

/// Only a trailing star makes a pattern, and `dir/**` leaves out `dir` itself.
fn patternPrefix(path: []const u8) ?[]const u8 {
    if (!std.mem.endsWith(u8, path, "*")) return null;
    if (std.mem.eql(u8, path, "**")) return "";
    return path[0 .. path.len - @as(usize, if (std.mem.endsWith(u8, path, "/**")) 2 else 1)];
}

// Effects.narrow and Effects.overlaps from @smthrs/plan at Smithers
// 22e35152356d4d1a9f46e8e93a26be620af7a1a6 returned each expected value below.
test "a step narrows its envelope by paths, then mode, then tier" {
    const Vector = struct { envelope: Declaration, step: Declaration, expected: Narrowing };
    const vectors = [_]Vector{
        .{
            .envelope = .{ .reads = &.{"src/**"}, .writes = &.{"out/*"}, .mode = .expected, .tier = .compensable },
            .step = .{ .reads = &.{"src/a/b"}, .writes = &.{ "out/x", "out/y/z" }, .tier = .sealed },
            .expected = .ok,
        },
        .{
            .envelope = .{ .reads = &.{"src/**"}, .writes = &.{"out"} },
            .step = .{ .reads = &.{ "src", "src/a", "lib" }, .writes = &.{ "out/x", "lib" } },
            .expected = .{ .effect_outside_envelope = &.{ "lib", "out/x", "src" } },
        },
        .{
            .envelope = .{ .reads = &.{"**"}, .writes = &.{"**"} },
            .step = .{ .reads = &.{ "a/../b", "./c" }, .writes = &.{"ok"} },
            .expected = .{ .effect_outside_envelope = &.{ "./c", "a/../b" } },
        },
        .{
            .envelope = .{ .reads = &.{"a/../b"} },
            .step = .{ .reads = &.{"a/../b"} },
            .expected = .{ .effect_outside_envelope = &.{"a/../b"} },
        },
        .{
            .envelope = .{ .reads = &.{"a*"} },
            .step = .{ .reads = &.{ "ab/c", "a", "b" } },
            .expected = .{ .effect_outside_envelope = &.{"b"} },
        },
        .{ .envelope = .{}, .step = .{ .mode = .expected, .tier = .irreversible }, .expected = .effect_mode_widening },
        .{ .envelope = .{ .mode = .expected }, .step = .{ .tier = .compensable }, .expected = .effect_tier_widening },
        .{ .envelope = .{ .tier = .irreversible }, .step = .{ .tier = .compensable }, .expected = .ok },
    };
    var state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer state.deinit();
    const arena = state.allocator();
    for (vectors) |vector| {
        const envelope: Envelope = try .init(arena, vector.envelope);
        try std.testing.expectEqualDeep(vector.expected, try envelope.narrow(arena, vector.step));
    }
    const envelope: Envelope = try .init(arena, .{});
    try std.testing.expectError(error.InvalidEffects, envelope.narrow(arena, .{ .reads = &.{"\xff"} }));
}

test "shared writes name the narrower side of each match" {
    const Vector = struct { left: []const []const u8, right: []const []const u8, expected: []const []const u8 };
    const vectors = [_]Vector{
        .{ .left = &.{ "src/**", "docs/a" }, .right = &.{ "src/a/*", "docs/*" }, .expected = &.{ "docs/a", "src/a/*" } },
        .{ .left = &.{ "src/a", "x" }, .right = &.{ "src", "y" }, .expected = &.{} },
        .{ .left = &.{"a/../b"}, .right = &.{ "a/../b", "a/b" }, .expected = &.{"a/../b"} },
        .{ .left = &.{"a/../b"}, .right = &.{"**"}, .expected = &.{} },
        .{ .left = &.{ "a/*", "a/**" }, .right = &.{ "a/b*", "a/*" }, .expected = &.{ "a/*", "a/b*" } },
        .{ .left = &.{"a/*"}, .right = &.{"a/**"}, .expected = &.{"a/**"} },
        .{ .left = &.{"**"}, .right = &.{ "é", "b", "b" }, .expected = &.{ "b", "é" } },
    };
    var state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer state.deinit();
    const arena = state.allocator();
    for (vectors) |vector| {
        const shared = try overlaps(arena, .{ .writes = vector.left }, .{ .writes = vector.right });
        try std.testing.expectEqualDeep(vector.expected, shared);
    }
}
