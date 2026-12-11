//! Core effect envelopes with the pinned path coverage grammar.
const std = @import("std");
const plan = @import("../plan.zig");

pub const Mode = enum { hermetic, expected };
pub const Error = std.mem.Allocator.Error || error{InvalidEffects};

pub const Declaration = struct {
    reads: []const []const u8 = &.{},
    writes: []const []const u8 = &.{},
    mode: Mode = .hermetic,
    on_conflict: plan.ConflictStrategy = .serialize,
    tier: ?plan.Tier = null,

    /// Uses a caller-owned arena. Paths retain their exact spelling.
    pub fn normalize(decl: Declaration, arena: std.mem.Allocator) Error!Declaration {
        var value = decl;
        value.reads = try sortedUnique(arena, decl.reads);
        value.writes = try sortedUnique(arena, decl.writes);
        return value;
    }

    pub fn sealed(decl: Declaration, arena: std.mem.Allocator) Error!Declaration {
        var value = try decl.normalize(arena);
        value.mode = .hermetic;
        value.tier = .sealed;
        return value;
    }

    pub fn planEffects(decl: Declaration, arena: std.mem.Allocator) std.mem.Allocator.Error!plan.NodeEffects {
        return .{
            .reads = try declarations(decl.reads, arena),
            .writes = try declarations(decl.writes, arena),
            .boundary_mode = if (decl.mode == .expected) .expected else .hard,
        };
    }
};

pub fn covers(envelope: []const u8, path: []const u8) bool {
    var segments = std.mem.splitScalar(u8, path, '/');
    while (segments.next()) |segment| {
        if (std.mem.eql(u8, segment, ".") or std.mem.eql(u8, segment, "..")) return false;
    }
    if (std.mem.eql(u8, envelope, path)) return true;
    const prefix = globPrefix(envelope) orelse return false;
    return std.mem.startsWith(u8, path, prefix);
}

fn globPrefix(path: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, path, "*") or std.mem.eql(u8, path, "**")) return "";
    if (std.mem.endsWith(u8, path, "/**")) return path[0 .. path.len - 2];
    if (std.mem.endsWith(u8, path, "*")) return path[0 .. path.len - 1];
    return null;
}

fn declarations(
    paths: []const []const u8,
    arena: std.mem.Allocator,
) std.mem.Allocator.Error![]const plan.file_set.Declaration {
    const values = try arena.alloc(plan.file_set.Declaration, paths.len);
    for (paths, values) |path, *value| {
        const prefix = globPrefix(path) orelse {
            value.* = .{ .path = path };
            continue;
        };
        if (prefix.len == 0) {
            value.* = .{ .glob = .{ .include = &.{"**"} } };
            continue;
        }
        if (std.mem.endsWith(u8, path, "/**")) {
            value.* = .{ .glob = .{ .include = try arena.dupe([]const u8, &.{path}) } };
            continue;
        }
        const nested = try std.mem.concat(arena, u8, &.{ path, "/**" });
        value.* = .{ .glob = .{ .include = try arena.dupe([]const u8, &.{ path, nested }) } };
    }
    return values;
}

pub fn sortedUnique(arena: std.mem.Allocator, input: []const []const u8) Error![]const []const u8 {
    const values = try arena.dupe([]const u8, input);
    for (values) |value| if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidEffects;
    std.mem.sortUnstable([]const u8, values, {}, lessThanUtf16);
    var used: usize = 0;
    for (values) |item| {
        if (used != 0 and std.mem.eql(u8, values[used - 1], item)) continue;
        values[used] = try arena.dupe(u8, item);
        used += 1;
    }
    return values[0..used];
}

fn lessThanUtf16(_: void, left: []const u8, right: []const u8) bool {
    var lhs = std.unicode.Utf8View.initUnchecked(left).iterator();
    var rhs = std.unicode.Utf8View.initUnchecked(right).iterator();
    while (lhs.nextCodepoint()) |a| {
        const b = rhs.nextCodepoint() orelse return false;
        if (a != b) return utf16Rank(a) < utf16Rank(b);
    }
    return rhs.nextCodepoint() != null;
}

fn utf16Rank(point: u21) u22 {
    if (point >= 0x10000) return @as(u22, point) - 0x10000 + 0xd800;
    if (point >= 0xe000) return @as(u22, point) + 0x100000;
    return point;
}

test "effect envelopes keep exact and covering paths separate" {
    try std.testing.expect(covers("**", "a/b"));
    try std.testing.expect(covers("prefix*", "prefix/leaf"));
    try std.testing.expect(covers("prefix/**", "prefix/leaf"));
    try std.testing.expect(!covers("prefix/**", "prefix"));
    try std.testing.expect(!covers("**", "a/../b"));
    try std.testing.expect(!covers("a*b", "acb"));
}
