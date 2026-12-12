//! Anchored, code-point path glob matching used by Selection.
const std = @import("std");

const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || error{InvalidSelection};
const Token = union(enum) { literal: u21, single, star, recursive };

pub const Work = struct {
    compilations: usize = 0,
    steps: usize = 0,

    fn count(work: ?*Work, amount: usize) void {
        if (work) |measured| measured.steps +|= amount;
    }
};

/// Each invocation owns its compiled scopes and reusable state through its arena.
pub const Matcher = struct {
    arena: Allocator,
    work: ?*Work = null,
    scopes: std.StringHashMapUnmanaged(Compiled) = .empty,

    pub fn match(matcher: *Matcher, scope: []const u8, path: []const u8) Error!bool {
        const compiled = if (matcher.scopes.getPtr(scope)) |found| found else block: {
            const captured = try Compiled.init(matcher.arena, scope);
            const owned = try matcher.arena.dupe(u8, scope);
            try matcher.scopes.put(matcher.arena, owned, captured);
            if (matcher.work) |work| work.compilations +|= 1;
            break :block matcher.scopes.getPtr(owned) orelse return error.InvalidSelection;
        };
        return compiled.match(path, matcher.work);
    }
};

const Compiled = struct {
    tokens: []const Token,
    states: []bool,
    next: []bool,

    fn init(arena: Allocator, scope: []const u8) Error!Compiled {
        const decoded = std.unicode.Utf8View.init(scope) catch return error.InvalidSelection;
        var tokens: std.ArrayList(Token) = .empty;
        var cursor = decoded.iterator();
        while (cursor.nextCodepoint()) |point| {
            const token: Token = switch (point) {
                '*' => if (std.mem.startsWith(u8, cursor.bytes[cursor.i..], "*")) pair: {
                    cursor.i += 1;
                    break :pair .recursive;
                } else .star,
                '?' => .single,
                else => .{ .literal = point },
            };
            try tokens.append(arena, token);
        }
        return .{
            .tokens = tokens.items,
            .states = try arena.alloc(bool, tokens.items.len + 1),
            .next = try arena.alloc(bool, tokens.items.len + 1),
        };
    }

    fn close(tokens: []const Token, states: []bool, work: ?*Work) void {
        Work.count(work, tokens.len);
        for (tokens, 0..) |token, index| {
            if (states[index] and (token == .star or token == .recursive)) states[index + 1] = true;
        }
    }

    fn match(compiled: *Compiled, path: []const u8, work: ?*Work) Error!bool {
        const decoded = std.unicode.Utf8View.init(path) catch return error.InvalidSelection;
        const tokens = compiled.tokens;
        var states = compiled.states;
        var next = compiled.next;
        @memset(states, false);
        states[0] = true;
        close(tokens, states, work);
        var cursor = decoded.iterator();
        while (cursor.nextCodepoint()) |point| {
            @memset(next, false);
            var live = false;
            Work.count(work, tokens.len);
            for (tokens, 0..) |token, index| {
                if (!states[index]) continue;
                const target = switch (token) {
                    .recursive => index,
                    .star => if (point != '/') index else continue,
                    .single => if (point != '/') index + 1 else continue,
                    .literal => |literal| if (point == literal) index + 1 else continue,
                };
                next[target] = true;
                live = true;
            }
            if (!live) return false;
            close(tokens, next, work);
            std.mem.swap([]bool, &states, &next);
        }
        return states[tokens.len];
    }
};
