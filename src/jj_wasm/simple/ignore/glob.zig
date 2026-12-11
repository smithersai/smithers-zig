// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Git byte and slash semantics from gix-glob 0.29.0. Evaluate the wildcard
//! states iteratively to bound cost even with repeated globstars.
const std = @import("std");
const Allocator = std.mem.Allocator;

const wildcards = "*?[\\";

pub const Pattern = union(enum) {
    literal: []const u8,
    suffix: []const u8,
    wild: struct { prefix: []const u8, tokens: []const Token },

    pub fn matches(pattern: Pattern, path: []const u8, state: []bool, work: *usize) error{MatchLimit}!bool {
        switch (pattern) {
            .literal => |text| {
                if (text.len != path.len) return false;
                try charge(work, text.len);
                return std.mem.eql(u8, text, path);
            },
            .suffix => |text| {
                if (text.len > path.len) return false;
                try charge(work, path.len);
                return std.mem.endsWith(u8, path, text) and std.mem.findScalar(u8, path, '/') == null;
            },
            .wild => |wild| {
                if (wild.prefix.len > path.len) return false;
                try charge(work, wild.prefix.len);
                if (!std.mem.startsWith(u8, path, wild.prefix)) return false;
                const tail = path[wild.prefix.len..];
                try charge(work, (tail.len + 1) * wild.tokens.len);
                return matchesTokens(wild.tokens, tail, state[0 .. tail.len + 1]);
            },
        }
    }
};

pub fn charge(work: *usize, spent: usize) error{MatchLimit}!void {
    if (spent > work.*) return error.MatchLimit;
    work.* -= spent;
}

const Token = union(enum) {
    literal: u8,
    any_byte,
    class: *const ByteSet,
    star,
    globstar,
    globstar_directories,
};

pub fn compile(allocator: Allocator, text: []const u8) Allocator.Error!?Pattern {
    const first_wild = std.mem.findAny(u8, text, wildcards) orelse return .{ .literal = text };
    if (text[0] == '*' and
        std.mem.findAny(u8, text[1..], wildcards) == null and
        std.mem.findScalar(u8, text, '/') == null)
    {
        return .{ .suffix = text[1..] };
    }

    var tokens: std.ArrayList(Token) = .empty;
    defer tokens.deinit(allocator);
    var pos = first_wild;
    while (pos < text.len) {
        const byte = text[pos];
        pos += 1;
        const token: Token = switch (byte) {
            '\\' => escaped: {
                if (pos == text.len) return null;
                pos += 1;
                break :escaped .{ .literal = text[pos - 1] };
            },
            '?' => .any_byte,
            '*' => compileStar(text, &pos),
            '[' => class: {
                const members = parseClass(text, &pos) orelse return null;
                const set = try allocator.create(ByteSet);
                set.* = members;
                break :class .{ .class = set };
            },
            else => .{ .literal = byte },
        };
        try tokens.append(allocator, token);
    }
    return .{ .wild = .{ .prefix = text[0..first_wild], .tokens = try tokens.toOwnedSlice(allocator) } };
}

fn compileStar(text: []const u8, pos: *usize) Token {
    const start = pos.* - 1;
    while (pos.* < text.len and text[pos.*] == '*') pos.* += 1;
    if (pos.* - start < 2 or (start != 0 and text[start - 1] != '/')) return .star;
    if (pos.* == text.len or std.mem.startsWith(u8, text[pos.*..], "\\/")) return .globstar;
    if (text[pos.*] == '/') {
        pos.* += 1;
        return .globstar_directories;
    }
    return .star;
}

// `reachable[i]` records whether the already processed pattern suffix can
// match `path[i..]`. Consuming tokens read the old next state, while stars
// propagate across positions from the end of the path.
fn matchesTokens(tokens: []const Token, path: []const u8, reachable: []bool) bool {
    @memset(reachable[0..path.len], false);
    reachable[path.len] = true;
    var next = tokens.len;
    while (next > 0) {
        next -= 1;
        const token = tokens[next];
        switch (token) {
            .literal, .any_byte, .class => {
                for (path, 0..) |byte, index| {
                    reachable[index] = reachable[index + 1] and switch (token) {
                        .literal => |want| byte == want,
                        .any_byte => byte != '/',
                        .class => |set| byte != '/' and set.contains(byte),
                        else => false,
                    };
                }
                reachable[path.len] = false;
            },
            .star, .globstar => {
                var index = path.len;
                while (index > 0) {
                    index -= 1;
                    reachable[index] = reachable[index] or ((path[index] != '/' or token == .globstar) and reachable[index + 1]);
                }
            },
            .globstar_directories => {
                var can_consume = false;
                var old_next = reachable[path.len];
                var index = path.len;
                while (index > 0) {
                    index -= 1;
                    const old = reachable[index];
                    can_consume = can_consume or (path[index] == '/' and old_next);
                    reachable[index] = old or can_consume;
                    old_next = old;
                }
            },
        }
    }
    return reachable[0];
}

const ByteSet = struct {
    bits: [4]u64 = @splat(0),

    fn insert(set: *ByteSet, byte: u8) void {
        set.bits[byte / 64] |= mask(byte);
    }

    fn contains(set: *const ByteSet, byte: u8) bool {
        return set.bits[byte / 64] & mask(byte) != 0;
    }

    fn mask(byte: u8) u64 {
        return @as(u64, 1) << @as(u6, @truncate(byte));
    }
};

fn parseClass(text: []const u8, pos: *usize) ?ByteSet {
    if (pos.* == text.len) return null;
    const negated = text[pos.*] == '!' or text[pos.*] == '^';
    if (negated) pos.* += 1;
    var set: ByteSet = .{};
    var previous: u8 = 0;
    while (pos.* < text.len) {
        const byte = text[pos.*];
        pos.* += 1;
        if (byte == '-' and previous != 0 and pos.* < text.len and text[pos.*] != ']') {
            const last = classLiteral(text, pos) orelse return null;
            if (last >= previous) {
                for (previous..@as(usize, last) + 1) |member| set.insert(@intCast(member));
            }
            previous = 0;
        } else if (byte == '[' and pos.* < text.len and text[pos.*] == ':') {
            const end = std.mem.findScalarPos(u8, text, pos.* + 1, ']') orelse return null;
            if (end > pos.* + 1 and text[end - 1] == ':') {
                const class = std.meta.stringToEnum(PosixClass, text[pos.* + 1 .. end - 1]) orelse return null;
                class.insert(&set);
                pos.* = end + 1;
                previous = 0;
            } else {
                previous = '[';
                set.insert(previous);
            }
        } else {
            if (byte == '\\') {
                if (pos.* == text.len) return null;
                previous = text[pos.*];
                pos.* += 1;
            } else {
                previous = byte;
            }
            set.insert(previous);
        }

        if (pos.* < text.len and text[pos.*] == ']') {
            pos.* += 1;
            if (negated) for (&set.bits) |*word| {
                word.* = ~word.*;
            };
            return set;
        }
    }
    return null;
}

fn classLiteral(text: []const u8, pos: *usize) ?u8 {
    if (pos.* == text.len) return null;
    if (text[pos.*] == '\\') {
        pos.* += 1;
        if (pos.* == text.len) return null;
    }
    const byte = text[pos.*];
    pos.* += 1;
    return byte;
}

const PosixClass = enum {
    alnum,
    alpha,
    blank,
    cntrl,
    digit,
    graph,
    lower,
    print,
    punct,
    space,
    upper,
    xdigit,

    fn insert(class: PosixClass, set: *ByteSet) void {
        for (0..128) |code| {
            const byte: u8 = @intCast(code);
            const member = switch (class) {
                .alnum => std.ascii.isAlphanumeric(byte),
                .alpha => std.ascii.isAlphabetic(byte),
                .blank => byte == ' ' or byte == '\t',
                .cntrl => std.ascii.isControl(byte),
                .digit => std.ascii.isDigit(byte),
                .graph => std.ascii.isGraphical(byte),
                .lower => std.ascii.isLower(byte),
                .print => std.ascii.isPrint(byte),
                .punct => std.ascii.isPunctuation(byte),
                .space => byte == ' ' or byte == '\t' or byte == '\r' or byte == '\n',
                .upper => std.ascii.isUpper(byte),
                .xdigit => std.ascii.isHex(byte),
            };
            if (member) set.insert(byte);
        }
    }
};
