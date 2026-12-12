//! Smithers pack release-line ranges, including partial bounds.
const std = @import("std");
const skill = @import("../core/skill.zig");

pub const Match = enum { unreadable, incompatible, compatible };

const Version = struct {
    components: [3]f64 = @splat(0),
    precision: u8 = 0,
};

const Operator = enum { exact, minimum, maximum, greater, less, caret, tilde };

/// Pack.compatible reads release components with JS Number precision and
/// ignores one prerelease or build suffix.
pub fn match(range: []const u8, runtime: []const u8) Match {
    if (!std.unicode.utf8ValidateSlice(range)) return .unreadable;
    const trimmed = skill.trimWhitespace(range);
    if (trimmed.len == 0) return .unreadable;
    const version = parseVersion(skill.trimWhitespace(runtime));
    if (std.mem.eql(u8, trimmed, "*")) return if (version != null) .compatible else .incompatible;
    var words: Words = .{ .remaining = trimmed };
    // The hyphen must have whitespace on both sides. A suffix on a bound
    // retains its own hyphens and is compared only by release line.
    var trial = words;
    const start = trial.next().?;
    const maybe_dash = trial.next();
    const maybe_end = trial.next();
    if (maybe_dash != null and std.mem.eql(u8, maybe_dash.?, "-") and maybe_end != null and trial.next() == null) {
        const lower = parseVersion(start) orelse return .unreadable;
        const upper = parseVersion(maybe_end.?) orelse return .unreadable;
        const actual = version orelse return .incompatible;
        return if (satisfies(actual, .minimum, lower) and satisfies(actual, .maximum, upper)) .compatible else .incompatible;
    }

    var satisfied = version != null;
    while (words.next()) |chunk| {
        const comparator = operator(chunk);
        const value = if (chunk.len == comparator.consumed) words.next() orelse return .unreadable else chunk[comparator.consumed..];
        const bound = parseVersion(value) orelse return .unreadable;
        if (version) |actual| satisfied = satisfies(actual, comparator.kind, bound) and satisfied;
    }
    return if (satisfied) .compatible else .incompatible;
}

fn parseVersion(value: []const u8) ?Version {
    var parsed: Version = .{};
    var offset: usize = 0;
    while (parsed.precision < parsed.components.len) {
        const start = offset;
        while (offset < value.len and std.ascii.isDigit(value[offset])) offset += 1;
        if (offset == start) return null;
        parsed.components[parsed.precision] = std.fmt.parseFloat(f64, value[start..offset]) catch return null;
        parsed.precision += 1;
        if (offset == value.len) return parsed;
        if (value[offset] != '.') break;
        offset += 1;
        if (parsed.precision == parsed.components.len) return null;
    }
    if (offset == value.len or (value[offset] != '-' and value[offset] != '+') or offset + 1 == value.len)
        return null;
    for (value[offset + 1 ..]) |char| if (!std.ascii.isAlphanumeric(char) and char != '.' and char != '-') return null;
    return parsed;
}

fn operator(token: []const u8) struct { kind: Operator, consumed: usize } {
    if (std.mem.startsWith(u8, token, ">=")) return .{ .kind = .minimum, .consumed = 2 };
    if (std.mem.startsWith(u8, token, "<=")) return .{ .kind = .maximum, .consumed = 2 };
    return switch (token[0]) {
        '>' => .{ .kind = .greater, .consumed = 1 },
        '<' => .{ .kind = .less, .consumed = 1 },
        '=' => .{ .kind = .exact, .consumed = 1 },
        '^' => .{ .kind = .caret, .consumed = 1 },
        '~' => .{ .kind = .tilde, .consumed = 1 },
        else => .{ .kind = .exact, .consumed = 0 },
    };
}

fn compare(left: Version, right: Version) std.math.Order {
    for (left.components, right.components) |a, b| {
        if (a != b) return std.math.order(a, b);
    }
    return .eq;
}

fn partialEnd(bound: Version) Version {
    const value = bound.components;
    return .{
        .components = switch (bound.precision) {
            1 => .{ value[0] + 1, 0, 0 },
            2 => .{ value[0], value[1] + 1, 0 },
            else => value,
        },
        .precision = 3,
    };
}

fn satisfies(runtime: Version, op: Operator, bound: Version) bool {
    const order = compare(runtime, bound);
    const partial = bound.precision < 3;
    const before_end = compare(runtime, partialEnd(bound)) == .lt;
    const actual = runtime.components;
    const value = bound.components;
    return switch (op) {
        .minimum => order != .lt,
        .maximum => if (partial) before_end else order != .gt,
        .greater => if (partial) !before_end else order == .gt,
        .less => order == .lt,
        .exact => if (partial) order != .lt and before_end else order == .eq,
        .tilde => order != .lt and actual[0] == value[0] and
            (bound.precision == 1 or actual[1] == value[1]),
        .caret => order != .lt and actual[0] == value[0] and
            (value[0] != 0 or bound.precision == 1 or (actual[1] == value[1] and
                (value[1] != 0 or bound.precision == 2 or actual[2] == value[2]))),
    };
}

const Words = struct {
    remaining: []const u8,

    fn next(words: *Words) ?[]const u8 {
        var iter = std.unicode.Utf8View.initUnchecked(words.remaining).iterator();
        var first: ?usize = null;
        while (true) {
            const start = iter.i;
            const point = iter.nextCodepoint() orelse break;
            if (space(point)) {
                if (first) |offset| {
                    const result = words.remaining[offset..start];
                    words.remaining = words.remaining[iter.i..];
                    return result;
                }
            } else if (first == null) first = start;
        }
        const result = if (first) |offset| words.remaining[offset..] else null;
        words.remaining = &.{};
        return result;
    }

    fn space(code: u21) bool {
        return switch (code) {
            0x09...0x0d, ' ', 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
            else => false,
        };
    }
};
