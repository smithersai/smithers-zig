//! Resource glob matching and textual filesystem policy.
const std = @import("std");

pub const max_length = 4096;
pub const Buffer = [max_length * 3]u8;

pub fn utf16Length(s: []const u8) ?usize {
    // Each UTF-16 code unit expands to at most three UTF-8 bytes. Return an
    // over-limit length quickly for untrusted input that cannot fit.
    if (s.len > max_length * 3) return s.len;
    const view = std.unicode.Utf8View.init(s) catch return null;
    var it = view.iterator();
    var units: usize = 0;
    while (it.nextCodepoint()) |point| units += if (point > 0xffff) @as(usize, 2) else 1;
    return units;
}

/// Inputs have already passed UTF-8 validation at admission.
pub fn utf16Order(a: []const u8, b: []const u8) std.math.Order {
    var left = (std.unicode.Utf8View.initUnchecked(a)).iterator();
    var right = (std.unicode.Utf8View.initUnchecked(b)).iterator();
    while (left.nextCodepoint()) |l| {
        const r = right.nextCodepoint() orelse return .gt;
        if (l != r) return std.math.order(utf16Rank(l), utf16Rank(r));
    }
    return if (right.nextCodepoint() == null) .eq else .lt;
}

fn utf16Rank(point: u21) u22 {
    if (point >= 0x10000) return @as(u22, point) - 0x10000 + 0xd800;
    if (point >= 0xe000) return @as(u22, point) + 0x100000;
    return point;
}

pub const Forms = struct {
    values: [2][]const u8,
    len: usize,

    pub fn slice(results: *const Forms) []const []const u8 {
        return results.values[0..results.len];
    }
};

fn hasDotSegment(action: []const u8, name: []const u8) bool {
    if (!std.mem.eql(u8, action, "*") and !std.mem.startsWith(u8, action, "fs:")) return false;
    if (std.mem.eql(u8, name, "/")) return false;
    var parts = std.mem.splitScalar(u8, name, '/');
    const first = parts.first();
    if (std.mem.eql(u8, first, ".") or std.mem.eql(u8, first, "..")) return true;
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return true;
    }
    return false;
}

fn foreignRooted(name: []const u8) bool {
    return (name.len >= 2 and std.ascii.isAlphabetic(name[0]) and name[1] == ':') or
        std.mem.startsWith(u8, name, "~") or std.mem.indexOfScalar(u8, name, '\\') != null;
}

/// A normalized relative path borrows `buffer`, which must outlive the result.
pub fn forms(action: []const u8, name: []const u8, buffer: *Buffer) ?Forms {
    if ((utf16Length(name) orelse return null) > max_length) return null;
    if (!hasDotSegment(action, name)) return .{ .values = .{ name, "" }, .len = 1 };
    if (std.mem.startsWith(u8, name, "/") or foreignRooted(name)) return null;
    const normalized = normalizeRelative(name, buffer) orelse return null;
    return .{ .values = .{ name, normalized }, .len = 2 };
}

fn normalizeRelative(name: []const u8, buffer: *Buffer) ?[]const u8 {
    var parts = std.mem.splitScalar(u8, name, '/');
    var length: usize = 0;
    var saw_glob = false;
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".")) continue;
        if (std.mem.eql(u8, part, "..")) {
            if (saw_glob or length == 0) return null;
            length = std.mem.lastIndexOfScalar(u8, buffer[0..length], '/') orelse 0;
            continue;
        }
        if (length != 0) {
            buffer[length] = '/';
            length += 1;
        }
        @memcpy(buffer[length..][0..part.len], part);
        length += part.len;
        saw_glob = saw_glob or std.mem.indexOfAny(u8, part, "*?") != null;
    }
    return if (length == 0) "." else buffer[0..length];
}

pub fn matches(pattern: []const u8, name: []const u8) bool {
    const p_len = utf16Length(pattern) orelse return false;
    const n_len = utf16Length(name) orelse return false;
    if (p_len > max_length or n_len > max_length) return false;

    // JavaScript globs operate on UTF-16 units. The fixed input bound keeps
    // both transcoding and the greedy match allocation-free.
    var p_buffer: [max_length]u16 = undefined;
    var n_buffer: [max_length]u16 = undefined;
    const pn = std.unicode.utf8ToUtf16Le(&p_buffer, pattern) catch return false;
    const nn = std.unicode.utf8ToUtf16Le(&n_buffer, name) catch return false;
    const p = p_buffer[0..pn];
    const n = n_buffer[0..nn];
    if (pn >= 2 and p[pn - 2] == unit(' ') and p[pn - 1] == unit('*') and matchGlob(p[0 .. pn - 2], n)) return true;
    return matchGlob(p, n);
}

fn unit(c: u8) u16 {
    return std.mem.nativeToLittle(u16, c);
}

fn matchGlob(pattern: []const u16, name: []const u16) bool {
    var p: usize = 0;
    var n: usize = 0;
    var star: ?usize = null;
    var star_end: usize = 0;
    while (n < name.len) {
        if (p < pattern.len and pattern[p] == unit('*')) {
            star = p;
            star_end = n;
            p += 1;
        } else if (p < pattern.len and (pattern[p] == unit('?') or pattern[p] == name[n])) {
            p += 1;
            n += 1;
        } else if (star) |previous| {
            p = previous + 1;
            star_end += 1;
            n = star_end;
        } else {
            return false;
        }
    }
    while (p < pattern.len and pattern[p] == unit('*')) p += 1;
    return p == pattern.len;
}

fn normalizeSegments(
    allocator: std.mem.Allocator,
    out: *std.ArrayList([]const u8),
    text: []const u8,
    absolute: bool,
) std.mem.Allocator.Error!void {
    var parts = std.mem.splitScalar(u8, text, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".")) continue;
        if (std.mem.eql(u8, part, "..")) {
            if (out.items.len != 0 and !std.mem.eql(u8, out.items[out.items.len - 1], "..")) {
                out.items.len -= 1;
                continue;
            }
            if (absolute) continue;
        }
        try out.append(allocator, part);
    }
}

pub fn insideWorkspace(allocator: std.mem.Allocator, name: []const u8, root: []const u8) !bool {
    if (foreignRooted(name)) return false;
    const root_absolute = std.mem.startsWith(u8, root, "/");
    const name_absolute = std.mem.startsWith(u8, name, "/");
    if (name_absolute and !root_absolute) return false;
    var workspace: std.ArrayList([]const u8) = .empty;
    defer workspace.deinit(allocator);
    try normalizeSegments(allocator, &workspace, root, root_absolute);
    if (workspace.items.len == 0 and !root_absolute) return false;
    var resolved: std.ArrayList([]const u8) = .empty;
    defer resolved.deinit(allocator);
    if (!name_absolute) try resolved.appendSlice(allocator, workspace.items);
    try normalizeSegments(allocator, &resolved, name, root_absolute);
    if (resolved.items.len < workspace.items.len) return false;
    for (workspace.items, resolved.items[0..workspace.items.len]) |a, b| {
        if (!std.mem.eql(u8, a, b)) return false;
    }
    return resolved.items.len == workspace.items.len or !std.mem.eql(u8, resolved.items[workspace.items.len], "..");
}

test "glob follows UTF-16 semantics and treats separators literally" {
    try std.testing.expect(!matches("a?b", "a😀b"));
    try std.testing.expect(matches("a??b", "a😀b"));
    try std.testing.expect(matches("a*b", "a/\n😀b"));
    try std.testing.expect(!matches("a/b", "a\\b"));
    try std.testing.expect(matches("npm *", "npm"));
    try std.testing.expect(!matches("npm *", "npmx"));
}
