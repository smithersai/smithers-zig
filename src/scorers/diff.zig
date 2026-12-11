//! Unified text diff accounting, including Git's quoted path syntax.
const std = @import("std");
const common = @import("common.zig");
const unicode_text = @import("text.zig");
const Allocator = common.Allocator;

pub const Error = Allocator.Error || error{InvalidDiff};
pub const Counts = struct { added: usize = 0, removed: usize = 0, files: usize = 0 };

pub fn count(allocator: Allocator, diff: []const u8) Error!Counts {
    if (!std.unicode.utf8ValidateSlice(diff)) return error.InvalidDiff;
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    var parser: Parser = .{ .arena = scratch.allocator() };
    var start: usize = 0;
    while (std.mem.indexOfScalarPos(u8, diff, start, '\n')) |end| {
        const line = diff[start..end];
        try parser.line(if (std.mem.endsWith(u8, line, "\r")) line[0 .. line.len - 1] else line);
        start = end + 1;
    }
    try parser.line(diff[start..]);
    try parser.settle();
    if (parser.hunk.old != 0 or parser.hunk.new != 0) return error.InvalidDiff;
    parser.counts.files = parser.files.count();
    return parser.counts;
}

const Parser = struct {
    arena: Allocator,
    counts: Counts = .{},
    files: std.StringHashMapUnmanaged(void) = .empty,
    hunk: Hunk = .{},
    old_path: ?[]const u8 = null,
    new_path: ?[]const u8 = null,
    pending_headers: bool = false,
    git_header: ?[]const u8 = null,
    metadata: bool = false,
    target: ?[]const u8 = null,

    fn line(parser: *Parser, text: []const u8) Error!void {
        if (parser.hunk.old > 0 or parser.hunk.new > 0) return parser.body(text);
        if (strip(text, "diff --git ")) |header| {
            try parser.settle();
            parser.pending_headers = true;
            parser.git_header = header;
            parser.metadata = false;
            parser.target = null;
            parser.old_path = null;
            parser.new_path = null;
            return;
        }
        if (strip(text, "--- ")) |path| {
            parser.old_path = try decodePath(parser.arena, path);
            return;
        }
        if (strip(text, "+++ ")) |path| {
            parser.new_path = try decodePath(parser.arena, path);
            try parser.touch();
            parser.pending_headers = false;
            parser.git_header = null;
            return;
        }
        if (strip(text, "@@ -")) |data| {
            parser.hunk = try parseHunk(data);
            try parser.touch();
            return;
        }
        for ([_][]const u8{
            "index ",            "old mode ",            "new mode ",    "new file mode ", "deleted file mode ",
            "similarity index ", "dissimilarity index ", "rename from ", "copy from ",
        }) |prefix| if (std.mem.startsWith(u8, text, prefix)) {
            parser.pending_headers = true;
            parser.metadata = true;
            return;
        };
        const target_ = strip(text, "rename to ") orelse strip(text, "copy to ");
        if (target_) |path| {
            parser.pending_headers = true;
            parser.metadata = true;
            parser.target = try decodePath(parser.arena, path);
            return;
        }
        if (text.len == 0 or std.mem.eql(u8, text, "\\ No newline at end of file")) return;
        return error.InvalidDiff;
    }

    fn body(parser: *Parser, text: []const u8) Error!void {
        if (std.mem.eql(u8, text, "\\ No newline at end of file")) return;
        if (text.len == 0) return error.InvalidDiff;
        switch (text[0]) {
            '+' => {
                if (parser.hunk.new == 0) return error.InvalidDiff;
                parser.hunk.new -= 1;
                parser.counts.added += 1;
            },
            '-' => {
                if (parser.hunk.old == 0) return error.InvalidDiff;
                parser.hunk.old -= 1;
                parser.counts.removed += 1;
            },
            ' ' => {
                if (parser.hunk.old == 0 or parser.hunk.new == 0) return error.InvalidDiff;
                parser.hunk.old -= 1;
                parser.hunk.new -= 1;
            },
            else => return error.InvalidDiff,
        }
    }

    fn touch(parser: *Parser) Error!void {
        const new_path = parser.new_path orelse return error.InvalidDiff;
        const path = if (std.mem.eql(u8, new_path, "/dev/null"))
            parser.old_path orelse return error.InvalidDiff
        else
            new_path;
        if (std.mem.eql(u8, path, "/dev/null")) return error.InvalidDiff;
        const name = strip(path, "a/") orelse strip(path, "b/") orelse path;
        try parser.files.put(parser.arena, name, {});
    }

    fn settle(parser: *Parser) Error!void {
        if (!parser.pending_headers) return;
        const header = parser.git_header orelse return error.InvalidDiff;
        if (!parser.metadata) return error.InvalidDiff;
        const path = parser.target orelse (try headerPath(parser.arena, header)) orelse return error.InvalidDiff;
        try parser.files.put(parser.arena, path, {});
        parser.pending_headers = false;
    }
};

const Hunk = struct { old: u64 = 0, new: u64 = 0 };

fn parseHunk(text: []const u8) Error!Hunk {
    var input = text;
    const old = try takeCount(&input);
    input = strip(input, " +") orelse return error.InvalidDiff;
    const new = try takeCount(&input);
    if (!std.mem.startsWith(u8, input, " @@")) return error.InvalidDiff;
    return .{ .old = old, .new = new };
}

fn takeCount(text: *[]const u8) Error!u64 {
    const begin = digits(text.*);
    if (begin == 0) return error.InvalidDiff;
    text.* = text.*[begin..];
    if (!std.mem.startsWith(u8, text.*, ",")) return 1;
    text.* = text.*[1..];
    const len = digits(text.*);
    if (len == 0) return error.InvalidDiff;
    const value = std.fmt.parseInt(u64, text.*[0..len], 10) catch return error.InvalidDiff;
    if (value > common.max_safe_integer) return error.InvalidDiff;
    text.* = text.*[len..];
    return value;
}

fn digits(text: []const u8) usize {
    for (text, 0..) |byte, pos| if (!std.ascii.isDigit(byte)) return pos;
    return text.len;
}

fn headerPath(arena: Allocator, value: []const u8) Error!?[]const u8 {
    const len = unicode_text.utf16Len(value) orelse return error.InvalidDiff;
    if (len == 0 or len % 2 == 0) return null;
    var iter = std.unicode.Utf8View.initUnchecked(value).iterator();
    var units: usize = 0;
    while (units < len / 2) {
        const point = iter.nextCodepoint() orelse return null;
        units += if (point > 0xffff) @as(usize, 2) else 1;
    }
    const half = iter.i;
    if (units != len / 2 or iter.nextCodepoint() != ' ') return null;
    const left = strip(try decodePath(arena, value[0..half]), "a/") orelse return null;
    const right = strip(try decodePath(arena, value[half + 1 ..]), "b/") orelse return null;
    return if (std.mem.eql(u8, left, right)) right else null;
}

fn decodePath(arena: Allocator, line: []const u8) Error![]const u8 {
    if (!std.mem.startsWith(u8, line, "\"")) {
        return line[0 .. std.mem.indexOfScalar(u8, line, '\t') orelse line.len];
    }
    if (line.len < 2 or line[line.len - 1] != '"') return error.InvalidDiff;
    const content = line[1 .. line.len - 1];
    const out = try arena.alloc(u8, content.len);
    var used: usize = 0;
    var at: usize = 0;
    while (at < content.len) : (at += 1) {
        if (content[at] != '\\') {
            out[used] = content[at];
            used += 1;
            continue;
        }
        at += 1;
        if (at == content.len) return error.InvalidDiff;
        const escaped = content[at];
        if (content.len - at >= 3 and isOctal(escaped) and isOctal(content[at + 1]) and isOctal(content[at + 2])) {
            const value = @as(u16, escaped - '0') * 64 +
                @as(u16, content[at + 1] - '0') * 8 + content[at + 2] - '0';
            out[used] = @truncate(value);
            at += 2;
        } else out[used] = switch (escaped) {
            'a' => 7,
            'b' => 8,
            't' => '\t',
            'n' => '\n',
            'v' => 11,
            'f' => 12,
            'r' => '\r',
            '"', '\\' => escaped,
            else => return error.InvalidDiff,
        };
        used += 1;
    }
    const decoded = out[0..used];
    if (!std.unicode.utf8ValidateSlice(decoded)) return error.InvalidDiff;
    return strip(decoded, "\xef\xbb\xbf") orelse decoded;
}

fn isOctal(byte: u8) bool {
    return byte >= '0' and byte <= '7';
}

fn strip(text: []const u8, prefix: []const u8) ?[]const u8 {
    return if (std.mem.startsWith(u8, text, prefix)) text[prefix.len..] else null;
}
