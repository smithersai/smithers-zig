//! The Chain shape gate for one authored Zig source file.
const std = @import("std");
const author = @import("author.zig");
const crypto = @import("../crypto.zig");
const runner = @import("runner.zig");

const Allocator = std.mem.Allocator;

pub const max_source_bytes = 1024 * 1024;

pub const Rejection = union(enum) {
    no_block,
    multiple_blocks: usize,
    invalid_text,
    limit_exceeded,
};

pub const Extraction = union(enum) {
    extracted: runner.Script,
    rejected: Rejection,
};

pub fn extract(arena: Allocator, digester: crypto.Digest, reply: []const u8) runner.ScriptFailure!Extraction {
    if (reply.len > author.max_output_bytes) return .{ .rejected = .limit_exceeded };
    const normalized = try normalizeNewlines(arena, reply);
    defer if (normalized.ptr != reply.ptr) arena.free(normalized);
    var closes: std.ArrayList(Close) = .empty;
    defer closes.deinit(arena);
    var matches: std.ArrayList(Match) = .empty;
    defer matches.deinit(arena);

    // Look backward so a closer can find an opener in bounded time even
    // when the reply contains many unmatched fences of distinct lengths.
    var pending: ?Close = null;
    var end = normalized.len;
    while (true) {
        const begin = if (std.mem.lastIndexOfScalar(u8, normalized[0..end], '\n')) |newline| newline + 1 else 0;
        const line = normalized[begin..end];
        if (end < normalized.len) {
            if (openWidth(line)) |width| {
                if (nearest(closes.items, width)) |close| {
                    try matches.append(arena, .{ .open_at = begin + line.len - 3 - width, .body = normalized[end + 1 .. close.at - 1], .close_at = close.at });
                }
            }
        }
        if (pending) |close| {
            while (closes.items.len != 0 and closes.items[closes.items.len - 1].width <= close.width) _ = closes.pop();
            try closes.append(arena, close);
        }
        pending = if (closeWidth(line)) |width| .{ .at = begin, .width = width } else null;
        if (begin == 0) break;
        end = begin - 1;
    }

    var count: usize = 0;
    var consumed: ?usize = null;
    var selected: []const u8 = &.{};
    var remaining = matches.items.len;
    while (remaining != 0) {
        remaining -= 1;
        const match = matches.items[remaining];
        if (consumed != null and match.open_at <= consumed.?) continue;
        if (count == 0) selected = match.body;
        count += 1;
        consumed = match.close_at;
    }
    if (count == 0) return .{ .rejected = .no_block };
    if (count > 1) return .{ .rejected = .{ .multiple_blocks = count } };
    if (selected.len > max_source_bytes) return .{ .rejected = .limit_exceeded };
    if (!std.unicode.utf8ValidateSlice(selected)) return .{ .rejected = .invalid_text };
    const script = runner.Script.make(digester, selected) catch |err| switch (err) {
        error.ResourceLimit => return .{ .rejected = .limit_exceeded },
        else => return err,
    };
    return .{ .extracted = .{ .text = try arena.dupe(u8, script.text), .digest = script.digest } };
}

const Close = struct { at: usize, width: usize };
const Match = struct { open_at: usize, body: []const u8, close_at: usize };

fn openWidth(line: []const u8) ?usize {
    if (!std.mem.endsWith(u8, line, "zig")) return null;
    const end = line.len - 3;
    var start = end;
    while (start > 0 and line[start - 1] == '`') start -= 1;
    return if (end - start >= 3) end - start else null;
}

fn closeWidth(line: []const u8) ?usize {
    var width: usize = 0;
    while (width < line.len and line[width] == '`') width += 1;
    if (width < 3) return null;
    return if (std.mem.trim(u8, line[width..], " \t").len == 0) width else null;
}

fn nearest(closes: []const Close, width: usize) ?Close {
    var start: usize = 0;
    var end = closes.len;
    while (start < end) {
        const middle = start + (end - start) / 2;
        if (closes[middle].width >= width) start = middle + 1 else end = middle;
    }
    return if (start == 0) null else closes[start - 1];
}

fn normalizeNewlines(arena: Allocator, raw: []const u8) Allocator.Error![]const u8 {
    var from: usize = 0;
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(arena);
    while (std.mem.findPos(u8, raw, from, "\r\n")) |next| {
        try output.appendSlice(arena, raw[from..next]);
        try output.append(arena, '\n');
        from = next + 2;
    }
    if (from == 0) return raw;
    try output.appendSlice(arena, raw[from..]);
    return output.toOwnedSlice(arena);
}
