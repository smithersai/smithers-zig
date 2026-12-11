//! Credential removal that preserves safety across independently delivered model chunks.
const std = @import("std");
const secrets = @import("../secrets.zig");
const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || error{ ResolveFailed, StreamTooLarge };

const max_parts = 192;
const max_part_bytes = 64 * 1024;
const max_chunk_bytes = 64 * 1024 * 1024;

pub const Parts = struct {
    allocator: Allocator,
    items: std.ArrayList([]u8) = .empty,
    longest: usize = 0,

    pub fn init(allocator: Allocator, credentials: []const secrets.binding.Redacted) Error!Parts {
        if (credentials.len > max_parts) return error.ResolveFailed;
        var parts: Parts = .{ .allocator = allocator };
        errdefer parts.deinit();
        for (credentials) |credential| {
            const text = credential.reveal();
            if (text.len == 0) continue;
            try parts.add(text);
            const parsed = std.json.parseFromSlice(std.json.Value, allocator, text, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
            defer parsed.deinit();
            if (parsed.value != .object) continue;
            const token = parsed.value.object.get("accessToken") orelse continue;
            const account = parsed.value.object.get("accountId") orelse continue;
            if (token != .string or account != .string) continue;
            try parts.add(token.string);
            try parts.add(account.string);
        }
        return parts;
    }

    fn add(parts: *Parts, text: []const u8) Error!void {
        if (text.len == 0) return;
        if (text.len > max_part_bytes or !std.unicode.utf8ValidateSlice(text)) return error.ResolveFailed;
        for (parts.items.items) |prior| if (std.mem.eql(u8, prior, text)) return;
        if (parts.items.items.len >= max_parts) return error.ResolveFailed;
        const copy = try parts.allocator.dupe(u8, text);
        errdefer wipeFree(parts.allocator, copy);
        try parts.items.append(parts.allocator, copy);
        parts.longest = @max(parts.longest, copy.len);
    }

    pub fn deinit(parts: *Parts) void {
        for (parts.items.items) |text| wipeFree(parts.allocator, text);
        parts.items.deinit(parts.allocator);
        parts.* = undefined;
    }

    pub fn contains(parts: *const Parts, text: []const u8) bool {
        for (parts.items.items) |part| if (std.mem.find(u8, text, part) != null) return true;
        return false;
    }

    pub fn cut(parts: *const Parts, allocator: Allocator, text: []const u8) Error![]u8 {
        if (text.len > max_chunk_bytes) return error.StreamTooLarge;
        if (!parts.contains(text)) return allocator.dupe(u8, text);
        const copy = try allocator.dupe(u8, text);
        defer wipeFree(allocator, copy);
        const len = parts.removeAll(copy);
        return allocator.dupe(u8, copy[0..len]);
    }

    fn removeAll(parts: *const Parts, buffer: []u8) usize {
        var length = buffer.len;
        while (true) {
            const before = length;
            for (parts.items.items) |part| {
                const bytes = buffer[0..length];
                var at: usize = 0;
                var out: usize = 0;
                while (std.mem.findPos(u8, bytes, at, part)) |match| {
                    const kept = bytes[at..match];
                    std.mem.copyForwards(u8, bytes[out..][0..kept.len], kept);
                    out += kept.len;
                    at = match + part.len;
                }
                const tail = bytes[at..];
                std.mem.copyForwards(u8, bytes[out..][0..tail.len], tail);
                length = out + tail.len;
            }
            if (length == before) return length;
        }
    }

    /// Cuts decoded JSON string keys and values without changing unaffected tokens.
    pub fn cutJson(parts: *const Parts, allocator: Allocator, text: []const u8) Error![]u8 {
        if (text.len > max_chunk_bytes) return error.StreamTooLarge;
        if (parts.longest == 0) return allocator.dupe(u8, text);
        const json = std.json.parseFromSlice(std.json.Value, allocator, text, .{
            .duplicate_field_behavior = .use_last,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return parts.cut(allocator, text),
        };
        defer json.deinit();

        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        var at: usize = 0;
        while (std.mem.findScalarPos(u8, text, at, '"')) |begin| {
            out.writer.writeAll(text[at..begin]) catch return error.OutOfMemory;
            var end = begin + 1;
            while (end < text.len and text[end] != '"') : (end += 1) {
                if (text[end] == '\\') end += 1;
            }
            if (end >= text.len) return error.ResolveFailed;
            const token = text[begin .. end + 1];
            const decoded = std.json.parseFromSlice([]const u8, allocator, token, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.ResolveFailed,
            };
            defer decoded.deinit();
            if (parts.contains(decoded.value)) {
                const safe = try parts.cut(allocator, decoded.value);
                defer wipeFree(allocator, safe);
                std.json.Stringify.value(safe, .{}, &out.writer) catch return error.OutOfMemory;
            } else {
                out.writer.writeAll(token) catch return error.OutOfMemory;
            }
            at = end + 1;
        }
        out.writer.writeAll(text[at..]) catch return error.OutOfMemory;
        return parts.cut(allocator, out.written());
    }
};

pub const Cutter = struct {
    allocator: Allocator,
    parts: *const Parts,
    pending: []u8,
    pending_len: usize = 0,
    returned: []u8,
    returned_len: usize = 0,

    pub fn init(allocator: Allocator, parts: *const Parts) Error!Cutter {
        const held = parts.longest -| 1;
        const pending = try allocator.alloc(u8, held);
        errdefer wipeFree(allocator, pending);
        return .{
            .allocator = allocator,
            .parts = parts,
            .pending = pending,
            .returned = try allocator.alloc(u8, held),
        };
    }

    pub fn deinit(cutter: *Cutter) void {
        wipeFree(cutter.allocator, cutter.pending);
        wipeFree(cutter.allocator, cutter.returned);
        cutter.* = undefined;
    }

    /// The caller owns each returned segment. Preserve segment order.
    pub fn push(cutter: *Cutter, text: []const u8) Error![]u8 {
        if (text.len > max_chunk_bytes or cutter.pending_len > max_chunk_bytes - text.len)
            return error.StreamTooLarge;
        if (cutter.parts.longest == 0) return cutter.allocator.dupe(u8, text);
        const combined = try std.mem.concat(cutter.allocator, u8, &.{ cutter.pending[0..cutter.pending_len], text });
        defer wipeFree(cutter.allocator, combined);
        const safe = combined[0..cutter.parts.removeAll(combined)];
        var held: usize = 0;
        for (cutter.parts.items.items) |part| {
            var length = @min(safe.len, part.len - 1);
            while (length > held) : (length -= 1) {
                if (std.mem.endsWith(u8, safe, part[0..length])) {
                    held = length;
                    break;
                }
            }
        }
        const prefix = safe[0 .. safe.len - held];
        const emitted = try cutter.release(prefix);
        std.crypto.secureZero(u8, cutter.pending[0..cutter.pending_len]);
        @memcpy(cutter.pending[0..held], safe[safe.len - held ..]);
        cutter.pending_len = held;
        return emitted;
    }

    pub fn finish(cutter: *Cutter) Error![]u8 {
        const bytes = try cutter.release(cutter.pending[0..cutter.pending_len]);
        std.crypto.secureZero(u8, cutter.pending[0..cutter.pending_len]);
        cutter.pending_len = 0;
        return bytes;
    }

    fn release(cutter: *Cutter, text: []const u8) Allocator.Error![]u8 {
        const returned = cutter.returned[0..cutter.returned_len];
        var kept = text;
        while (kept.len != 0 and returned.len != 0) {
            const before = kept.len;
            for (cutter.parts.items.items) |part| {
                var overlap = @min(returned.len, part.len - 1);
                while (overlap != 0) : (overlap -= 1) {
                    if (std.mem.endsWith(u8, returned, part[0..overlap]) and
                        std.mem.startsWith(u8, kept, part[overlap..]))
                    {
                        kept = kept[part.len - overlap ..];
                        break;
                    }
                }
                if (kept.len != before) break;
            }
            if (kept.len == before) break;
        }
        const result = try cutter.allocator.dupe(u8, kept);
        const limit = cutter.returned.len;
        if (kept.len >= limit) {
            @memcpy(cutter.returned, kept[kept.len - limit ..]);
            cutter.returned_len = limit;
        } else {
            const old = @min(returned.len, limit - kept.len);
            std.mem.copyForwards(u8, cutter.returned[0..old], returned[returned.len - old ..]);
            @memcpy(cutter.returned[old..][0..kept.len], kept);
            cutter.returned_len = old + kept.len;
        }
        return result;
    }
};

pub fn wipeFree(allocator: Allocator, bytes: []u8) void {
    std.crypto.secureZero(u8, bytes);
    allocator.free(bytes);
}

test "stream removal cannot reconstruct a credential across a returned seam" {
    const allocator = std.testing.allocator;
    var parts = try Parts.init(allocator, &.{ .init("take_this"), .init("cut_me") });
    defer parts.deinit();
    const input = "hello take_cut_methis world; take_this.";
    for (0..input.len + 1) |split| {
        var cutter = try Cutter.init(allocator, &parts);
        defer cutter.deinit();
        const first = try cutter.push(input[0..split]);
        defer allocator.free(first);
        const second = try cutter.push(input[split..]);
        defer allocator.free(second);
        const tail = try cutter.finish();
        defer allocator.free(tail);
        const joined = try std.mem.concat(allocator, u8, &.{ first, second, tail });
        defer allocator.free(joined);
        try std.testing.expect(!parts.contains(joined));
    }
}

test "OAuth components and escaped JSON echoes are removed before recording" {
    const allocator = std.testing.allocator;
    var parts = try Parts.init(allocator, &.{.init("{\"accessToken\":\"key-123\",\"accountId\":\"account-456\"}")});
    defer parts.deinit();
    try std.testing.expectEqual(@as(usize, 3), parts.items.items.len);
    const text = try parts.cutJson(allocator, "{\"prefix-key\\u002d123\":\"account\\u002d456\", \"keep\":1e-4}");
    defer allocator.free(text);
    try std.testing.expectEqualStrings("{\"prefix-\":\"\", \"keep\":1e-4}", text);
}
