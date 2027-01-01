//! Groups failures whose text differs only in identifiers and quantities.
const std = @import("std");
const smithers = @import("smithers");
const Allocator = std.mem.Allocator;

pub const max_bytes = 160;

/// Label a recorded failure value. Credential spans are redacted first, with
/// the repository's own redactor. The result belongs to `arena`.
pub fn label(arena: Allocator, failure: std.json.Value) Allocator.Error![]const u8 {
    var tag: ?[]const u8 = null;
    var message: ?[]const u8 = null;
    switch (failure) {
        .string => |text| message = text,
        .object => |object| {
            for ([_][]const u8{ "_tag", "code", "name" }) |key| {
                if (tag == null) tag = textOf(object.get(key));
            }
            for ([_][]const u8{ "message", "reason" }) |key| {
                if (message == null) message = textOf(object.get(key));
            }
        },
        else => {},
    }
    const joined = if (tag != null and message != null)
        try std.fmt.allocPrint(arena, "{s}: {s}", .{ tag.?, message.? })
    else
        tag orelse message orelse return "unlabelled failure";
    const bounded = clip(joined, 4096);
    const safe = (smithers.journal.redactText(arena, bounded, 8192, .diagnostic) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return "withheld failure",
    }) orelse bounded;
    return template(arena, safe);
}

fn textOf(value: ?std.json.Value) ?[]const u8 {
    const present = value orelse return null;
    return if (present == .string and present.string.len != 0) present.string else null;
}

/// Replace numbers and long identifiers with `#`.
fn template(arena: Allocator, text: []const u8) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < text.len and out.items.len <= max_bytes) {
        if (!std.ascii.isAlphanumeric(text[i])) {
            try out.append(arena, if (std.ascii.isControl(text[i])) ' ' else text[i]);
            i += 1;
            continue;
        }
        const start = i;
        while (i < text.len and std.ascii.isAlphanumeric(text[i])) i += 1;
        const word = text[start..i];
        try out.appendSlice(arena, if (variable(word)) "#" else word);
    }
    return clip(out.items, max_bytes);
}

fn variable(word: []const u8) bool {
    var digits: usize = 0;
    var hex: usize = 0;
    for (word) |byte| {
        digits += @intFromBool(std.ascii.isDigit(byte));
        hex += @intFromBool(std.ascii.isHex(byte));
    }
    if (digits == 0) return false;
    return digits == word.len or word.len >= 8 or (hex == word.len and word.len >= 4);
}

fn clip(text: []const u8, limit: usize) []const u8 {
    if (text.len <= limit) return text;
    var end = limit;
    while (end > 0 and text[end] & 0xc0 == 0x80) end -= 1;
    return text[0..end];
}

test "failures differing only in identifiers share a label" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const cases = [_][2][]const u8{
        .{ "{\"_tag\":\"Timeout\",\"message\":\"req-9f3a11bc77 took 120000 ms\"}", "Timeout: req-# took # ms" },
        .{ "{\"_tag\":\"Timeout\",\"message\":\"req-00aa7 took 5 ms\"}", "Timeout: req-# took # ms" },
        .{ "\"utf8 decode failed in http2\"", "utf8 decode failed in http2" },
        .{ "{\"code\":\"tests_failed\"}", "tests_failed" },
        .{ "42", "unlabelled failure" },
    };
    for (cases) |case| {
        const value = try std.json.parseFromSliceLeaky(std.json.Value, arena, case[0], .{});
        try std.testing.expectEqualStrings(case[1], try label(arena, value));
    }
}

test "labels stay valid UTF-8 within the bound" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    var text: [401]u8 = undefined;
    text[0] = 'x';
    for (0..200) |i| text[1 + 2 * i ..][0..2].* = "é".*;
    const result = try label(arena_state.allocator(), .{ .string = &text });
    try std.testing.expect(result.len <= max_bytes and std.unicode.utf8ValidateSlice(result));
}
