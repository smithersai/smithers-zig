//! Deterministic token accounting for model context and provider usage.
const std = @import("std");

pub const Zone = enum { prefix, tail };
pub const Count = struct { value: u53, estimated: bool };
pub const Segment = struct { digest: []const u8, zone: Zone, tokens: Count };
pub const Error = error{ InvalidText, InvalidTokenCount };

pub const Accounting = struct {
    prefix: Count,
    tail: Count,
    total: Count,
    bySegment: []const Segment,
};

pub const Estimator = struct {
    context: ?*anyopaque,
    estimate: *const fn (?*anyopaque, []const u8) Error!f64,
};

/// Uses the source estimator's UTF-16 units and quarter-character weights.
/// WTF-8 is accepted so isolated JavaScript code units count as one.
pub fn estimate(text: []const u8) Error!u53 {
    if (!std.unicode.wtf8ValidateSlice(text)) return error.InvalidText;
    var iter: std.unicode.Wtf8Iterator = .{ .bytes = text, .i = 0 };
    var quarters: u128 = 0;
    while (iter.nextCodepoint()) |point| {
        quarters += switch (point) {
            '\n' => 10,
            '{', '}', '(', ')', '[', ']', ';', '=', '<', '>', '`' => 7,
            0x10000...0x10ffff => 8,
            else => 4,
        };
    }
    return std.math.cast(u53, (quarters + 15) / 16) orelse error.InvalidTokenCount;
}

pub fn count(text: []const u8, estimator: ?Estimator) Error!Count {
    const injected = estimator orelse return .{ .value = try estimate(text), .estimated = true };
    const value = try injected.estimate(injected.context, text);
    if (value <= 0) return .{ .value = 0, .estimated = true };
    const rounded = @ceil(value);
    if (!std.math.isFinite(rounded) or rounded > @as(f64, @floatFromInt(std.math.maxInt(u53))))
        return error.InvalidTokenCount;
    return .{ .value = @intFromFloat(rounded), .estimated = true };
}

/// The breakdown borrows the caller's segment data.
pub fn combine(segments: []const Segment) Error!Accounting {
    var prefix: u53 = 0;
    var tail: u53 = 0;
    var estimated = false;
    for (segments) |segment| {
        switch (segment.zone) {
            .prefix => prefix = std.math.add(u53, prefix, segment.tokens.value) catch return error.InvalidTokenCount,
            .tail => tail = std.math.add(u53, tail, segment.tokens.value) catch return error.InvalidTokenCount,
        }
        estimated = estimated or segment.tokens.estimated;
    }
    const total = std.math.add(u53, prefix, tail) catch return error.InvalidTokenCount;
    return .{
        .prefix = .{ .value = prefix, .estimated = estimated },
        .tail = .{ .value = tail, .estimated = estimated },
        .total = .{ .value = total, .estimated = estimated },
        .bySegment = segments,
    };
}

test "token estimation matches newline, source punctuation and UTF-16 units" {
    const cases = .{
        .{ "", 0 },
        .{ "abcde", 2 },
        .{ "=========", 4 },
        .{ "\n\n\n\n", 3 },
        .{ "{a}\n(b)\n", 4 },
        .{ "😀😀a", 2 },
        .{ "日本語テキスト", 2 },
        .{ "\xed\xa0\x80abc", 1 },
    };
    inline for (cases) |case| try std.testing.expectEqual(@as(u53, case[1]), try estimate(case[0]));
    try std.testing.expectError(error.InvalidText, estimate("\xff"));
}

test "injected token estimator receives original text and counts round before aggregation" {
    const Record = struct {
        value: f64,
        called: bool = false,

        fn observe(context: ?*anyopaque, text: []const u8) Error!f64 {
            const record: *@This() = @ptrCast(@alignCast(context.?));
            if (!std.mem.eql(u8, text, "  fixture  ")) return error.InvalidText;
            record.called = true;
            return record.value;
        }
    };
    var record: Record = .{ .value = 1.5 };
    const estimator: Estimator = .{ .context = &record, .estimate = Record.observe };
    const local = try count("  fixture  ", estimator);
    try std.testing.expect(record.called);
    try std.testing.expectEqual(Count{ .value = 2, .estimated = true }, local);
    record.value = -0.5;
    try std.testing.expectEqual(@as(u53, 0), (try count("  fixture  ", estimator)).value);
    record.value = std.math.nan(f64);
    try std.testing.expectError(error.InvalidTokenCount, count("  fixture  ", estimator));
    const accounting = try combine(&.{
        .{ .digest = "tail", .zone = .tail, .tokens = local },
        .{ .digest = "prefix", .zone = .prefix, .tokens = .{ .value = 8, .estimated = false } },
    });
    try std.testing.expectEqual(Count{ .value = 8, .estimated = true }, accounting.prefix);
    try std.testing.expectEqual(Count{ .value = 2, .estimated = true }, accounting.tail);
    try std.testing.expectEqual(Count{ .value = 10, .estimated = true }, accounting.total);
    try std.testing.expectEqualStrings("tail", accounting.bySegment[0].digest);
    try std.testing.expectEqual(Count{ .value = 0, .estimated = false }, (try combine(&.{})).total);
    try std.testing.expectError(error.InvalidTokenCount, combine(&.{
        .{ .digest = "prefix", .zone = .prefix, .tokens = .{ .value = std.math.maxInt(u53), .estimated = false } },
        .{ .digest = "tail", .zone = .tail, .tokens = local },
    }));
}
