//! The 32-bit seeded random sequence from Smithers testing/TestHost.ts.
const std = @import("std");

/// One owned stream of test randomness. Serialize access when sharing it.
pub const SeededRandom = struct {
    pub const default_seed: u32 = 42;

    state: u32 = default_seed,

    pub fn init(seed: u32) SeededRandom {
        return .{ .state = seed };
    }

    pub fn next(random: *SeededRandom) u32 {
        random.state +%= 0x6d2b79f5;
        const state = random.state;
        var value = (state ^ (state >> 15)) *% (state | 1);
        value ^= value +% ((value ^ (value >> 7)) *% (value | 61));
        return value ^ (value >> 14);
    }

    pub fn nextDouble(random: *SeededRandom) f64 {
        const value: f64 = @floatFromInt(random.next());
        return value / 4294967296.0;
    }

    pub fn nextInt(random: *SeededRandom) u64 {
        return @intFromFloat(@floor(random.nextDouble() * 9007199254740991.0));
    }

    /// Use little-endian words so test fixtures replay across architectures.
    /// A partial word still consumes one state transition.
    pub fn fill(random: *SeededRandom, bytes: []u8) void {
        var remaining = bytes;
        while (remaining.len != 0) {
            var word: [4]u8 = undefined;
            std.mem.writeInt(u32, &word, random.next(), .little);
            const len = @min(remaining.len, word.len);
            @memcpy(remaining[0..len], word[0..len]);
            remaining = remaining[len..];
        }
    }
};

test "seeded test random matches TestHost across seed and wrapping boundaries" {
    var default: SeededRandom = .{};
    var zero = SeededRandom.init(0);
    var maximum = SeededRandom.init(std.math.maxInt(u32));
    for ([_]u32{ 2581720956, 1925393290, 3661312704, 2876485805, 750819978 }) |expected| {
        try std.testing.expectEqual(expected, default.next());
    }
    for ([_]u32{ 1144304738, 1416247, 958946056, 627933444, 2007157716 }) |expected| {
        try std.testing.expectEqual(expected, zero.next());
    }
    for ([_]u32{ 3850105811, 813802916, 3073704848, 4054706436, 3630262831 }) |expected| {
        try std.testing.expectEqual(expected, maximum.next());
    }
    default = .{};
    try std.testing.expectEqual(@as(f64, 0.6011037519201636), default.nextDouble());
    try std.testing.expectEqual(@as(u64, 4037842388910079), default.nextInt());
}
