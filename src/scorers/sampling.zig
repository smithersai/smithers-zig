//! Replay-stable scorer sampling.
const std = @import("std");
const common = @import("common.zig");
const text = @import("text.zig");

pub const Sampling = union(enum) {
    all,
    none,
    ratio: Ratio,

    pub const Ratio = struct { value: f64, seed: []const u8 };

    pub fn decode(value: common.Json) common.Error!Sampling {
        if (value == .string) {
            if (std.mem.eql(u8, value.string, "all")) return .all;
            if (std.mem.eql(u8, value.string, "none")) return .none;
        }
        if (value != .object) return error.InvalidSampling;
        const ratio = common.number(value.object.get("ratio") orelse return error.InvalidSampling) orelse
            return error.InvalidSampling;
        const seed = common.asText(value.object.get("seed") orelse return error.InvalidSampling) orelse
            return error.InvalidSampling;
        try validate(.{ .value = ratio, .seed = seed });
        return .{ .ratio = .{ .value = ratio, .seed = seed } };
    }

    pub fn decide(policy: Sampling, target_step_key: []const u8, scorer_key: []const u8) common.Error!bool {
        return switch (policy) {
            .all => true,
            .none => false,
            .ratio => |ratio| blk: {
                try validate(ratio);
                const value: f64 = @floatFromInt(try hash(.{ target_step_key, scorer_key, ratio.seed }));
                break :blk value / 4_294_967_296.0 < ratio.value;
            },
        };
    }

    fn validate(ratio: Ratio) common.Error!void {
        if (!std.math.isFinite(ratio.value) or ratio.value <= 0 or ratio.value >= 1 or ratio.seed.len == 0 or
            !std.unicode.utf8ValidateSlice(ratio.seed)) return error.InvalidSampling;
    }
};

/// The length prefix counts UTF-16 units. The FNV-1a stream consists of UTF-8 bytes.
pub fn hash(components: [3][]const u8) common.Error!u32 {
    var value: u32 = 2_166_136_261;
    var buffer: [32]u8 = undefined;
    for (components) |part| {
        const units = text.utf16Len(part) orelse return error.InvalidSampling;
        const prefix = std.fmt.bufPrint(&buffer, "{d}:", .{units}) catch return error.InvalidSampling;
        for (prefix) |byte| value = (value ^ byte) *% 16_777_619;
        for (part) |byte| value = (value ^ byte) *% 16_777_619;
    }
    return value;
}
