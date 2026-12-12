//! UTF-16 diagnostic limits and the public deterministic check result.
const std = @import("std");

const Allocator = std.mem.Allocator;
const Error = Allocator.Error || error{InvalidText};
pub const Check = struct { id: []const u8, pass: bool, detail: []const u8 };
pub const max_detail = 200;

/// The source check details count UTF-16 units and retain whole code points.
pub fn clipped(arena: Allocator, detail: []const u8) Error![]const u8 {
    const units = std.unicode.calcWtf16LeLen(detail) catch return error.InvalidText;
    if (units <= max_detail) return detail;
    var iter = std.unicode.Wtf8View.initUnchecked(detail).iterator();
    var kept: usize = 0;
    while (true) {
        const boundary = iter.i;
        const point = iter.nextCodepoint() orelse return detail;
        kept += if (point > 0xffff) @as(usize, 2) else 1;
        if (kept >= max_detail) return std.mem.concat(arena, u8, &.{ detail[0..boundary], "…" });
    }
}
