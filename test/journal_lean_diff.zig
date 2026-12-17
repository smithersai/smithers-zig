//! Compare the production cursor guard with the executable Lean model.
const std = @import("std");
const model = @import("journal_model");

fn option(text: []const u8) !?u64 {
    if (std.mem.eql(u8, text, "-")) return null;
    return try std.fmt.parseInt(u64, text, 10);
}

fn boolean(text: []const u8) !bool {
    if (std.mem.eql(u8, text, "true")) return true;
    if (std.mem.eql(u8, text, "false")) return false;
    return error.InvalidVector;
}

test "native journal page gap guard matches the Lean cursor model" {
    var rows = std.mem.tokenizeScalar(u8, @embedFile("lean_vectors"), '\n');
    var cases: usize = 0;
    while (rows.next()) |row| {
        var fields = std.mem.splitScalar(u8, row, ' ');
        const domain = fields.next() orelse return error.InvalidVector;
        if (!std.mem.eql(u8, domain, "page")) continue;
        const floor = try option(fields.next() orelse return error.InvalidVector);
        const after = try option(fields.next() orelse return error.InvalidVector);
        const newest = try boolean(fields.next() orelse return error.InvalidVector);
        const more = try boolean(fields.next() orelse return error.InvalidVector);
        const expected = try option(fields.next() orelse return error.InvalidVector);
        try std.testing.expect(fields.next() == null);
        var detail: model.ErrorDetail = .{};
        const actual = model.requirePageHistory(floor, after, if (newest) .desc else .asc, more, &detail);
        if (expected == null) {
            try actual;
        } else {
            try std.testing.expectError(error.Compacted, actual);
        }
        try std.testing.expectEqual(expected, detail.checkpoint_seq);
        cases += 1;
    }
    // Both cursor axes contain null, seventeen small values and four
    // boundary values. Every pair is checked in all four page modes.
    try std.testing.expectEqual(22 * 22 * 4, cases);
}

test "native dense compaction targets match the Lean range model" {
    var rows = std.mem.tokenizeScalar(u8, @embedFile("lean_vectors"), '\n');
    var cases: usize = 0;
    while (rows.next()) |row| {
        var fields = std.mem.splitScalar(u8, row, ' ');
        const domain = fields.next() orelse return error.InvalidVector;
        if (!std.mem.eql(u8, domain, "target")) continue;
        const floor = try option(fields.next() orelse return error.InvalidVector);
        const tail = try std.fmt.parseInt(u64, fields.next() orelse return error.InvalidVector, 10);
        const limit = try std.fmt.parseInt(u32, fields.next() orelse return error.InvalidVector, 10);
        const expected = try option(fields.next() orelse return error.InvalidVector);
        try std.testing.expect(fields.next() == null);
        try std.testing.expectEqual(expected, model.compactionTarget(floor, tail, limit));
        cases += 1;
    }
    try std.testing.expectEqual(22 * 21 * 6, cases);
}
