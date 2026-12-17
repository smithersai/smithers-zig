//! Compare production sequence allocation with the executable Lean floor model.
const std = @import("std");
const Reservations = @import("smithers").journal_upstream_store.Reservations;

fn option(text: []const u8) !?u64 {
    if (std.mem.eql(u8, text, "-")) return null;
    return try std.fmt.parseInt(u64, text, 10);
}

test "native journal reservations match the Lean floor model" {
    var rows = std.mem.tokenizeScalar(u8, @embedFile("lean_reservations"), '\n');
    var cases: usize = 0;
    while (rows.next()) |row| {
        if (std.mem.startsWith(u8, row, "O ")) continue;
        var fields = std.mem.splitScalar(u8, row, ' ');
        const seq = try std.fmt.parseInt(u64, fields.next() orelse return error.InvalidVector, 10);
        const source = try std.fmt.parseInt(u64, fields.next() orelse return error.InvalidVector, 10);
        const durable_seq = try std.fmt.parseInt(u64, fields.next() orelse return error.InvalidVector, 10);
        const durable_source = try std.fmt.parseInt(u64, fields.next() orelse return error.InvalidVector, 10);
        const explicit = try option(fields.next() orelse return error.InvalidVector);
        const predicted_seq = try option(fields.next() orelse return error.InvalidVector);
        const actual = Reservations.allocate(.{ .seq = seq, .source_seq = source }, .{ .seq = durable_seq, .source_seq = durable_source }, explicit);
        if (predicted_seq) |predicted| {
            const allocation = try actual;
            try std.testing.expectEqual(predicted, allocation.reserved.seq);
            try std.testing.expectEqual(try std.fmt.parseInt(u64, fields.next() orelse return error.InvalidVector, 10), allocation.reserved.source_seq);
            try std.testing.expectEqual(try std.fmt.parseInt(u64, fields.next() orelse return error.InvalidVector, 10), allocation.next.seq);
            try std.testing.expectEqual(try std.fmt.parseInt(u64, fields.next() orelse return error.InvalidVector, 10), allocation.next.source_seq);
        } else try std.testing.expectError(error.InvalidEvent, actual);
        try std.testing.expect(fields.next() == null);
        cases += 1;
    }
    try std.testing.expectEqual(6 * 6 * 6 * 6 * 7, cases);
}

test "native observations advance later reservations as in Lean" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var rows = std.mem.tokenizeScalar(u8, @embedFile("lean_reservations"), '\n');
    var cases: usize = 0;
    while (rows.next()) |row| {
        if (!std.mem.startsWith(u8, row, "O ")) continue;
        var fields = std.mem.splitScalar(u8, row[2..], ' ');
        const cached = try std.fmt.parseInt(u64, fields.next() orelse return error.InvalidVector, 10);
        const seen = try std.fmt.parseInt(u64, fields.next() orelse return error.InvalidVector, 10);
        const durable = try std.fmt.parseInt(u64, fields.next() orelse return error.InvalidVector, 10);
        const expected = try option(fields.next() orelse return error.InvalidVector);
        try std.testing.expect(fields.next() == null);
        var reservations = try Reservations.init(allocator, .{ .runs = 1, .producers = 1 });
        defer reservations.deinit();
        _ = try reservations.reserve(io, "run", "source", 0, .{ .seq = cached - 1, .source_seq = null });
        reservations.observe(io, "run", seen);
        const actual = reservations.reserve(io, "run", "source", 0, .{ .seq = durable, .source_seq = null });
        if (expected) |seq| {
            try std.testing.expectEqual(seq, (try actual).seq);
        } else try std.testing.expectError(error.InvalidEvent, actual);
        cases += 1;
    }
    try std.testing.expectEqual(5 * 6 * 6, cases);
}
