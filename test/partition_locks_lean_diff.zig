//! Compare production savepoint lock accounting with the executable Lean model.
const std = @import("std");
const Locks = @import("partition_locks").Locks;

const scopes = [_]?[]const u8{ null, "root", "run-a", "run-b" };

fn field(fields: *std.mem.SplitIterator(u8, .scalar)) !u32 {
    return try std.fmt.parseInt(u32, fields.next() orelse return error.InvalidVector, 10);
}

test "native lock coverage matches Lean after each savepoint operation" {
    const allocator = std.testing.allocator;
    var rows = std.mem.tokenizeScalar(u8, @embedFile("lean_partitions"), '\n');
    var cases: usize = 0;
    while (rows.next()) |row| {
        var fields = std.mem.splitScalar(u8, row, ' ');
        const root = try field(&fields);
        if (root > 1) return error.InvalidVector;
        var locks: Locks = .{ .root = scopes[root] };
        defer locks.deinit(allocator);
        var trace = try field(&fields);
        var depth: u32 = 0;
        for (0..5) |_| {
            const operation = trace % 6;
            trace /= 6;
            switch (operation) {
                0 => depth += 1,
                1 => if (depth > 0) {
                    locks.release(depth);
                    depth -= 1;
                },
                2 => if (depth > 0) {
                    locks.rollback(allocator, depth);
                    depth -= 1;
                },
                3, 4, 5 => {
                    const scope = scopes[if (operation == 3) 0 else operation - 2];
                    if (!locks.covers(scope)) locks.acquire(try locks.prepare(allocator, scope), depth);
                },
                else => unreachable,
            }
            const expected = try field(&fields);
            for (scopes, 0..) |scope, index| {
                const bit = @as(u32, 1) << @as(u5, @intCast(index));
                try std.testing.expectEqual(expected & bit != 0, locks.covers(scope));
            }
        }
        try std.testing.expect(fields.next() == null);
        cases += 1;
    }
    try std.testing.expectEqual(2 * 6 * 6 * 6 * 6 * 6, cases);
}
