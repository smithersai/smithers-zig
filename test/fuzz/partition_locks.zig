//! The snapshot oracle checks nested release and rollback at arbitrary depth.
const std = @import("std");
const Locks = @import("partition_locks").Locks;

const testing = std.testing;
const scopes = [_]?[]const u8{ null, "root", "", "a", "ab", "b", "π", "a:b" };

fn trace(bytes: []const u8) !void {
    const initial = if (bytes.len == 0) return else bytes[0];
    const root = initial % scopes.len;
    var locks: Locks = .{ .root = scopes[root] };
    defer locks.deinit(testing.allocator);

    var snapshots: [128]u8 = undefined;
    var mask: u8 = if (root == 0) 255 else @as(u8, 1) << @as(u3, @intCast(root));
    var depth: u32 = 0;
    for (bytes[1..@min(bytes.len, 4097)]) |command| {
        switch (command & 3) {
            0 => if (depth < snapshots.len) {
                snapshots[depth] = mask;
                depth += 1;
            },
            1 => if (depth > 0) {
                locks.release(depth);
                depth -= 1;
            },
            2 => if (depth > 0) {
                locks.rollback(testing.allocator, depth);
                depth -= 1;
                mask = snapshots[depth];
            },
            3 => {
                const index: u3 = @truncate(command >> 2);
                if (!locks.covers(scopes[index])) locks.acquire(try locks.prepare(testing.allocator, scopes[index]), depth);
                mask |= if (index == 0) 255 else @as(u8, 1) << index;
            },
            else => unreachable,
        }
        for (scopes, 0..) |scope, index| {
            const bit = @as(u8, 1) << @as(u3, @intCast(index));
            try testing.expectEqual(mask & bit != 0, locks.covers(scope));
        }
    }
}

test "partition locks match independent savepoint snapshots" {
    var random = std.Random.DefaultPrng.init(0x72ea7f21);
    var bytes: [2048]u8 = undefined;
    for (0..64) |_| {
        random.random().bytes(&bytes);
        try trace(&bytes);
    }
    try testing.fuzz({}, run, .{});
}

fn run(_: void, smith: *testing.Smith) !void {
    var bytes: [4097]u8 = undefined;
    const count = smith.valueRangeAtMost(u16, 0, bytes.len);
    for (bytes[0..count]) |*byte| byte.* = smith.value(u8);
    try trace(bytes[0..count]);
}
