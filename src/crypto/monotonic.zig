//! Service-scoped UUIDv7 and ULID ordering with injected time and entropy.
const std = @import("std");
const crypto = @import("../crypto.zig");
const host = @import("host.zig");

const Io = std.Io;
const EntropyError = host.EntropyError;
const max_timestamp = std.math.maxInt(u48);
const max_counter = std.math.maxInt(u42);

pub const Clock = struct {
    context: ?*anyopaque = null,
    now_ms: *const fn (?*anyopaque, Io) i64,

    fn read(clock: Clock, io: Io) u48 {
        return @intCast(std.math.clamp(clock.now_ms(clock.context, io), 0, max_timestamp));
    }
};

pub const Sequence = struct {
    clock: Clock,
    random: host.SecureRandom,
    mutex: Io.Mutex = .init,
    last_uuid: ?u48 = null,
    counter: u42 = 0,
    last_ulid: ?u48 = null,
    tail: u80 = 0,

    pub fn uuidV7(sequence: *Sequence, io: Io) EntropyError!crypto.Uuid {
        const observed = sequence.clock.read(io);
        var uuid: crypto.Uuid = .{ .bytes = undefined };
        try sequence.random.fill(io, &uuid.bytes);
        try sequence.mutex.lock(io);
        defer sequence.mutex.unlock(io);

        const last = sequence.last_uuid;
        if (last == null or observed > last.?) {
            sequence.last_uuid = observed;
            sequence.counter = seed(uuid.bytes);
        } else if (sequence.counter < max_counter) {
            sequence.counter += 1;
        } else {
            sequence.last_uuid = last.? +| 1;
            sequence.counter = seed(uuid.bytes);
        }
        const time = sequence.last_uuid.?;
        const counter = sequence.counter;
        std.mem.writeInt(u48, uuid.bytes[0..6], time, .big);
        uuid.bytes[6] = 0x70 | @as(u8, @intCast(counter >> 38));
        uuid.bytes[7] = @truncate(counter >> 30);
        uuid.bytes[8] = 0x80 | @as(u8, @truncate((counter >> 24) & 0x3f));
        uuid.bytes[9] = @truncate(counter >> 16);
        uuid.bytes[10] = @truncate(counter >> 8);
        uuid.bytes[11] = @truncate(counter);
        return uuid;
    }

    pub fn ulid(sequence: *Sequence, io: Io) EntropyError![26]u8 {
        const observed = sequence.clock.read(io);
        try sequence.mutex.lock(io);
        defer sequence.mutex.unlock(io);
        const last = sequence.last_ulid;
        const fresh = last == null or observed > last.?;
        if (fresh or sequence.tail == std.math.maxInt(u80)) {
            var raw: [10]u8 = undefined;
            try sequence.random.fill(io, &raw);
            sequence.tail = std.mem.readInt(u80, &raw, .big);
            sequence.last_ulid = if (fresh) observed else last.? +| 1;
        } else {
            sequence.tail += 1;
        }
        const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        var packed_value = (@as(u128, sequence.last_ulid.?) << 80) | sequence.tail;
        var text: [26]u8 = undefined;
        var index = text.len;
        while (index != 0) {
            index -= 1;
            text[index] = alphabet[@as(u5, @truncate(packed_value))];
            packed_value >>= 5;
        }
        return text;
    }
};

fn seed(raw: [16]u8) u42 {
    return (@as(u42, raw[6] & 7) << 38) |
        (@as(u42, raw[7]) << 30) |
        (@as(u42, raw[8] & 0x3f) << 24) |
        (@as(u42, raw[9]) << 16) |
        (@as(u42, raw[10]) << 8) |
        raw[11];
}

test "monotonic IDs match the pinned Effect sequence even when the clock moves backward" {
    const Fixture = struct {
        now: i64 = 0,
        draws: usize = 0,

        fn clock(context: ?*anyopaque, _: Io) i64 {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return 0));
            return fixture.now;
        }

        fn draw(context: ?*anyopaque, _: Io, bytes: []u8) EntropyError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.EntropyUnavailable));
            fixture.draws += 1;
            @memset(bytes, 0x3f);
        }
    };
    var fixture: Fixture = .{};
    var sequence: Sequence = .{
        .clock = .{ .context = &fixture, .now_ms = Fixture.clock },
        .random = .{ .context = &fixture, .draw = Fixture.draw },
    };
    const io = std.testing.io;
    for ([_]i64{ 1000, 1000, 999, 1001 }, [_][]const u8{
        "00000000-03e8-773f-bf3f-3f3f3f3f3f3f",
        "00000000-03e8-773f-bf3f-3f403f3f3f3f",
        "00000000-03e8-773f-bf3f-3f413f3f3f3f",
        "00000000-03e9-773f-bf3f-3f3f3f3f3f3f",
    }, [_][]const u8{
        "00000000Z87WZKYFSZ7WZKYFSZ",
        "00000000Z87WZKYFSZ7WZKYFT0",
        "00000000Z87WZKYFSZ7WZKYFT1",
        "00000000Z97WZKYFSZ7WZKYFSZ",
    }) |timestamp, uuid, ulid_text| {
        fixture.now = timestamp;
        try std.testing.expectEqualStrings(uuid, &(try sequence.uuidV7(io)).text());
        try std.testing.expectEqualStrings(ulid_text, &(try sequence.ulid(io)));
    }
    try std.testing.expectEqual(@as(usize, 6), fixture.draws);
    sequence.counter = max_counter;
    sequence.tail = std.math.maxInt(u80);
    const advanced = try sequence.uuidV7(io);
    try std.testing.expectEqual(@as(u48, 1002), std.mem.readInt(u48, advanced.bytes[0..6], .big));
    try std.testing.expectEqualStrings("00000000ZA7WZKYFSZ7WZKYFSZ", &(try sequence.ulid(io)));
}
