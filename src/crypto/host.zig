//! Injected digest and secure entropy services for native and portable hosts.
const std = @import("std");
const crypto = @import("../crypto.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Hash = std.crypto.hash;

pub const Algorithm = enum {
    md5,
    sha1,
    sha256,
    sha384,
    sha512,

    pub fn name(algorithm: Algorithm) []const u8 {
        return switch (algorithm) {
            .md5 => "MD5",
            .sha1 => "SHA-1",
            .sha256 => "SHA-256",
            .sha384 => "SHA-384",
            .sha512 => "SHA-512",
        };
    }

    pub fn size(algorithm: Algorithm) usize {
        return switch (algorithm) {
            .md5 => 16,
            .sha1 => 20,
            .sha256 => 32,
            .sha384 => 48,
            .sha512 => 64,
        };
    }
};

pub const Digests = struct {
    pub const Compute = *const fn (?*anyopaque, Io, Algorithm, []const u8, []u8) (Io.Cancelable || crypto.DigestError)!void;
    pub const Measure = *const fn (?*anyopaque, Io, Algorithm, []const u8, []u8) anyerror!usize;

    context: ?*anyopaque = null,
    compute: ?Compute = null,
    /// A foreign adapter reports its actual response size and may preserve a
    /// native failure cause for a caller that needs schema diagnostics.
    measured: ?Measure = null,

    pub const standard: Digests = .{ .compute = hash };

    pub fn bytes(service: Digests, io: Io, algorithm: Algorithm, data: []const u8, output: []u8) (Io.Cancelable || crypto.DigestError || error{InvalidDigest})!void {
        if (output.len != algorithm.size()) return error.InvalidDigest;
        const count = service.measure(io, algorithm, data, output) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.DigestFailed,
        };
        if (count != output.len) return error.InvalidDigest;
    }

    /// Copies a verified result only on success. Keeping the raw measurement
    /// lets a schema report a bad response width without keeping the input.
    pub fn measure(service: Digests, io: Io, algorithm: Algorithm, data: []const u8, output: []u8) anyerror!usize {
        if (output.len != algorithm.size()) return error.InvalidDigest;
        try io.checkCancel();
        var scratch: [64]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &scratch);
        const target = scratch[0..output.len];
        const count = if (service.measured) |checked|
            try checked(service.context, io, algorithm, data, target)
        else if (service.compute) |compute| complete: {
            try compute(service.context, io, algorithm, data, target);
            break :complete output.len;
        } else return error.DigestFailed;
        try io.checkCancel();
        if (count == output.len) @memcpy(output, target);
        return count;
    }

    pub fn hex(service: Digests, io: Io, algorithm: Algorithm, data: []const u8, output: []u8) (Io.Cancelable || crypto.DigestError || error{InvalidDigest})!void {
        const length = algorithm.size();
        if (output.len != length * 2) return error.InvalidDigest;
        var raw: [64]u8 = undefined;
        try service.bytes(io, algorithm, data, raw[0..length]);
        const alphabet = "0123456789abcdef";
        for (raw[0..length], 0..) |byte, i| {
            output[i * 2] = alphabet[byte >> 4];
            output[i * 2 + 1] = alphabet[byte & 15];
        }
    }

    fn hash(_: ?*anyopaque, io: Io, algorithm: Algorithm, data: []const u8, output: []u8) Io.Cancelable!void {
        switch (algorithm) {
            inline else => |tag| {
                const Impl = switch (tag) {
                    .md5 => Hash.Md5,
                    .sha1 => Hash.Sha1,
                    .sha256 => Hash.sha2.Sha256,
                    .sha384 => Hash.sha2.Sha384,
                    .sha512 => Hash.sha2.Sha512,
                };
                var state = Impl.init(.{});
                var tail = data;
                while (tail.len != 0) {
                    try io.checkCancel();
                    const count = @min(max_chunk, tail.len);
                    state.update(tail[0..count]);
                    tail = tail[count..];
                }
                var raw: [Impl.digest_length]u8 = undefined;
                state.final(&raw);
                @memcpy(output, &raw);
            },
        }
    }
};

pub const EntropyError = Io.Cancelable || error{EntropyUnavailable};
pub const max_chunk: usize = 65_536;

/// Native composition of the independent Digest and SecureRandom services.
pub const Services = struct {
    digests: Digests,
    random: SecureRandom,

    pub const native: Services = .{ .digests = .standard, .random = .system };
};

pub const SecureRandom = struct {
    context: ?*anyopaque = null,
    draw: *const fn (?*anyopaque, Io, []u8) EntropyError!void,

    pub const system: SecureRandom = .{ .draw = secure };

    fn secure(_: ?*anyopaque, io: Io, output: []u8) EntropyError!void {
        try io.randomSecure(output);
    }

    pub fn fill(service: SecureRandom, io: Io, output: []u8) EntropyError!void {
        errdefer std.crypto.secureZero(u8, output);
        var offset: usize = 0;
        while (offset < output.len) {
            try io.checkCancel();
            const count = @min(max_chunk, output.len - offset);
            try service.draw(service.context, io, output[offset..][0..count]);
            offset += count;
        }
        try io.checkCancel();
    }

    pub fn bytes(service: SecureRandom, allocator: Allocator, io: Io, count: usize) (Allocator.Error || EntropyError)![]u8 {
        const output = try allocator.alloc(u8, count);
        errdefer allocator.free(output);
        try service.fill(io, output);
        return output;
    }

    pub fn uuidV4(service: SecureRandom, io: Io) EntropyError!crypto.Uuid {
        var uuid: crypto.Uuid = .{ .bytes = undefined };
        try service.fill(io, &uuid.bytes);
        uuid.bytes[6] = (uuid.bytes[6] & 0x0f) | 0x40;
        uuid.bytes[8] = (uuid.bytes[8] & 0x3f) | 0x80;
        return uuid;
    }

    pub fn intBetween(service: SecureRandom, io: Io, min: i64, max: i64, half_open: bool) (EntropyError || error{InvalidRange})!i64 {
        const safe = (1 << 53) - 1;
        if (@abs(min) > safe or @abs(max) > safe or min > max or (half_open and min == max)) return error.InvalidRange;
        const count: u64 = @intCast(max - min + @intFromBool(!half_open));
        if (count == 1) return min;
        const domain: u64 = if (count > (1 << 53)) 1 << 54 else 1 << 53;
        const bucket = domain / count;
        const limit = bucket * count;
        for (0..128) |_| {
            var raw: [7]u8 = undefined;
            try service.fill(io, &raw);
            const value = std.mem.readInt(u56, &raw, .big) & (domain - 1);
            if (value < limit) return min + @as(i64, @intCast(value / bucket));
        }
        return error.EntropyUnavailable;
    }

    /// Round the wire bounds as Effect SecureRandom does before drawing.
    pub fn intBetweenRounded(service: SecureRandom, io: Io, min: f64, max: f64, half_open: bool) (EntropyError || error{InvalidRange})!i64 {
        const minimum = @ceil(min);
        const maximum = @floor(max);
        const safe = (1 << 53) - 1;
        if (!std.math.isFinite(minimum) or !std.math.isFinite(maximum) or @abs(minimum) > safe or @abs(maximum) > safe)
            return error.InvalidRange;
        return service.intBetween(io, @intFromFloat(minimum), @intFromFloat(maximum), half_open);
    }

    /// Fisher–Yates over an owned copy. A failed draw leaves the input intact.
    pub fn shuffle(service: SecureRandom, io: Io, allocator: Allocator, comptime T: type, items: []const T) (EntropyError || Allocator.Error || error{InvalidRange})![]T {
        if (items.len > (1 << 53)) return error.InvalidRange;
        try io.checkCancel();
        const shuffled = try allocator.dupe(T, items);
        errdefer allocator.free(shuffled);
        var end = shuffled.len;
        while (end > 1) {
            end -= 1;
            const index = try service.intBetween(io, 0, @intCast(end), false);
            std.mem.swap(T, &shuffled[end], &shuffled[@intCast(index)]);
        }
        return shuffled;
    }
};

test "host digest service hashes the supplied view with all pinned algorithms" {
    const io = std.testing.io;
    const text = "xabcx"[1..4];
    for ([_]Algorithm{ .md5, .sha1, .sha256, .sha384, .sha512 }, [_][]const u8{
        "900150983cd24fb0d6963f7d28e17f72",
        "a9993e364706816aba3e25717850c26c9cd0d89d",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    }) |algorithm, expected| {
        var buffer: [128]u8 = undefined;
        const output = buffer[0 .. algorithm.size() * 2];
        try Digests.standard.hex(io, algorithm, text, output);
        try std.testing.expectEqualStrings(expected, output);
    }
}

test "host secure random draws only on demand and clears an interrupted fill" {
    const Fixture = struct {
        calls: usize = 0,
        chunks: [8]usize = undefined,
        reject_at: usize = 0,
        byte: u8 = 0x3f,

        fn draw(context: ?*anyopaque, _: Io, output: []u8) EntropyError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.EntropyUnavailable));
            if (fixture.calls == fixture.chunks.len) return error.EntropyUnavailable;
            fixture.chunks[fixture.calls] = output.len;
            fixture.calls += 1;
            @memset(output, fixture.byte);
            if (fixture.calls == fixture.reject_at) return error.EntropyUnavailable;
        }
    };
    const io = std.testing.io;
    var fixture: Fixture = .{};
    const random: SecureRandom = .{ .context = &fixture, .draw = Fixture.draw };
    try random.fill(io, &.{});
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    const bytes = try random.bytes(std.testing.allocator, io, 131_073);
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqualSlices(usize, &.{ 65_536, 65_536, 1 }, fixture.chunks[0..fixture.calls]);
    try std.testing.expect(std.mem.allEqual(u8, bytes, 0x3f));
    fixture.reject_at = 5;
    try std.testing.expectError(error.EntropyUnavailable, random.fill(io, bytes));
    try std.testing.expect(std.mem.allEqual(u8, bytes, 0));
    const uuid = try random.uuidV4(io);
    try std.testing.expectEqualStrings("3f3f3f3f-3f3f-4f3f-bf3f-3f3f3f3f3f3f", &uuid.text());
    try std.testing.expectEqual(@as(i64, 7), try random.intBetween(io, 7, 8, true));
    try std.testing.expectError(error.InvalidRange, random.intBetween(io, 8, 7, false));
    fixture.byte = 0;
    try std.testing.expectEqual(@as(i64, -9_007_199_254_740_991), try random.intBetween(io, -9_007_199_254_740_991, 9_007_199_254_740_991, false));
}

test "host shuffle uses Effect's descending Fisher–Yates draws and retains the source on failure" {
    const Fixture = struct {
        calls: usize = 0,
        limit: usize = 3,

        fn draw(context: ?*anyopaque, _: Io, output: []u8) EntropyError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.EntropyUnavailable));
            if (fixture.calls >= fixture.limit or output.len != 7) return error.EntropyUnavailable;
            fixture.calls += 1;
            @memset(output, 0);
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    const service: SecureRandom = .{ .context = &fixture, .draw = Fixture.draw };
    const input = [_]u8{ 1, 2, 3, 4 };
    const shuffled = try service.shuffle(io, allocator, u8, &input);
    defer allocator.free(shuffled);
    try std.testing.expectEqualSlices(u8, &.{ 2, 3, 4, 1 }, shuffled);
    try std.testing.expectEqual(@as(usize, 3), fixture.calls);
    try std.testing.expectEqual(@as(i64, 0), try service.intBetweenRounded(io, -0.2, 0.7, false));
    try std.testing.expectError(error.InvalidRange, service.intBetweenRounded(io, 0, 0.99, true));
    try std.testing.expectError(error.EntropyUnavailable, service.shuffle(io, allocator, u8, &input));
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, &input);
}
