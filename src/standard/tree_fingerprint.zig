//! TreeFingerprint command trailer, measurement, and movement contracts.
const std = @import("std");

pub const key = "mutated";
pub const marker = "__smithers_tree__";
pub const max_paths = 50_000;
pub const measure_seconds = 60;
pub const grace_seconds = 2;
pub const overrun_seconds = 2 * measure_seconds + grace_seconds;

const whitespace = " \r\n\t\x0b\x0c";

pub const Measurement = struct {
    checksum: []const u8,
    length: []const u8,
    paths: usize,
    complete: bool,

    pub fn digest(measurement: Measurement, allocator: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        return std.mem.concat(allocator, u8, &.{ measurement.checksum, ":", measurement.length });
    }
};

/// Read the two portable lines emitted by cksum and the path counter.
/// Measurement spellings borrow the command output.
pub fn parse(stdout: []const u8) ?Measurement {
    var lines = std.mem.splitScalar(u8, std.mem.trim(u8, stdout, whitespace), '\n');
    const checksum = lines.next() orelse return null;
    const count = lines.next() orelse return null;
    if (lines.next() != null) return null;
    var digits = std.mem.splitScalar(u8, std.mem.trim(u8, checksum, whitespace), ' ');
    const crc = digits.next() orelse return null;
    const len = digits.next() orelse return null;
    if (digits.next() != null) return null;
    return parseMeasurement(crc, len, std.mem.trim(u8, count, whitespace));
}

fn parseMeasurement(checksum: []const u8, length: []const u8, count: []const u8) ?Measurement {
    if (!digitsOnly(checksum) or !digitsOnly(length) or count.len == 0) return null;
    var found: usize = 0;
    for (count) |byte| {
        if (!std.ascii.isDigit(byte)) return null;
        found = @min(max_paths + 1, found * 10 + byte - '0');
    }
    return .{ .checksum = checksum, .length = length, .paths = @min(max_paths, found), .complete = found <= max_paths };
}

fn digitsOnly(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

pub fn moved(before: ?Measurement, after: ?Measurement) ?bool {
    const first = before orelse return null;
    const last = after orelse return null;
    if (!first.complete or !last.complete) return null;
    return !std.mem.eql(u8, first.checksum, last.checksum) or !std.mem.eql(u8, first.length, last.length);
}

pub const Nonce = [16]u8;

pub fn nonce(io: std.Io) Nonce {
    var random: [8]u8 = undefined;
    io.random(&random);
    return std.fmt.bytesToHex(random, .lower);
}

pub fn deadlineSeconds(limit_ms: u64) u64 {
    return @max(1, limit_ms / 1000 + @as(u64, @intFromBool(limit_ms % 1000 != 0)));
}

pub const Split = struct {
    stderr: []const u8,
    before: ?Measurement = null,
    after: ?Measurement = null,
    timed_out: bool = false,
};

/// Strip only the final status line with the nonce from this command.
pub fn split(stderr: []const u8, expected: Nonce) Split {
    const ordinary: Split = .{ .stderr = stderr };
    if (stderr.len <= 1 or stderr[stderr.len - 1] != '\n') return ordinary;
    const end = stderr.len - 1;
    const start = std.mem.findScalarLast(u8, stderr[0..end], '\n') orelse return ordinary;
    const line = stderr[start + 1 .. end];
    const prefix = marker ++ " ";
    if (!std.mem.startsWith(u8, line, prefix)) return ordinary;
    const rest = line[prefix.len..];
    if (rest.len <= expected.len or !std.mem.eql(u8, rest[0..expected.len], &expected) or rest[expected.len] != ' ') {
        return ordinary;
    }
    var state = rest[expected.len + 1 ..];
    const deadline = std.mem.startsWith(u8, state, "deadline ");
    if (deadline) {
        state = state["deadline ".len..];
    } else if (std.mem.startsWith(u8, state, "exited ")) {
        state = state["exited ".len..];
    } else return ordinary;
    const middle = std.mem.findScalar(u8, state, '|') orelse return ordinary;
    if (middle + 1 >= state.len or state[middle + 1] != ' ') return ordinary;
    const right = state[middle + 2 ..];
    if (std.mem.findScalar(u8, right, '|') != null) return ordinary;
    return .{
        .stderr = stderr[0..start],
        .before = readSide(state[0..middle]),
        .after = readSide(right),
        .timed_out = deadline,
    };
}

fn readSide(side: []const u8) ?Measurement {
    var parts = std.mem.splitScalar(u8, std.mem.trim(u8, side, whitespace), ' ');
    const crc = parts.next() orelse return null;
    const len = parts.next() orelse return null;
    const count = parts.next() orelse return null;
    if (parts.next() != null) return null;
    return parseMeasurement(crc, len, count);
}

test "tree fingerprint differentiates absent, incomplete and changed measurements" {
    const first = parse(" 4294967295 0\n0\n");
    const second = parse("1337 25\n1\n");
    try std.testing.expectEqual(@as(?bool, true), moved(first, second));
    try std.testing.expectEqual(@as(?bool, false), moved(first, first));
    try std.testing.expectEqual(@as(?bool, null), moved(parse("1 50\n50001"), second));
    try std.testing.expectEqual(@as(usize, max_paths), parse("1 50\n9999999999999999999999999").?.paths);
    try std.testing.expect(parse("1  2\n3") == null);
    try std.testing.expect(parse("1 2\n3\n4") == null);
    try std.testing.expectEqual(@as(u64, 1), deadlineSeconds(0));
    try std.testing.expectEqual(@as(u64, 2), deadlineSeconds(1001));
}

test "tree fingerprint trailer takes only the final line framed by the correct nonce" {
    const expected: Nonce = "0011223344556677".*;
    const forged = "message\n__smithers_tree__ 0000000000000000 deadline 9 9 9 | 9 9 9\n";
    const framed = forged ++ "\n__smithers_tree__ 0011223344556677 deadline 1337 24 1 | 9999 48 2\n";
    const result = split(framed, expected);
    try std.testing.expectEqualStrings(forged, result.stderr);
    try std.testing.expect(result.timed_out);
    try std.testing.expectEqual(@as(?bool, true), moved(result.before, result.after));
    const cut = framed ++ "late output\n";
    const ordinary = split(cut, expected);
    try std.testing.expectEqualStrings(cut, ordinary.stderr);
    try std.testing.expectEqual(@as(?bool, null), moved(ordinary.before, ordinary.after));
    try std.testing.expect(!ordinary.timed_out);
}
