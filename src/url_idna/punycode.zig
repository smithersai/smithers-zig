//! RFC 3492 Bootstring encoding for already bounded, validated IDNA labels.
const std = @import("std");
const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || error{InvalidDomain};

const base = 36;
const low = 1;
const high = 26;
const initial_n = 128;
const initial_bias = 72;

fn threshold(step: u64, bias: u64) u64 {
    return std.math.clamp(step -| bias, low, high);
}

fn adapt(previous: u64, count: u64, first: bool) u64 {
    var delta = if (first) previous / 700 else previous / 2;
    delta += delta / count;
    var step: u64 = 0;
    while (delta > (base - low) * high / 2) : (step += base) delta /= base - low;
    return step + (base - low + 1) * delta / (delta + 38);
}

fn add(left: u64, right: u64) Error!u64 {
    return std.math.add(u64, left, right) catch error.InvalidDomain;
}

fn multiply(left: u64, right: u64) Error!u64 {
    return std.math.mul(u64, left, right) catch error.InvalidDomain;
}

fn digit(byte: u8) Error!u64 {
    return switch (byte) {
        'a'...'z' => byte - 'a',
        'A'...'Z' => byte - 'A',
        '0'...'9' => byte - '0' + 26,
        else => error.InvalidDomain,
    };
}

fn symbol(value: u64) u8 {
    return @intCast(if (value < 26) 'a' + value else '0' + value - 26);
}

/// Decode the part after `xn--` into Unicode scalar values.
pub fn decode(allocator: Allocator, input: []const u8) Error![]u21 {
    var points: std.ArrayList(u21) = .empty;
    defer points.deinit(allocator);
    const delimiter = std.mem.lastIndexOfScalar(u8, input, '-') orelse 0;
    var cursor: usize = 0;
    if (delimiter != 0) {
        for (input[0..delimiter]) |byte| {
            if (byte >= initial_n) return error.InvalidDomain;
            try points.append(allocator, byte);
        }
        cursor = delimiter + 1;
    }
    var n: u64 = initial_n;
    var bias: u64 = initial_bias;
    var index: u64 = 0;
    while (cursor < input.len) {
        const previous = index;
        var step: u64 = base;
        var weight: u64 = 1;
        while (true) : (step += base) {
            if (cursor == input.len) return error.InvalidDomain;
            const value = try digit(input[cursor]);
            cursor += 1;
            index = try add(index, try multiply(value, weight));
            const limit = threshold(step, bias);
            if (value < limit) break;
            weight = try multiply(weight, base - limit);
        }
        const count = points.items.len + 1;
        bias = adapt(index - previous, count, previous == 0);
        n = try add(n, index / count);
        if (n > 0x10ffff or (n >= 0xd800 and n <= 0xdfff)) return error.InvalidDomain;
        index %= count;
        try points.insert(allocator, @intCast(index), @intCast(n));
        index += 1;
    }
    return points.toOwnedSlice(allocator);
}

/// Append just the Bootstring payload. The caller writes the A-label prefix.
pub fn encode(allocator: Allocator, out: *std.ArrayList(u8), points: []const u21) Error!void {
    var basic: usize = 0;
    for (points) |point| {
        if (point >= initial_n) continue;
        try out.append(allocator, @intCast(point));
        basic += 1;
    }
    if (basic != 0) try out.append(allocator, '-');
    var handled = basic;
    var n: u64 = initial_n;
    var bias: u64 = initial_bias;
    var delta: u64 = 0;
    while (handled < points.len) {
        var next: u64 = 0x110000;
        for (points) |point| if (point >= n) {
            next = @min(next, point);
        };
        if (next == 0x110000) return error.InvalidDomain;
        delta = try add(delta, try multiply(next - n, handled + 1));
        n = next;
        for (points) |point| {
            if (point < n) delta = try add(delta, 1);
            if (point != n) continue;
            var value = delta;
            var step: u64 = base;
            while (value >= threshold(step, bias)) : (step += base) {
                const limit = threshold(step, bias);
                try out.append(allocator, symbol(limit + (value - limit) % (base - limit)));
                value = (value - limit) / (base - limit);
            }
            try out.append(allocator, symbol(value));
            bias = adapt(delta, handled + 1, handled == basic);
            delta = 0;
            handled += 1;
        }
        delta = try add(delta, 1);
        n += 1;
    }
}
