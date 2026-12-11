//! Canonical first-value forwarding for the Electric shape protocol.
const std = @import("std");
const http = @import("http.zig");

const Allocator = http.Allocator;
const Text = http.Text;
const Error = Allocator.Error || error{InvalidUrl};
const max_target_bytes = 64 * 1024;

pub const Parameter = enum {
    offset,
    handle,
    live,
    live_sse,
    experimental_live_sse,
    cursor,
    expired_handle,
    log,
    @"cache-buster",
};

pub const Incoming = struct {
    fields: [std.enums.values(Parameter).len]?Text = @splat(null),

    pub fn get(incoming: Incoming, parameter: Parameter) ?Text {
        return incoming.fields[@backingInt(parameter)];
    }

    pub fn sse(incoming: Incoming) bool {
        const current = incoming.get(.live_sse);
        const old = incoming.get(.experimental_live_sse);
        return (current != null and !http.equal(current.?, "false")) or
            (old != null and !http.equal(old.?, "false"));
    }
};

pub fn parse(allocator: Allocator, target: Text) Error!Incoming {
    if (target.len == 0 or target.len > max_target_bytes or !http.validText(target) or
        std.mem.findAny(u8, target, "#\\ ") != null) return error.InvalidUrl;
    if (target[0] != '/') _ = try origin(target);
    const question = std.mem.findScalar(u8, target, '?') orelse return .{};
    var incoming: Incoming = .{};
    var it = std.mem.splitScalar(u8, target[question + 1 ..], '&');
    while (it.next()) |pair| {
        const key, const value = std.mem.cutScalar(u8, pair, '=') orelse .{ pair, "" };
        const name = try unescape(allocator, key);
        defer allocator.free(name);
        const parameter = std.meta.stringToEnum(Parameter, name) orelse continue;
        const slot = &incoming.fields[@backingInt(parameter)];
        if (slot.* == null) slot.* = try unescape(allocator, value);
    }
    return incoming;
}

pub fn origin(value: Text) Error!Text {
    if (!http.validText(value) or std.mem.findAny(u8, value, "\\ ") != null) return error.InvalidUrl;
    const ready = std.Uri.parse(value) catch return error.InvalidUrl;
    if ((!std.ascii.eqlIgnoreCase(ready.scheme, "http") and !std.ascii.eqlIgnoreCase(ready.scheme, "https")) or
        ready.host == null or ready.user != null or ready.password != null) return error.InvalidUrl;
    const start = ready.scheme.len + 3;
    if (value.len <= start or !http.equal(value[ready.scheme.len..start], "://")) return error.InvalidUrl;
    const authority = value[start..];
    const size = std.mem.findAny(u8, authority, "/?#") orelse authority.len;
    return value[0 .. start + size];
}

fn unescape(allocator: Allocator, value: Text) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    var index: usize = 0;
    while (index < value.len) : (index += 1) {
        const byte = value[index];
        if (byte == '%') {
            if (value.len - index < 3) return error.InvalidUrl;
            const high = std.fmt.charToDigit(value[index + 1], 16) catch return error.InvalidUrl;
            const low = std.fmt.charToDigit(value[index + 2], 16) catch return error.InvalidUrl;
            index += 2;
            try out.append(allocator, high * 16 + low);
        } else {
            try out.append(allocator, if (byte == '+') ' ' else byte);
        }
    }
    if (!validParameter(out.items)) return error.InvalidUrl;
    return out.toOwnedSlice(allocator);
}

pub const Pair = struct { key: Text, value: Text };

fn byKey(_: void, left: Pair, right: Pair) bool {
    return std.mem.order(u8, left.key, right.key) == .lt;
}

pub fn url(allocator: Allocator, base: Text, pairs: []Pair) Error![]u8 {
    if (pairs.len == 0) return error.InvalidUrl;
    std.mem.sort(Pair, pairs, {}, byKey);
    const suffix = "/v1/shape?";
    var total = std.math.add(usize, base.len, suffix.len) catch return error.InvalidUrl;
    for (pairs) |pair| {
        if (!validParameter(pair.key) or !validParameter(pair.value)) return error.InvalidUrl;
        total = std.math.add(usize, total, try encodedSize(pair.key)) catch return error.InvalidUrl;
        total = std.math.add(usize, total, try encodedSize(pair.value)) catch return error.InvalidUrl;
        total = std.math.add(usize, total, 2) catch return error.InvalidUrl;
    }
    total -= 1;
    if (total > max_target_bytes) return error.InvalidUrl;

    const out = try allocator.alloc(u8, total);
    errdefer {
        std.crypto.secureZero(u8, out);
        allocator.free(out);
    }
    var sink = std.Io.Writer.fixed(out);
    sink.writeAll(base) catch return error.InvalidUrl;
    sink.writeAll(suffix) catch return error.InvalidUrl;
    for (pairs, 0..) |pair, i| {
        if (i > 0) sink.writeByte('&') catch return error.InvalidUrl;
        encode(&sink, pair.key) catch return error.InvalidUrl;
        sink.writeByte('=') catch return error.InvalidUrl;
        encode(&sink, pair.value) catch return error.InvalidUrl;
    }
    return out;
}

fn encodedSize(value: Text) Error!usize {
    var length: usize = 0;
    for (value) |byte| length = std.math.add(usize, length, if (plain(byte) or byte == ' ') 1 else 3) catch
        return error.InvalidUrl;
    return length;
}

fn validParameter(value: Text) bool {
    return std.unicode.utf8ValidateSlice(value) and std.mem.findScalar(u8, value, 0) == null;
}

fn plain(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.findScalar(u8, "*-._", byte) != null;
}

fn encode(writer: *std.Io.Writer, value: Text) std.Io.Writer.Error!void {
    const hex = "0123456789ABCDEF";
    for (value) |byte| {
        if (plain(byte)) {
            try writer.writeByte(byte);
        } else if (byte == ' ') {
            try writer.writeByte('+');
        } else {
            try writer.writeAll(&.{ '%', hex[byte >> 4], hex[byte & 0xf] });
        }
    }
}
