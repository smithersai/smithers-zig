//! Header admission and Basic credential handling for the secrets boundary.
const std = @import("std");
const types = @import("egress_types.zig");
const placeholder = @import("placeholder.zig");

const dropped = [_][]const u8{
    "connection",     "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection",
    "te",             "trailer",    "transfer-encoding",  "upgrade",             "host",
    "content-length",
};

pub fn validName(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |c| {
        if (!std.ascii.isAlphanumeric(c) and std.mem.indexOfScalar(u8, "!#$%&'*+-.^_`|~", c) == null) return false;
    }
    return true;
}

pub fn validValue(text: []const u8) bool {
    return std.mem.indexOfAny(u8, text, "\r\n\x00") == null;
}

pub fn forwarded(headers: []const types.Header, name: []const u8) bool {
    for (dropped) |item| if (std.ascii.eqlIgnoreCase(name, item)) return false;
    for (headers) |header| {
        if (!std.ascii.eqlIgnoreCase(header.name, "connection")) continue;
        var tokens = std.mem.splitScalar(u8, header.value, ',');
        while (tokens.next()) |token| {
            if (std.ascii.eqlIgnoreCase(name, trim(token))) return false;
        }
    }
    return true;
}

fn trim(text: []const u8) []const u8 {
    return std.mem.trim(u8, text, " \t\r\n\x0c");
}

pub fn embedded(text: []const u8) bool {
    var tokens = placeholder.find(text);
    while (tokens.next()) |token| {
        const end = token.index + token.bytes.len;
        if (token.index != 0 and tokenChar(text[token.index - 1])) return true;
        if (end < text.len and tokenChar(text[end])) return true;
    }
    return false;
}

fn tokenChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_' or c == '-';
}

/// Returns decoded UTF-8 Basic credential bytes. Invalid credentials are
/// treated as ordinary header text by the caller.
pub fn basic(allocator: std.mem.Allocator, header: types.Header) std.mem.Allocator.Error!?[]u8 {
    if (!std.ascii.eqlIgnoreCase(header.name, "authorization")) return null;
    const value = header.value;
    if (value.len <= 5 or !std.ascii.eqlIgnoreCase(value[0..5], "basic") or !std.ascii.isWhitespace(value[5]))
        return null;
    const encoded = trim(value[5..]);
    const compact = try allocator.alloc(u8, encoded.len);
    defer {
        std.crypto.secureZero(u8, compact);
        allocator.free(compact);
    }
    var length: usize = 0;
    for (encoded) |byte| if (!std.ascii.isWhitespace(byte)) {
        compact[length] = byte;
        length += 1;
    };
    const input = compact[0..length];
    const padded = std.mem.endsWith(u8, input, "=");
    const decoder = if (padded) std.base64.standard.Decoder else std.base64.standard_no_pad.Decoder;
    const size = decoder.calcSizeForSlice(input) catch return null;
    const decoded = try allocator.alloc(u8, size);
    decoder.decode(decoded, input) catch {
        erase(allocator, decoded);
        return null;
    };
    if (!std.unicode.utf8ValidateSlice(decoded)) {
        erase(allocator, decoded);
        return null;
    }
    return decoded;
}

pub fn erase(allocator: std.mem.Allocator, data: []u8) void {
    std.crypto.secureZero(u8, data);
    allocator.free(data);
}
