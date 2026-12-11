//! Fixed disclosure categories checked by the pinned dataset admission gate.
const std = @import("std");
const text = @import("../scorers/text.zig");

pub const Kind = enum {
    absolute_host_path,
    fireworks_api_key,
    openai_style_api_key,
    github_token,
    aws_access_key,
    slack_token,
    private_key,
    json_web_token,
};

const Match = enum { alnum, word, url, upper_digit, dash };

pub fn detect(source: []const u8) std.EnumSet(Kind) {
    var hits: std.EnumSet(Kind) = .empty;
    if (hostPath(source)) hits.insert(.absolute_host_path);
    if (token(source, "fw_", 16, .alnum, false)) hits.insert(.fireworks_api_key);
    if (token(source, "sk-", 16, .url, false)) hits.insert(.openai_style_api_key);
    if (token(source, "github_pat_", 20, .word, false) or
        token(source, "ghp_", 20, .alnum, false) or token(source, "gho_", 20, .alnum, false) or
        token(source, "ghu_", 20, .alnum, false) or token(source, "ghs_", 20, .alnum, false) or
        token(source, "ghr_", 20, .alnum, false)) hits.insert(.github_token);
    if (token(source, "AKIA", 16, .upper_digit, true)) hits.insert(.aws_access_key);
    if (token(source, "xoxa-", 10, .dash, false) or token(source, "xoxb-", 10, .dash, false) or
        token(source, "xoxp-", 10, .dash, false) or token(source, "xoxr-", 10, .dash, false) or
        token(source, "xoxs-", 10, .dash, false)) hits.insert(.slack_token);
    if (privateKey(source)) hits.insert(.private_key);
    if (jwt(source)) hits.insert(.json_web_token);
    return hits;
}

fn token(source: []const u8, prefix: []const u8, minimum: usize, class: Match, exact: bool) bool {
    var start: usize = 0;
    while (std.mem.findPos(u8, source, start, prefix)) |at| {
        start = at + prefix.len;
        if (!wordStart(source, at) or source.len - start < minimum) continue;
        const body = source[start..][0..minimum];
        for (body) |byte| {
            if (!matches(byte, class)) break;
        } else {
            if (!exact or source.len == start + minimum or !word(source[start + minimum])) return true;
        }
    }
    return false;
}

fn hostPath(source: []const u8) bool {
    var cursor = (std.unicode.Utf8View.init(source) catch return false).iterator();
    var previous: ?u21 = null;
    while (true) {
        const at = cursor.i;
        const byte = cursor.nextCodepoint() orelse return false;
        const rest = source[at..];
        if (byte == '/') {
            for ([_][]const u8{ "/Users/", "/home/" }) |prefix| {
                if (rest.len > prefix.len and std.mem.startsWith(u8, rest, prefix) and pathPart(rest[prefix.len])) return true;
            }
        } else if (byte == '~' and tildeBoundary(previous)) {
            var end: usize = 1;
            while (end < rest.len and pathPart(rest[end])) : (end += 1) {}
            if (end < rest.len and rest[end] == '/') return true;
        } else if (byte <= 0x7f and std.ascii.isAlphabetic(@intCast(byte)) and wordStart(source, at)) {
            const suffix = ":\\Users\\";
            if (rest.len > 1 + suffix.len and std.mem.startsWith(u8, rest[1..], suffix) and pathPart(rest[1 + suffix.len])) return true;
        }
        previous = byte;
    }
}

fn privateKey(source: []const u8) bool {
    const prefix = "-----BEGIN ";
    const label = "PRIVATE KEY";
    var start: usize = 0;
    while (std.mem.findPos(u8, source, start, prefix)) |at| {
        start = at + prefix.len;
        var end = start;
        while (end < source.len and (std.ascii.isUpper(source[end]) or source[end] == ' ')) : (end += 1) {}
        if (std.mem.endsWith(u8, source[start..end], label) and std.mem.startsWith(u8, source[end..], "-----")) return true;
    }
    return false;
}

fn jwt(source: []const u8) bool {
    const prefix = "eyJ";
    var start: usize = 0;
    while (std.mem.findPos(u8, source, start, prefix)) |at| {
        start = at + prefix.len;
        if (!wordStart(source, at)) continue;
        const first = endOf(source, start, .url);
        if (first - start < 8 or !std.mem.startsWith(u8, source[first..], ".eyJ")) continue;
        const second_start = first + 4;
        const second = endOf(source, second_start, .url);
        if (second - second_start < 8 or second + 1 >= source.len or source[second] != '.') continue;
        if (matches(source[second + 1], .url)) return true;
    }
    return false;
}

fn endOf(source: []const u8, start: usize, class: Match) usize {
    var end = start;
    while (end < source.len and matches(source[end], class)) : (end += 1) {}
    return end;
}

fn matches(byte: u8, class: Match) bool {
    return switch (class) {
        .alnum => std.ascii.isAlphanumeric(byte),
        .word => word(byte),
        .url => word(byte) or byte == '-',
        .upper_digit => std.ascii.isUpper(byte) or std.ascii.isDigit(byte),
        .dash => std.ascii.isAlphanumeric(byte) or byte == '-',
    };
}

fn word(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '_';
}

fn wordStart(source: []const u8, at: usize) bool {
    return at == 0 or !word(source[at - 1]);
}

fn pathPart(byte: u8) bool {
    return word(byte) or byte == '.' or byte == '-';
}

fn tildeBoundary(previous: ?u21) bool {
    const ch = previous orelse return true;
    return text.whitespace(ch) or switch (ch) {
        '"', '\'', '`', '(', '=', ':' => true,
        else => false,
    };
}
