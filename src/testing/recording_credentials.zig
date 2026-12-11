//! Token-shaped refusal rules used by the pinned testing recorder.
const std = @import("std");

pub const Rule = enum {
    @"private-key-block",
    @"smithers-scoped-token",
    @"smithers-machine-token",
    @"url-credentials",
    @"bearer-token",
    jwt,
    @"api-key",
    @"github-token",
    @"github-fine-grained-token",
    @"aws-access-key",
    @"slack-token",
    @"google-api-key",
    @"gitlab-token",
    @"npm-token",
    @"slack-webhook",
};

pub const Detector = struct {
    context: ?*anyopaque = null,
    scan: *const fn (?*anyopaque, []const u8) ?Rule = defaultScan,
};

const Equal = struct { prefix: []const u8, min: usize, class: Class, rule: Rule };
const Class = enum { alnum, url, underscore, upper, dash, bearer };
const rules: []const Equal = &.{
    .{ .prefix = "github_pat_", .min = 20, .class = .underscore, .rule = .@"github-fine-grained-token" },
    .{ .prefix = "AIza", .min = 35, .class = .url, .rule = .@"google-api-key" },
    .{ .prefix = "glpat-", .min = 20, .class = .url, .rule = .@"gitlab-token" },
};

fn defaultScan(_: ?*anyopaque, text: []const u8) ?Rule {
    return scan(text);
}

/// Return only the rule identifier. No text or offsets leave the detector.
pub fn scan(text: []const u8) ?Rule {
    var found: ?Rule = null;
    for (text, 0..) |byte, i| {
        const tail = text[i..];
        const before = if (i == 0) @as(u8, 0) else text[i - 1];
        const boundary = !inClass(before, .underscore);
        if (byte == '-' and privateHeader(tail)) return .@"private-key-block";
        if (byte == 's') {
            if (std.mem.startsWith(u8, tail, "smm_") and take(tail[4..], .url) >= 43) {
                remember(&found, .@"smithers-machine-token");
            }
            if (std.mem.startsWith(u8, tail, "smt1.")) {
                const rest = afterSegment(tail[5..], .url) orelse "";
                if (take(rest, .url) >= 43) remember(&found, .@"smithers-scoped-token");
            }
        }
        if (!std.ascii.isAlphanumeric(before) and apiKey(tail)) remember(&found, .@"api-key");
        if (inClass(byte, .url) and !inClass(before, .url) and jwt(tail)) remember(&found, .jwt);
        if (!boundary) continue;
        if (std.ascii.isAlphabetic(byte) and urlCredentials(tail)) remember(&found, .@"url-credentials");
        if (std.ascii.toLower(byte) == 'b' and bearer(tail, false)) remember(&found, .@"bearer-token");
        if (std.ascii.toLower(byte) == 'a' and authorization(tail)) remember(&found, .@"bearer-token");
        if (std.mem.startsWith(u8, tail, "gh") and tail.len >= 4 and
            std.mem.findScalar(u8, "pousr", tail[2]) != null and tail[3] == '_' and take(tail[4..], .alnum) >= 20)
            remember(&found, .@"github-token");
        if (std.mem.startsWith(u8, tail, "AKIA") and take(tail[4..], .upper) == 16 and
            (tail.len == 20 or !inClass(tail[20], .underscore))) remember(&found, .@"aws-access-key");
        if (std.mem.startsWith(u8, tail, "xox") and tail.len >= 5 and
            std.mem.findScalar(u8, "baprs", tail[3]) != null and tail[4] == '-' and take(tail[5..], .dash) >= 10)
            remember(&found, .@"slack-token");
        if (std.mem.startsWith(u8, tail, "npm_") and take(tail[4..], .alnum) == 36) remember(&found, .@"npm-token");
        if (byte == 'h' and slackWebhook(tail)) remember(&found, .@"slack-webhook");
        for (rules) |rule| {
            if (std.mem.startsWith(u8, tail, rule.prefix) and take(tail[rule.prefix.len..], rule.class) >= rule.min)
                remember(&found, rule.rule);
        }
    }
    return found;
}

fn remember(found: *?Rule, rule: Rule) void {
    if (found.*) |earlier| {
        if (@backingInt(earlier) <= @backingInt(rule)) return;
    }
    found.* = rule;
}

fn inClass(byte: u8, class: Class) bool {
    return switch (class) {
        .alnum => std.ascii.isAlphanumeric(byte),
        .url => std.ascii.isAlphanumeric(byte) or byte == '_' or byte == '-',
        .underscore => std.ascii.isAlphanumeric(byte) or byte == '_',
        .upper => std.ascii.isUpper(byte) or std.ascii.isDigit(byte),
        .dash => std.ascii.isAlphanumeric(byte) or byte == '-',
        .bearer => std.ascii.isAlphanumeric(byte) or std.mem.findScalar(u8, "._~+/-", byte) != null,
    };
}

fn take(text: []const u8, class: Class) usize {
    for (text, 0..) |byte, i| if (!inClass(byte, class)) return i;
    return text.len;
}

fn afterSegment(text: []const u8, class: Class) ?[]const u8 {
    const len = take(text, class);
    if (len == 0 or len == text.len or text[len] != '.') return null;
    return text[len + 1 ..];
}

fn privateHeader(text: []const u8) bool {
    const prefix = "-----BEGIN";
    if (!std.mem.startsWith(u8, text, prefix)) return false;
    const rest = text[prefix.len..];
    const end = std.mem.findScalar(u8, rest, '-') orelse return false;
    if (!std.mem.startsWith(u8, rest[end..], "-----")) return false;
    return std.mem.endsWith(u8, rest[0..end], "PRIVATE KEY") or std.mem.endsWith(u8, rest[0..end], "PRIVATE KEY BLOCK");
}

fn apiKey(text: []const u8) bool {
    if (text.len < 11 or (!std.mem.startsWith(u8, text, "sk") and !std.mem.startsWith(u8, text, "pk"))) return false;
    if ((text[2] != '-' and text[2] != '_') or !std.ascii.isAlphanumeric(text[3])) return false;
    for (text[4..11]) |byte| if (!inClass(byte, .url)) return false;
    return true;
}

fn jwt(text: []const u8) bool {
    const payload = afterSegment(text, .url) orelse return false;
    const signature = afterSegment(payload, .url) orelse return false;
    if (take(signature, .url) == 0) return false;
    const header = text[0 .. text.len - payload.len - 1];
    for (header, 0..) |byte, i| {
        if (byte == 'e' and header.len - i >= 13 and (i == 0 or header[i - 1] == '-') and
            std.mem.startsWith(u8, header[i..], "eyJ")) return true;
    }
    return false;
}

fn urlCredentials(text: []const u8) bool {
    var position: usize = 1;
    while (position < text.len and position < 31) : (position += 1) {
        const byte = text[position];
        if (!std.ascii.isAlphanumeric(byte) and byte != '+' and byte != '.' and byte != '-') break;
    }
    if (!std.mem.startsWith(u8, text[position..], "://")) return false;
    position += 3;
    while (position < text.len) : (position += 1) {
        const byte = text[position];
        if (byte == ':') break;
        if (byte == '@' or byte == '/' or whitespace(text[position..]) != 0) return false;
    }
    if (position == text.len) return false;
    const password = text[position + 1 ..];
    if (prefixFold(password, "[REDACTED]@")) return false;
    for (password, 0..) |byte, i| {
        if (byte == '@') return true;
        if (whitespace(password[i..]) != 0 or std.mem.findScalar(u8, "/?#\"'`\\", byte) != null) return false;
    }
    return false;
}

fn bearer(text: []const u8, header: bool) bool {
    if (!prefixFold(text, "bearer")) return false;
    const tail = text[6..];
    const spaces = skipSpace(tail);
    if (spaces == 0) return false;
    const value = tail[spaces..];
    const len = take(value, .bearer);
    if (len < 4) return false;
    if (header or len >= 16) return true;
    for (value[0..len]) |byte| if (std.ascii.isDigit(byte) or std.mem.findScalar(u8, "_~+/", byte) != null) return true;
    return false;
}

fn authorization(text: []const u8) bool {
    const name = "authorization";
    if (!prefixFold(text, name)) return false;
    const suffix = text[name.len..];
    const position = skipSpace(suffix);
    if (position == suffix.len or suffix[position] != ':') return false;
    const value = suffix[position + 1 ..];
    return bearer(value[skipSpace(value)..], true);
}

fn slackWebhook(text: []const u8) bool {
    const prefix = "hooks.slack.com/services/T";
    if (!std.mem.startsWith(u8, text, prefix)) return false;
    const team = text[prefix.len..];
    const team_len = take(team, .upper);
    if (team_len == 0 or !std.mem.startsWith(u8, team[team_len..], "/B")) return false;
    const bot = team[team_len + 2 ..];
    const bot_len = take(bot, .upper);
    return bot_len > 0 and bot.len > bot_len + 1 and bot[bot_len] == '/' and std.ascii.isAlphanumeric(bot[bot_len + 1]);
}

fn prefixFold(text: []const u8, prefix: []const u8) bool {
    return text.len >= prefix.len and std.ascii.eqlIgnoreCase(text[0..prefix.len], prefix);
}

fn skipSpace(text: []const u8) usize {
    var position: usize = 0;
    while (true) {
        const width = whitespace(text[position..]);
        if (width == 0) return position;
        position += width;
    }
}

fn whitespace(text: []const u8) usize {
    if (text.len == 0) return 0;
    switch (text[0]) {
        0x09...0x0d, 0x20 => return 1,
        0xc2 => return if (std.mem.startsWith(u8, text, "\xc2\xa0")) 2 else 0,
        0xe1 => return if (std.mem.startsWith(u8, text, "\u{1680}")) 3 else 0,
        0xe2 => {
            if (text.len < 3) return 0;
            if (text[1] == 0x80 and (text[2] >= 0x80 and text[2] <= 0x8a or text[2] == 0xa8 or text[2] == 0xa9 or text[2] == 0xaf)) return 3;
            return if (text[1] == 0x81 and text[2] == 0x9f) 3 else 0;
        },
        0xe3 => return if (std.mem.startsWith(u8, text, "\u{3000}")) 3 else 0,
        0xef => return if (std.mem.startsWith(u8, text, "\u{feff}")) 3 else 0,
        else => return 0,
    }
}
