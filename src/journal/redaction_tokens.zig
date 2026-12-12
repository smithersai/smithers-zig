//! Credential token shapes shared by durable and diagnostic journal text.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || error{RedactionLimitExceeded};
pub const placeholder = "[REDACTED]";
const token_marker = "[REDACTED_TOKEN]";
const api_marker = "[REDACTED_API_KEY]";

pub const Mode = enum { durable, diagnostic };

const Rewrite = struct {
    from: usize,
    until: usize,
    replacement: []const u8,
};

/// Replaces token spans from the pinned rules, keeping the surrounding text.
/// The caller owns the result only when changed is present.
pub fn rewrite(allocator: Allocator, text: []const u8, budget: usize, mode: Mode) Error!?[]const u8 {
    const rules = [_]Rule{
        .private_key, .smithers, .git_oauth,   .url_password, .bearer, .basic,  .jwt,
        .api,         .github,   .github_fine, .aws,          .slack,  .google, .gitlab,
        .npm,         .webhook,  .userinfo,    .signed_query,
    };
    var owned: ?[]const u8 = null;
    errdefer if (owned) |value| allocator.free(value);
    for (rules) |rule| {
        const input = owned orelse text;
        if (!prefilter(rule, input)) continue;
        if (try replace(allocator, input, budget, mode, rule)) |output| {
            if (owned) |value| allocator.free(value);
            owned = output;
        }
    }
    return owned;
}

const Rule = enum { private_key, smithers, git_oauth, url_password, bearer, basic, jwt, api, github, github_fine, aws, slack, google, gitlab, npm, webhook, userinfo, signed_query };

fn prefilter(rule: Rule, text: []const u8) bool {
    return switch (rule) {
        .private_key => std.mem.indexOf(u8, text, "-----BEGIN") != null,
        .smithers => std.mem.indexOf(u8, text, "smm_") != null or
            std.mem.indexOf(u8, text, "smt1.") != null or std.mem.indexOf(u8, text, "smithers_") != null,
        .git_oauth => std.ascii.findIgnoreCase(text, ":x-oauth-basic@") != null,
        .url_password => std.mem.indexOf(u8, text, "://") != null and std.mem.indexOfScalar(u8, text, '@') != null,
        .bearer => std.ascii.findIgnoreCase(text, "bearer") != null,
        .basic => std.ascii.findIgnoreCase(text, "basic") != null,
        .jwt => std.mem.indexOf(u8, text, "eyJ") != null,
        .api => std.mem.indexOf(u8, text, "sk") != null or std.mem.indexOf(u8, text, "pk") != null,
        .github => std.mem.indexOf(u8, text, "gh") != null,
        .github_fine => std.mem.indexOf(u8, text, "github_pat_") != null,
        .aws => std.mem.indexOf(u8, text, "AKIA") != null,
        .slack => std.mem.indexOf(u8, text, "xox") != null,
        .google => std.mem.indexOf(u8, text, "AIza") != null,
        .gitlab => std.mem.indexOf(u8, text, "glpat-") != null,
        .npm => std.mem.indexOf(u8, text, "npm_") != null,
        .webhook => std.mem.indexOf(u8, text, "hooks.slack.com/services/") != null,
        .userinfo => std.mem.indexOf(u8, text, "//") != null and std.mem.indexOfScalar(u8, text, '@') != null,
        .signed_query => std.mem.indexOfAny(u8, text, "?&") != null and std.mem.indexOfScalar(u8, text, '=') != null,
    };
}

fn replace(allocator: Allocator, text: []const u8, budget: usize, mode: Mode, rule: Rule) Error!?[]const u8 {
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(allocator);
    var start: usize = 0;
    var cursor: usize = 0;
    while (cursor < text.len) {
        const hit: ?Rewrite = switch (rule) {
            .private_key => privateKey(text, &cursor),
            .smithers => smithers(text, &cursor),
            .jwt => jwt(text, &cursor),
            else => literal(rule, mode, text, cursor),
        };
        if (hit) |match| {
            try append(&output, allocator, budget, text[start..match.from]);
            try append(&output, allocator, budget, match.replacement);
            start = match.until;
            cursor = match.until;
        } else if (rule != .private_key and rule != .smithers and rule != .jwt) {
            cursor += 1;
        }
    }
    if (start == 0) return null;
    try append(&output, allocator, budget, text[start..]);
    return try output.toOwnedSlice(allocator);
}

fn append(output: *std.ArrayList(u8), allocator: Allocator, budget: usize, text: []const u8) Error!void {
    if (text.len > budget - output.items.len) return error.RedactionLimitExceeded;
    try output.appendSlice(allocator, text);
}

fn privateKey(text: []const u8, cursor: *usize) ?Rewrite {
    const prefix = "-----BEGIN";
    const start = std.mem.indexOfPos(u8, text, cursor.*, prefix) orelse {
        cursor.* = text.len;
        return null;
    };
    const labels = start + prefix.len;
    const dash = std.mem.indexOfScalarPos(u8, text, labels, '-') orelse text.len;
    cursor.* = dash;
    const label = text[labels..dash];
    if (!(std.mem.endsWith(u8, label, "PRIVATE KEY") or std.mem.endsWith(u8, label, "PRIVATE KEY BLOCK")) or
        !std.mem.startsWith(u8, text[dash..], "-----")) return null;
    const header = dash + 5;
    const next_header = std.mem.indexOfPos(u8, text, header, prefix) orelse text.len;
    const body = text[0..next_header];
    var end_at = header;
    while (std.mem.indexOfPos(u8, body, end_at, "-----END")) |close| {
        end_at = close + "-----END".len;
        const footer = std.mem.indexOfScalarPos(u8, body, end_at, '-') orelse break;
        if (std.mem.startsWith(u8, body[footer..], "-----"))
            return .{ .from = start, .until = footer + 5, .replacement = placeholder };
        end_at = footer;
    }
    return .{ .from = start, .until = next_header, .replacement = placeholder };
}

fn smithers(text: []const u8, cursor: *usize) ?Rewrite {
    const start = cursor.*;
    if (!urlByte(text[start])) {
        cursor.* += 1;
        return null;
    }
    var end = take(text, start, urlByte);
    while (end + 1 < text.len and text[end] == '.' and urlByte(text[end + 1]))
        end = take(text, end + 1, urlByte);
    cursor.* = end;
    const word = text[start..end];
    var pieces = std.mem.splitScalar(u8, word, '.');
    var first = pieces.next() orelse return null;
    var second = pieces.next();
    var third = pieces.next();
    while (true) {
        if (containsMachine(first) or containsAccess(first)) return .{ .from = start, .until = end, .replacement = placeholder };
        if (second != null and third != null) {
            if ((std.mem.endsWith(u8, first, "smt1") and third.?.len >= 43) or endsSigned(first))
                return .{ .from = start, .until = end, .replacement = placeholder };
        }
        first = second orelse break;
        second = third;
        third = pieces.next();
    }
    return null;
}

fn containsMachine(word: []const u8) bool {
    const start = std.mem.indexOf(u8, word, "smm_") orelse return false;
    return word.len - start >= "smm_".len + 43;
}

fn containsAccess(word: []const u8) bool {
    const prefix = "smithers_";
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, word, cursor, prefix)) |position| {
        cursor = position + prefix.len;
        const tail = word[cursor..];
        if (std.mem.startsWith(u8, tail, "pat_") and tail.len >= "pat_".len + 20) return true;
        const value = if (std.mem.startsWith(u8, tail, "agent_")) tail["agent_".len..] else if (std.mem.startsWith(u8, tail, "cijob_")) tail["cijob_".len..] else tail;
        if (value.len < 40) continue;
        if (take(value[0..40], 0, std.ascii.isHex) == 40) return true;
    }
    return false;
}

fn endsSigned(word: []const u8) bool {
    const start = std.mem.lastIndexOf(u8, word, "smithers_") orelse return false;
    const project = start + "smithers_".len;
    const finish = take(word, project, std.ascii.isLower);
    if (finish == project or !std.mem.startsWith(u8, word[finish..], "_v")) return false;
    const version = finish + 2;
    return version != word.len and take(word, version, std.ascii.isDigit) == word.len;
}

fn jwt(text: []const u8, cursor: *usize) ?Rewrite {
    const start = cursor.*;
    if (!urlByte(text[start])) {
        cursor.* += 1;
        return null;
    }
    const head = take(text, start, urlByte);
    cursor.* = head;
    if (head == text.len or text[head] != '.') return null;
    const payload = take(text, head + 1, urlByte);
    if (payload == head + 1 or payload == text.len or text[payload] != '.') return null;
    const signed = take(text, payload + 1, urlByte);
    if (signed == payload + 1) return null;

    var position = start;
    while (std.mem.indexOfPos(u8, text[0..head], position, "eyJ")) |found| {
        if (head - found < 13) return null;
        if (wordBoundary(text, found)) return .{ .from = found, .until = signed, .replacement = token_marker };
        position = found + 3;
    }
    return null;
}

fn literal(rule: Rule, mode: Mode, text: []const u8, start: usize) ?Rewrite {
    switch (rule) {
        .bearer, .basic => return authorization(rule, mode, text, start),
        .git_oauth => return gitOauth(text, start),
        .url_password => return urlPassword(text, start),
        .userinfo => return urlUserinfo(text, start),
        .signed_query => return signedQuery(text, start),
        else => {},
    }
    if (rule == .webhook) return webhook(text, start);
    if (rule != .api and !wordBoundary(text, start)) return null;
    const tail = text[start..];
    const specification: Specification = switch (rule) {
        .api => apiSpecification(text, start) orelse return null,
        .github => if (tail.len >= 4 and std.mem.startsWith(u8, tail, "gh") and tail[3] == '_' and
            std.mem.indexOfScalar(u8, "pousr", tail[2]) != null)
            .{ .prefix = 4, .min = 20, .character = std.ascii.isAlphanumeric }
        else
            return null,
        .github_fine => matchPrefix(tail, "github_pat_", 20, 0, wordByte) orelse return null,
        .aws => matchPrefix(tail, "AKIA", 16, 16, upperDigit) orelse return null,
        .slack => if (tail.len >= 5 and std.mem.startsWith(u8, tail, "xox") and tail[4] == '-' and
            std.mem.indexOfScalar(u8, "baprs", tail[3]) != null)
            .{ .prefix = 5, .min = 10, .character = slackByte }
        else
            return null,
        .google => matchPrefix(tail, "AIza", 35, 35, urlByte) orelse return null,
        .gitlab => matchPrefix(tail, "glpat-", 20, 0, urlByte) orelse return null,
        .npm => matchPrefix(tail, "npm_", 36, 36, std.ascii.isAlphanumeric) orelse return null,
        else => return null,
    };
    const begin = start + specification.prefix;
    const until = take(text, begin, specification.character);
    if (until - begin < specification.min or (specification.exact != 0 and until - begin != specification.exact)) return null;
    if (rule == .aws and until < text.len and wordByte(text[until])) return null;
    return .{ .from = start, .until = until, .replacement = if (rule == .api) api_marker else placeholder };
}

const Specification = struct { prefix: usize, min: usize, exact: usize = 0, character: *const fn (u8) bool };

fn matchPrefix(text: []const u8, prefix: []const u8, min: usize, exact: usize, character: *const fn (u8) bool) ?Specification {
    if (!std.mem.startsWith(u8, text, prefix)) return null;
    return .{ .prefix = prefix.len, .min = min, .exact = exact, .character = character };
}

fn apiSpecification(text: []const u8, start: usize) ?Specification {
    if (start != 0 and std.ascii.isAlphanumeric(text[start - 1])) return null;
    const tail = text[start..];
    if (tail.len < 4 or (tail[0] != 's' and tail[0] != 'p') or tail[1] != 'k' or
        (tail[2] != '-' and tail[2] != '_') or !std.ascii.isAlphanumeric(tail[3])) return null;
    return .{ .prefix = 3, .min = 8, .character = urlByte };
}

fn webhook(text: []const u8, start: usize) ?Rewrite {
    if (!wordBoundary(text, start)) return null;
    const prefix = "hooks.slack.com/services/";
    if (!std.mem.startsWith(u8, text[start..], prefix)) return null;
    const team = start + prefix.len;
    if (team == text.len or text[team] != 'T') return null;
    const channel = take(text, team + 1, upperDigit);
    if (channel == team + 1 or text.len - channel < 3 or text[channel] != '/' or text[channel + 1] != 'B') return null;
    const token = take(text, channel + 2, upperDigit);
    if (token == channel + 2 or token == text.len or text[token] != '/') return null;
    const end = take(text, token + 1, std.ascii.isAlphanumeric);
    if (end == token + 1) return null;
    return .{ .from = team, .until = end, .replacement = placeholder };
}

fn gitOauth(text: []const u8, start: usize) ?Rewrite {
    const rest = text[start..];
    if (rest.len < 7 or !std.ascii.eqlIgnoreCase(rest[0..4], "http")) return null;
    var user = start + 4;
    if (std.ascii.toLower(text[user]) == 's') user += 1;
    if (!std.mem.startsWith(u8, text[user..], "://")) return null;
    user += 3;
    var end = user;
    while (end < text.len and !jsSpaceAt(text, end) and std.mem.indexOfScalar(u8, "/@:\"'\\", text[end]) == null) end += 1;
    const suffix = ":x-oauth-basic@";
    if (end == user or text.len - end < suffix.len or !std.ascii.eqlIgnoreCase(text[end..][0..suffix.len], suffix)) return null;
    return .{ .from = user, .until = end + suffix.len - 1, .replacement = placeholder };
}

fn urlPassword(text: []const u8, start: usize) ?Rewrite {
    if (!wordBoundary(text, start) or !std.ascii.isAlphabetic(text[start])) return null;
    var colon = start + 1;
    while (colon < text.len and colon - start < 31 and schemeByte(text[colon])) colon += 1;
    if (!std.mem.startsWith(u8, text[colon..], "://")) return null;
    var pass = colon + 3;
    while (pass < text.len and !jsSpaceAt(text, pass) and std.mem.indexOfScalar(u8, ":@/", text[pass]) == null) pass += 1;
    if (pass == text.len or text[pass] != ':') return null;
    pass += 1;
    if (std.mem.startsWith(u8, text[pass..], placeholder ++ "@")) return null;
    var end = pass;
    while (end < text.len and !jsSpaceAt(text, end) and std.mem.indexOfScalar(u8, "/?#\"'`\\", text[end]) == null) end += 1;
    const last = std.mem.lastIndexOfScalar(u8, text[pass..end], '@') orelse return null;
    return .{ .from = pass, .until = pass + last, .replacement = placeholder };
}

fn urlUserinfo(text: []const u8, start: usize) ?Rewrite {
    if (!std.mem.startsWith(u8, text[start..], "//")) return null;
    const from = start + 2;
    var end = from;
    while (end < text.len and !jsSpaceAt(text, end) and std.mem.indexOfScalar(u8, "/@\"'\\", text[end]) == null) end += 1;
    if (end == from or end == text.len or text[end] != '@') return null;
    const info = text[from..end];
    if (std.mem.eql(u8, info, placeholder) or std.mem.endsWith(u8, info, ":" ++ placeholder)) return null;
    return .{ .from = from, .until = end, .replacement = placeholder };
}

fn signedQuery(text: []const u8, start: usize) ?Rewrite {
    if (text[start] != '?' and text[start] != '&') return null;
    const name = start + 1;
    const eq = take(text, name, queryByte);
    if (eq == name or eq == text.len or text[eq] != '=') return null;
    const candidates = [_][]const u8{ "key", "sig", "signature", "auth", "credential" };
    for (candidates) |suffix| {
        if (eq - name < suffix.len or !std.ascii.eqlIgnoreCase(text[eq - suffix.len .. eq], suffix)) continue;
        const from = eq + 1;
        if (std.mem.startsWith(u8, text[from..], placeholder)) return null;
        var end = from;
        while (end < text.len and !jsSpaceAt(text, end) and std.mem.indexOfScalar(u8, "&#\"'\\", text[end]) == null) end += 1;
        if (end == from) return null;
        return .{ .from = from, .until = end, .replacement = placeholder };
    }
    return null;
}

fn schemeByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '+' or byte == '.' or byte == '-';
}

fn queryByte(byte: u8) bool {
    return wordByte(byte) or byte == '.' or byte == '-';
}

fn jsSpaceAt(text: []const u8, index: usize) bool {
    return whitespace(text, index) != index;
}

fn authorization(rule: Rule, mode: Mode, text: []const u8, start: usize) ?Rewrite {
    if (!wordBoundary(text, start)) return null;
    const scheme = if (rule == .basic) "Basic" else "Bearer";
    if (text.len - start < scheme.len or !std.ascii.eqlIgnoreCase(text[start..][0..scheme.len], scheme)) return null;
    const scheme_end = start + scheme.len;
    const value = whitespace(text, scheme_end);
    if (value == scheme_end) return null;
    const end = take(text, value, if (rule == .basic) base64Byte else bearerByte);
    if (end - value < 4) return null;
    var padded = end;
    while (padded < text.len and text[padded] == '=' and (rule != .basic or padded - end < 2)) padded += 1;
    if (rule == .bearer) {
        const proof = take(text, value, bearerLetters);
        if (mode == .durable and proof - value < 16 and (proof == end or
            !(std.ascii.isDigit(text[proof]) or std.mem.indexOfScalar(u8, "_~+/", text[proof]) != null))) return null;
    } else if (!(mode == .diagnostic and (std.mem.eql(u8, text[start..scheme_end], "Basic") or
        std.mem.eql(u8, text[start..scheme_end], "BASIC"))) and !basicCredential(text[value..padded], mode)) return null;
    return .{ .from = start, .until = padded, .replacement = if (rule == .basic) "Basic " ++ token_marker else "Bearer " ++ token_marker };
}

fn basicCredential(token: []const u8, mode: Mode) bool {
    const trailer = token.len - std.mem.trimEnd(u8, token, "=").len;
    const content = token[0 .. token.len - trailer];
    if (content.len % 4 == 1 or (trailer != 0 and token.len % 4 != 0)) return false;
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var accumulator: u16 = 0;
    var bits: u4 = 0;
    var colon = false;
    for (content) |byte| {
        const index = std.mem.indexOfScalar(u8, alphabet, byte) orelse return false;
        accumulator = (accumulator << 6) | @as(u16, @intCast(index));
        bits += 6;
        if (bits < 8) continue;
        bits -= 8;
        const value: u8 = @truncate(accumulator >> bits);
        if (mode == .durable and (value < 0x20 or value == 0x7f)) return false;
        if (value == ':') colon = true;
    }
    return colon;
}

fn whitespace(text: []const u8, from: usize) usize {
    var at = from;
    while (at < text.len) {
        if (std.ascii.isWhitespace(text[at]) or text[at] == 0x0b) {
            at += 1;
            continue;
        }
        const width = std.unicode.utf8ByteSequenceLength(text[at]) catch break;
        if (width == 1 or width > text.len - at) break;
        const value = std.unicode.utf8Decode(text[at..][0..width]) catch break;
        switch (value) {
            0x00a0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => at += width,
            else => break,
        }
    }
    return at;
}

fn take(text: []const u8, start: usize, character: *const fn (u8) bool) usize {
    var position = start;
    while (position < text.len and character(text[position])) : (position += 1) {}
    return position;
}

fn wordBoundary(text: []const u8, start: usize) bool {
    return start == 0 or !wordByte(text[start - 1]);
}

fn wordByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '_';
}

fn urlByte(byte: u8) bool {
    return wordByte(byte) or byte == '-';
}

fn slackByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '-';
}

fn upperDigit(byte: u8) bool {
    return std.ascii.isUpper(byte) or std.ascii.isDigit(byte);
}

fn base64Byte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '+' or byte == '/';
}

fn bearerByte(byte: u8) bool {
    return base64Byte(byte) or byte == '.' or byte == '_' or byte == '~' or byte == '-';
}

fn bearerLetters(byte: u8) bool {
    return std.ascii.isAlphabetic(byte) or byte == '.' or byte == '-';
}

test "journal token redaction preserves sentence and wrapper punctuation" {
    const allocator = std.testing.allocator;
    const forms = [_]struct { input: []const u8, expected: []const u8 }{
        .{ .input = "request Bearer sample2 completed", .expected = "request Bearer [REDACTED_TOKEN] completed" },
        .{ .input = "the bearer of bad news", .expected = "the bearer of bad news" },
        .{ .input = "fetch https://sample:x-oauth-basic@example.com/path done", .expected = "fetch https://[REDACTED]@example.com/path done" },
        .{ .input = "open postgres://user:before@after@db/back safely", .expected = "open postgres://user:[REDACTED]@db/back safely" },
        .{ .input = "open redis://:@redis/cache", .expected = "open redis://:[REDACTED]@redis/cache" },
        .{ .input = "open https://sample@example.com/path?query=working&traceSignature=sample#section", .expected = "open https://[REDACTED]@example.com/path?query=working&traceSignature=[REDACTED]#section" },
        .{ .input = "received Basic dXNlcjpw.", .expected = "received Basic [REDACTED_TOKEN]." },
        .{ .input = "basic authentication failed", .expected = "basic authentication failed" },
        .{ .input = "audit prefix-eyJabcdefghijk.payload.signature!", .expected = "audit prefix-[REDACTED_TOKEN]!" },
        .{ .input = "ANTHROPIC_sk-proj-example-long key", .expected = "ANTHROPIC_[REDACTED_API_KEY] key" },
        .{ .input = "key ghp_" ++ "11111111111111111111" ++ " sent", .expected = "key [REDACTED] sent" },
        .{ .input = "key github_pat_" ++ "a_a_a_a_a_a_a_a_a_a_" ++ " sent", .expected = "key [REDACTED] sent" },
        .{ .input = "key AKIA" ++ "AAAAAAAAAAAAAAAA" ++ " sent", .expected = "key [REDACTED] sent" },
        .{ .input = "key xoxa-" ++ "a-a-a-a-a-" ++ " sent", .expected = "key [REDACTED] sent" },
        .{ .input = "key AIza" ++ "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX" ++ " sent", .expected = "key [REDACTED] sent" },
        .{ .input = "key glpat-" ++ "b-b-b-b-b-b-b-b-b-b-" ++ " sent", .expected = "key [REDACTED] sent" },
        .{ .input = "key npm_" ++ "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ" ++ " sent", .expected = "key [REDACTED] sent" },
        .{ .input = "request https://hooks.slack.com/services/TABC/B123/abcdef finished", .expected = "request https://hooks.slack.com/services/[REDACTED] finished" },
        .{ .input = "from wrapper.smm_" ++ "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++ ".inner, end", .expected = "from [REDACTED], end" },
        .{ .input = "from smt1.claim." ++ "ccccccccccccccccccccccccccccccccccccccccccc" ++ " end", .expected = "from [REDACTED] end" },
        .{ .input = "from smithers_task_v123.example.signature end", .expected = "from [REDACTED] end" },
        .{ .input = "from smithers_agent_" ++ "ffffffffffffffffffffffffffffffffffffffff" ++ " end", .expected = "from [REDACTED] end" },
        .{ .input = "from smithers_pat_" ++ "--------------------" ++ " end", .expected = "from [REDACTED] end" },
        .{ .input = "front -----BEGIN RSA PRIVATE KEY-----\ntruncated", .expected = "front [REDACTED]" },
        .{ .input = "front -----BEGIN PRIVATE KEY-----\na\n-----END PRIVATE KEY----- back", .expected = "front [REDACTED] back" },
    };
    for (forms) |fixture| {
        const result = try rewrite(allocator, fixture.input, 1024, .durable);
        defer if (result) |edited| allocator.free(edited);
        try std.testing.expectEqualStrings(fixture.expected, result orelse fixture.input);
        try std.testing.expectEqual(@as(?[]const u8, null), try rewrite(allocator, fixture.expected, 1024, .durable));
    }
}

test "journal token diagnostics and replacements remain bounded" {
    const allocator = std.testing.allocator;
    const diagnostic = (try rewrite(allocator, "Basic authentication declined", 1024, .diagnostic)).?;
    defer allocator.free(diagnostic);
    try std.testing.expectEqualStrings("Basic [REDACTED_TOKEN] declined", diagnostic);
    try std.testing.expectError(error.RedactionLimitExceeded, rewrite(allocator, "before Bearer sample2 after", 18, .durable));
}
