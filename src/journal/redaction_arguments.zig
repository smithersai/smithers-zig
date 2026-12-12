//! Credential flags and their context in an argv projection.
const std = @import("std");
const tokens = @import("redaction_tokens.zig");

pub const Mode = tokens.Mode;

const Command = enum { generic, mysql, sshpass, zip, redis };

pub fn separateValue(before: []const []const u8, flag: []const u8, value: []const u8, mode: Mode) bool {
    if (!isFlag(flag)) return false;
    if (flag.len >= 3 and (std.mem.eql(u8, flag, "-pw") or std.mem.eql(u8, flag, "-pass") or
        std.mem.eql(u8, flag, "-passin") or std.mem.eql(u8, flag, "-passout") or std.mem.eql(u8, flag, "-passwd"))) return true;
    if (std.mem.eql(u8, flag, "-u") or std.mem.eql(u8, flag, "--user"))
        return std.mem.indexOfScalar(u8, value, ':') != null;

    if (std.mem.eql(u8, flag, "-P")) return commandBefore(before, .zip) == .zip;
    if (std.mem.eql(u8, flag, "-a") or std.mem.eql(u8, flag, "--pass")) return commandBefore(before, .redis) == .redis;
    if (!std.mem.eql(u8, flag, "-p")) return false;
    const command = commandBefore(before, .mysql);
    if (mode == .durable and command == .generic) return false;
    if (command == .sshpass and std.mem.startsWith(u8, value, "--")) return true;
    return !std.mem.startsWith(u8, value, "--") and !pathLike(value);
}

pub fn isFlag(flag: []const u8) bool {
    if (flag.len < 2 or flag[0] != '-') return false;
    var offset: usize = 1;
    while (offset < flag.len) {
        const width = std.unicode.utf8ByteSequenceLength(flag[offset]) catch return false;
        if (width > flag.len - offset) return false;
        const character = std.unicode.wtf8Decode(flag[offset..][0..width]) catch return false;
        switch (character) {
            '=', ' ', 0x09...0x0d, 0x00a0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => return false,
            else => offset += width,
        }
    }
    return true;
}

pub fn numericTokenCount(name: []const u8, text: []const u8) bool {
    if (name.len < "tokens".len or !std.ascii.eqlIgnoreCase(name[name.len - "tokens".len ..], "tokens")) return false;
    const start: usize = if (text.len > 0 and std.mem.indexOfScalar(u8, "\"'`", text[0]) != null) 1 else 0;
    var end = start;
    while (end < text.len and std.ascii.isDigit(text[end])) end += 1;
    return end > start and (end == text.len or (!wordByte(text[end]) and text[end] != '.'));
}

fn commandBefore(before: []const []const u8, wanted: Command) Command {
    var i = before.len;
    var distance: usize = 0;
    while (i > 0) {
        i -= 1;
        const part = before[i];
        var at = part.len;
        if (distance >= 256) break;
        const first = part.len -| (256 - distance);
        while (at > first) {
            at -= 1;
            const byte = part[at];
            if (std.mem.indexOfScalar(u8, "\r\n|;&", byte) != null) return .generic;
            if (!wordByte(byte) or (at > 0 and wordByte(part[at - 1]))) continue;
            const command = recognize(part[at..]);
            if (command == wanted or (wanted == .mysql and command == .sshpass)) return command;
        }
        distance += part.len +| 1;
    }
    return .generic;
}

fn recognize(part: []const u8) Command {
    if (std.mem.startsWith(u8, part, "mysql")) return .mysql;
    if (std.mem.startsWith(u8, part, "mariadb")) return .mysql;
    if (wholePrefix(part, "sshpass")) return .sshpass;
    if (wholePrefix(part, "zip") or wholePrefix(part, "unzip") or wholePrefix(part, "zipcloak")) return .zip;
    if (wholePrefix(part, "redis-cli")) return .redis;
    return .generic;
}

fn wholePrefix(text: []const u8, prefix: []const u8) bool {
    return std.mem.startsWith(u8, text, prefix) and (text.len == prefix.len or !wordByte(text[prefix.len]));
}

fn wordByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '_';
}

fn pathLike(value: []const u8) bool {
    const paths = [_][]const u8{ "/", "./", "../", "~/" };
    for (paths) |prefix| if (std.mem.startsWith(u8, value, prefix)) return true;
    return false;
}

const Allocator = std.mem.Allocator;
const Match = struct { start: usize, end: usize };
const Separator = struct { start: usize, array_pair: bool = false };
const KeyCheck = *const fn ([]const u8) bool;

/// Replaces credential arguments in command lines and quoted argv displays.
pub fn rewrite(
    allocator: Allocator,
    text: []const u8,
    budget: usize,
    mode: Mode,
    credentialKey: KeyCheck,
) tokens.Error!?[]const u8 {
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(allocator);
    var copied: usize = 0;
    var cursor: usize = 0;
    while (std.mem.indexOfScalarPos(u8, text, cursor, '-')) |flag| {
        cursor = flag + 1;
        const match = matchFlag(text, flag, mode, credentialKey) orelse continue;
        try append(&output, allocator, budget, text[copied..match.start]);
        try append(&output, allocator, budget, tokens.placeholder);
        copied = match.end;
        cursor = match.end;
    }
    if (copied == 0) return null;
    try append(&output, allocator, budget, text[copied..]);
    return try output.toOwnedSlice(allocator);
}

fn append(output: *std.ArrayList(u8), allocator: Allocator, budget: usize, fragment: []const u8) tokens.Error!void {
    if (fragment.len > budget - output.items.len) return error.RedactionLimitExceeded;
    try output.appendSlice(allocator, fragment);
}

fn matchFlag(text: []const u8, flag: usize, mode: Mode, credentialKey: KeyCheck) ?Match {
    if (flag > 0 and (wordByte(text[flag - 1]) or text[flag - 1] == '-')) return null;
    var end = flag + 1;
    while (end < text.len and (wordByte(text[end]) or text[end] == '-')) end += 1;
    if (end == flag + 1) return null;
    const name = text[flag..end];
    const previous = flag == 0 or flagBoundary(text, flag);
    const context = [1][]const u8{text[flag -| 256..flag]};
    const separate = argumentStart(text, end);
    const named = isCredentialName(std.mem.trimStart(u8, name, "-")) and credentialKey(std.mem.trimStart(u8, name, "-"));
    const start = if (previous and (std.mem.eql(u8, name, "-u") or std.mem.eql(u8, name, "--user")) and end < text.len and text[end] == '=')
        end + 1
    else if (separate) |separator| {
        const from = separator.start;
        const extent = argumentEnd(text, from);
        const candidate = text[from..extent];
        if (named) {
            if (numericTokenCount(name, candidate)) return null;
        } else if (!previous or !separateValue(&context, name, candidate, mode)) {
            return if (previous) attached(text, flag, name, mode, &context) else null;
        }
        const match = argumentMatch(text, from, extent) orelse return null;
        return if (separator.array_pair) preserveQuotes(text, match) else match;
    } else if (previous)
        return attached(text, flag, name, mode, &context)
    else
        return null;
    const extent = argumentEnd(text, start);
    if (named and numericTokenCount(name, text[start..extent])) return null;
    if (!named and std.mem.indexOfScalar(u8, text[start..extent], ':') == null) return null;
    return argumentMatch(text, start, extent);
}

fn attached(text: []const u8, start: usize, flag: []const u8, mode: Mode, before: []const []const u8) ?Match {
    if (flag.len <= 2) return null;
    const argument = start + 2;
    if (std.mem.startsWith(u8, flag, "-u")) {
        const end = argumentEnd(text, argument);
        if (std.mem.indexOfScalar(u8, text[argument..end], ':') == null) return null;
        return argumentMatch(text, argument, end);
    }
    if (!std.mem.startsWith(u8, flag, "-p")) return null;
    if (mode == .durable) {
        if (commandBefore(before, .mysql) == .generic) return null;
    } else if (ordinaryOption(flag[2..])) return null;
    return argumentMatch(text, argument, argumentEnd(text, argument));
}

pub fn isCredentialName(name: []const u8) bool {
    if (name.len == 0) return false;
    const suffix = if (std.ascii.toLower(name[name.len - 1]) == 's') name[0 .. name.len - 1] else name;
    for ([_][]const u8{ "key", "token", "secret", "password", "passphrase", "credential" }) |part| {
        if (suffix.len >= part.len and std.ascii.eqlIgnoreCase(suffix[suffix.len - part.len ..], part)) return true;
    }
    return false;
}

fn flagBoundary(text: []const u8, start: usize) bool {
    const before = text[start - 1];
    if (std.mem.indexOfScalar(u8, "\"'`,[(", before) != null) return true;
    var offset = start - 1;
    while (offset > 0 and (text[offset] & 0xc0) == 0x80) offset -= 1;
    return whitespaceAt(text, offset) > offset;
}

fn argumentStart(text: []const u8, pos: usize) ?Separator {
    const after_space = skipWhitespace(text, pos);
    if (after_space != pos) return .{ .start = after_space };
    var at = slashEnd(text, pos);
    if (at >= text.len or !isQuote(text[at])) return null;
    at = skipWhitespace(text, at + 1);
    if (at >= text.len or text[at] != ',') return null;
    const start = skipWhitespace(text, at + 1);
    const quote = slashEnd(text, start);
    if (quote == text.len or !isQuote(text[quote])) return null;
    return .{ .start = start, .array_pair = true };
}

fn preserveQuotes(text: []const u8, match: Match) Match {
    const opener = slashEnd(text, match.start);
    if (opener >= match.end or !isQuote(text[opener])) return match;
    const depth = opener - match.start;
    var tail = match.end - 1;
    while (tail > opener + 1 and text[tail - 1] == '\\') tail -= 1;
    const slashes = match.end - 1 - tail;
    const closed = match.end > opener + 1 and text[match.end - 1] == text[opener] and
        slashes % (2 * (depth + 1)) == depth;
    return .{ .start = opener + 1, .end = if (closed) match.end - 1 - depth else match.end };
}

fn argumentMatch(text: []const u8, start: usize, end: usize) ?Match {
    if (end <= start) return null;
    const argument = text[start..end];
    if (std.mem.eql(u8, tokens.placeholder, argument)) return null;
    const opener = slashEnd(argument, 0);
    if (opener < argument.len and isQuote(argument[opener]) and
        std.mem.startsWith(u8, argument[opener + 1 ..], tokens.placeholder))
    {
        const close = slashEnd(argument, opener + 1 + tokens.placeholder.len);
        if (close == argument.len or (close + 1 == argument.len and argument[close] == argument[opener])) return null;
    }
    return .{ .start = start, .end = end };
}

fn argumentEnd(text: []const u8, start: usize) usize {
    const opener = slashEnd(text, start);
    if (opener < text.len and isQuote(text[opener])) {
        const depth = opener - start;
        const modulus = 2 * (depth + 1);
        var at = opener + 1;
        var slashes: usize = 0;
        while (at < text.len) : (at += 1) {
            if (text[at] == text[opener] and slashes % modulus == depth) return at + 1;
            slashes = if (text[at] == '\\') slashes + 1 else 0;
        }
        return text.len;
    }
    var at = start;
    while (at < text.len and whitespaceAt(text, at) == at) {
        if (!isQuote(text[at])) {
            at += 1;
            continue;
        }
        var close = at + 1;
        while (close < text.len and whitespaceAt(text, close) == close and std.mem.indexOfScalar(u8, "\"'`,:{}[]", text[close]) == null)
            close += 1;
        if (close == at + 1 or close == text.len or text[close] != text[at]) break;
        at = close + 1;
    }
    return at;
}

fn isQuote(byte: u8) bool {
    return byte == '"' or byte == '\'' or byte == '`';
}

fn slashEnd(text: []const u8, start: usize) usize {
    var end = start;
    while (end < text.len and text[end] == '\\') end += 1;
    return end;
}

fn ordinaryOption(name: []const u8) bool {
    if (std.mem.startsWith(u8, name, "rint") or std.mem.startsWith(u8, name, "edantic")) return true;
    const options = [_][]const u8{
        "rune", "erm",     "ath",    "thread", "threads", "ipe", "ie",    "g",      "retty",
        "lain", "rogress", "rofile", "arents", "reserve", "ass", "assin", "assout", "asswd",
        "w",
    };
    for (options) |option| if (std.mem.eql(u8, name, option)) return true;
    return false;
}

fn skipWhitespace(text: []const u8, start: usize) usize {
    var offset = start;
    while (offset < text.len) {
        const next = whitespaceAt(text, offset);
        if (next == offset) break;
        offset = next;
    }
    return offset;
}

pub fn whitespaceAt(text: []const u8, start: usize) usize {
    const width = std.unicode.utf8ByteSequenceLength(text[start]) catch return start;
    if (width > text.len - start) return start;
    const code = std.unicode.wtf8Decode(text[start..][0..width]) catch return start;
    return switch (code) {
        ' ', 0x09...0x0d, 0x00a0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => start + width,
        else => start,
    };
}
