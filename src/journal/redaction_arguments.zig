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
