//! URL Standard parsing for the HTTP roots a shared cache tier accepts.
const std = @import("std");
const idna = @import("../url_idna.zig");

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const separators = "/\\";

pub const Error = Allocator.Error || error{ InvalidEndpoint, InvalidProtocol, InvalidAuthority };

/// Returns the owned origin and path without trailing slashes. The caller has
/// already refused control characters and surrounding whitespace, which the
/// URL Standard would otherwise strip. A scheme other than HTTP is refused
/// before the rest of its URL is read.
pub fn normalize(allocator: Allocator, input: []const u8) Error![]u8 {
    const scheme, const tail = std.mem.cutScalar(u8, input, ':') orelse return error.InvalidEndpoint;
    if (!validScheme(scheme)) return error.InvalidEndpoint;
    const secure = std.ascii.eqlIgnoreCase(scheme, "https");
    if (!secure and !std.ascii.eqlIgnoreCase(scheme, "http")) return error.InvalidProtocol;

    // HTTP schemes accept any run of slashes, or none, before the authority.
    const rest = std.mem.trimStart(u8, tail, separators);
    const authority = rest[0 .. std.mem.findAny(u8, rest, separators ++ "?#") orelse rest.len];
    const credentials, const server = std.mem.cutScalarLast(u8, authority, '@') orelse .{ "", authority };
    const host_length = hostLength(server);

    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const host = try parseHost(scratch, server[0..host_length]);
    const port = try parsePort(server[host_length..], if (secure) 443 else 80);
    if (!secure and !loopback(host)) return error.InvalidProtocol;

    const suffix = rest[authority.len..];
    const path = suffix[0 .. std.mem.findAny(u8, suffix, "?#") orelse suffix.len];
    // Empty credentials, queries and fragments leave no trace in a parsed URL.
    const query, const fragment = std.mem.cutScalar(u8, suffix[path.len..], '#') orelse .{ suffix[path.len..], "" };
    if (query.len > 1 or fragment.len != 0) return error.InvalidAuthority;
    if (credentials.len != 0 and !std.mem.eql(u8, credentials, ":")) return error.InvalidAuthority;

    var output: Writer.Allocating = .init(allocator);
    defer output.deinit();
    const writer = &output.writer;
    writer.print("{s}://{s}", .{ if (secure) "https" else "http", host }) catch return error.OutOfMemory;
    if (port) |number| writer.print(":{d}", .{number}) catch return error.OutOfMemory;
    try writePath(scratch, writer, path);
    return output.toOwnedSlice();
}

fn validScheme(scheme: []const u8) bool {
    if (scheme.len == 0 or !std.ascii.isAlphabetic(scheme[0])) return false;
    for (scheme) |char| if (!std.ascii.isAlphanumeric(char) and std.mem.findScalar(u8, "+-.", char) == null) return false;
    return true;
}

fn loopback(host: []const u8) bool {
    for ([_][]const u8{ "localhost", "127.0.0.1", "[::1]" }) |name| if (std.mem.eql(u8, host, name)) return true;
    return std.mem.endsWith(u8, host, ".localhost");
}

fn hostLength(server: []const u8) usize {
    var bracketed = false;
    for (server, 0..) |char, index| switch (char) {
        ':' => if (!bracketed) return index,
        '[' => bracketed = true,
        ']' => bracketed = false,
        else => {},
    };
    return server.len;
}

fn parsePort(suffix: []const u8, default: u16) error{InvalidEndpoint}!?u16 {
    if (suffix.len <= 1) return null;
    var number: u16 = 0;
    for (suffix[1..]) |char| {
        const digit = std.fmt.charToDigit(char, 10) catch return error.InvalidEndpoint;
        number = std.math.mul(u16, number, 10) catch return error.InvalidEndpoint;
        number = std.math.add(u16, number, digit) catch return error.InvalidEndpoint;
    }
    return if (number == default) null else number;
}

fn parseHost(arena: Allocator, raw: []const u8) Error![]const u8 {
    if (raw.len == 0) return error.InvalidEndpoint;
    if (raw[0] == '[') {
        const inner = std.mem.cutSuffix(u8, raw[1..], "]") orelse return error.InvalidEndpoint;
        return formatIpv6(arena, parseIpv6(inner) orelse return error.InvalidEndpoint);
    }
    const domain = std.Uri.percentDecodeInPlace(try arena.dupe(u8, raw));
    const ascii = idna.toAscii(arena, domain) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidDomain => error.InvalidEndpoint,
    };
    if (ascii.len == 0) return error.InvalidEndpoint;
    for (ascii) |char| {
        if (char <= 0x20 or char == 0x7f or std.mem.findScalar(u8, "#%/:<>?@[\\]^|", char) != null) return error.InvalidEndpoint;
    }
    const address = (try parseIpv4(ascii)) orelse return ascii;
    const bytes = std.mem.toBytes(std.mem.nativeToBig(u32, address));
    return std.fmt.allocPrint(arena, "{d}.{d}.{d}.{d}", .{ bytes[0], bytes[1], bytes[2], bytes[3] });
}

/// Returns null when the last label is not a number, so the host is a domain.
fn parseIpv4(host: []const u8) error{InvalidEndpoint}!?u32 {
    const body = std.mem.cutSuffix(u8, host, ".") orelse host;
    const last = if (std.mem.cutScalarLast(u8, body, '.')) |parts| parts[1] else body;
    if (last.len == 0) return null;
    const digits = for (last) |char| {
        if (!std.ascii.isDigit(char)) break false;
    } else true;
    if (!digits and ipv4Number(last) == null) return null;

    var address: u64 = 0;
    var count: u6 = 0;
    var labels = std.mem.splitScalar(u8, body, '.');
    while (labels.next()) |label| {
        const number = ipv4Number(label) orelse return error.InvalidEndpoint;
        count += 1;
        if (count > 4) return error.InvalidEndpoint;
        if (labels.peek() != null) {
            if (number > 255) return error.InvalidEndpoint;
            address |= number << 8 * (4 - count);
        } else {
            if (number >= @as(u64, 1) << 8 * (5 - count)) return error.InvalidEndpoint;
            address |= number;
        }
    }
    return @intCast(address);
}

fn ipv4Number(label: []const u8) ?u64 {
    if (label.len == 0) return null;
    const prefix: usize, const base: u8 = if (std.ascii.startsWithIgnoreCase(label, "0x"))
        .{ 2, 16 }
    else if (label.len > 1 and label[0] == '0')
        .{ 1, 8 }
    else
        .{ 0, 10 };
    var number: u64 = 0;
    for (label[prefix..]) |char| number = number *| base +| (std.fmt.charToDigit(char, base) catch return null);
    return number;
}

const Ipv6 = [8]u16;

fn parseIpv6(text: []const u8) ?Ipv6 {
    var pieces: Ipv6 = @splat(0);
    var count: usize = 0;
    var gap: ?usize = null;
    var at: usize = 0;
    if (std.mem.startsWith(u8, text, ":")) {
        if (!std.mem.startsWith(u8, text, "::")) return null;
        at = 1;
    }
    while (at < text.len) {
        if (count == pieces.len) return null;
        if (text[at] == ':') {
            if (gap != null) return null;
            gap = count;
            at += 1;
            continue;
        }
        const start = at;
        while (at < text.len and at - start < 4 and std.ascii.isHex(text[at])) at += 1;
        if (at < text.len and text[at] == '.') {
            if (count > 6) return null;
            const embedded = dottedQuad(text[start..]) orelse return null;
            pieces[count] = @intCast(embedded >> 16);
            pieces[count + 1] = @truncate(embedded);
            count += 2;
            break;
        }
        if (at == start) return null;
        pieces[count] = std.fmt.parseInt(u16, text[start..at], 16) catch return null;
        count += 1;
        if (at == text.len) break;
        if (text[at] != ':' or at + 1 == text.len) return null;
        at += 1;
    }
    const split = gap orelse return if (count == pieces.len) pieces else null;
    if (count == pieces.len) return null;
    const moved = count - split;
    std.mem.copyBackwards(u16, pieces[pieces.len - moved ..], pieces[split..count]);
    @memset(pieces[split .. pieces.len - moved], 0);
    return pieces;
}

/// The IPv4 tail of an IPv6 address admits four plain decimal octets only.
fn dottedQuad(text: []const u8) ?u32 {
    var address: u32 = 0;
    var count: usize = 0;
    var octets = std.mem.splitScalar(u8, text, '.');
    while (octets.next()) |octet| {
        count += 1;
        if (count > 4 or octet.len == 0 or octet.len > 3 or (octet.len > 1 and octet[0] == '0')) return null;
        for (octet) |char| if (!std.ascii.isDigit(char)) return null;
        address = address << 8 | (std.fmt.parseInt(u8, octet, 10) catch return null);
    }
    return if (count == 4) address else null;
}

fn formatIpv6(arena: Allocator, pieces: Ipv6) Allocator.Error![]const u8 {
    var longest: struct { start: usize = 0, len: usize = 1 } = .{};
    var run: usize = 0;
    for (pieces, 0..) |piece, index| {
        run = if (piece == 0) run + 1 else 0;
        if (run > longest.len) longest = .{ .start = index + 1 - run, .len = run };
    }
    var output: Writer.Allocating = .init(arena);
    const writer = &output.writer;
    writer.writeByte('[') catch return error.OutOfMemory;
    var index: usize = 0;
    while (index < pieces.len) {
        if (longest.len > 1 and index == longest.start) {
            writer.writeAll("::") catch return error.OutOfMemory;
            index += longest.len;
            continue;
        }
        writer.print("{x}", .{pieces[index]}) catch return error.OutOfMemory;
        index += 1;
        if (index < pieces.len and !(longest.len > 1 and index == longest.start)) writer.writeByte(':') catch return error.OutOfMemory;
    }
    writer.writeByte(']') catch return error.OutOfMemory;
    return output.toOwnedSlice();
}

fn writePath(arena: Allocator, writer: *Writer, path: []const u8) Allocator.Error!void {
    var segments: std.ArrayList([]const u8) = .empty;
    if (path.len != 0) {
        var pieces = std.mem.splitAny(u8, path[1..], separators);
        while (pieces.next()) |piece| switch (dots(piece)) {
            0 => try segments.append(arena, piece),
            1 => {},
            else => _ = segments.pop(),
        };
    }
    // A cache path is resolved beneath the root, so its own trailing slashes go.
    while (segments.items.len != 0 and segments.items[segments.items.len - 1].len == 0) _ = segments.pop();
    for (segments.items) |segment| {
        writer.writeByte('/') catch return error.OutOfMemory;
        for (segment) |char| {
            if (char <= 0x20 or char >= 0x7f or std.mem.findScalar(u8, "\"#<>?`{}", char) != null) {
                writer.print("%{X:0>2}", .{char}) catch return error.OutOfMemory;
            } else writer.writeByte(char) catch return error.OutOfMemory;
        }
    }
}

/// Counts the dots of a dot segment in either spelling, or returns zero.
fn dots(segment: []const u8) usize {
    var rest = segment;
    var count: usize = 0;
    while (rest.len != 0) : (count += 1) {
        const width: usize = if (rest[0] == '.') 1 else if (std.ascii.startsWithIgnoreCase(rest, "%2e")) 3 else return 0;
        rest = rest[width..];
    }
    return if (count > 2) 0 else count;
}
