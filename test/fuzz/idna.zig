//! Check Unicode and encoded labels independently of the homepage parser.
const std = @import("std");
const idna = @import("smithers").url_idna;
const testing = std.testing;

fn check(domain: []const u8) !void {
    const allocator = testing.allocator;
    const converted = idna.toAscii(allocator, domain) catch |err| switch (err) {
        error.InvalidDomain => return,
        error.OutOfMemory => return error.OutOfMemory,
    };
    defer allocator.free(converted);
    for (converted) |byte| try testing.expect(std.ascii.isAscii(byte));
    const fixed = try idna.toAscii(allocator, converted);
    defer allocator.free(fixed);
    try testing.expectEqualStrings(converted, fixed);
}

fn generated(_: void, smith: *testing.Smith) !void {
    var bytes: [512]u8 = undefined;
    const input = smith.in orelse bytes[0..smith.slice(&bytes)];
    const sample = input[0..@min(input.len, bytes.len)];
    try check(sample);

    // Drive the Bootstring decoder with values in its alphabet as well as
    // ordinary Unicode input and malformed UTF-8.
    var label: [4 + bytes.len]u8 = undefined;
    @memcpy(label[0..4], "xn--");
    const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-";
    for (sample, label[4..][0..sample.len]) |byte, *encoded| encoded.* = alphabet[byte % alphabet.len];
    try check(label[0 .. 4 + sample.len]);
}

test "IDNA maps raw Unicode and encoded labels to stable ASCII" {
    try testing.fuzz({}, generated, .{ .corpus = &.{
        "",                                          "\xff",
        "bücher.example",
        "xn--bcher-kva",                             "xn--xn--a--gua.pt",
        "faß.de",
        "1.עברית",
        "a\u{200d}b",
        "१\u{094d}\u{200d}a",
        "はじめまして。日本語",
        "ＸＮ－－8i7caa",
        "xn--aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    } });
}
