//! Bounded, unverified JWT payload decoding for display-only account hints.
const std = @import("std");
const detect = @import("../harness_detect.zig");
const canonical = @import("../canonical.zig");
const text_decode = @import("../text_decode.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub const Claims = struct {
    document: std.json.Parsed(Json),
    object: std.json.ObjectMap,

    pub fn deinit(claims: *Claims) void {
        claims.document.deinit();
        claims.* = undefined;
    }
};

/// Returns only an owned claim object. The payload is a display hint and
/// carries no proof of identity or permission.
pub fn decode(allocator: Allocator, input: ?[]const u8) Allocator.Error!?Claims {
    const token = input orelse return null;
    var pieces = std.mem.splitScalar(u8, token, '.');
    _ = pieces.next() orelse return null;
    const payload = pieces.next() orelse return null;
    if (payload.len == 0 or payload.len > detect.credential_max_bytes) return null;
    const encoded = try allocator.alloc(u8, payload.len);
    defer allocator.free(encoded);
    defer std.crypto.secureZero(u8, encoded);
    var length: usize = 0;
    for (payload) |byte| {
        if (std.mem.indexOfScalar(u8, " \t\n\r\x0c", byte) != null) continue;
        encoded[length] = switch (byte) {
            '-' => '+',
            '_' => '/',
            else => byte,
        };
        length += 1;
    }
    const normalized = forgivingBase64(encoded[0..length]) orelse return null;
    const decoder = std.base64.standard_no_pad.Decoder;
    const size = decoder.calcSizeForSlice(normalized) catch return null;
    const bytes = try allocator.alloc(u8, size);
    defer allocator.free(bytes);
    defer std.crypto.secureZero(u8, bytes);
    decoder.decode(bytes, normalized) catch return null;
    var repaired: std.ArrayList(u8) = .empty;
    defer repaired.deinit(allocator);
    defer std.crypto.secureZero(u8, repaired.items);
    const text = try text_decode.replaceInvalidText(allocator, &repaired, text_decode.stripBom(bytes));
    const parsed = canonical.parseLegacyDocument(allocator, text, .{
        .max_bytes = 3 * detect.credential_max_bytes,
        .max_depth = 32,
        .max_tokens = 32_768,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    if (parsed.value != .object) {
        parsed.deinit();
        return null;
    }
    return .{ .document = parsed, .object = parsed.value.object };
}

/// atob accepts nonzero unused bits in its final quantum. Normalize only
/// those bits before handing the checked input to Zig's strict decoder.
fn forgivingBase64(input: []u8) ?[]const u8 {
    var data = input;
    if (std.mem.indexOfScalar(u8, input, '=')) |padding| {
        const count = input.len - padding;
        if (input.len % 4 != 0 or count > 2) return null;
        for (input[padding..]) |byte| if (byte != '=') return null;
        data = input[0..padding];
    }
    if (data.len == 0 or data.len % 4 == 1) return null;
    if (data.len % 4 != 0) {
        const last = &data[data.len - 1];
        const index = std.mem.indexOfScalar(u8, alphabet, last.*) orelse return null;
        const unused: usize = if (data.len % 4 == 2) 15 else 3;
        last.* = alphabet[index & ~unused];
    }
    return data;
}

test "unverified JWT decoding admits object claims and applies browser base64 and text rules" {
    const allocator = std.testing.allocator;
    var decoded = (try decode(allocator, "invalid-header.\n e31= .invalid-signature")).?;
    defer decoded.deinit();
    try std.testing.expectEqual(0, decoded.object.count());
    for ([_][]const u8{ "not-a-jwt", "a..c", "a.!!!.c", "a.NDI.c", "a.W10.c", "a.bnVsbA.c", "a.ZTE==.c", "a.Z=1=.c" }) |invalid| {
        try std.testing.expectEqual(null, try decode(allocator, invalid));
    }
    try std.testing.expectEqual(null, try decode(allocator, null));
    const payload = "\xef\xbb\xbf{\"email\":\"old@example.invalid\",\"email\":\"a\xffz\",\"unpaired\":\"\\ud800\"}";
    var buffer: [128]u8 = undefined;
    const encoded = std.base64.url_safe_no_pad.Encoder.encode(&buffer, payload);
    const token = try std.fmt.allocPrint(allocator, "a.{s}.c", .{encoded});
    defer allocator.free(token);
    var claims = (try decode(allocator, token)).?;
    defer claims.deinit();
    try std.testing.expectEqualStrings("a\u{fffd}z", claims.object.get("email").?.string);
    try std.testing.expectEqualStrings("\xed\xa0\x80", claims.object.get("unpaired").?.string);
}
