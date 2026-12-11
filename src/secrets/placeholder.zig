//! Scoped HMAC-SHA-256 guest placeholders.
const std = @import("std");
const binding = @import("binding.zig");

pub const prefix = "smthrs-secret-";
pub const length = prefix.len + 64;
pub const minimum_key_length = 32;

pub const Iterator = struct {
    text: []const u8,
    offset: usize = 0,

    pub const Match = struct { bytes: []const u8, index: usize };

    pub fn next(iterator: *Iterator) ?Match {
        while (std.mem.indexOf(u8, iterator.text[iterator.offset..], prefix)) |local| {
            const index = iterator.offset + local;
            const remaining = iterator.text[index..];
            if (remaining.len >= length and is(remaining[0..length])) {
                iterator.offset = index + length;
                return .{ .bytes = remaining[0..length], .index = index };
            }
            iterator.offset = index + prefix.len;
        }
        return null;
    }
};

pub fn find(text: []const u8) Iterator {
    return .{ .text = text };
}

pub fn is(text: []const u8) bool {
    if (text.len != length or !std.mem.startsWith(u8, text, prefix)) return false;
    for (text[prefix.len..]) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

pub const Mac = struct {
    context: ?*anyopaque,
    sign_fn: *const fn (?*anyopaque, []const u8, binding.Redacted) error{MacFailed}![32]u8,

    pub const standard: Mac = .{ .context = null, .sign_fn = sign };

    fn sign(_: ?*anyopaque, message: []const u8, key: binding.Redacted) error{MacFailed}![32]u8 {
        var output: [32]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&output, message, key.reveal());
        return output;
    }
};

pub const KeyTooShort = error{KeyTooShort};

pub const Minter = struct {
    allocator: std.mem.Allocator,
    mac: Mac,
    key: []u8,

    pub fn init(allocator: std.mem.Allocator, mac: Mac, key: binding.Redacted) !Minter {
        const text = key.reveal();
        const view = std.unicode.Utf8View.init(text) catch return error.MalformedText;
        var codepoints = view.iterator();
        var units: usize = 0;
        while (units < minimum_key_length) {
            const point = codepoints.nextCodepoint() orelse return error.KeyTooShort;
            units += if (point > 0xffff) @as(usize, 2) else 1;
        }
        return .{ .allocator = allocator, .mac = mac, .key = try allocator.dupe(u8, text) };
    }

    pub fn derive(
        minter: *const Minter,
        allocator: std.mem.Allocator,
        scope: []const u8,
        name: []const u8,
    ) ![length]u8 {
        if (!std.unicode.utf8ValidateSlice(scope) or !std.unicode.utf8ValidateSlice(name)) return error.MalformedText;
        var message: std.Io.Writer.Allocating = .init(allocator);
        defer message.deinit();
        std.json.Stringify.value([_][]const u8{ "placeholder", scope, name }, .{}, &message.writer) catch
            return error.OutOfMemory;
        const signed = try minter.mac.sign_fn(minter.mac.context, message.written(), .init(minter.key));
        return prefix.* ++ std.fmt.bytesToHex(signed, .lower);
    }

    pub fn deinit(minter: *Minter) void {
        std.crypto.secureZero(u8, minter.key);
        minter.allocator.free(minter.key);
        minter.* = undefined;
    }
};

test "placeholder derives stable protocol bytes and finds repeats" {
    const allocator = std.testing.allocator;
    var minter = try Minter.init(allocator, .standard, .init("fixture-placeholder-key-for-tests"));
    defer minter.deinit();
    const token = try minter.derive(allocator, "repo/branch", "API_TOKEN");
    try std.testing.expect(is(&token));
    try std.testing.expectEqualStrings(
        prefix ++ "a937b904fe5464f1ddd681958a85d0713a204b3f2dcb1e8a7bec2cca2df4914d",
        &token,
    );
    const another = try minter.derive(allocator, "repo/another", "API_TOKEN");
    try std.testing.expect(!std.mem.eql(u8, &token, &another));
    const combined = token ++ ", ".* ++ token;
    var it = find(&combined);
    try std.testing.expectEqual(@as(usize, 0), it.next().?.index);
    try std.testing.expectEqual(@as(usize, length + 2), it.next().?.index);
    try std.testing.expect(it.next() == null);
    try std.testing.expectError(error.KeyTooShort, Minter.init(allocator, .standard, .init("fixture")));
}
