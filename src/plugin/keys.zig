//! Closed keybinding grammar with platform-injected modifier mapping.
const std = @import("std");

pub const Key = union(enum) {
    ascii: u8,
    named: enum { digit, enter, escape, tab, space, arrowup, arrowdown, arrowleft, arrowright },
};

const Modifiers = struct { mod: bool = false, ctrl: bool = false, alt: bool = false, shift: bool = false };
pub const Stroke = struct { key: Key, modifiers: Modifiers };
pub const Keys = struct {
    strokes: [2]Stroke = undefined,
    len: u2 = 0,

    pub fn items(keys: *const Keys) []const Stroke {
        return keys.strokes[0..keys.len];
    }

    pub fn hasDigit(keys: *const Keys) bool {
        for (keys.items()) |stroke| if (stroke.key == .named and stroke.key.named == .digit) return true;
        return false;
    }

    pub fn match(keys: *const Keys, pressed: []const Pressed, options: Options) Match {
        if (pressed.len == 0 or pressed.len > keys.len) return .{};
        var index: ?u8 = null;
        for (keys.items()[0..pressed.len], pressed) |stroke, input| {
            const mods = stroke.modifiers;
            const optional_shift = stroke.key == .ascii and stroke.key.ascii == '?';
            if (input.meta != (options.mac and mods.mod) or
                input.ctrl != (mods.ctrl or (!options.mac and mods.mod)) or
                input.alt != mods.alt or (!optional_shift and input.shift != mods.shift)) return .{};
            const normalized = if (std.mem.eql(u8, input.key, " ")) "space" else if (std.mem.eql(u8, input.key, "K")) "k" else input.key;
            switch (stroke.key) {
                .ascii => |byte| if (normalized.len != 1 or std.ascii.toLower(normalized[0]) != byte) return .{},
                .named => |name| {
                    if (name == .digit) {
                        if (normalized.len != 1 or normalized[0] < '1' or normalized[0] > '9') return .{};
                        index = normalized[0] - '1';
                    } else if (!std.ascii.eqlIgnoreCase(@tagName(name), normalized)) return .{};
                },
            }
        }
        const complete = pressed.len == keys.len;
        return .{ .matched = complete, .partial = !complete, .index = index };
    }
};

pub const Pressed = struct { key: []const u8, meta: bool = false, ctrl: bool = false, alt: bool = false, shift: bool = false };
pub const Options = struct { mac: bool };
pub const Match = struct { matched: bool = false, partial: bool = false, index: ?u8 = null };
pub const Result = union(enum) { ok: Keys, failure: []const u8 };

pub fn parse(text: []const u8) Result {
    if (std.mem.count(u8, text, " ") > 1) return .{ .failure = "a binding is at most two strokes" };
    var keys: Keys = .{};
    var parts = std.mem.splitScalar(u8, text, ' ');
    while (parts.next()) |part| {
        keys.strokes[keys.len] = parseStroke(part) orelse return .{
            .failure = if (keys.len == 0) "stroke 1 is outside the key grammar" else "stroke 2 is outside the key grammar",
        };
        keys.len += 1;
    }
    return .{ .ok = keys };
}

fn parseStroke(text: []const u8) ?Stroke {
    var modifiers: Modifiers = .{};
    const key_start = if (std.mem.lastIndexOfScalar(u8, text, '+')) |last| last + 1 else 0;
    if (key_start != 0) {
        var parts = std.mem.splitScalar(u8, text[0 .. key_start - 1], '+');
        while (parts.next()) |part| {
            inline for (.{ "mod", "ctrl", "alt", "shift" }) |modifier| {
                if (std.mem.eql(u8, modifier, part)) {
                    if (@field(modifiers, modifier)) return null;
                    @field(modifiers, modifier) = true;
                    break;
                }
            } else return null;
        }
    }
    const key = text[key_start..];
    if (key.len == 1 and (std.ascii.isLower(key[0]) or std.ascii.isDigit(key[0]) or std.mem.findScalar(u8, "/?[]", key[0]) != null))
        return .{ .key = .{ .ascii = key[0] }, .modifiers = modifiers };
    const Named = @FieldType(Key, "named");
    return .{ .key = .{ .named = std.meta.stringToEnum(Named, key) orelse return null }, .modifiers = modifiers };
}

test "plugin keys parse closed modifiers and distinguish prefixes and digit indices" {
    const keys = parse("mod+g alt+digit").ok;
    try std.testing.expect(keys.hasDigit());
    try std.testing.expectEqual(Match{ .partial = true }, keys.match(&.{.{ .key = "G", .meta = true }}, .{ .mac = true }));
    try std.testing.expectEqual(Match{ .matched = true, .index = 8 }, keys.match(&.{
        .{ .key = "G", .ctrl = true }, .{ .key = "9", .alt = true },
    }, .{ .mac = false }));
    try std.testing.expectEqual(Match{}, keys.match(&.{
        .{ .key = "G", .ctrl = true }, .{ .key = "0", .alt = true },
    }, .{ .mac = false }));
    try std.testing.expectEqualStrings("stroke 2 is outside the key grammar", parse("g mod+mod+x").failure);
    try std.testing.expectEqualStrings("a binding is at most two strokes", parse("g  x").failure);
    try std.testing.expect(parse("?").ok.match(&.{.{ .key = "?", .shift = true }}, .{ .mac = true }).matched);
    try std.testing.expect(parse("space").ok.match(&.{.{ .key = " " }}, .{ .mac = true }).matched);
    try std.testing.expect(parse("k").ok.match(&.{.{ .key = "K" }}, .{ .mac = true }).matched);
}
