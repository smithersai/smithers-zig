//! Static context and output capabilities for the pinned model families.
const std = @import("std");

pub const unknown_model_tokens = 128_000;

pub fn knownContextWindowTokens(model_id: []const u8) ?u32 {
    const family = withoutSnapshot(model_id);
    const claude = std.ascii.findIgnoreCase(family, "claude");
    if (claude) |start| {
        if (std.ascii.findIgnoreCase(family[start + "claude".len ..], "haiku") != null)
            return 200_000;
    }
    if (largeClaude(family)) return 1_000_000;
    if (claude != null) return 200_000;
    if (std.ascii.eqlIgnoreCase(family, "gpt-6.1-sol")) return 1_050_000;
    if (std.ascii.findIgnoreCase(family, "gpt-5") != null or std.ascii.findIgnoreCase(family, "gpt-6") != null)
        return 400_000;
    if (std.ascii.findIgnoreCase(family, "gpt-4.1") != null) return 1_000_000;
    if (std.ascii.findIgnoreCase(family, "gpt-4o") != null) return 128_000;
    if (family.len >= 2 and std.ascii.toLower(family[0]) == 'o' and std.mem.findScalar(u8, "134", family[1]) != null)
        return 200_000;
    if (std.ascii.startsWithIgnoreCase(family, "qwen-3.8")) return 128_000;
    return null;
}

pub fn contextWindowTokensFor(model_id: []const u8) u32 {
    return knownContextWindowTokens(model_id) orelse unknown_model_tokens;
}

pub fn maxOutputTokensFor(model_id: []const u8) ?u64 {
    return if (largeClaude(withoutSnapshot(model_id))) 128_000 else null;
}

pub fn adaptiveThinkingOnly(model_id: []const u8) bool {
    const family = withoutSnapshot(model_id);
    if (any(family, &.{ "claude-opus-4-7", "claude-opus-4-8", "claude-mythos-preview" })) return true;
    for ([_][]const u8{ "claude-opus", "claude-sonnet", "claude-haiku", "claude-fable", "claude-mythos" }) |prefix| {
        if (matchesGenerationFive(family, prefix, false)) return true;
    }
    return false;
}

pub fn withoutSnapshot(model_id: []const u8) []const u8 {
    if (model_id.len < 9) return model_id;
    const suffix = model_id.len - 9;
    if (model_id[suffix] != '-' or !digits(model_id[suffix + 1 ..])) return model_id;
    return model_id[0..suffix];
}

fn largeClaude(family: []const u8) bool {
    return matchesGenerationFive(family, "claude-opus", false) or
        matchesGenerationFive(family, "claude-sonnet", false) or
        matchesGenerationFive(family, "claude-fable", true) or
        matchesGenerationFive(family, "claude-mythos", true) or
        any(family, &.{ "claude-opus-4-6", "claude-opus-4-7", "claude-opus-4-8", "claude-sonnet-4-6" });
}

pub fn matchesGenerationFive(model_id: []const u8, family: []const u8, multiple: bool) bool {
    if (!std.ascii.startsWithIgnoreCase(model_id, family)) return false;
    const version = model_id[family.len..];
    if (std.mem.eql(u8, version, "-5")) return true;
    if (!std.mem.startsWith(u8, version, "-5-")) return false;
    if (!multiple) return version.len <= 5 and digits(version[3..]);
    var suffix = std.mem.splitScalar(u8, version[3..], '-');
    while (suffix.next()) |part| if (!digits(part)) return false;
    return true;
}

fn any(name: []const u8, choices: []const []const u8) bool {
    for (choices) |choice| if (std.ascii.eqlIgnoreCase(name, choice)) return true;
    return false;
}

fn digits(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

test "catalog retains distinct native, cloud, dated, and unknown capability boundaries" {
    const cases = .{
        .{ "claude-opus-5-5", 1_000_000, 128_000, true },
        .{ "claude-sonnet-4-6-20261001", 1_000_000, 128_000, false },
        .{ "claude-fable-5-999-999", 1_000_000, 128_000, false },
        .{ "CLAUDE-HAIKU-5", 200_000, null, true },
        .{ "aws/claude-opus-5", 200_000, null, false },
        .{ "gpt-6.1-sol-20261111", 1_050_000, null, false },
        .{ "openai/gpt-6.1-sol", 400_000, null, false },
        .{ "openai/gpt-4.1", 1_000_000, null, false },
        .{ "gpt-4o-mini", 128_000, null, false },
        .{ "O4-mini", 200_000, null, false },
        .{ "qwen-3.8-27b", 128_000, null, false },
        .{ "qwen3.8-27b", null, null, false },
        .{ "claude-opus-5\n", 200_000, null, false },
    };
    inline for (cases) |case| {
        try std.testing.expectEqual(@as(?u32, case[1]), knownContextWindowTokens(case[0]));
        try std.testing.expectEqual(@as(?u64, case[2]), maxOutputTokensFor(case[0]));
        try std.testing.expectEqual(case[3], adaptiveThinkingOnly(case[0]));
    }
    try std.testing.expectEqual(@as(u32, 128_000), contextWindowTokensFor("invalid"));
}
