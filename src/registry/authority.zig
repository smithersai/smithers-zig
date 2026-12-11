//! Conservative authority projection for discoverable flow declarations.
const std = @import("std");
const skill = @import("../core/skill.zig");
const plan = @import("../plan.zig");
const core = @import("../core/effects.zig");

pub const Effects = struct {
    reads: []const []const u8 = &.{},
    writes: []const []const u8 = &.{},
    mode: core.Mode = .hermetic,
    onConflict: plan.ConflictStrategy = .serialize,
    tier: plan.Tier = .sealed,
};

pub fn infer(capabilities: []const []const u8) plan.Tier {
    var result: plan.Tier = .sealed;
    for (capabilities) |claim| {
        const projected = tier(claim);
        if (@backingInt(projected) > @backingInt(result)) result = projected;
    }
    return result;
}

fn tier(claim: []const u8) plan.Tier {
    for ([_][]const u8{ "read", "grep", "glob", "ls" }) |name| if (std.ascii.eqlIgnoreCase(claim, name)) return .sealed;
    for ([_][]const u8{ "fs:read", "net:get", "model:call", "jj:status", "jj:diff" }) |action| {
        if (std.ascii.eqlIgnoreCase(claim, action) or (std.ascii.startsWithIgnoreCase(claim, action) and claim[action.len] == ':')) return .sealed;
    }
    const prefix = "fs:write:";
    if (!std.ascii.startsWithIgnoreCase(claim, prefix)) return .irreversible;
    const path = skill.trimWhitespace(claim[prefix.len..]);
    if (path.len == 0 or path[0] == '/' or path[0] == '\\' or hasScheme(path) or std.mem.findScalar(u8, path, '$') != null) return .irreversible;
    var parts = std.mem.splitAny(u8, path, "/\\");
    var depth: usize = 0;
    var first = true;
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".")) continue;
        if ((first and part[0] == '~') or variable(part)) return .irreversible;
        first = false;
        if (std.mem.eql(u8, part, "..")) {
            if (depth == 0) return .irreversible;
            depth -= 1;
        } else {
            depth += 1;
        }
    }
    return .compensable;
}

fn variable(part: []const u8) bool {
    var start: ?usize = null;
    for (part, 0..) |byte, index| {
        if (byte != '%') continue;
        if (start) |prior| if (index > prior + 1) return true;
        start = index;
    }
    return false;
}

fn hasScheme(path: []const u8) bool {
    if (!std.ascii.isAlphabetic(path[0])) return false;
    for (path[1..]) |byte| {
        if (byte == ':') return true;
        if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "+.-", byte) == null) return false;
    }
    return false;
}

test "file authority remains irreversible for path escapes or variable expansion" {
    try std.testing.expectEqual(plan.Tier.sealed, infer(&.{ "Read", "FS:READ:src", "net:get" }));
    try std.testing.expectEqual(plan.Tier.compensable, infer(&.{ "fs:write:build/sub/../output", "ls" }));
    for ([_][]const u8{ "fs:write:../output", "fs:write:C:\\output", "fs:write:thing:path", "fs:write:./~archive", "fs:write:out$HOME", "fs:write:out%USER%", "*" }) |claim| {
        try std.testing.expectEqual(plan.Tier.irreversible, infer(&.{claim}));
    }
}
