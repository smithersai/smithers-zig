//! Local workspace, harness, and target records shared by Smithers clients.
const std = @import("std");
const json = @import("json.zig");

pub const account_max_length = 256;

pub const HarnessId = enum {
    claude,
    codex,
    gemini,
    kimi,
    opencode,
    @"opencode-kimi",
    @"opencode-cerebras",
    crush,
    amp,
    @"cursor-agent",
    hermes,
    pi,
};

pub const HarnessStatus = enum { @"signed-in", @"api-key", @"binary-only", unavailable };

pub const Harness = struct {
    id: HarnessId,
    displayName: []const u8,
    binary: ?[]const u8,
    version: ?[]const u8,
    status: HarnessStatus,
    account: ?struct { email: ?[]const u8 = null, label: ?[]const u8 = null },
    launch: struct { argv: []const []const u8 },
    models: ?struct { suggestions: []const []const u8, listable: bool } = null,
};

pub const RepoWorkspace = struct { path: []const u8, title: []const u8 };

pub const Repo = struct {
    id: []const u8,
    path: []const u8,
    name: []const u8,
    git: ?struct { branch: ?[]const u8, remote: ?[]const u8 },
    jj: ?struct {
        changeId: ?[]const u8,
        commitId: ?[]const u8,
        ahead: ?u64,
        bookmark: ?[]const u8,
    } = null,
    warnings: []const []const u8,
    smithers: struct {
        detected: bool,
        workspaceFile: ?[]const u8,
        declarationFiles: []const []const u8,
        reason: []const u8,
        workspaces: []const RepoWorkspace,
    },
};

pub const RepoFileEntry = struct { name: []const u8, kind: enum { file, dir } };

pub const TargetDefinition = struct {
    label: []const u8,
    target: []const u8,
    kinds: []const []const u8,
    package: []const u8,
    name: []const u8,
    workspace: []const u8,
    summary: ?[]const u8 = null,
    featured: ?bool = null,
};

pub const Target = struct {
    id: []const u8,
    label: []const u8,
    target: []const u8,
    kinds: []const []const u8,
    package: []const u8,
    name: []const u8,
    workspace: []const u8,
    summary: ?[]const u8 = null,
    featured: ?bool = null,
};

pub const Label = struct { package: []const u8, name: []const u8 };

pub fn splitLabel(label: []const u8) Label {
    if (std.mem.lastIndexOfScalar(u8, label, ':')) |colon|
        return .{ .package = label[0..colon], .name = label[colon + 1 ..] };
    const prefix: usize = if (std.mem.startsWith(u8, label, "//")) 2 else 0;
    const path = label[prefix..];
    const name = if (std.mem.lastIndexOfScalar(u8, path, '/')) |slash| path[slash + 1 ..] else path;
    return .{ .package = label, .name = name };
}

pub fn decode(comptime T: type, allocator: std.mem.Allocator, text: []const u8) json.DecodeError!std.json.Parsed(T) {
    const parsed = try json.parseTyped(T, allocator, text, .{}, true);
    errdefer parsed.deinit();
    if (T == Harness) if (parsed.value.account) |account| {
        for ([_]?[]const u8{ account.email, account.label }) |field| if (field) |value| {
            if ((json.utf16Length(value) orelse return error.InvalidPayload) > account_max_length)
                return error.InvalidPayload;
        };
    };
    if (T == Target and parsed.value.id.len == 0) return error.InvalidPayload;
    return parsed;
}

test "local harness contract accepts absent model metadata and bounds delegated account labels" {
    const allocator = std.testing.allocator;
    const start = "{\"id\":\"opencode-cerebras\",\"displayName\":\"Fixture\",\"binary\":null,\"version\":null," ++
        "\"status\":\"binary-only\",\"launch\":{\"argv\":[]},\"account\":";
    const old = try decode(Harness, allocator, start ++ "null}");
    defer old.deinit();
    try std.testing.expect(old.value.models == null);
    const invalid_name = @as([257]u8, @splat('a'));
    const oversized = start ++ "{\"label\":\"" ++ invalid_name ++ "\"}}";
    try std.testing.expectError(error.InvalidPayload, decode(Harness, allocator, oversized));
    try std.testing.expectEqualStrings("leaf", splitLabel("//nested/leaf").name);
    try std.testing.expectEqualStrings("check", splitLabel("//nested/leaf:check").name);
}
