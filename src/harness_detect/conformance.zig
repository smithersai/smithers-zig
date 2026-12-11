const std = @import("std");
const detect = @import("../harness_detect.zig");
const display = @import("display.zig");

test "detection keeps contract row order and probes only absolute candidates with a filtered environment" {
    const Fixture = struct {
        calls: std.atomic.Value(usize) = .init(0),
        reads: usize = 0,
        const env: []const detect.Env = &.{
            .{ .name = "PATH", .value = ".:node_modules/.bin:/tools" },
            .{ .name = "OPENAI_API_KEY", .value = "synthetic-key-value" },
            .{ .name = "KIMI_API_KEY", .value = "synthetic-kimi-value" },
            .{ .name = "SMITHERS_CLOUD_TOKEN", .value = "synthetic-cloud-value" },
        };

        fn list(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8) detect.HostError![]const []const u8 {
            return &.{ "v9.9.9", "v20.2.1", "v811111111111111111111111.1.1", "v999999999999999999999999.1.1\n" };
        }

        fn exists(_: ?*anyopaque, _: std.Io, path: []const u8) detect.HostError!bool {
            if (!std.fs.path.isAbsolutePosix(path)) return error.HostUnavailable;
            return std.mem.eql(u8, path, "/home/test/.nvm/versions/node/v811111111111111111111111.1.1/bin/claude") or
                std.mem.eql(u8, path, "/home/test/.nvm/versions/node/v20.2.1/bin/claude") or
                std.mem.eql(u8, path, "/tools/codex") or std.mem.eql(u8, path, "/tools/opencode");
        }

        fn read(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, path: []const u8, cap: usize) detect.HostError!?[]const u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.HostUnavailable));
            if (cap != detect.credential_max_bytes) return error.HostUnavailable;
            fixture.reads += 1;
            if (std.mem.eql(u8, path, "/home/test/.claude.json")) {
                return "{\"oauthAccount\":{\"emailAddress\":\"\\u001b[31mreader@example.invalid\\u001b[0m\",\"organizationName\":\"Team\\u202e\"}}";
            }
            if (std.mem.eql(u8, path, "/home/test/.codex/auth.json")) {
                return "{\"tokens\":{\"id_token\":\"x.eyJlbWFpbCI6InJlYWRlckBleGFtcGxlLmludmFsaWQifQ.x\"}}";
            }
            if (std.mem.eql(u8, path, "/home/test/.local/share/opencode/auth.json")) {
                return "{\"cerebras\":{\"test\":\"synthetic-stored-value\"},\"empty\":[\"  \"]}";
            }
            return null;
        }

        fn version(context: ?*anyopaque, _: std.Io, binary: []const u8, child_env: []const detect.Env, timeout: u32, output: []u8) detect.HostError!?usize {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.HostUnavailable));
            if (timeout != 3000 or !std.mem.eql(u8, detect.lookup(child_env, "PATH", false) orelse "", "/tools") or
                detect.lookup(child_env, "OPENAI_API_KEY", false) != null or detect.lookup(child_env, "SMITHERS_CLOUD_TOKEN", false) != null)
                return error.HostUnavailable;
            _ = fixture.calls.fetchAdd(1, .monotonic);
            if (std.mem.endsWith(u8, binary, "codex")) return error.HostUnavailable;
            const text = "\x1b[31m\ncli v7.19.2-beta+1\x1b[0m";
            @memcpy(output[0..text.len], text);
            return text.len;
        }
    };
    const allocator = std.testing.allocator;
    var fixture: Fixture = .{};
    var host: detect.HarnessHost = .{
        .context = &fixture,
        .env = Fixture.env,
        .home = "/home/test",
        .platform = .posix,
        .list_dir = Fixture.list,
        .is_file = Fixture.exists,
        .read_text = Fixture.read,
        .version = Fixture.version,
    };
    var result = try detect.detectHarnessesWith(allocator, std.testing.io, host);
    defer result.deinit();
    try std.testing.expectEqual(@as(usize, 12), result.rows.len);
    for (result.rows, 0..) |row, index| try std.testing.expectEqual(index, @as(usize, @backingInt(row.detector.id)));
    try std.testing.expectEqual(@as(usize, 5), fixture.calls.load(.monotonic));
    const claude = result.rows[@backingInt(detect.Id.claude)];
    try std.testing.expectEqualStrings("/home/test/.nvm/versions/node/v811111111111111111111111.1.1/bin/claude", claude.binary.?);
    try std.testing.expectEqualStrings("7.19.2-beta+1", claude.version.?);
    try std.testing.expectEqualStrings("reader@example.invalid", claude.account.?.email.?);
    try std.testing.expectEqualStrings("Team", claude.account.?.label.?);
    const codex = result.rows[@backingInt(detect.Id.codex)];
    try std.testing.expectEqualStrings("reader@example.invalid", codex.account.?.email.?);
    try std.testing.expect(codex.version == null);
    const kimi = result.rows[@backingInt(detect.Id.@"opencode-kimi")];
    try std.testing.expectEqual(detect.Status.@"api-key", kimi.status);
    try std.testing.expectEqualStrings("KIMI_API_KEY", kimi.account.?.label.?);
    const cerebras = result.rows[@backingInt(detect.Id.@"opencode-cerebras")];
    try std.testing.expectEqual(detect.Status.@"signed-in", cerebras.status);
    const missing = result.rows[@backingInt(detect.Id.amp)];
    try std.testing.expectEqual(detect.Status.unavailable, missing.status);
    const serialized = try std.json.Stringify.valueAlloc(allocator, result.rows, .{});
    defer allocator.free(serialized);
    try std.testing.expect(std.mem.find(u8, serialized, "synthetic-") == null);

    host.home = "relative";
    const read_count = fixture.reads;
    var detached = try detect.detectHarnessesWith(allocator, std.testing.io, host);
    defer detached.deinit();
    try std.testing.expectEqual(read_count, fixture.reads);
    try std.testing.expectEqual(detect.Status.@"api-key", detached.rows[@backingInt(detect.Id.codex)].status);
}

test "Windows probes reject current-drive and relative PATHs and isolate model credentials" {
    const Fixture = struct {
        fn list(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8) detect.HostError![]const []const u8 {
            return &.{};
        }
        fn exists(_: ?*anyopaque, _: std.Io, path: []const u8) detect.HostError!bool {
            return std.mem.eql(u8, path, "D:\\bins\\codex.exe");
        }
        fn read(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, _: usize) detect.HostError!?[]const u8 {
            return null;
        }
        fn version(_: ?*anyopaque, _: std.Io, _: []const u8, _: []const detect.Env, _: u32, _: []u8) detect.HostError!?usize {
            return null;
        }
    };
    const allocator = std.testing.allocator;
    const vars: []const detect.Env = &.{
        .{ .name = "Path", .value = "\\untrusted;.\\nested;C:untrusted;\\\\incomplete;D:/bins;\\\\host\\share" },
        .{ .name = "Pathext", .value = ".CMD;.EXE" },
        .{ .name = "KIMI_API_KEY", .value = "model-fixture" },
        .{ .name = "OPENAI_API_KEY", .value = "other-fixture" },
    };
    const host: detect.HarnessHost = .{
        .context = null,
        .env = vars,
        .home = "C:\\Users\\test",
        .platform = .win32,
        .list_dir = Fixture.list,
        .is_file = Fixture.exists,
        .read_text = Fixture.read,
        .version = Fixture.version,
    };
    try std.testing.expect(try detect.findBinary(allocator, std.testing.io, host, "../codex") == null);
    const exe = (try detect.findBinary(allocator, std.testing.io, host, "codex")).?;
    defer allocator.free(exe);
    try std.testing.expectEqualStrings("D:\\bins\\codex.exe", exe);
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const env = try detect.modelProbeEnv(arena.allocator(), vars, .win32, .@"opencode-kimi");
    try std.testing.expectEqualStrings("D:/bins;\\\\host\\share", detect.lookup(env, "PATH", false).?);
    try std.testing.expectEqualStrings("model-fixture", detect.lookup(env, "KIMI_API_KEY", false).?);
    try std.testing.expect(detect.lookup(env, "OPENAI_API_KEY", false) == null);
}

test "version display strips OSC and preserves whole Unicode code points at the UTF-16 boundary" {
    const allocator = std.testing.allocator;
    const prefix: [63]u8 = @splat('x');
    const banner = "\x1b]private\x07\n\u{feff}\u{202e}".* ++ prefix ++ "😀end".*;
    const version = (try display.version(allocator, &banner)).?;
    defer allocator.free(version);
    try std.testing.expectEqualStrings(&prefix, version);
}
