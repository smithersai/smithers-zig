const std = @import("std");
const builtin = @import("builtin");
const detect = @import("../harness_detect.zig");
const kernel = @import("../kernel.zig");
const platform_node = @import("../platform_node.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;
const native = builtin.os.tag == .linux or builtin.os.tag == .macos;

test "native account reads require an explicit path grant and enforce the file bound" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, ".local/bin");
    try tmp.dir.writeFile(io, .{ .sub_path = ".local/bin/claude", .data = "fixture installation" });
    try tmp.dir.writeFile(io, .{ .sub_path = ".claude.json", .data = "{\"oauthAccount\":{\"emailAddress\":\"fixture@example.invalid\"},\"private\":\"synthetic\"}" });
    try tmp.dir.writeFile(io, .{ .sub_path = "ungranted.json", .data = "{\"email\":\"ungranted@example.invalid\"}" });
    var buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    var root = try platform_node.LocalFileSystem.init(allocator, io, buffer[0..len], .{});
    defer root.deinit();
    const account = try std.fs.path.join(allocator, &.{ root.rootPath(), ".claude.json" });
    defer allocator.free(account);
    const ungranted = try std.fs.path.join(allocator, &.{ root.rootPath(), "ungranted.json" });
    defer allocator.free(ungranted);
    var files: detect.NativeAccountFiles = .{ .allocator = allocator, .roots = &.{&root}, .paths = &.{account} };
    const service = files.service();
    try testing.expect(try service.exists(service.context, io, account));
    try testing.expect(!try service.exists(service.context, io, ungranted));
    try testing.expect(try service.read(service.context, allocator, io, account, 3) == null);
    try testing.expect(try service.read(service.context, allocator, io, ungranted, 1024) == null);
    var host: detect.NativeHost = .{ .allocator = allocator, .roots = &.{&root}, .home = root.rootPath(), .environment = &.{}, .accounts = service };
    var result = try detect.detectHarnessesWith(allocator, io, host.service());
    defer result.deinit();
    try testing.expectEqual(.@"signed-in", result.rows[0].status);
    try testing.expectEqualStrings("fixture@example.invalid", result.rows[0].account.?.email.?);
}

test "native harness host composes scoped discovery, bounded process requests and opt-in account signals" {
    if (comptime !native) return error.SkipZigTest;
    const Fixture = struct {
        root: []const u8,
        paths: []const u8,
        calls: std.atomic.Value(usize) = .init(0),
        reads: usize = 0,
        presence: usize = 0,

        fn run(raw: ?*anyopaque, arena: Allocator, operation_io: Io, file: kernel.Target, cwd: kernel.Target, command: kernel.Command) kernel.HostError!std.process.RunResult {
            const fixture: *@This() = @ptrCast(@alignCast(raw.?));
            const executable = try platform_node.pinnedFile(file);
            const directory = try platform_node.pinnedDirectory(cwd);
            const executable_info = executable.stat(operation_io) catch return error.HostUnavailable;
            const directory_info = directory.stat(operation_io) catch return error.HostUnavailable;
            if (executable_info.kind != .file or directory_info.kind != .directory or
                !std.mem.eql(u8, cwd.resource, fixture.root) or command.cwd != null or
                command.argv.len != 2 or !std.mem.eql(u8, command.argv[0], file.resource) or
                !std.mem.eql(u8, command.argv[1], "--version") or command.stdout_limit != detect.version_max_output or
                command.stderr_limit != 0 or command.timeout != .deadline) return error.InvalidResource;
            const remaining = command.timeout.deadline.durationFromNow(operation_io).raw.nanoseconds;
            if (remaining <= 0 or remaining > 3 * std.time.ns_per_s) return error.InvalidResource;
            const env = command.environment orelse return error.InvalidResource;
            if (!std.mem.eql(u8, env.get("PATH") orelse "", fixture.paths) or
                !std.mem.eql(u8, env.get("NO_COLOR") orelse "", "1") or
                env.get("OPENAI_API_KEY") != null or env.get("SMITHERS_CLOUD_TOKEN") != null or
                env.get("NODE_OPTIONS") != null) return error.PermissionDenied;
            _ = fixture.calls.fetchAdd(1, .monotonic);
            if (std.mem.endsWith(u8, file.resource, "/codex"))
                return .{ .term = .{ .exited = 1 }, .stdout = try arena.dupe(u8, "7.8.9"), .stderr = &.{} };
            return .{ .term = .{ .exited = 0 }, .stdout = try arena.dupe(u8, "\x1b[31mfixture v6.5.4\x1b[0m\n"), .stderr = &.{} };
        }

        fn exists(raw: ?*anyopaque, _: Io, path: []const u8) detect.HostError!bool {
            const fixture: *@This() = @ptrCast(@alignCast(raw.?));
            if (std.mem.endsWith(u8, path, "/.gemini/oauth_creds.json")) {
                fixture.presence += 1;
                return true;
            }
            return false;
        }

        fn read(raw: ?*anyopaque, _: Allocator, _: Io, path: []const u8, limit: usize) detect.HostError!?[]const u8 {
            const fixture: *@This() = @ptrCast(@alignCast(raw.?));
            if (limit != detect.credential_max_bytes) return error.HostUnavailable;
            fixture.reads += 1;
            if (std.mem.endsWith(u8, path, "/.claude.json")) {
                return "{\"oauthAccount\":{\"emailAddress\":\"reader@example.invalid\",\"organizationName\":\"Team\\u202e\"},\"other\":\"fixture-private-value\"}";
            }
            return null;
        }
    };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, ".nvm/versions/node/v2.11.1/bin");
    try tmp.dir.createDirPath(io, ".nvm/versions/node/v10.1.0/bin");
    try tmp.dir.createDirPath(io, ".gemini");
    try tmp.dir.createDirPath(io, "tools");
    try tmp.dir.writeFile(io, .{ .sub_path = ".nvm/versions/node/v2.11.1/bin/claude", .data = "fixture older executable" });
    try tmp.dir.writeFile(io, .{ .sub_path = ".nvm/versions/node/v10.1.0/bin/claude", .data = "fixture newest executable" });
    try tmp.dir.writeFile(io, .{ .sub_path = "tools/codex", .data = "fixture executable" });
    try tmp.dir.writeFile(io, .{ .sub_path = "tools/gemini", .data = "fixture executable" });
    try tmp.dir.writeFile(io, .{ .sub_path = ".claude.json", .data = "{\"oauthAccount\": {\"emailAddress\": \"ambient@example.invalid\"}}" });
    try tmp.dir.writeFile(io, .{ .sub_path = ".gemini/oauth_creds.json", .data = "fixture alternative, never read by discovery" });
    var path_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &path_buffer);
    var fs = try platform_node.LocalFileSystem.init(allocator, io, path_buffer[0..len], .{});
    defer fs.deinit();
    const tools_path = try std.fmt.allocPrint(allocator, "{s}/tools", .{fs.rootPath()});
    defer allocator.free(tools_path);
    const polluted_path = try std.fmt.allocPrint(allocator, ".:node_modules/.bin:{s}", .{tools_path});
    defer allocator.free(polluted_path);
    const env: []const detect.Env = &.{
        .{ .name = "PATH", .value = polluted_path },
        .{ .name = "OPENAI_API_KEY", .value = "synthetic-api-key" },
        .{ .name = "SMITHERS_CLOUD_TOKEN", .value = "synthetic-cloud-token" },
        .{ .name = "NODE_OPTIONS", .value = "--synthetic-unapproved-option" },
    };
    var fixture: Fixture = .{ .root = fs.rootPath(), .paths = tools_path };
    var host: detect.NativeHost = .{
        .allocator = allocator,
        .roots = &.{&fs},
        .home = fs.rootPath(),
        .environment = env,
        .process = .{ .context = &fixture, .contained = true, .run = Fixture.run },
        .probe_directory = fs.rootPath(),
    };
    var passive = try detect.detectHarnessesWith(allocator, io, host.service());
    defer passive.deinit();
    const claude = passive.rows[@backingInt(detect.Id.claude)];
    try testing.expect(std.mem.endsWith(u8, claude.binary.?, "/v10.1.0/bin/claude"));
    try testing.expectEqualStrings("6.5.4", claude.version.?);
    try testing.expectEqual(.@"binary-only", claude.status);
    try testing.expectEqual(null, claude.account);
    const gemini = passive.rows[@backingInt(detect.Id.gemini)];
    try testing.expectEqual(.@"binary-only", gemini.status);
    const codex = passive.rows[@backingInt(detect.Id.codex)];
    try testing.expectEqual(.@"api-key", codex.status);
    try testing.expectEqualStrings("OPENAI_API_KEY", codex.account.?.label.?);
    try testing.expectEqual(null, codex.version);
    try testing.expectEqual(@as(usize, 3), fixture.calls.load(.monotonic));
    try testing.expectEqual(@as(usize, 0), fixture.reads);

    host.accounts = .{ .context = &fixture, .exists = Fixture.exists, .read = Fixture.read };
    var active = try detect.detectHarnessesWith(allocator, io, host.service());
    defer active.deinit();
    const signed_claude = active.rows[@backingInt(detect.Id.claude)];
    try testing.expectEqual(.@"signed-in", signed_claude.status);
    try testing.expectEqualStrings("reader@example.invalid", signed_claude.account.?.email.?);
    try testing.expectEqualStrings("Team", signed_claude.account.?.label.?);
    try testing.expectEqual(.@"signed-in", active.rows[@backingInt(detect.Id.gemini)].status);
    try testing.expectEqual(@as(usize, 1), fixture.presence);
    try testing.expectEqual(@as(usize, 3), fixture.reads);
    try testing.expectEqual(@as(usize, 6), fixture.calls.load(.monotonic));
}

test "native harness host denies unconfined probes and refuses excessive, late or unexpected output" {
    if (comptime !native) return error.SkipZigTest;
    const Runner = struct {
        mode: enum { too_long, late, stderr, alias } = .too_long,
        calls: usize = 0,

        fn run(raw: ?*anyopaque, arena: Allocator, operation_io: Io, file: kernel.Target, _: kernel.Target, command: kernel.Command) kernel.HostError!std.process.RunResult {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.calls += 1;
            const env = command.environment orelse return error.InvalidResource;
            if (env.get("OPENAI_API_KEY") != null or env.get("PATH") != null) return error.PermissionDenied;
            switch (self.mode) {
                .too_long => {
                    const bytes = try arena.alloc(u8, command.stdout_limit + 1);
                    @memset(bytes, 'a');
                    return .{ .term = .{ .exited = 0 }, .stdout = bytes, .stderr = &.{} };
                },
                .late => {
                    try command.timeout.deadline.wait(operation_io);
                    return .{ .term = .{ .exited = 0 }, .stdout = try arena.dupe(u8, "7.8"), .stderr = &.{} };
                },
                .stderr => {
                    const stderr = try arena.dupe(u8, "ignored");
                    errdefer arena.free(stderr);
                    return .{ .term = .{ .exited = 0 }, .stdout = try arena.dupe(u8, "7.8"), .stderr = stderr };
                },
                .alias => {
                    if (!std.mem.endsWith(u8, command.argv[0], "/linked-claude") or
                        !std.mem.endsWith(u8, file.resource, "/claude")) return error.InvalidResource;
                    return .{ .term = .{ .exited = 0 }, .stdout = try arena.dupe(u8, "7.8"), .stderr = &.{} };
                },
            }
        }
    };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "claude", .data = "fixture" });
    try tmp.dir.symLink(io, "claude", "linked-claude", .{});
    try tmp.dir.symLink(io, "../outside/claude", "escaped-claude", .{});
    try tmp.dir.symLink(io, "tools/../claude", "unproven-claude", .{});
    try tmp.dir.symLink(io, "claude/.", "directory-claude", .{});
    try tmp.dir.symLink(io, "cycle", "cycle", .{});
    var path_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &path_buffer);
    var fs = try platform_node.LocalFileSystem.init(allocator, io, path_buffer[0..len], .{});
    defer fs.deinit();
    const binary = try std.fmt.allocPrint(allocator, "{s}/claude", .{fs.rootPath()});
    defer allocator.free(binary);
    const linked = try std.fmt.allocPrint(allocator, "{s}/linked-claude", .{fs.rootPath()});
    defer allocator.free(linked);
    var fixture: Runner = .{};
    var host: detect.NativeHost = .{
        .allocator = allocator,
        .roots = &.{&fs},
        .home = fs.rootPath(),
        .environment = &.{},
        .process = .{ .context = &fixture, .contained = false, .run = Runner.run },
        .probe_directory = fs.rootPath(),
    };
    const bound = host.service();
    var output: [4]u8 = @splat('Z');
    const forged: []const detect.Env = &.{
        .{ .name = "PATH", .value = "/unapproved" },
        .{ .name = "OPENAI_API_KEY", .value = "fixture-only" },
    };
    try testing.expect(try bound.is_file(bound.context, io, linked));
    for ([_][]const u8{ "escaped-claude", "unproven-claude", "directory-claude", "cycle" }) |leaf| {
        const path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ fs.rootPath(), leaf });
        defer allocator.free(path);
        try testing.expectError(error.HostUnavailable, bound.is_file(bound.context, io, path));
    }
    try testing.expectEqual(null, try bound.version(bound.context, io, binary, forged, 3000, &output));
    try testing.expectEqual(@as(usize, 0), fixture.calls);
    host.process.?.contained = true;
    try testing.expectEqual(null, try bound.version(bound.context, io, binary, forged, 3000, &output));
    fixture.mode = .stderr;
    try testing.expectEqual(null, try bound.version(bound.context, io, binary, forged, 3000, &output));
    fixture.mode = .late;
    try testing.expectEqual(null, try bound.version(bound.context, io, binary, forged, 100, &output));
    try testing.expectEqual(@as(usize, 3), fixture.calls);
    try testing.expectEqualStrings("ZZZZ", &output);
    fixture.mode = .alias;
    try testing.expectEqual(@as(?usize, 3), try bound.version(bound.context, io, linked, forged, 3000, &output));
    try testing.expectEqualStrings("7.8Z", &output);
}
