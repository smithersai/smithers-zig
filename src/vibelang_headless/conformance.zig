//! Offline fixtures for the pinned factory, session, and evidence contracts.
const std = @import("std");
const config = @import("config.zig");
const evidence = @import("evidence.zig");
const policy = @import("policy.zig");
const session = @import("session.zig");
const Allocator = std.mem.Allocator;

test "VibeLang factory selection and cookie acceptance use canonical origins" {
    const default = try (config.Config{}).choose();
    try std.testing.expectEqualStrings(config.default_factory_url, default.live.text);
    const forced = try (config.Config{ .factory_url = "malformed", .use_mock = true }).choose();
    try std.testing.expect(forced == .mock);
    const configured = try (config.Config{ .factory_url = "malformed", .factory_mode = "mock" }).choose();
    try std.testing.expect(configured == .mock);
    const trimmed = try (config.Config{ .factory_url = "http://localhost:8787///" }).choose();
    try std.testing.expectEqualStrings("http://localhost:8787", trimmed.live.text);
    for ([_][]const u8{
        "http://factory.invalid",        "http://127.0.0.2",             "http://127.1:8787",                         "http://127.0.0.1:80",
        "http://localhost:08787",        "http://localhost:",            "https://factory.invalid:443",               "HTTPS://factory.invalid",
        "https://Factory.invalid",       "https://factory.invalid/path", "https://elsewhere.invalid@factory.invalid", "https://factory.invalid?test",
        "https://factory.invalid\\path",
    }) |invalid| {
        try std.testing.expect(config.Origin.parse(invalid) == null);
        try std.testing.expect(!(config.Origin{ .text = invalid }).acceptsCookie("__Host-vibelang-session=fixture"));
    }
    for ([_][]const u8{ "http://127.0.0.1:1", "http://[::1]:8787", "https://xn--bcher-kva.invalid", "https://0xample.invalid" }) |valid|
        try std.testing.expect(config.Origin.parse(valid) != null);

    const public = config.Origin.parse("https://factory.invalid").?;
    try std.testing.expect(public.acceptsCookie("__Host-vibelang-session=fixture_:.-"));
    try std.testing.expect(!public.acceptsCookie("vibelang-session=fixture"));
    try std.testing.expect(!public.acceptsCookie("__Host-vibelang-session=fixture;other=yes"));
    try std.testing.expect(!public.acceptsCookie("__Host-vibelang-session=fixture\r\n"));
    try std.testing.expect(public.matchesRequest("https://factory.invalid/api/health"));
    try std.testing.expect(!public.matchesRequest("https://factory.invalid.example/api/health"));
    try std.testing.expect(!public.matchesRequest("https://factory.invalid:444/api/health"));
    try std.testing.expect(!public.matchesRequest("https://factory.invalid"));
    try std.testing.expect(trimmed.live.acceptsCookie("vibelang-session=fixture"));
    try std.testing.expect(trimmed.live.acceptsCookie("__Host-vibelang-session=fixture"));
}

test "VibeLang private session rereads the authorized file and isolates mock and override" {
    const Fixture = struct {
        first: bool = true,
        reads: usize = 0,
        expected: session.File = .session,
        now: i64 = 15,

        fn read(context: ?*anyopaque, allocator: Allocator, _: std.Io, root: []const u8, file: session.File, limit: usize) session.StoreError!?[]const u8 {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.reads += 1;
            if (!std.mem.eql(u8, root, "/fixture/xdg/vibelang-factory") or file != state.expected or limit != 32 * 1024)
                return error.Unavailable;
            const raw = switch (file) {
                .session => if (state.first)
                    "{\"origin\":\"https://factory.invalid\",\"cookie\":\"__Host-vibelang-session=fixture-first\",\"login\":\"one\"}"
                else
                    "{\"origin\":\"https://factory.invalid\",\"cookie\":\"__Host-vibelang-session=fixture-second\",\"login\":\"two\"}",
                .mock_session => "{\"origin\":\"mock\",\"cookie\":\"\",\"login\":\"mock-person\"}",
                .pending_device =>
                \\{"origin":"https://factory.invalid","clientId":"fixture","nextPollAt":17,
                \\"deviceCode":"fixture-code","userCode":"FIXTURE","verificationUri":"https://signin.invalid",
                \\"intervalSeconds":5,"expiresAt":20}
                ,
            };
            return try allocator.dupe(u8, raw);
        }

        fn time(context: ?*anyopaque, _: std.Io) std.Io.Cancelable!i64 {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            return state.now;
        }
    };
    var fixture: Fixture = .{};
    const reader: session.Reader = .{
        .storage = .{ .context = &fixture, .read = Fixture.read },
        .settings = .{ .xdg_config_home = "/fixture/xdg", .home = "/fixture/home" },
        .clock = .{ .context = &fixture, .now_ms = Fixture.time },
    };
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const backend = try (config.Config{ .factory_url = "https://factory.invalid" }).choose();
    const url = "https://factory.invalid/api/health";
    try std.testing.expect((try reader.cookieForRequest(alloc, io, backend, "https://elsewhere.invalid/api/health", null)) == null);
    try std.testing.expect((try reader.cookieForRequest(alloc, io, .mock, url, .init("{"))) == null);
    try std.testing.expectError(error.LiveBackendNotDeployed, reader.cookieForRequest(alloc, io, backend, url, .init("{")));
    const override = "{\"origin\":\"https://factory.invalid\",\"cookie\":\"__Host-vibelang-session=fixture-override\"}";
    const explicit = (try reader.cookieForRequest(alloc, io, backend, url, .init(override))).?;
    defer explicit.deinit();
    try std.testing.expectEqualStrings("__Host-vibelang-session=fixture-override", explicit.cookie.reveal());
    const serialized = try std.json.Stringify.valueAlloc(alloc, explicit, .{});
    defer alloc.free(serialized);
    try std.testing.expectEqualStrings("{\"origin\":\"https://factory.invalid\",\"cookie\":\"<redacted>\"}", serialized);
    try std.testing.expectEqual(@as(usize, 0), fixture.reads);

    const first = (try reader.cookieForRequest(alloc, io, backend, url, .init(""))).?;
    defer first.deinit();
    fixture.first = false;
    const second = (try reader.cookieForRequest(alloc, io, backend, url, null)).?;
    defer second.deinit();
    try std.testing.expectEqualStrings("__Host-vibelang-session=fixture-first", first.cookie.reveal());
    try std.testing.expectEqualStrings("__Host-vibelang-session=fixture-second", second.cookie.reveal());
    try std.testing.expectEqual(@as(usize, 2), fixture.reads);

    fixture.expected = .mock_session;
    const login = (try reader.mockLogin(alloc, io)).?;
    defer alloc.free(login);
    try std.testing.expectEqualStrings("mock-person", login);
    fixture.expected = .pending_device;
    try std.testing.expectEqual(session.Status.pending, (try reader.pendingStatus(alloc, io, backend.live)).?);
    fixture.now = 20;
    try std.testing.expectEqual(session.Status.expired, (try reader.pendingStatus(alloc, io, backend.live)).?);
    const home = try (session.Settings{ .home = "/fixture/home" }).directory(alloc);
    defer alloc.free(home);
    try std.testing.expectEqualStrings("/fixture/home/.config/vibelang-factory", home);
    try std.testing.expectError(error.SessionFailed, (session.Settings{}).directory(alloc));
    try std.testing.expectEqual(session.Status.@"signed-in", try session.decodeStatus("signed-in"));
    try std.testing.expectError(error.SignInFailed, session.decodeStatus("signedIn"));
}

test "VibeLang read evidence admits identities before storage and verifies typed receipt identity" {
    const Fixture = struct {
        calls: usize = 0,
        mismatch: bool = false,
        token: u8 = 0,

        fn allowed(context: ?*anyopaque, _: std.Io, request: ?*const anyopaque, _: evidence.Resource) (Allocator.Error || std.Io.Cancelable || error{Unavailable})!bool {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            return request == @as(*const anyopaque, &state.token);
        }

        fn read(context: ?*anyopaque, allocator: Allocator, _: std.Io, resource: evidence.Resource, _: usize) evidence.StoreError!?[]const u8 {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.calls += 1;
            switch (resource) {
                .conversation => |key| {
                    if (!std.mem.eql(u8, key.id, "R&D/🧪") or key.after != 1) return null;
                    return try allocator.dupe(u8,
                        \\{"seq":3,"entries":[{"id":"answer","seq":2,"clientId":"","inReplyTo":"posted",
                        \\"author":"agent","name":"Factory","text":"final","done":true,"error":""}]}
                    );
                },
                .run => |id| {
                    if (!std.mem.eql(u8, id, "a-fixture")) return null;
                    const returned = if (state.mismatch) "a-other" else id;
                    return try std.fmt.allocPrint(
                        allocator,
                        "{{\"id\":\"{s}\",\"flow\":\"vibelang/Fixture\",\"door\":\"button\",\"actor\":\"person\"," ++
                            "\"state\":\"passed\",\"started\":2,\"at\":3,\"result\":\"null\",\"steps\":[{{\"key\":\"proof\"," ++
                            "\"name\":\"Fixture\",\"attempt\":1,\"state\":\"passed\",\"started\":2,\"at\":3}}]}}",
                        .{returned},
                    );
                },
            }
        }
    };
    var fixture: Fixture = .{};
    const reader: evidence.Reader = .{
        .access = .{ .context = &fixture, .permits = Fixture.allowed },
        .storage = .{ .context = &fixture, .read = Fixture.read },
    };
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const input: evidence.ConversationRead = .{ .id = "R&D/🧪", .after = 1 };
    try std.testing.expectError(error.Denied, reader.conversation(alloc, io, null, input));
    try std.testing.expectError(error.Denied, reader.run(alloc, io, null, "a-fixture"));
    try std.testing.expectError(error.ActionFailure, reader.run(alloc, io, &fixture.token, "a/../fixture"));
    try std.testing.expectError(error.Unavailable, reader.conversation(alloc, io, &fixture.token, .{ .id = "id", .after = 9_007_199_254_740_992 }));
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    const result = try reader.conversation(alloc, io, &fixture.token, input);
    defer result.deinit();
    try std.testing.expectEqual(@as(u64, 3), result.value.seq);
    try std.testing.expectEqualStrings("final", result.value.entries[0].text);

    const found = try reader.run(alloc, io, &fixture.token, "a-fixture");
    defer found.deinit();
    try std.testing.expect(found.value.state == .passed);
    try std.testing.expectEqualStrings("proof", found.value.steps[0].key);
    try std.testing.expectEqualStrings("null", found.value.result);
    fixture.mismatch = true;
    try std.testing.expectError(error.ActionFailure, reader.run(alloc, io, &fixture.token, "a-fixture"));
    const path = try evidence.conversationPath(alloc, input.id);
    defer alloc.free(path);
    try std.testing.expectEqualStrings("/api/conversations/R%26D%2F%F0%9F%A7%AA", path);
    const point: [4]u8 = "🧪".*;
    const repeated: [65][4]u8 = @splat(point);
    const bytes = std.mem.asBytes(&repeated);
    try std.testing.expect(evidence.validConversation(bytes[0..256]));
    try std.testing.expect(!evidence.validConversation(bytes));
    try std.testing.expect(!evidence.validConversation("\xff"));
}

test "VibeLang cursor selects the latest copy in stored order rather than replay order" {
    const entries = [_]evidence.Entry{
        .{ .id = "first", .seq = 1, .clientId = "post", .inReplyTo = "", .author = .person, .name = "Guest", .text = "first", .done = true, .@"error" = "" },
        .{ .id = "answer", .seq = 2, .clientId = "", .inReplyTo = "first", .author = .agent, .name = "Factory", .text = "final", .done = true, .@"error" = "" },
        .{ .id = "third", .seq = 3, .clientId = "next", .inReplyTo = "", .author = .person, .name = "Guest", .text = "next", .done = true, .@"error" = "" },
    };
    const log = [_]evidence.EventIdentity{
        .{ .id = "first", .seq = 1 },
        .{ .id = "answer", .seq = 2 },
        .{ .id = "third", .seq = 3 },
        .{ .id = "answer", .seq = 4 },
        .{ .id = "answer", .seq = 5 },
        .{ .id = "no-entry", .seq = 6 },
    };
    const alloc = std.testing.allocator;
    const result = try evidence.selectTouched(alloc, .{ .seq = 6, .entries = &entries }, &log, 2);
    defer alloc.free(result.entries);
    try std.testing.expectEqual(@as(u64, 6), result.seq);
    try std.testing.expectEqual(@as(usize, 2), result.entries.len);
    try std.testing.expectEqualStrings("answer", result.entries[0].id);
    try std.testing.expectEqualStrings("final", result.entries[0].text);
    try std.testing.expectEqualStrings("third", result.entries[1].id);
    const ahead = try evidence.selectTouched(alloc, .{ .seq = 6, .entries = &entries }, &log, 7);
    defer alloc.free(ahead.entries);
    try std.testing.expectEqual(@as(u64, 6), ahead.seq);
    try std.testing.expectEqual(@as(usize, 0), ahead.entries.len);
    const live = try evidence.decodeHealth(alloc, "{\"ok\":false,\"agent\":\"live\"}");
    try std.testing.expect(config.healthShowsLive(live));
    try std.testing.expectError(error.Unavailable, evidence.decodeHealth(alloc, "{\"ok\":true,\"agent\":\"pending\"}"));
}

test "VibeLang applies the newest grant and separates person-only receipts from the role threshold" {
    const grants = [_]policy.RoleGrant{
        .{ .id = "fixture", .role = .contributor, .blocked = true },
        .{ .id = "fixture", .role = .maintainer, .blocked = false },
    };
    try std.testing.expectEqual(policy.Role.viewer, policy.roleOf(&grants, ""));
    try std.testing.expectEqual(policy.Role.new, policy.roleOf(&grants, "another"));
    try std.testing.expectEqual(policy.Role.contributor, policy.roleOf(&grants, "fixture"));
    try std.testing.expect(policy.authorize(&grants, "", .read) == null);
    try std.testing.expectEqual(policy.Role.maintainer, policy.authorize(&grants, "fixture", .merge).?.least);
    const agent: policy.Principal = .{ .role = .maintainer, .name = "Fixture", .agent = true };
    for ([_]policy.HistoryAction{ .approve, .fold, .@"export" }) |action| try std.testing.expect(!policy.historyMay(agent, action));
    try std.testing.expect(policy.historyMay(agent, .retell));
    try std.testing.expect(policy.historyMay(.{ .role = .maintainer, .name = "Fixture", .agent = false }, .approve));
    const label = try policy.postLabel(std.testing.allocator, "fixture", "User", agent.agent, "Guest");
    defer std.testing.allocator.free(label);
    try std.testing.expectEqualStrings("User (agent)", label);
}
