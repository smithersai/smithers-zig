const std = @import("std");
const builtin = @import("builtin");
const client = @import("client.zig");
const process = @import("client_process.zig");
const diagnostics = @import("diagnostics.zig");

const check = std.testing;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;
const startup =
    \\IFS= read -r initialize || exit 2
    \\case "$initialize" in *'"method":"initialize"'*) ;; *) exit 3;; esac
    \\printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"fixture"}}}'
    \\IFS= read -r ready || exit 4
    \\case "$ready" in *'"method":"notifications/initialized"'*) ;; *) exit 5;; esac
    \\IFS= read -r listing || exit 6
    \\case "$listing" in *'"method":"tools/list"'*) ;; *) exit 7;; esac
    \\printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"fixture","inputSchema":{"type":"object"}}]}}'
    \\
;

test "outbound native MCP subprocess uses pinned cwd, a replaced environment, and literal arguments" {
    if (comptime !supported) return error.SkipZigTest;
    const io = check.io;
    const allocator = check.allocator;
    var temp = check.tmpDir(.{});
    defer temp.cleanup();
    try temp.dir.writeFile(io, .{ .sub_path = "cwd-fixture", .data = "marker" });
    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();
    try env.put("SMITHERS_TEST_MCP_MARKER", "provided");
    const script =
        \\test -f cwd-fixture || exit 8
        \\test "$SMITHERS_TEST_MCP_MARKER" = provided || exit 9
        \\test "${HOME-}" = "" || exit 10
        \\test "$1" = 'semicolon; $(literal)' || exit 11
        \\
    ++ startup ++
        \\IFS= read -r call || exit 12
        \\case "$call" in *'"method":"tools/call"'*) ;; *) exit 13;; esac
        \\printf '%s' '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"native child"}]}}'
    ;
    var opened = try process.Connection.open(allocator, io, .{
        .argv = &.{ "/bin/sh", "-c", script, "fixture", "semicolon; $(literal)" },
        .cwd = temp.dir,
        .environment = &env,
    }, .{ .server = "fixture", .handshake_timeout_ms = 2000, .request_timeout_ms = 2000 });
    defer opened.deinit();
    var reply = try opened.client.callTool(allocator, "fixture", .{ .object = .{} });
    defer reply.deinit();
    try check.expectEqualStrings("native child", reply.content[0].get("text").?.string);
    try check.expectError(error.ConnectionClosed, opened.client.callTool(allocator, "fixture", .{ .object = .{} }));
}

test "outbound native MCP subprocess enforces a read deadline and sends bounded cancellation on the same stream" {
    if (comptime !supported) return error.SkipZigTest;
    const io = check.io;
    const allocator = check.allocator;
    var temp = check.tmpDir(.{});
    defer temp.cleanup();
    const script = startup ++
        \\IFS= read -r request || exit 8
        \\IFS= read -r cancellation || exit 9
        \\case "$cancellation" in *'"method":"notifications/cancelled"'*'"requestId":3'*) ;; *) exit 10;; esac
        \\printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{}}'
        \\IFS= read -r next || exit 11
        \\printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{"content":[{"type":"text","text":"following reply"}]}}'
        \\IFS= read -r stop
    ;
    var opened = try process.Connection.open(allocator, io, .{
        .argv = &.{ "/bin/sh", "-c", script },
        .cwd = temp.dir,
    }, .{ .server = "fixture", .handshake_timeout_ms = 2000, .request_timeout_ms = 150 });
    defer opened.deinit();
    try check.expectError(error.Timeout, opened.client.callTool(allocator, "fixture", .{ .object = .{} }));
    var result = try opened.client.callTool(allocator, "fixture", .{ .object = .{} });
    defer result.deinit();
    try check.expectEqualStrings("following reply", result.content[0].get("text").?.string);
}

test "outbound native MCP subprocess refuses relative executables and a child that immediately closes its input" {
    if (comptime !supported) return error.SkipZigTest;
    const io = check.io;
    const allocator = check.allocator;
    var temp = check.tmpDir(.{});
    defer temp.cleanup();
    const settings: client.Options = .{ .server = "fixture", .handshake_timeout_ms = 2000 };
    try check.expectError(error.SpawnFailed, process.Connection.open(allocator, io, .{
        .argv = &.{"sh"},
        .cwd = temp.dir,
    }, settings));
    try check.expectError(error.ConnectionClosed, process.Connection.open(allocator, io, .{
        .argv = &.{ "/bin/sh", "-c", "exit 0" },
        .cwd = temp.dir,
    }, settings));
}

test "outbound native MCP reports a clipped stderr tail only after whole-value redaction" {
    if (comptime !supported) return error.SkipZigTest;
    const Fixture = struct {
        seen_whole: std.atomic.Value(bool) = .init(false),
        stderr_count: usize = 0,
        detail: [64]u8 = undefined,
        size: usize = 0,
        clipped: bool = false,

        fn redact(context: ?*anyopaque, _: std.mem.Allocator, source: diagnostics.Source, value: std.json.Value) anyerror!std.json.Value {
            if (source != .stderr) return value;
            const state: *@This() = @ptrCast(@alignCast(context.?));
            if (value != .string) return error.BadDiagnostic;
            if (std.mem.eql(u8, value.string, "fixture bearer: fixture-sensitive-marker")) {
                state.seen_whole.store(true, .monotonic);
                return .{ .string = "[REDACTED]" };
            }
            return error.NoOtherLineExpected;
        }

        fn observe(context: ?*anyopaque, event: diagnostics.Event) anyerror!void {
            if (event.source != .stderr) return;
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.stderr_count += 1;
            const text = event.detail.reveal();
            if (text.len > state.detail.len) return error.OversizedDiagnostic;
            state.size = text.len;
            state.clipped = event.truncated;
            @memcpy(state.detail[0..text.len], text);
        }
    };
    const io = check.io;
    const allocator = check.allocator;
    var temp = check.tmpDir(.{});
    defer temp.cleanup();
    var fixture: Fixture = .{};
    const script = startup ++
        \\IFS= read -r call || exit 8
        \\printf '%s' 'fixture bearer: fixture-' >&2
        \\printf '%s\n' 'sensitive-marker' >&2
        \\printf '%s' 'never complete fixture-secret' >&2
        \\exit 0
    ;
    var opened = try process.Connection.open(allocator, io, .{ .argv = &.{ "/bin/sh", "-c", script }, .cwd = temp.dir, .max_stderr_bytes = 6 }, .{
        .server = "fixture",
        .request_timeout_ms = 2000,
        .diagnostics = .{ .observer = .{ .context = &fixture, .receive = Fixture.observe }, .redactor = .{ .context = &fixture, .apply = Fixture.redact } },
    });
    defer opened.deinit();
    try check.expectError(error.ConnectionClosed, opened.client.callTool(allocator, "fixture", .{ .object = .{} }));
    try check.expect(fixture.seen_whole.load(.monotonic) and fixture.clipped);
    try check.expectEqual(@as(usize, 1), fixture.stderr_count);
    try check.expectEqualStrings("ACTED]", fixture.detail[0..fixture.size]);
}

test "outbound native MCP isolates stderr, withholds overlong continuations and bounds terminal cleanup" {
    if (comptime !supported) return error.SkipZigTest;
    const Fixture = struct {
        captured: [128]u8 = undefined,
        size: usize = 0,
        count: usize = 0,

        fn redact(_: ?*anyopaque, _: std.mem.Allocator, _: diagnostics.Source, value: std.json.Value) anyerror!std.json.Value {
            return value;
        }

        fn observe(context: ?*anyopaque, event: diagnostics.Event) anyerror!void {
            if (event.source != .stderr) return;
            const state: *@This() = @ptrCast(@alignCast(context.?));
            const detail = event.detail.reveal();
            if (detail.len > state.captured.len) return error.OversizedDiagnostic;
            @memcpy(state.captured[0..detail.len], detail);
            state.size = detail.len;
            state.count += 1;
        }
    };
    const io = check.io;
    const allocator = check.allocator;
    var temp = check.tmpDir(.{});
    defer temp.cleanup();
    var fixture: Fixture = .{};
    const script = startup ++
        \\IFS= read -r call || exit 8
        \\printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"stderr frame"}]}}' >&2
        \\printf '%s\n' '-----BEGIN PRIVATE KEY-----' 'fixture-pem-body' '-----END PRIVATE KEY-----' >&2
        \\printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"stdout frame"}]}}'
        \\IFS= read -r next || exit 9
        \\trap '' TERM
        \\printf '%s' 'api_key="fixture-oversized' >&2
        \\printf '%040000d\n' 1 >&2
        \\printf '%s\n' 'fixture-unsafe-remainder' >&2
        \\exec 1>&-
        \\while IFS= read -r ignored; do :; done
    ;
    var opened = try process.Connection.open(allocator, io, .{ .argv = &.{ "/bin/sh", "-c", script }, .cwd = temp.dir, .max_stderr_bytes = 80 }, .{
        .server = "fixture",
        .request_timeout_ms = 2000,
        .diagnostics = .{ .observer = .{ .context = &fixture, .receive = Fixture.observe }, .redactor = .{ .context = null, .apply = Fixture.redact } },
    });
    defer opened.deinit();
    var result = try opened.client.callTool(allocator, "fixture", .{ .object = .{} });
    defer result.deinit();
    try check.expectEqualStrings("stdout frame", result.content[0].get("text").?.string);
    try check.expectEqual(@as(usize, 0), fixture.count);
    const start = std.Io.Clock.awake.now(io);
    try check.expectError(error.ConnectionClosed, opened.client.callTool(allocator, "fixture", .{ .object = .{} }));
    const elapsed = start.durationTo(std.Io.Clock.awake.now(io));
    try check.expect(elapsed.toMilliseconds() < 1500);
    try check.expectEqual(@as(usize, 1), fixture.count);
    const captured = fixture.captured[0..fixture.size];
    try check.expect(std.mem.endsWith(u8, captured, "[REDACTED] [overlong line omitted]"));
    try check.expect(std.mem.find(u8, captured, "fixture-") == null);
}

test "outbound native MCP timeout reports whole multiline stderr with a UTF-8 tail and leaves the channel usable" {
    if (comptime !supported) return error.SkipZigTest;
    const Fixture = struct {
        seen_group: std.atomic.Value(bool) = .init(false),
        unexpected: std.atomic.Value(bool) = .init(false),
        reported: usize = 0,

        fn redact(context: ?*anyopaque, _: std.mem.Allocator, source: diagnostics.Source, value: std.json.Value) anyerror!std.json.Value {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            if (source != .stderr) return value;
            if (value != .string or !std.mem.eql(u8, value.string, "{ \"token\": \"fixture-first\" +\n\"fixture-second\" }")) {
                state.unexpected.store(true, .monotonic);
                return error.UnsafeDiagnostic;
            }
            state.seen_group.store(true, .monotonic);
            return .{ .string = "éééb" };
        }

        fn observe(context: ?*anyopaque, event: diagnostics.Event) anyerror!void {
            if (event.source != .stderr) return;
            const state: *@This() = @ptrCast(@alignCast(context.?));
            if (event.truncated and std.mem.eql(u8, event.detail.reveal(), "ééb")) state.reported += 1;
        }
    };
    const io = check.io;
    const allocator = check.allocator;
    var temp = check.tmpDir(.{});
    defer temp.cleanup();
    var fixture: Fixture = .{};
    const script = startup ++
        \\IFS= read -r call || exit 8
        \\printf '%s\n' '{ "token": "fixture-first" +' '"fixture-second" }' >&2
        \\printf '%s' 'API_TOKEN=fixture-incomplete' >&2
        \\IFS= read -r cancellation || exit 9
        \\case "$cancellation" in *'"method":"notifications/cancelled"'*) ;; *) exit 10;; esac
        \\IFS= read -r next || exit 11
        \\printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{"content":[{"type":"text","text":"after timeout"}]}}'
        \\IFS= read -r stop
    ;
    var opened = try process.Connection.open(allocator, io, .{ .argv = &.{ "/bin/sh", "-c", script }, .cwd = temp.dir, .max_stderr_bytes = 6 }, .{
        .server = "fixture",
        .request_timeout_ms = 300,
        .diagnostics = .{ .observer = .{ .context = &fixture, .receive = Fixture.observe }, .redactor = .{ .context = &fixture, .apply = Fixture.redact } },
    });
    defer opened.deinit();
    try check.expectError(error.Timeout, opened.client.callTool(allocator, "fixture", .{ .object = .{} }));
    try check.expect(fixture.seen_group.load(.monotonic) and !fixture.unexpected.load(.monotonic));
    try check.expectEqual(@as(usize, 1), fixture.reported);
    var result = try opened.client.callTool(allocator, "fixture", .{ .object = .{} });
    defer result.deinit();
    try check.expectEqualStrings("after timeout", result.content[0].get("text").?.string);
}
