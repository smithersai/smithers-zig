const std = @import("std");
const builtin = @import("builtin");
const client = @import("client.zig");
const process = @import("client_process.zig");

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
