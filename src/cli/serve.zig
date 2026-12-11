//! Opens the read-only native control gateway for an existing SQLite workspace.
const std = @import("std");
const smithers = @import("smithers");

const Arguments = struct {
    state: []const u8,
    sqlite_library: []const u8,
    options: smithers.gateway.Options,

    fn parse(args: []const []const u8) !Arguments {
        var state: ?[]const u8 = null;
        var library: ?[]const u8 = null;
        var host: ?[]const u8 = null;
        var port: ?[]const u8 = null;
        var network = false;
        var index: usize = 0;
        while (index < args.len) {
            const option = args[index];
            index += 1;
            if (std.mem.eql(u8, option, "--listen")) {
                if (network) return error.InvalidArguments;
                network = true;
                continue;
            }
            const flags = [_][]const u8{ "--state", "--sqlite-library", "--host", "--port" };
            const fields = [_]*?[]const u8{ &state, &library, &host, &port };
            const field = selected: {
                for (flags, fields) |flag, field| {
                    if (std.mem.eql(u8, option, flag)) break :selected field;
                }
                return error.InvalidArguments;
            };
            if (field.* != null or index == args.len or args[index].len == 0 or std.mem.startsWith(u8, args[index], "--")) return error.InvalidArguments;
            field.* = args[index];
            index += 1;
        }
        return .{
            .state = state orelse return error.MissingStatePath,
            .sqlite_library = library orelse return error.MissingSqliteLibrary,
            .options = .{
                .host = host orelse "127.0.0.1",
                .port = if (port) |value| try std.fmt.parseInt(u16, value, 10) else 3000,
                .listen = network,
            },
        };
    }
};

pub fn run(init: std.process.Init, output: *std.Io.Writer, version: []const u8, args: []const []const u8) !u8 {
    var arguments = try Arguments.parse(args);
    const io = init.io;
    const allocator = init.gpa;
    const digest: smithers.crypto.Digest = .standard;
    const clock: smithers.run_store.Clock = .{ .context = null, .now_ms = now };
    const credential = init.environ_map.get("SMITHERS_TOKEN") orelse "";
    var bearer = if (credential.len == 0) null else try smithers.control.BearerAuthenticator.init(credential, .{ .id = "gateway", .kind = "bearer" }, true, digest, clock);
    if (bearer) |*auth| arguments.options.authorizer = .{ .context = auth, .accept = authorize };
    if (arguments.options.bindRefusal(false)) |refusal| return refused(output, refusal);

    var library = try smithers.sqlite.Library.open(arguments.sqlite_library);
    defer library.close();
    const path = try allocator.dupeSentinel(u8, arguments.state, 0);
    defer allocator.free(path);
    var connection = try smithers.sqlite.Connection.open(&library, io, path, .{ .read_only = true });
    defer connection.close() catch |err| std.log.err("gateway SQLite connection close failed: {t}", .{err});
    var writer: smithers.database.DurableWriter = .{
        .client = connection.service(),
        .io = io,
        .allocator = allocator,
        .observer = .{ .context = null, .event = databaseFailure },
    };
    const schema_checks = [_][]const u8{
        "SELECT id, revision, payload FROM smithers_native_state LIMIT 0",
        "SELECT run_id, seq FROM flows_journal_events LIMIT 0",
        "SELECT run_id, seq FROM flows_journal_checkpoints LIMIT 0",
    };
    for (schema_checks) |sql| try writer.query(sql, &.{}, .{ .context = null, .row = noRows });
    const snapshots: smithers.engine_store_sql.SqlStore = .{ .writer = &writer };
    var fence: smithers.journal.NativeConsensus = .{ .digest = digest };
    var history: smithers.journal.SqliteStore = .{ .writer = &writer, .consensus = fence.service() };
    defer history.deinit() catch |err| std.log.err("gateway journal close failed: {t}", .{err});
    const catalog: smithers.control.SqlCatalog = .{ .writer = &writer, .digest = digest };
    var control: smithers.control.Mount = .{
        .service = .{
            .store = .{ .allocator = allocator, .io = io, .backend = snapshots.service(), .digest = digest, .clock = clock },
            .catalog = catalog.service(),
        },
        .authenticator = if (bearer) |*auth| auth.service() else .{ .context = null, .authenticate = anonymous },
        .watch_service = .{ .source = .{ .io = io, .store = history.service(), .redactor = .structural, .digest = digest }, .catalog = catalog.service() },
    };
    var root: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len = try std.Io.Dir.cwd().realPath(io, &root);
    const workspace_hash = try digest.digest(root[0..len]);
    var random: [16]u8 = undefined;
    try io.randomSecure(&random);
    const id = std.fmt.bytesToHex(random, .lower);
    const gateway = switch (try smithers.gateway.Gateway.init(arguments.options, .{
        .workspace_hash = &workspace_hash,
        .gateway_id = &id,
        .protocol_version = "1",
        .version = version,
    }, control.mounts())) {
        .ready => |server| server,
        .refused => |failure| return refused(output, failure),
    };
    var server = switch (try smithers.gateway.http.Server.listen(io, gateway, .{ .observer = .{ .context = null, .failed = requestFailure } })) {
        .ready => |server| server,
        .refused => |failure| return refused(output, failure),
    };
    defer server.close(io);
    try output.print("smithers-zig serve listening on http://{f}\n", .{server.address()});
    try output.flush();
    try server.run(allocator, io, 8);
    return 0;
}

fn refused(output: *std.Io.Writer, failure: smithers.gateway.GatewayError) !u8 {
    try output.print("{s}\n", .{failure.message});
    return 2;
}

fn authorize(context: ?*anyopaque, io: std.Io, request: smithers.gateway.Request, _: smithers.gateway.Route, _: smithers.gateway.route.Scope) error{Canceled}!bool {
    const bearer: *const smithers.control.BearerAuthenticator = @ptrCast(@alignCast(context orelse return false));
    try io.checkCancel();
    return bearer.verifies(request.authorization) catch |err| {
        std.log.warn("gateway bearer verification failed: {t}", .{err});
        return false;
    };
}

fn anonymous(_: ?*const anyopaque, _: std.mem.Allocator, io: std.Io, _: smithers.control.auth.Call) smithers.control.auth.AuthError!smithers.control.protocol.Access {
    try io.checkCancel();
    return .{ .principal = .{ .actor = .{ .id = "loopback", .kind = "anonymous" }, .stamped_at = 0 }, .sees_all_runs = true };
}

fn now(_: ?*anyopaque, io: std.Io) i64 {
    return std.Io.Clock.real.now(io).toMilliseconds();
}

fn noRows(_: ?*anyopaque, _: []const smithers.database.Field) smithers.database.DatabaseError!void {
    return error.Schema;
}

fn databaseFailure(_: ?*anyopaque, event: smithers.database.WriteObserver.Event, err: smithers.database.DatabaseError) void {
    std.log.warn("gateway database {t} {t}", .{ event, err });
}

fn requestFailure(_: ?*anyopaque, stage: smithers.gateway.http.Stage, err: anyerror) void {
    std.log.warn("gateway HTTP {t} {t}", .{ stage, err });
}
