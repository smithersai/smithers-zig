//! Disposable native roots, SQL rollback, and loopback cache composition fixtures.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const crypto = @import("../crypto.zig");
const host = @import("hosted_cache.zig");
const artifacts = @import("../artifacts.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const read_token = "fixture-native-cache-Read1";
const write_token = "fixture-native-cache-Write2";
const scope = "cache/orange";
const other_scope = "cache/purple";

pub fn sqliteConformance(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var library = try sqlite.Library.open(library_path);
    defer library.close();

    try temporary.dir.createDir(io, "cache", .fromMode(0o700));
    const root = try temporary.dir.openDir(io, "cache", .{ .follow_symlinks = false });
    defer root.close(io);
    const bind: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var socket = try bind.listen(io, .{});
    defer socket.deinit(io);
    var isolated_socket = try bind.listen(io, .{});
    defer isolated_socket.deinit(io);
    const dependencies: host.Dependencies = .{
        .io = io,
        .digest = .standard,
        .sqlite_library = &library,
        .root = root,
        .socket = &socket,
    };
    const reads = try crypto.Digest.standard.digest(read_token);
    const writes = try crypto.Digest.standard.digest(write_token);
    var config: host.Config = .{
        .authority = .{ .namespace = scope, .read_token_hash = &reads, .write_token_hash = &writes },
        .listener_options = .{ .request_timeout = .fromSeconds(5) },
    };
    const first = " { \"result\": true } ";
    const upload = "fixture content";
    const address = try crypto.Digest.standard.digest(upload);
    const cas_put = try std.fmt.allocPrint(allocator, "PUT /cas/{s} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer " ++ write_token ++
        "\r\nContent-Type: application/octet-stream\r\nContent-Length: {d}\r\n\r\n{s}", .{ &address, upload.len, upload });
    defer allocator.free(cas_put);
    const cas_get = try std.fmt.allocPrint(allocator, "GET /cas/{s} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer " ++ read_token ++ "\r\n\r\n", .{&address});
    defer allocator.free(cas_get);
    const action_put = try std.fmt.allocPrint(allocator, "PUT /ac/plan%2Ffixture HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer " ++ write_token ++
        "\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}", .{ first.len, first });
    defer allocator.free(action_put);
    const action_get = "GET /ac/plan%2Ffixture HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer " ++ read_token ++ "\r\n\r\n";
    {
        const owner = try host.Owner.open(allocator, dependencies, config);
        defer owner.close() catch |err| std.log.err("closing fixture cache: {t}", .{err});
        try expectReply(owner, io, allocator, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", 200, "{\"ok\":true}");
        try expectReply(owner, io, allocator, action_put, 201, "{\"keyDigest\":\"plan/fixture\"}");
        try expectReply(owner, io, allocator, cas_put, 201, "");
    }
    {
        const reopened = try host.Owner.open(allocator, dependencies, config);
        defer reopened.close() catch |err| std.log.err("closing reopened fixture cache: {t}", .{err});
        try expectReply(reopened, io, allocator, action_put, 200, "");
        try expectReply(reopened, io, allocator, cas_put, 200, "");
        try expectReply(reopened, io, allocator, action_get, 200, first);
        try expectReply(reopened, io, allocator, cas_get, 200, upload);

        config.authority.namespace = other_scope;
        var isolated_dependencies = dependencies;
        isolated_dependencies.socket = &isolated_socket;
        const isolated = try host.Owner.open(allocator, isolated_dependencies, config);
        defer isolated.close() catch |err| std.log.err("closing isolated fixture cache: {t}", .{err});
        try expectReply(isolated, io, allocator, action_get, 404, "");
        try expectReply(isolated, io, allocator, cas_get, 404, "");
        try expectReply(isolated, io, allocator, action_put, 201, "{\"keyDigest\":\"plan/fixture\"}");
        try expectReply(reopened, io, allocator, cas_get, 200, upload);

        var writer = makeWriter(reopened.connection.service(), allocator, io);
        try std.testing.expectError(error.CacheNamespaceMismatch, host.schema.install(&writer, other_scope));
        try std.testing.expectEqual(host.schema.Outcome.already_current, try host.schema.install(&writer, scope));
    }

    try testRollback(allocator, io, &library, root);
    try testPathRefusal(allocator, io, dependencies, config);

    var mismatched_socket = socket;
    mismatched_socket.socket.address = .{ .ip4 = .unspecified(0) };
    var mismatch = dependencies;
    mismatch.socket = &mismatched_socket;
    config.authority.namespace = "cache/refused-bind";
    try std.testing.expectError(error.InvalidConfiguration, host.Owner.open(allocator, mismatch, config));
    const refused_dir = try host.directoryName(.standard, config.authority.namespace);
    try std.testing.expectError(error.FileNotFound, root.statFile(io, &refused_dir, .{}));
}

fn testRollback(allocator: Allocator, io: Io, library: *const sqlite.Library, root: Io.Dir) !void {
    const Inject = struct {
        target: db.SqlClient,
        refused: bool = false,

        fn control(pointer: *anyopaque, runtime_io: Io, command: db.Command) db.DatabaseError!void {
            const state: *@This() = @ptrCast(@alignCast(pointer));
            return state.target.control(runtime_io, command);
        }

        fn execute(pointer: *anyopaque, work: Allocator, runtime_io: Io, command: []const u8, args: []const db.Value, sink: ?db.RowSink) db.DatabaseError!u64 {
            const state: *@This() = @ptrCast(@alignCast(pointer));
            if (std.mem.startsWith(u8, command, "CREATE TRIGGER smithers_build_cache_entry_validate_update")) {
                state.refused = true;
                return error.DatabaseIo;
            }
            return state.target.execute(work, runtime_io, command, args, sink);
        }
    };

    var path: [std.fs.max_path_bytes]u8 = undefined;
    const used = try root.realPath(io, &path);
    const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/rollback.sqlite", .{path[0..used]}, 0);
    defer allocator.free(filename);
    var connection = try sqlite.Connection.open(library, io, filename, .{ .no_follow = true });
    defer connection.close() catch |err| std.log.err("closing rollback fixture: {t}", .{err});
    const client = connection.service();
    var injected: Inject = .{ .target = client };
    var broken = makeWriter(.{
        .context = &injected,
        .vtable = &.{ .control = Inject.control, .execute = Inject.execute },
        .dialect = .sqlite,
    }, allocator, io);
    try std.testing.expectError(error.DatabaseIo, host.schema.install(&broken, scope));
    try std.testing.expect(injected.refused);
    try expectScalar(client, allocator, io, "PRAGMA user_version", 0);
    try expectScalar(client, allocator, io, "PRAGMA application_id", 0);
    try expectScalar(client, allocator, io, "SELECT COUNT(*) FROM sqlite_schema", 0);

    var writer = makeWriter(client, allocator, io);
    try std.testing.expectEqual(host.schema.Outcome.installed, try host.schema.install(&writer, scope));
    try expectScalar(client, allocator, io, "PRAGMA user_version", host.schema.version);
    // Simulate an owned migration-1 cache and verify that applying migration 2
    // leaves the existing result and original wire byte sequence intact.
    _ = try client.execute(allocator, io, "INSERT INTO smithers_build_cache_entry(key_digest, entry_json, result_json) VALUES ('old', ' true ', 'true')", &.{}, null);
    _ = try client.execute(allocator, io, "DROP TRIGGER smithers_build_cache_entry_validate_insert", &.{}, null);
    _ = try client.execute(allocator, io, "DROP TRIGGER smithers_build_cache_entry_validate_update", &.{}, null);
    _ = try client.execute(allocator, io, "PRAGMA user_version = 1", &.{}, null);
    try std.testing.expectEqual(host.schema.Outcome.upgraded, try host.schema.install(&writer, scope));
    try expectScalar(client, allocator, io, "SELECT length(entry_json) FROM smithers_build_cache_entry WHERE key_digest='old'", 6);
    _ = try client.execute(allocator, io, "DROP TRIGGER smithers_build_cache_entry_validate_update", &.{}, null);
    try std.testing.expectError(error.InvalidCacheSchema, host.schema.install(&writer, scope));
}

fn testPathRefusal(allocator: Allocator, io: Io, deps: host.Dependencies, base: host.Config) !void {
    var config = base;
    config.authority.namespace = "cache/linked";
    const dir_name = try host.directoryName(deps.digest, config.authority.namespace);
    try deps.root.createDir(io, &dir_name, .fromMode(0o700));
    const mount = try deps.root.openDir(io, &dir_name, .{ .follow_symlinks = false });
    defer mount.close(io);
    try deps.root.writeFile(io, .{ .sub_path = "outside", .data = "untouched" });
    try mount.symLink(io, "../outside", host.database_filename, .{});
    try std.testing.expectError(error.InvalidStorageFile, host.Owner.open(allocator, deps, config));
    var linked_path: [std.fs.max_path_bytes]u8 = undefined;
    const linked_len = try mount.realPath(io, &linked_path);
    const linked_db = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}", .{ linked_path[0..linked_len], host.database_filename }, 0);
    defer allocator.free(linked_db);
    try std.testing.expectError(error.DatabaseIo, sqlite.Connection.open(deps.sqlite_library, io, linked_db, .{ .create = false, .no_follow = true }));
    try mount.deleteFile(io, host.database_filename);
    const outside = try deps.root.openFile(io, "outside", .{ .mode = .read_write, .follow_symlinks = false });
    defer outside.close(io);
    try outside.setPermissions(io, .fromMode(0o600));
    try deps.root.hardLink("outside", mount, host.database_filename, io, .{});
    try std.testing.expectError(error.InvalidStorageFile, host.Owner.open(allocator, deps, config));
    try mount.deleteFile(io, host.database_filename);
    try mount.symLink(io, "../outside", host.database_filename ++ "-journal", .{});
    try std.testing.expectError(error.InvalidStorageFile, host.Owner.open(allocator, deps, config));
    const sentinel = try deps.root.readFileAlloc(io, "outside", allocator, .limited(32));
    defer allocator.free(sentinel);
    try std.testing.expectEqualStrings("untouched", sentinel);

    config.authority.namespace = "cache/unowned";
    const unowned_name = try host.directoryName(deps.digest, config.authority.namespace);
    try deps.root.createDir(io, &unowned_name, .fromMode(0o700));
    const unowned = try deps.root.openDir(io, &unowned_name, .{ .follow_symlinks = false });
    defer unowned.close(io);
    var raw_path: [std.fs.max_path_bytes]u8 = undefined;
    const bytes = try unowned.realPath(io, &raw_path);
    const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}", .{ raw_path[0..bytes], host.database_filename }, 0);
    defer allocator.free(filename);
    (try unowned.createFile(io, host.database_filename, .{ .exclusive = true, .permissions = .fromMode(0o600) })).close(io);
    {
        var external = try sqlite.Connection.open(deps.sqlite_library, io, filename, .{ .create = false, .no_follow = true });
        defer external.close() catch |err| std.log.err("closing unowned fixture: {t}", .{err});
        _ = try external.service().execute(allocator, io, "CREATE TABLE unrelated(data TEXT)", &.{}, null);
    }
    try std.testing.expectError(error.InvalidCacheSchema, host.Owner.open(allocator, deps, config));
    var external = try sqlite.Connection.open(deps.sqlite_library, io, filename, .{ .create = false, .no_follow = true });
    defer external.close() catch |err| std.log.err("closing unchanged fixture: {t}", .{err});
    try expectScalar(external.service(), allocator, io, "SELECT COUNT(*) FROM sqlite_schema", 1);
    try expectScalar(external.service(), allocator, io, "PRAGMA application_id", 0);
}

fn makeWriter(client: db.SqlClient, allocator: Allocator, io: Io) db.DurableWriter {
    const Observe = struct {
        fn event(_: ?*anyopaque, _: db.WriteObserver.Event, err: db.DatabaseError) void {
            std.log.err("hosted cache migration fixture observer: {t}", .{err});
        }
    };
    return .{ .client = client, .io = io, .allocator = allocator, .observer = .{ .context = null, .event = Observe.event } };
}

fn expectReply(owner: *host.Owner, io: Io, allocator: Allocator, wire: []const u8, status: u16, body: []const u8) !void {
    var serving = try io.concurrent(host.Owner.serveOne, .{owner});
    defer _ = serving.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("hosted cache HTTP fixture: {t}", .{err}),
    };
    const peer = try owner.address().connect(io, .{ .mode = .stream });
    defer peer.close(io);
    var out_buffer: [512]u8 = undefined;
    var out = peer.writer(io, &out_buffer);
    try out.interface.writeAll(wire);
    try out.interface.flush();
    var in_buffer: [512]u8 = undefined;
    var input = peer.reader(io, &in_buffer);
    const reply = try input.interface.allocRemaining(allocator, .limited(4096));
    defer allocator.free(reply);
    try serving.await(io);
    const head_end = std.mem.find(u8, reply, "\r\n\r\n") orelse return error.TestMissingResponseHead;
    var status_buffer: [32]u8 = undefined;
    const expected = try std.fmt.bufPrint(&status_buffer, "HTTP/1.1 {d} ", .{status});
    try std.testing.expect(std.mem.startsWith(u8, reply, expected));
    try std.testing.expect(std.mem.find(u8, reply[0..head_end], "Smithers-Cache-Contract: result-only-v1") != null);
    try std.testing.expectEqualStrings(body, reply[head_end + 4 ..]);
}

fn expectScalar(client: db.SqlClient, allocator: Allocator, io: Io, query: []const u8, expected: i64) !void {
    const Scalar = struct {
        value: ?i64 = null,
        fn row(pointer: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const result: *@This() = @ptrCast(@alignCast(pointer orelse return error.InvalidStatement));
            if (result.value != null or fields.len != 1 or fields[0].value != .integer) return error.InvalidStatement;
            result.value = fields[0].value.integer;
        }
    };
    var result: Scalar = .{};
    _ = try client.execute(allocator, io, query, &.{}, .{ .context = &result, .row = Scalar.row });
    try std.testing.expectEqual(@as(?i64, expected), result.value);
}
