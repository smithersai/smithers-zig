//! Control's durable cancel operation over the selected system SQLite library.
const std = @import("std");
const database = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const engine_store = @import("../engine_store_sql.zig");
const run_store = @import("../run_store.zig");
const journal = @import("../journal.zig");
const gateway = @import("../gateway.zig");
const control = @import("../control.zig");
const cancel = @import("cancel.zig");
const catalog = @import("sql_catalog.zig");
const protocol = @import("protocol.zig");

pub fn sqliteConformance(allocator: std.mem.Allocator, io: std.Io, library_path: []const u8) !void {
    const Fixture = struct {
        const actor: protocol.Actor = .{ .id = "launch-fixture", .kind = "user" };
        const owner: run_store.OwnerId = .{ .host_id = "host-fixture", .pid = 1, .nonce = "owner-fixture" };
        const Statement = struct { bytes: []const u8 };
        stamp: i64 = 150,
        body: []const u8 = "",
        output: [2048]u8 = undefined,
        count: usize = 0,

        fn now(context: ?*anyopaque, _: std.Io) i64 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            return fixture.stamp;
        }
        fn event(_: ?*anyopaque, _: database.WriteObserver.Event, _: database.DatabaseError) void {}
        fn sql(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            const statement: *const Statement = @ptrCast(@alignCast(context.?));
            _ = try tx.execute(statement.bytes, &.{}, null);
        }
        fn read(context: ?*anyopaque, _: std.Io, buffer: []u8) gateway.BodyError!usize {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            const count = @min(fixture.body.len, buffer.len);
            @memcpy(buffer[0..count], fixture.body[0..count]);
            fixture.body = fixture.body[count..];
            return count;
        }
        fn send(context: ?*anyopaque, _: std.Io, reply: gateway.Reply) !void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            try std.testing.expectEqual(.ok, reply.status);
            if (reply.body.len > fixture.output.len) return error.ResponseTooLarge;
            @memcpy(fixture.output[0..reply.body.len], reply.body);
            fixture.count = reply.body.len;
        }
    };
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("cancel fixture close failed: {t}", .{err});
    var writer: database.DurableWriter = .{
        .client = connection.service(),
        .io = io,
        .allocator = allocator,
        .observer = .{ .context = null, .event = Fixture.event },
    };
    var fixture: Fixture = .{};
    const backing: engine_store.SqlStore = .{ .writer = &writer };
    try backing.initialize();
    var consensus: journal.NativeConsensus = .{ .digest = .standard };
    var history: journal.SqliteStore = .{ .writer = &writer, .consensus = consensus.service() };
    try history.initialize();
    defer history.deinit() catch |err| std.log.err("cancel fixture journal close failed: {t}", .{err});
    const source: journal.Journal = .{ .io = io, .store = history.service(), .redactor = .structural, .digest = .standard };
    const store: run_store.RunStore = .{
        .allocator = allocator,
        .io = io,
        .backend = backing.service(),
        .digest = .standard,
        .clock = .{ .context = &fixture, .now_ms = Fixture.now },
    };
    const service: cancel.Service = .{ .history = &history, .redactor = .structural, .store = store };
    try service.initialize();
    try store.createLaunched("run", "{}", .{ .sequence = 7, .actor = Fixture.actor });
    try store.create("legacy", "{}");
    try std.testing.expectEqual(.activated, try store.claimAndOwn("run", .{}, Fixture.owner, 150, null));

    var access: protocol.Access = .{ .principal = .{ .actor = Fixture.actor, .stamped_at = 1 } };
    var input: cancel.Request = .{ .run_id = "run", .key = "mutation-fixture", .reason = "fixture request" };
    access.principal.actor.kind = "service";
    const foreign = (try service.request(allocator, io, access, input)).fail;
    try std.testing.expect(foreign == .RunNotFound);
    access.principal.actor.kind = "user";
    input.run_id = "legacy";
    try std.testing.expect((try service.request(allocator, io, access, input)).fail == .RunNotFound);
    input.run_id = "run";

    var abort_append: Fixture.Statement = .{ .bytes = "CREATE TRIGGER fixture_rollback BEFORE INSERT ON flows_journal_events " ++
        "WHEN NEW.event_type = 'control.run.cancel-requested' BEGIN SELECT RAISE(ABORT, 'fixture'); END" };
    try writer.write(.{ .context = &abort_append, .run = Fixture.sql });
    try std.testing.expect((try service.request(allocator, io, access, input)).fail == .PersistenceError);
    var rolled_back = try store.get("run");
    defer rolled_back.deinit();
    try std.testing.expect(rolled_back.row().cancelRequestedAtMs == null);
    try std.testing.expect((try source.head("run")).max_seq == null);

    var drop_trigger: Fixture.Statement = .{ .bytes = "DROP TRIGGER fixture_rollback" };
    try writer.write(.{ .context = &drop_trigger, .run = Fixture.sql });
    var authenticate = try control.BearerAuthenticator.init("credential-fixture", Fixture.actor, false, .standard, store.clock);
    const rows: catalog.SqlCatalog = .{ .writer = &writer, .digest = .standard };
    var mount: control.Mount = .{
        .service = .{ .store = store, .catalog = rows.service() },
        .authenticator = authenticate.service(),
        .cancel_service = service.port(),
    };
    const server = (try gateway.Gateway.init(.{}, .{
        .workspace_hash = "fixture",
        .gateway_id = "fixture",
        .protocol_version = "1",
        .version = "1",
    }, mount.mounts())).ready;
    fixture.body =
        "{\"_tag\":\"Request\",\"id\":\"r\",\"tag\":\"Cancel\",\"headers\":[],\"payload\":" ++
        "{\"runId\":\"run\",\"idempotencyKey\":\"mutation-fixture\",\"reason\":\"fixture request\"," ++
        "\"principal\":{\"id\":\"forged-fixture\",\"kind\":\"other\",\"stampedAt\":0}}}\n";
    try server.handle(allocator, io, .{
        .method = .POST,
        .target = "/rpc",
        .host = "localhost",
        .authorization = "Bearer credential-fixture",
        .body = .{ .context = &fixture, .read = Fixture.read },
    }, .{ .context = &fixture, .send = Fixture.send });
    try std.testing.expect(std.mem.indexOf(u8, fixture.output[0..fixture.count], "\"_tag\":\"Accepted\"") != null);
    fixture.stamp = 160;
    access.principal.stamped_at = 2;
    try std.testing.expectEqual(.Accepted, (try service.request(allocator, io, access, input)).receipt);
    input.reason = "changed reason";
    try std.testing.expectEqual(.Conflict, (try service.request(allocator, io, access, input)).receipt);
    input.key = "new-key";
    try std.testing.expectEqual(.Accepted, (try service.request(allocator, io, access, input)).receipt);

    var current = try store.get("run");
    defer current.deinit();
    try std.testing.expectEqual(@as(?i64, 150), current.row().cancelRequestedAtMs);
    try std.testing.expectEqual(.running, current.row().snapshot.status);
    var events = try source.entries(allocator, .{ .run_id = "run", .limit = 10 });
    defer events.deinit();
    try std.testing.expectEqual(@as(usize, 1), events.entries.len);
    try std.testing.expectEqualStrings("control.run.cancel-requested", events.entries[0].event_type);
    try std.testing.expect(std.mem.indexOf(u8, events.entries[0].payload_json, "launch-fixture") != null);
    try std.testing.expect(std.mem.indexOf(u8, events.entries[0].payload_json, "forged-fixture") == null);
    try std.testing.expect(std.mem.indexOf(u8, events.entries[0].payload_json, "changed reason") == null);
    try std.testing.expectEqual(.transitioned, try store.transitionOwned("run", Fixture.owner, .cancelled, null, .cancel_present));
    const settled = (try service.request(allocator, io, access, input)).receipt;
    try std.testing.expectEqual(.cancelled, settled.Terminal);
}
