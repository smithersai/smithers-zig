//! Synthetic compatibility check using the pinned local Hub SQLite schema.
const std = @import("std");
const database = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const store = @import("store.zig");
const protocol = @import("protocol.zig");
const receipts = @import("receipt.zig");

pub fn run(allocator: std.mem.Allocator, io: std.Io, library_path: []const u8) !void {
    const Events = struct {
        fn notify(_: ?*anyopaque, _: database.WriteObserver.Event, _: database.DatabaseError) void {}
    };
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("sh fixture close failed: {s}", .{@errorName(err)});
    const client = connection.service();
    const definitions = [_][]const u8{
        "CREATE TABLE sandboxes (id TEXT PRIMARY KEY, json TEXT NOT NULL, updated_at INTEGER NOT NULL)",
        "CREATE TABLE changesets (id TEXT PRIMARY KEY, repo_key TEXT NOT NULL, stack_index INTEGER NOT NULL, json TEXT NOT NULL, created_at INTEGER NOT NULL)",
        "CREATE TABLE changeset_flow_journal (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        "CREATE TABLE user_usage (user_id TEXT NOT NULL, day_key TEXT NOT NULL, forks_today INTEGER NOT NULL, compute_minutes_today INTEGER NOT NULL, PRIMARY KEY (user_id, day_key))",
    };
    for (definitions) |definition| _ = try client.execute(allocator, io, definition, &.{}, null);
    const sandbox = "{\"id\":\"sb\",\"kind\":\"empty\",\"repo\":null,\"branch\":\"main\",\"isMain\":false,\"parentSandboxId\":null,\"ownerId\":\"person\",\"ownerLogin\":\"person\",\"status\":\"stopped\",\"headCommit\":null,\"commits\":[],\"lease\":{\"driver\":null,\"viewers\":[],\"acquiredAt\":null},\"createdAt\":100,\"updatedAt\":120,\"stopOperationId\":\"op\"}";
    const completion = "{\"sandboxId\":\"sb\",\"operationId\":\"op\",\"checkpointKind\":\"local\",\"checkpointId\":\"local:inert\",\"computeStopped\":true}";
    _ = try client.execute(allocator, io, "INSERT INTO sandboxes VALUES ('sb', ?1, 120)", &.{.{ .text = sandbox }}, null);
    _ = try client.execute(allocator, io, "INSERT INTO changeset_flow_journal VALUES ('sandbox-stop/receipt/op', ?1)", &.{.{ .text = completion }}, null);
    _ = try client.execute(allocator, io, "INSERT INTO user_usage VALUES ('person', '2026-12-11', 3, 21)", &.{}, null);
    _ = try client.execute(allocator, io, "INSERT INTO changesets VALUES ('second', 'owner/repo', 2, 'row-two', 10), ('first', 'owner/repo', 1, 'row-one', 20), ('foreign', 'owner/other', 0, 'foreign-row', 0)", &.{}, null);

    var writer: database.DurableWriter = .{ .client = client, .io = io, .allocator = allocator, .observer = .{ .context = null, .event = Events.notify } };
    const adapter: store.Sql = .{ .writer = &writer };
    const service = adapter.service();
    var results: std.heap.ArenaAllocator = .init(allocator);
    defer results.deinit();
    const arena = results.allocator();
    try service.probe(service.context, io);
    const raw = (try service.sandbox(service.context, arena, io, "sb")).?;
    const parsed = try protocol.decode(protocol.Sandbox, arena, raw);
    try std.testing.expectEqual(.stopped, parsed.value.status);
    try std.testing.expectEqual(@as(usize, 1), (try service.sandboxes(service.context, arena, io)).len);
    const saved = (try service.stop_receipt(service.context, arena, io, parsed.value.stopOperationId.?)).?;
    try std.testing.expectEqualStrings("local:inert", (try receipts.decode(arena, saved, "sb", "op")).checkpoint.checkpointId);
    const changes = try service.changesets(service.context, arena, io, "owner/repo");
    try std.testing.expectEqual(@as(usize, 2), changes.len);
    try std.testing.expectEqualStrings("row-one", changes[0]);
    try std.testing.expectEqualStrings("row-two", changes[1]);
    try std.testing.expectEqual(@as(u64, 21), (try service.usage(service.context, io, "person", "2026-12-11")).computeMinutesToday);
    try std.testing.expectEqual(@as(u64, 0), (try service.usage(service.context, io, "person", "2026-12-12")).forksToday);
    try std.testing.expect((try service.stop_receipt(service.context, arena, io, "unknown")) == null);
}
