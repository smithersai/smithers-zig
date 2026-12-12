//! Disposable SQLite fixtures for Electric's row and resume transaction.
const std = @import("std");
const database = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const local = @import("sqlite.zig");
const batch = @import("batch.zig");
const driver = @import("client.zig");
const progressive = @import("progressive.zig");
const tracker = @import("snapshot_tracker.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = batch.Json;
const shape_id = "notes:fixture";
const schema: local.Schema = .{ .readonly = validateRow, .key = keyOf };
const observer: database.WriteObserver = .{ .context = null, .event = observe };
const initial = driver.Position{ .handle = "fixture-shape", .offset = "10_1", .cursor = "resume-a" };
const later = driver.Position{ .handle = "fixture-shape", .offset = "10_2", .cursor = "resume-b" };

pub fn conformance(allocator: Allocator, io: Io, library_path: []const u8) !void {
    try durable(allocator, io, library_path);
    try limitsAndOrdering(allocator, io, library_path);
    try taggedMembership(allocator, io, library_path);
    try progressiveSubset(allocator, io, library_path);
    try onDemandSnapshots(allocator, io, library_path);
    try liveWatcher(allocator, io, library_path);
    try continuousWatcher(allocator, io, library_path);
    try continuousProgressive(allocator, io, library_path);
    try eventStreamWatcher(allocator, io, library_path);
    try subsetPost(allocator, io, library_path);
}

pub fn durable(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const filename = try fixturePath(allocator, io, temp.dir);
    defer allocator.free(filename);

    {
        var a = try sqlite.Connection.open(&library, io, filename, .{});
        defer close(&a);
        var b = try sqlite.Connection.open(&library, io, filename, .{});
        defer close(&b);
        var writer_a: database.DurableWriter = .{ .client = a.service(), .io = io, .allocator = allocator, .observer = observer };
        var writer_b: database.DurableWriter = .{ .client = b.service(), .io = io, .allocator = allocator, .observer = observer };
        const store_a = try local.Store.init(&writer_a, shape_id, 1, schema, .{});
        const store_b = try local.Store.init(&writer_b, shape_id, 1, schema, .{});
        try store_a.initialize(io);
        try store_b.initialize(io);
        try expectState(&store_b, allocator, io, 0, null, &.{});
        try apply(
            &store_a,
            allocator,
            io,
            0,
            initial,
            true,
            "[{\"key\":\"wire/b\",\"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"b\",\"n\":2}}," ++
                "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"a\",\"n\":1,\"text\":\"preserve\"}}]",
        );
        try expectState(&store_b, allocator, io, 1, initial, &.{
            .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":1,\"text\":\"preserve\"}" },
            .{ .key = "s:b", .wire_key = "wire/b", .json = "{\"id\":\"b\",\"n\":2}" },
        });
        const stale = store_b.store();
        try std.testing.expect(!try stale.commit(stale.context, io, 0, .reset));

        const changes = "[{\"key\":\"wire/a\",\"headers\":{\"operation\":\"update\"},\"value\":{\"id\":\"a\",\"n\":3}}," ++
            "{\"key\":\"wire/b\",\"headers\":{\"operation\":\"delete\"},\"value\":{\"id\":\"b\"}}]";
        // Failure after row statements succeed must roll back the entire receipt.
        try execute(&writer_a, "CREATE TRIGGER fixture_cursor BEFORE UPDATE ON smithers_electric_shape " ++
            "WHEN NEW.offset='10_2' BEGIN SELECT RAISE(ABORT,'synthetic cursor failure'); END");
        try std.testing.expectError(error.Constraint, apply(&store_a, allocator, io, 1, later, false, changes));
        try expectState(&store_b, allocator, io, 1, initial, &.{
            .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":1,\"text\":\"preserve\"}" },
            .{ .key = "s:b", .wire_key = "wire/b", .json = "{\"id\":\"b\",\"n\":2}" },
        });
        try execute(&writer_a, "DROP TRIGGER fixture_cursor");
        try apply(&store_a, allocator, io, 1, later, false, changes);
        try expectState(&store_b, allocator, io, 2, later, &.{
            .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":3,\"text\":\"preserve\"}" },
        });
        try std.testing.expect(!try stale.commit(stale.context, io, 1, .reset));

        const first = try local.Store.init(&writer_a, "notes:race", 1, schema, .{});
        const second = try local.Store.init(&writer_b, "notes:race", 1, schema, .{});
        try first.initialize(io);
        const winning_receipts: [2]driver.Update = .{
            .{ .apply = .{ .position = initial, .info = .{ .up_to_date = true }, .first = true, .messages = &.{} } },
            .{ .apply = .{ .position = later, .info = .{ .up_to_date = true }, .first = true, .messages = &.{} } },
        };
        var racing = try io.concurrent(local.Store.commit, .{ &first, io, 0, winning_receipts[0] });
        defer if (racing.any_future != null) {
            if (racing.cancel(io)) |_| {} else |err| switch (err) {
                error.Canceled => {},
                else => std.log.err("Electric competing commit: {t}", .{err}),
            }
        };
        const second_won = try second.commit(io, 0, winning_receipts[1]);
        const first_won = try racing.await(io);
        try std.testing.expect(first_won != second_won);
        try expectState(&first, allocator, io, 1, if (first_won) initial else later, &.{});
    }

    {
        var reopened = try sqlite.Connection.open(&library, io, filename, .{ .create = false });
        defer close(&reopened);
        var writer: database.DurableWriter = .{ .client = reopened.service(), .io = io, .allocator = allocator, .observer = observer };
        const original = try local.Store.init(&writer, shape_id, 1, schema, .{});
        try original.initialize(io);
        try expectState(&original, allocator, io, 2, later, &.{
            .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":3,\"text\":\"preserve\"}" },
        });
        const upgraded = try local.Store.init(&writer, shape_id, 2, schema, .{});
        try execute(&writer, "CREATE TRIGGER fixture_upgrade BEFORE UPDATE ON smithers_electric_shape " ++
            "WHEN NEW.schema_version=2 BEGIN SELECT RAISE(ABORT,'synthetic upgrade failure'); END");
        try std.testing.expectError(error.Constraint, upgraded.initialize(io));
        try expectState(&original, allocator, io, 2, later, &.{
            .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":3,\"text\":\"preserve\"}" },
        });
        try execute(&writer, "DROP TRIGGER fixture_upgrade");
        try upgraded.initialize(io);
        try expectState(&upgraded, allocator, io, 3, null, &.{});
        try std.testing.expectError(error.SchemaVersionMismatch, original.initialize(io));
        try std.testing.expect(!try original.commit(io, 3, .reset));

        try apply(
            &upgraded,
            allocator,
            io,
            3,
            initial,
            true,
            "[{\"key\":\"wire/c\",\"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"c\",\"n\":6}}]",
        );
        const facade = upgraded.store();
        var state: std.heap.ArenaAllocator = .init(allocator);
        defer state.deinit();
        const snapshot = try facade.load(facade.context, state.allocator(), io);
        try std.testing.expectEqual(@as(u64, 4), snapshot.revision);
        try std.testing.expectEqualDeep(initial, snapshot.position.?);
        const empty = driver.Update{ .apply = .{ .position = later, .first = false, .messages = &.{}, .info = .{ .up_to_date = true } } };
        try std.testing.expect(try facade.commit(facade.context, io, 4, empty));
        try std.testing.expect(try facade.commit(facade.context, io, 5, .reset));
        try expectState(&upgraded, allocator, io, 6, null, &.{});
    }

    var reopened = try sqlite.Connection.open(&library, io, filename, .{ .create = false });
    defer close(&reopened);
    var writer: database.DurableWriter = .{ .client = reopened.service(), .io = io, .allocator = allocator, .observer = observer };
    const reset = try local.Store.init(&writer, shape_id, 2, schema, .{});
    try reset.initialize(io);
    try expectState(&reset, allocator, io, 6, null, &.{});
}

pub fn limitsAndOrdering(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const filename = try fixturePath(allocator, io, temp.dir);
    defer allocator.free(filename);
    var connection = try sqlite.Connection.open(&library, io, filename, .{});
    defer close(&connection);
    var writer: database.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
    const local_store = try local.Store.init(&writer, shape_id, 1, schema, .{
        .messages = 6,
        .key_bytes = 20,
        .batch_key_bytes = 60,
        .collection_rows = 2,
    });
    const independent = try local.Store.init(&writer, "notes:other-host", 1, schema, .{});
    try local_store.initialize(io);
    try independent.initialize(io);

    const good = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"a\",\"n\":1,\"text\":\"before\"}}";
    const patch = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"update\"},\"value\":{\"id\":\"a\",\"n\":2}}";
    const remove = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"delete\"},\"value\":{\"id\":\"a\"}}";
    const replace = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"a\",\"n\":3}}";
    try apply(&local_store, allocator, io, 0, initial, true, "[" ++ good ++ "," ++ patch ++ "," ++ remove ++ "," ++ replace ++ "]");
    try expectState(&local_store, allocator, io, 1, initial, &.{
        .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":3}" },
    });
    try expectState(&independent, allocator, io, 0, null, &.{});
    const unknown = "{\"key\":\"wire/b\",\"headers\":{\"operation\":\"update\"},\"value\":{\"id\":\"b\",\"n\":6}}";
    const invalid = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"update\"},\"value\":{\"id\":\"a\",\"n\":\"bad\"}}";
    const overlong = "{\"key\":\"wire/234567890123456789\",\"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"z\",\"n\":1}}";
    const crowded = "{\"key\":\"wire/123456789abcd\",\"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"123456789abcd\",\"n\":1}}";
    const tag = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"update\",\"tags\":[\"x\"]},\"value\":{\"id\":\"a\",\"n\":3}}";
    const move = "{\"headers\":{\"event\":\"move-out\",\"patterns\":[{\"pos\":0,\"value\":\"tag\"}]}}";
    for ([_]struct { error_expected: local.Error, messages: []const u8 }{
        .{ .error_expected = error.MissingRow, .messages = "[" ++ patch ++ "," ++ unknown ++ "]" },
        .{ .error_expected = error.InvalidRow, .messages = "[" ++ patch ++ "," ++ invalid ++ "]" },
        .{ .error_expected = error.ReceiptTooLarge, .messages = "[" ++ patch ++ "," ++ overlong ++ "]" },
        .{ .error_expected = error.ReceiptTooLarge, .messages = "[" ++ crowded ++ "," ++ crowded ++ "]" },
        .{ .error_expected = error.UnsupportedShape, .messages = "[" ++ patch ++ "," ++ tag ++ "]" },
        .{ .error_expected = error.UnsupportedShape, .messages = "[" ++ patch ++ "," ++ move ++ "]" },
    }) |fixture| {
        try std.testing.expectError(fixture.error_expected, apply(&local_store, allocator, io, 1, later, false, fixture.messages));
        try expectState(&local_store, allocator, io, 1, initial, &.{
            .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":3}" },
        });
    }

    const stale = driver.Update{ .apply = .{ .position = later, .first = false, .messages = &.{.null}, .info = .{} } };
    try std.testing.expect(!try local_store.commit(io, 0, stale));

    // A failure while installing a reset preserves the last accepted rows too.
    try execute(&writer, "CREATE TRIGGER fixture_reset BEFORE UPDATE ON smithers_electric_shape " ++
        "WHEN NEW.handle IS NULL BEGIN SELECT RAISE(ABORT,'synthetic reset failure'); END");
    try std.testing.expectError(error.Constraint, local_store.commit(io, 1, .reset));
    try expectState(&local_store, allocator, io, 1, initial, &.{
        .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":3}" },
    });
    try execute(&writer, "UPDATE smithers_electric_row SET row_json='{\"id\":\"b\",\"n\":3}' WHERE shape_id='notes:fixture'");
    try std.testing.expectError(error.Schema, local_store.loadRows(allocator, io));
}

fn fixturePath(allocator: Allocator, io: Io, directory: Io.Dir) ![:0]u8 {
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const length = try directory.realPath(io, &path);
    return std.fmt.allocPrintSentinel(allocator, "{s}/electric.sqlite", .{path[0..length]}, 0);
}

fn close(connection: *sqlite.Connection) void {
    connection.close() catch |err| std.log.err("closing Electric fixture connection: {t}", .{err});
}

fn observe(_: ?*anyopaque, _: database.WriteObserver.Event, _: database.DatabaseError) void {}

fn apply(store: *const local.Store, allocator: Allocator, io: Io, revision: u64, position: driver.Position, first: bool, payload: []const u8) !void {
    var parsed = try batch.parse(allocator, payload, 8192);
    defer parsed.deinit();
    try std.testing.expect(try store.commit(io, revision, .{ .apply = .{
        .first = first,
        .position = position,
        .messages = parsed.messages(),
        .info = parsed.info,
    } }));
}

fn expectState(store: *const local.Store, allocator: Allocator, io: Io, revision: u64, position: ?driver.Position, rows: []const local.Row) !void {
    var state = try store.loadRows(allocator, io);
    defer state.deinit();
    try std.testing.expectEqualDeep(driver.Snapshot{ .revision = revision, .position = position }, state.snapshot);
    try std.testing.expectEqualDeep(rows, state.items);
}

fn validateRow(_: ?*const anyopaque, _: Allocator, _: Io, value: Json, mode: local.Validation) local.SchemaError!void {
    if (value != .object or batch.string(value, "id") == null) return error.InvalidRow;
    if (batch.field(value, "n")) |number| {
        if (number != .integer) return error.InvalidRow;
    } else if (mode == .row) return error.InvalidRow;
    if (batch.field(value, "text")) |text| if (text != .string) return error.InvalidRow;
}

fn keyOf(_: ?*const anyopaque, _: Allocator, _: Io, value: Json) local.SchemaError!local.Key {
    return .{ .string = batch.string(value, "id") orelse return error.InvalidRow };
}

fn execute(writer: *database.DurableWriter, sql: []const u8) database.DatabaseError!void {
    const Body = struct {
        sql: []const u8,

        fn run(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            const query: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            _ = try tx.execute(query.sql, &.{}, null);
        }
    };
    var query: Body = .{ .sql = sql };
    return writer.write(.{ .context = &query, .run = Body.run });
}

/// Source tag-index fixtures from @tanstack/electric-db-collection 0.6.2.
pub fn taggedMembership(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const filename = try fixturePath(allocator, io, temp.dir);
    defer allocator.free(filename);

    const tagged: local.Limits = .{ .tagged = .{} };
    const first = "[{\"key\":\"wire/a\",\"headers\":{\"operation\":\"insert\",\"tags\":[\"a/b/\",\"//c\"],\"active_conditions\":[true,true,true]}," ++
        "\"value\":{\"id\":\"a\",\"n\":1}}]";
    const row_a: local.Row = .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":1}" };
    const out_b = "[{\"headers\":{\"event\":\"move-out\",\"patterns\":[{\"pos\":1,\"value\":\"b\"}]}}]";
    const in_b = "[{\"headers\":{\"event\":\"move-in\",\"patterns\":[{\"pos\":1,\"value\":\"b\"}]}}]";
    const out_c = "[{\"headers\":{\"event\":\"move-out\",\"patterns\":[{\"pos\":2,\"value\":\"c\"}]}}]";
    const out_a = "[{\"headers\":{\"event\":\"move-out\",\"patterns\":[{\"pos\":0,\"value\":\"a\"}]}}]";
    const three: driver.Position = .{ .handle = "fixture-shape", .offset = "10_3" };
    const four: driver.Position = .{ .handle = "fixture-shape", .offset = "10_4" };
    const five: driver.Position = .{ .handle = "fixture-shape", .offset = "10_5" };

    {
        var connection = try sqlite.Connection.open(&library, io, filename, .{});
        defer close(&connection);
        var writer: database.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
        const shape = try local.Store.init(&writer, "dnf", 1, schema, tagged);
        const distinct = try local.Store.init(&writer, "neighbor", 1, schema, tagged);
        const simple = try local.Store.init(&writer, "simple", 1, schema, tagged);
        try shape.initialize(io);
        try distinct.initialize(io);
        try simple.initialize(io);
        try apply(&shape, allocator, io, 0, initial, true, first);
        try apply(&distinct, allocator, io, 0, initial, true, first);
        try apply(&shape, allocator, io, 1, later, false, out_b);
        try expectState(&shape, allocator, io, 2, later, &.{row_a});
        try expectState(&distinct, allocator, io, 1, initial, &.{row_a});
        const eager = try local.Store.init(&writer, "dnf", 1, schema, .{});
        try std.testing.expectError(error.UnsupportedShape, eager.loadRows(allocator, io));

        const shared = "[{\"key\":\"wire/a\",\"headers\":{\"operation\":\"insert\",\"tags\":[\"x/red\",\"x/blue\"]},\"value\":{\"id\":\"a\",\"n\":1}}]";
        const forget = "[{\"key\":\"wire/a\",\"headers\":{\"operation\":\"update\",\"removed_tags\":[\"x/red\"]},\"value\":{\"id\":\"a\"}}]";
        try apply(&simple, allocator, io, 0, initial, true, shared);
        try apply(&simple, allocator, io, 1, later, false, forget);
        try expectState(&simple, allocator, io, 2, later, &.{row_a});
    }

    var reopened = try sqlite.Connection.open(&library, io, filename, .{ .create = false });
    defer close(&reopened);
    var writer: database.DurableWriter = .{ .client = reopened.service(), .io = io, .allocator = allocator, .observer = observer };
    const shape = try local.Store.init(&writer, "dnf", 1, schema, tagged);
    const distinct = try local.Store.init(&writer, "neighbor", 1, schema, tagged);
    const simple = try local.Store.init(&writer, "simple", 1, schema, tagged);
    try shape.initialize(io);
    try expectState(&shape, allocator, io, 2, later, &.{row_a});

    // With B inactive after restart, removing C would delete the row. A
    // failed cursor write must roll back both its data and indexed membership.
    try execute(&writer, "CREATE TRIGGER fixture_tags BEFORE UPDATE ON smithers_electric_shape " ++
        "WHEN NEW.id='dnf' AND NEW.offset='10_3' BEGIN SELECT RAISE(ABORT,'synthetic tag cursor failure'); END");
    try std.testing.expectError(error.Constraint, apply(&shape, allocator, io, 2, three, false, out_c));
    try expectState(&shape, allocator, io, 2, later, &.{row_a});
    try execute(&writer, "DROP TRIGGER fixture_tags");
    try apply(&shape, allocator, io, 2, three, false, in_b);
    try apply(&shape, allocator, io, 3, four, false, out_c);
    try expectState(&shape, allocator, io, 4, four, &.{row_a});
    try apply(&shape, allocator, io, 4, five, false, out_a);
    try expectState(&shape, allocator, io, 5, five, &.{});
    try expectState(&distinct, allocator, io, 1, initial, &.{row_a});
    try std.testing.expect(!try shape.commit(io, 4, .reset));
    try std.testing.expect(try shape.commit(io, 5, .reset));
    const eager = try local.Store.init(&writer, "dnf", 1, schema, .{});
    try expectState(&eager, allocator, io, 6, null, &.{});

    // The locked upstream index is a set per position/value. Removing x/red
    // also removes the shared x position, while x/blue remains on the row.
    const out_x = "[{\"headers\":{\"event\":\"move-out\",\"patterns\":[{\"pos\":0,\"value\":\"x\"}]}}]";
    const out_blue = "[{\"headers\":{\"event\":\"move-out\",\"patterns\":[{\"pos\":1,\"value\":\"blue\"}]}}]";
    try apply(&simple, allocator, io, 2, three, false, out_x);
    try expectState(&simple, allocator, io, 3, three, &.{row_a});
    try apply(&simple, allocator, io, 3, four, false, out_blue);
    try expectState(&simple, allocator, io, 4, four, &.{});

    const bounded_shape = try local.Store.init(&writer, "bounded", 1, schema, .{ .tagged = .{ .state_bytes = 64 } });
    try bounded_shape.initialize(io);
    try std.testing.expectError(error.MembershipLimit, apply(&bounded_shape, allocator, io, 0, initial, true, first));
    try expectState(&bounded_shape, allocator, io, 0, null, &.{});
}

pub fn progressiveSubset(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const filename = try fixturePath(allocator, io, temp.dir);
    defer allocator.free(filename);

    var snapshots: std.heap.ArenaAllocator = .init(allocator);
    defer snapshots.deinit();
    const mem = snapshots.allocator();
    const options: local.Limits = .{ .tagged = .{}, .progressive = .{} };
    const metadata = "{\"metadata\":{\"snapshot_mark\":42,\"database_lsn\":\"18446744073709551615\",\"xmin\":\"2\",\"xmax\":\"4\",\"xip_list\":[\"3\"]},\"data\":[";
    const row_a = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"insert\",\"tags\":[\"alpha\"]},\"value\":{\"id\":\"a\",\"n\":1,\"text\":\"retained\"}}";
    const row_b = "{\"key\":\"wire/b\",\"headers\":{\"operation\":\"insert\",\"tags\":[\"alpha\"]},\"value\":{\"id\":\"b\",\"n\":4}}";
    const subset = try progressive.Subset.parse(mem, metadata ++ row_a ++ "," ++ row_b ++ "]}", 4096, 2);
    const conflicting = try progressive.Subset.parse(mem, metadata ++
        "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"a\",\"n\":99}}]}", 4096, 2);
    const before_full: []const local.Row = &.{
        .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":1,\"text\":\"retained\"}" },
        .{ .key = "s:b", .wire_key = "wire/b", .json = "{\"id\":\"b\",\"n\":4}" },
    };
    const after_full: []const local.Row = &.{
        .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":5,\"text\":\"retained\"}" },
        .{ .key = "s:c", .wire_key = "wire/c", .json = "{\"id\":\"c\",\"n\":7}" },
    };
    const patch = "[{\"key\":\"wire/a\",\"headers\":{\"operation\":\"update\"},\"value\":{\"id\":\"a\",\"n\":5}}," ++
        "{\"key\":\"wire/c\",\"headers\":{\"operation\":\"insert\",\"tags\":[\"beta\"]},\"value\":{\"id\":\"c\",\"n\":7}}," ++
        "{\"key\":\"wire/unknown\",\"headers\":{\"operation\":\"update\"},\"value\":{\"id\":\"unknown\",\"n\":8}}]";
    const journal_update = "[{\"headers\":{\"event\":\"move-out\",\"patterns\":[{\"pos\":0,\"value\":\"alpha\"}]}},{\"headers\":{\"control\":\"up-to-date\"}}]";
    const three: driver.Position = .{ .handle = "fixture-shape", .offset = "10_3" };
    var late: progressive.Ticket = undefined;
    {
        var connection = try sqlite.Connection.open(&library, io, filename, .{});
        defer close(&connection);
        var writer: database.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
        const store = try local.Store.init(&writer, "progress", 1, schema, options);
        const neighbor = try local.Store.init(&writer, "progress:neighbor", 1, schema, options);
        try store.initialize(io);
        try neighbor.initialize(io);
        const ticket = (try store.beginSubset(io)).?;
        late = ticket;
        try std.testing.expectEqualDeep(progressive.SubsetReceipt.stale, try neighbor.installSubset(io, ticket, subset));

        // An earlier root turn can advance its staging frontier while this
        // subset's response is in flight. The root's installed cursor is null.
        const started = try advance(&store, allocator, io, 0, initial, true, "[]");
        try std.testing.expect(started == .staged);
        try std.testing.expectEqualDeep(driver.Snapshot{ .revision = 1, .position = initial }, try store.rootFrontier(mem, io));
        const captured = (try store.captureSubset(mem, io)).?;
        try std.testing.expectEqualDeep(ticket, captured.ticket);
        try std.testing.expectEqualDeep(initial, captured.frontier.?);
        const subset_wire = @import("subset_request_conformance.zig");
        const subset_boundary = @import("subset_request.zig");
        const installed = (try subset_wire.ingestFixture(allocator, io, subset_boundary.Store.sqliteStore(&store), metadata ++ row_a ++ "," ++ row_b ++ "]}")) orelse
            try store.installSubset(io, ticket, subset);
        try std.testing.expectEqualDeep(progressive.SubsetReceipt{ .installed = 2 }, installed);
        try expectState(&store, allocator, io, 1, null, before_full);
        try expectState(&neighbor, allocator, io, 0, null, &.{});
        try std.testing.expectError(error.SubsetConflict, store.installSubset(io, ticket, conflicting));
        try std.testing.expect((try advance(&store, allocator, io, 1, later, false, patch)) == .staged);
        try std.testing.expectEqualDeep(driver.Snapshot{ .revision = 2, .position = later }, try store.rootFrontier(mem, io));
    }

    var reopened = try sqlite.Connection.open(&library, io, filename, .{ .create = false });
    defer close(&reopened);
    var writer: database.DurableWriter = .{ .client = reopened.service(), .io = io, .allocator = allocator, .observer = observer };
    const store = try local.Store.init(&writer, "progress", 1, schema, options);
    try store.initialize(io);
    try expectState(&store, allocator, io, 2, null, before_full);
    try std.testing.expectEqualDeep(driver.Snapshot{ .revision = 2, .position = later }, try store.rootFrontier(mem, io));
    const complete: @FieldType(driver.Update, "apply") = .{
        .position = three,
        .first = false,
        .messages = &.{},
        .info = .{ .up_to_date = true },
    };
    try execute(&writer, "CREATE TRIGGER fixture_progress BEFORE UPDATE ON smithers_electric_shape " ++
        "WHEN NEW.offset='10_3' BEGIN SELECT RAISE(ABORT,'synthetic swap failure'); END");
    try std.testing.expectError(error.Constraint, store.advanceRoot(io, 2, complete));
    try expectState(&store, allocator, io, 2, null, before_full);
    try execute(&writer, "DROP TRIGGER fixture_progress");

    const finished = try store.advanceRoot(io, 2, complete);
    try std.testing.expect(finished == .installed and finished.installed.changes == 3);
    try expectState(&store, allocator, io, 3, three, after_full);
    try std.testing.expectEqualDeep(progressive.SubsetReceipt.established, try store.installSubset(io, late, conflicting));
    try std.testing.expect((try store.beginSubset(io)) == null);

    // The provisional-only row never entered root membership. The retained
    // baseline row did, so a normal root movement still removes it.
    const fourth: driver.Position = .{ .handle = "fixture-shape", .offset = "10_4" };
    try apply(&store, allocator, io, 3, fourth, false, journal_update);
    try expectState(&store, allocator, io, 4, fourth, after_full[1..]);
    try std.testing.expect(try store.commit(io, 4, .reset));
    try expectState(&store, allocator, io, 5, null, &.{});
    try std.testing.expectEqualDeep(progressive.SubsetReceipt.stale, try store.installSubset(io, late, subset));
    try std.testing.expect((try store.beginSubset(io)).?.generation != late.generation);

    const limited = try local.Store.init(&writer, "progress:limit", 1, schema, .{
        .messages = 1,
        .tagged = .{},
        .progressive = .{ .provisional_rows = 1 },
    });
    try limited.initialize(io);
    try std.testing.expect((try advance(&limited, allocator, io, 0, initial, true, "[" ++ row_a ++ "]")) == .staged);
    // Completing with a bodyless 204 does not consume another log slot.
    try std.testing.expect((try limited.advanceRoot(io, 1, complete)) == .installed);
    try expectState(&limited, allocator, io, 2, three, before_full[0..1]);

    const bounded = try local.Store.init(&writer, "progress:bytes", 1, schema, .{
        .tagged = .{},
        .progressive = .{ .state_bytes = 128 },
    });
    try bounded.initialize(io);
    try std.testing.expectError(error.ProgressiveLimit, advance(&bounded, allocator, io, 0, initial, true, "[" ++ row_a ++ "]"));
    try expectState(&bounded, allocator, io, 0, null, &.{});
}

fn advance(store: *const local.Store, allocator: Allocator, io: Io, revision: u64, position: driver.Position, first: bool, payload: []const u8) !progressive.RootReceipt {
    var parsed = try batch.parse(allocator, payload, 8192);
    defer parsed.deinit();
    return store.advanceRoot(io, revision, .{ .first = first, .position = position, .messages = parsed.messages(), .info = parsed.info });
}

pub fn onDemandSnapshots(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const filename = try fixturePath(allocator, io, temp.dir);
    defer allocator.free(filename);
    const row = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"a\",\"n\":1}}";
    const changed = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"insert\"},\"value\":{\"id\":\"a\",\"n\":9}}";
    const header = "{\"metadata\":{\"snapshot_mark\":3,\"database_lsn\":\"100\",\"xmin\":\"4294967300\",\"xmax\":\"4294967310\",\"xip_list\":[]},\"data\":[";
    const id: tracker.Digest = @splat(4);
    const other: tracker.Digest = @splat(5);

    var fixture: std.heap.ArenaAllocator = .init(allocator);
    defer fixture.deinit();
    const memory = fixture.allocator();
    const snapshot = try progressive.Subset.parse(memory, header ++ row ++ "]}", 8192, 16);
    const conflicting = try progressive.Subset.parse(memory, header ++ changed ++ "]}", 8192, 16);
    var original: tracker.Anchor = undefined;
    {
        var connection = try sqlite.Connection.open(&library, io, filename, .{});
        defer close(&connection);
        var writer: database.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
        const shape = try local.Store.init(&writer, "snapshot:durable", 1, schema, .{ .on_demand = .{} });
        const neighbor = try local.Store.init(&writer, "snapshot:neighbor", 1, schema, .{ .on_demand = .{} });
        try shape.initialize(io);
        try neighbor.initialize(io);
        original = try shape.captureOnDemand(memory, io);
        try std.testing.expect(original.frontier == null);
        try std.testing.expect((try neighbor.injectOnDemand(io, original, id, snapshot)) == .stale);
        try execute(&writer, "CREATE TRIGGER fixture_snapshot_fail BEFORE UPDATE ON smithers_electric_shape " ++
            "WHEN NEW.id='snapshot:durable' BEGIN SELECT RAISE(ABORT,'synthetic snapshot failure'); END");
        try std.testing.expectError(error.Constraint, shape.injectOnDemand(io, original, id, snapshot));
        try expectState(&shape, allocator, io, 0, null, &.{});
        try execute(&writer, "DROP TRIGGER fixture_snapshot_fail");
        try std.testing.expectEqualDeep(tracker.Outcome{ .installed = .{ .revision = 1, .rows = 1 } }, try shape.injectOnDemand(io, original, id, snapshot));
        try std.testing.expectError(error.SnapshotConflict, shape.injectOnDemand(io, original, id, conflicting));
        try std.testing.expect((try shape.injectOnDemand(io, original, other, snapshot)) == .stale);
        try expectState(&shape, allocator, io, 1, null, &.{.{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":1}" }});
    }

    var reopened = try sqlite.Connection.open(&library, io, filename, .{ .create = false });
    defer close(&reopened);
    var writer: database.DurableWriter = .{ .client = reopened.service(), .io = io, .allocator = allocator, .observer = observer };
    const shape = try local.Store.init(&writer, "snapshot:durable", 1, schema, .{ .on_demand = .{} });
    try shape.initialize(io);
    try std.testing.expectEqualDeep(tracker.Outcome{ .replay = .{ .revision = 1, .rows = 1 } }, try shape.injectOnDemand(io, original, id, snapshot));
    const first = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"update\",\"txids\":[2],\"lsn\":\"99\"},\"value\":{\"id\":\"a\",\"n\":99}}";
    const sparse = "{\"key\":\"wire/absent\",\"headers\":{\"operation\":\"update\"},\"value\":{\"id\":\"absent\",\"n\":9}}";
    try apply(&shape, allocator, io, 1, initial, true, "[" ++ first ++ "," ++ sparse ++ "]");
    try expectState(&shape, allocator, io, 2, initial, &.{.{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":1}" }});
    const before_lsn = try shape.captureOnDemand(memory, io);
    const ack = "{\"headers\":{\"control\":\"up-to-date\",\"global_last_seen_lsn\":\"100\"}}";
    const visible = "{\"key\":\"wire/a\",\"headers\":{\"operation\":\"update\",\"txids\":[2]},\"value\":{\"id\":\"a\",\"n\":2}}";
    try apply(&shape, allocator, io, 2, later, false, "[" ++ first ++ "," ++ ack ++ "," ++ visible ++ "]");
    try std.testing.expect((try shape.injectOnDemand(io, before_lsn, other, snapshot)) == .stale);
    try expectState(&shape, allocator, io, 3, later, &.{.{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":2}" }});
    try std.testing.expect(try shape.commit(io, 3, .reset));
    try std.testing.expect((try shape.injectOnDemand(io, original, id, snapshot)) == .stale);
    try expectState(&shape, allocator, io, 4, null, &.{});

    const wire = try local.Store.init(&writer, "snapshot:wire", 1, schema, .{ .on_demand = .{} });
    try wire.initialize(io);
    try @import("subset_request_conformance.zig").onDemandFixture(allocator, io, &wire);
}

pub fn liveWatcher(allocator: Allocator, io: Io, library_path: []const u8) !void {
    const host = @import("builtin").os.tag;
    if (host != .linux and host != .macos) return;
    const fixture = @import("subset_request_conformance.zig").watcherFixture;
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const filename = try fixturePath(allocator, io, temp.dir);
    defer allocator.free(filename);
    {
        var connection = try sqlite.Connection.open(&library, io, filename, .{});
        defer close(&connection);
        var writer: database.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
        const eager = try local.Store.init(&writer, "watch:eager", 1, schema, .{});
        try eager.initialize(io);
        try execute(&writer, "CREATE TRIGGER fixture_watch BEFORE UPDATE ON smithers_electric_shape " ++
            "WHEN NEW.offset='10_1' BEGIN SELECT RAISE(ABORT,'synthetic watcher failure'); END");
        try fixture(allocator, io, &eager, .rollback);
        try expectState(&eager, allocator, io, 0, null, &.{});
        try execute(&writer, "DROP TRIGGER fixture_watch");
        try fixture(allocator, io, &eager, .eager_initial);
        try expectState(&eager, allocator, io, 1, initial, &.{
            .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":1}" },
        });
    }
    var connection = try sqlite.Connection.open(&library, io, filename, .{ .create = false });
    defer close(&connection);
    var writer: database.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
    const eager = try local.Store.init(&writer, "watch:eager", 1, schema, .{});
    try fixture(allocator, io, &eager, .eager_restart);
    try expectState(&eager, allocator, io, 4, .{
        .handle = "refreshed",
        .offset = "30_1",
        .cursor = "resume-reset",
    }, &.{});

    const staging = try local.Store.init(&writer, "watch:progressive", 1, schema, .{ .progressive = .{} });
    try staging.initialize(io);
    try fixture(allocator, io, &staging, .progressive);
    try expectState(&staging, allocator, io, 2, later, &.{
        .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":1}" },
    });
    const demand = try local.Store.init(&writer, "watch:on-demand", 1, schema, .{ .on_demand = .{} });
    try demand.initialize(io);
    try fixture(allocator, io, &demand, .on_demand);
    try expectState(&demand, allocator, io, 1, initial, &.{});
}

pub fn continuousWatcher(allocator: Allocator, io: Io, library_path: []const u8) !void {
    const host = @import("builtin").os.tag;
    if (host != .linux and host != .macos) return;
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const filename = try fixturePath(allocator, io, temp.dir);
    defer allocator.free(filename);
    var connection = try sqlite.Connection.open(&library, io, filename, .{});
    defer close(&connection);
    var writer: database.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
    const store = try local.Store.init(&writer, "watch:continuous", 1, schema, .{});
    try store.initialize(io);
    try @import("subset_request_conformance.zig").continuousWatcherFixture(allocator, io, &store);
    try expectState(&store, allocator, io, 5, .{
        .handle = "fixture-shape",
        .offset = "10_3",
        .cursor = "resume-c",
    }, &.{});
}

pub fn continuousProgressive(allocator: Allocator, io: Io, library_path: []const u8) !void {
    const host = @import("builtin").os.tag;
    if (host != .linux and host != .macos) return;
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const filename = try fixturePath(allocator, io, temp.dir);
    defer allocator.free(filename);
    var connection = try sqlite.Connection.open(&library, io, filename, .{});
    defer close(&connection);
    var writer: database.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
    const store = try local.Store.init(&writer, "watch:continuous-progressive", 1, schema, .{ .progressive = .{} });
    try store.initialize(io);
    try @import("subset_request_conformance.zig").pausedProgressiveFixture(allocator, io, &store);
    try expectState(&store, allocator, io, 2, later, &.{
        .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":1}" },
    });
}

pub fn eventStreamWatcher(allocator: Allocator, io: Io, library_path: []const u8) !void {
    const host = @import("builtin").os.tag;
    if (host != .linux and host != .macos) return;
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const filename = try fixturePath(allocator, io, temp.dir);
    defer allocator.free(filename);
    var connection = try sqlite.Connection.open(&library, io, filename, .{});
    defer close(&connection);
    var writer: database.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
    const streaming = try local.Store.init(&writer, "watch:streaming", 1, schema, .{});
    const degrading = try local.Store.init(&writer, "watch:stream-fallback", 1, schema, .{});
    try streaming.initialize(io);
    try degrading.initialize(io);
    const bounded = try local.Store.init(&writer, "watch:stream-limit", 1, schema, .{});
    try bounded.initialize(io);
    const fixture = @import("subset_request_conformance.zig").eventStreamFixture;
    try fixture(allocator, io, &streaming, .settlements);
    try expectState(&streaming, allocator, io, 3, .{
        .handle = "fixture-shape",
        .offset = "21_0",
        .cursor = "sse-cursor",
    }, &.{.{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":3}" }});
    try fixture(allocator, io, &degrading, .fallback);
    try expectState(&degrading, allocator, io, 2, later, &.{
        .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":2}" },
    });
    try fixture(allocator, io, &bounded, .bounded);
    try expectState(&bounded, allocator, io, 2, .{
        .handle = "fixture-shape",
        .offset = "20_0",
        .cursor = "sse-cursor",
    }, &.{.{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":1}" }});
}

pub fn subsetPost(allocator: Allocator, io: Io, library_path: []const u8) !void {
    const host = @import("builtin").os.tag;
    if (host != .linux and host != .macos) return;
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const filename = try fixturePath(allocator, io, temp.dir);
    defer allocator.free(filename);
    var connection = try sqlite.Connection.open(&library, io, filename, .{});
    defer close(&connection);
    var writer: database.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
    const gets = try local.Store.init(&writer, "subset:fixture-get", 1, schema, .{ .on_demand = .{} });
    const posts = try local.Store.init(&writer, "subset:fixture-post", 1, schema, .{ .on_demand = .{} });
    try gets.initialize(io);
    try posts.initialize(io);
    const ready = "[{\"headers\":{\"control\":\"up-to-date\"}}]";
    try apply(&gets, allocator, io, 0, initial, true, ready);
    try apply(&posts, allocator, io, 0, initial, true, ready);
    try @import("subset_request_conformance.zig").pairedSubsetMethods(allocator, io, &gets, &posts);
    const row_items: []const local.Row = &.{
        .{ .key = "s:a", .wire_key = "wire/a", .json = "{\"id\":\"a\",\"n\":1}" },
        .{ .key = "s:b", .wire_key = "wire/b", .json = "{\"id\":\"b\",\"n\":2}" },
    };
    try expectState(&gets, allocator, io, 3, initial, row_items);
    try expectState(&posts, allocator, io, 3, initial, row_items);
}
