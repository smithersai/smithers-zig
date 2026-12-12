const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const collection = @import("collection.zig");
const schema = @import("schema.zig");
const local = @import("sqlite.zig");
const wire = @import("sqlite_wire.zig");
const planner = @import("query.zig");
const reactive = @import("live_query.zig");

const Allocator = std.mem.Allocator;
const packed_tag = "{\"__tanstack_db_persisted_type__\":\"Temporal.Instant\",\"value\":\"x\"}";
const first: collection.Definition = .{ .id = "notes", .schemaVersion = 1 };
const second: collection.Definition = .{ .id = "notes", .schemaVersion = 2 };
const observer: db.WriteObserver = .{ .context = null, .event = observe };
const clock: local.Clock = .{ .context = null, .now_ms = now };
const history: local.LocalHistory = .{ .first = 1, .projector = .{ .forward = migrate } };

const Note = struct { id: []const u8, text: []const u8 };
const Notes = collection.Collection(Note);
const codec = schema.JsonCodec(Note, noteKey, validNote);

pub fn conformance(allocator: Allocator, io: std.Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base: [std.fs.max_path_bytes]u8 = undefined;
    const size = try tmp.dir.realPath(io, &base);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/collection.sqlite", .{base[0..size]}, 0);
    defer allocator.free(path);

    var a = try sqlite.Connection.open(&library, io, path, .{});
    defer a.close() catch |err| std.log.err("closing collection writer: {t}", .{err});
    var b = try sqlite.Connection.open(&library, io, path, .{});
    defer b.close() catch |err| std.log.err("closing collection reader: {t}", .{err});
    var writer_a: db.DurableWriter = .{ .client = a.service(), .allocator = allocator, .io = io, .observer = observer };
    var writer_b: db.DurableWriter = .{ .client = b.service(), .allocator = allocator, .io = io, .observer = observer };
    const store_a: local.Store = .{ .writer = &writer_a, .clock = clock };
    const store_b: local.Store = .{ .writer = &writer_b, .clock = clock };

    const absent = try store_a.migrateLocal(first, history);
    try std.testing.expectEqual(.absent, absent.ok.outcome);
    try expectInt(&writer_a, "SELECT count(*) FROM sqlite_master WHERE name = 'collection_registry'", 0);
    var seed = (try Notes.open(allocator, io, .{ .id = "fixture-seed" }, codec, .{}, store_a.storage())).ok;
    seed.deinit();
    try pinnedFixture(&writer_a);
    var notes = (try Notes.open(allocator, io, first, codec, .{}, store_a.storage())).ok;
    defer notes.deinit();
    try std.testing.expectEqualStrings("original", notes.get(.{ .string = "good" }).?.text);

    var stale = (try Notes.open(allocator, io, first, codec, .{}, store_b.storage())).ok;
    defer stale.deinit();
    const batch = (try notes.prepare(&.{
        .{ .update = .{ .key = .{ .string = "good" }, .value = "{\"id\":\"good\",\"text\":\"updated\"}" } },
        .{ .insert = "{\"id\":\"new\",\"text\":\"created\"}" },
        .{ .delete = .{ .string = "gone" } },
    })).ok;
    try std.testing.expectEqual(.persisted, try notes.persist(io, batch));
    try expectInt(&writer_b, "SELECT latest_row_version FROM collection_version WHERE collection_id = 'notes'", 8);
    try expectInt(&writer_b, "SELECT count(*) FROM c_cbycxwk_5 WHERE row_version = 8", 2);
    try expectInt(&writer_b, "SELECT count(*) FROM c_cbycxwk_5 WHERE key = 's:good' AND metadata = '{\"note\":true}'", 1);
    try expectInt(&writer_b, "SELECT count(*) FROM t_cbycxwk_5 WHERE key = 's:gone' AND row_version = 8 AND deleted_at = '2023-11-14T22:13:20.123Z'", 1);

    const clash = (try stale.insert(&.{
        "{\"id\":\"must-rollback\",\"text\":\"x\"}",
        "{\"id\":\"new\",\"text\":\"duplicate\"}",
    })).ok;
    const conflict = try stale.persist(io, clash);
    try std.testing.expectEqual(error.WriteConflict, conflict.failed.cause);
    try std.testing.expect(stale.get(.{ .string = "must-rollback" }) == null);
    try expectInt(&writer_a, "SELECT count(*) FROM collection_expected_keys WHERE key = 's:must-rollback'", 0);
    try expectInt(&writer_a, "SELECT count(*) FROM c_cbycxwk_5 WHERE key = 's:must-rollback'", 0);

    try execute(&writer_a, "INSERT INTO c_cbycxwk_5 VALUES ('s:bad',?,NULL,8)", &.{.{ .text = packed_tag }});
    try execute(&writer_a, "CREATE TRIGGER fixture_failure BEFORE DELETE ON c_cbycxwk_5 WHEN OLD.key = 's:bad' BEGIN SELECT RAISE(ABORT,'synthetic migration failure'); END", &.{});
    const failed = try store_b.migrateLocal(second, history);
    try std.testing.expectEqualStrings("MigrationFailed", failed.fail._tag);
    try expectInt(&writer_a, "SELECT schema_version FROM collection_registry WHERE collection_id = 'notes'", 1);
    try expectInt(&writer_a, "SELECT count(*) FROM c_cbycxwk_5 WHERE row_version = 8", 3);
    try expectInt(&writer_a, "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'device_kept'", 0);
    try execute(&writer_a, "DROP TRIGGER fixture_failure", &.{});
    const migrated = (try store_b.migrateLocal(second, history)).ok;
    try std.testing.expectEqualDeep(local.MigrationReport{ .outcome = .migrated, .from = 1, .to = 2, .migrated = 1, .kept = 2 }, migrated);
    try expectInt(&writer_a, "SELECT count(*) FROM device_kept WHERE version = 1 AND kept_at = 1700000000123", 2);
    try expectInt(&writer_a, "SELECT count(*) FROM device_kept WHERE key = 's:bad' AND reason = 'unreadable' AND value = '" ++ packed_tag ++ "'", 1);
    try expectInt(&writer_a, "SELECT count(*) FROM device_kept WHERE key = 's:new' AND reason = 'key'", 1);
    try expectInt(&writer_a, "SELECT count(*) FROM collection_expected_keys WHERE collection_id = 'notes'", 1);
    try expectInt(&writer_a, "SELECT latest_row_version FROM collection_version WHERE collection_id = 'notes'", 9);
    try std.testing.expectEqual(.current, (try store_a.migrateLocal(second, history)).ok.outcome);

    const old = (try notes.insert(&.{"{\"id\":\"stale\",\"text\":\"x\"}"})).ok;
    try std.testing.expectEqual(error.SchemaVersionMismatch, (try notes.persist(io, old)).failed.cause);
    var reopened = (try Notes.open(allocator, io, second, codec, .{}, store_b.storage())).ok;
    defer reopened.deinit();
    try std.testing.expectEqualStrings("migrated", reopened.get(.{ .string = "good" }).?.text);
    try std.testing.expect(reopened.get(.{ .string = "new" }) == null);

    const fresh: collection.Definition = .{ .id = "unicode-😀", .schemaVersion = 1 };
    var another = (try Notes.open(allocator, io, fresh, codec, .{}, store_a.storage())).ok;
    defer another.deinit();
    const save = (try another.insert(&.{"{\"id\":\"q'\",\"text\":\"native\"}"})).ok;
    try std.testing.expectEqual(.persisted, try another.persist(io, save));
    try expectInt(&writer_b, "SELECT count(*) FROM c_dbj4gg2_a WHERE key = 's:q'''", 1);
    var another_reopened = (try Notes.open(allocator, io, fresh, codec, .{}, store_b.storage())).ok;
    defer another_reopened.deinit();
    try std.testing.expectEqualStrings("native", another_reopened.get(.{ .string = "q'" }).?.text);

    const zero: collection.Definition = .{ .id = "numeric-keys", .schemaVersion = 1 };
    const storage = store_a.storage();
    var initial: std.heap.ArenaAllocator = .init(allocator);
    defer initial.deinit();
    _ = try storage.load(storage.context, initial.allocator(), io, zero, .{});
    try storage.apply(storage.context, io, zero, 1, &.{
        .{ .type = .insert, .key = .{ .number = -0.0 }, .value = "{\"id\":0,\"text\":\"before\"}" },
    });
    try std.testing.expectError(error.WriteConflict, storage.apply(storage.context, io, zero, 2, &.{
        .{ .type = .insert, .key = .{ .number = 0 }, .value = "{\"id\":0,\"text\":\"duplicate\"}" },
    }));
    try storage.apply(storage.context, io, zero, 3, &.{
        .{ .type = .update, .key = .{ .number = 0 }, .value = "{\"id\":0,\"text\":\"updated\"}" },
    });
    const numbers = try storage.load(storage.context, initial.allocator(), io, zero, .{});
    try std.testing.expectEqual(@as(usize, 1), numbers.len);
    try std.testing.expectEqualStrings("{\"id\":0,\"text\":\"updated\"}", numbers[0]);
    const table = try wire.tableName(initial.allocator(), zero.id, false);
    const query = try std.fmt.allocPrint(initial.allocator(), "SELECT count(*) FROM {s} WHERE key = 'n:-0'", .{table});
    try expectInt(&writer_a, query, 1);
    try liveQuery(allocator, io, library_path);
    try lazyWindow(allocator, io, library_path);
}

fn pinnedFixture(writer: *db.DurableWriter) !void {
    // TanStack DB 0.4.11 table names and schema, with mixed row versions.
    try execute(writer, "CREATE TABLE c_cbycxwk_5 (key TEXT PRIMARY KEY,value TEXT NOT NULL,metadata TEXT,row_version INTEGER NOT NULL)", &.{});
    try execute(writer, "CREATE TABLE t_cbycxwk_5 (key TEXT PRIMARY KEY,value TEXT,row_version INTEGER NOT NULL,deleted_at TEXT NOT NULL)", &.{});
    try execute(writer, "INSERT INTO collection_registry VALUES ('notes','c_cbycxwk_5','t_cbycxwk_5',1,0)", &.{});
    try execute(writer, "INSERT INTO collection_version VALUES ('notes',7,1,0)", &.{});
    try execute(writer, "INSERT INTO collection_expected_keys VALUES ('notes','s:good'),('notes','s:gone')", &.{});
    try execute(writer, "INSERT INTO c_cbycxwk_5 VALUES ('s:good',?, ?,7),('s:gone',?,NULL,2)", &.{
        .{ .text = "{\"id\":\"good\",\"text\":\"original\"}" },
        .{ .text = "{\"note\":true}" },
        .{ .text = "{\"id\":\"gone\",\"text\":\"old\"}" },
    });
}

fn migrate(_: ?*const anyopaque, _: Allocator, from: u32, raw: []const u8) collection.HostError!local.LocalHistory.Projection {
    if (from != 1) return .{ .keep = "decode" };
    if (std.mem.indexOf(u8, raw, "\"id\":\"good\"") != null)
        return .{ .row = .{ .key = .{ .string = "good" }, .json = "{\"id\":\"good\",\"text\":\"migrated\"}" } };
    return .{ .row = .{ .key = .{ .string = "different" }, .json = "{\"id\":\"different\",\"text\":\"changed key\"}" } };
}

fn noteKey(note: Note) schema.Key {
    return .{ .string = note.id };
}

fn validNote(_: Note) bool {
    return true;
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

fn now(_: ?*anyopaque, _: std.Io) i64 {
    return 1_700_000_000_123;
}

fn execute(writer: *db.DurableWriter, sql: []const u8, args: []const db.Value) !void {
    const Request = struct {
        sql: []const u8,
        args: []const db.Value,
        fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            const request: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            _ = try tx.execute(request.sql, request.args, null);
        }
    };
    var request: Request = .{ .sql = sql, .args = args };
    try writer.write(.{ .context = &request, .run = Request.run });
}

fn expectInt(writer: *db.DurableWriter, sql: []const u8, expected: i64) !void {
    const Query = struct {
        value: ?i64 = null,
        fn row(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const query: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            if (query.value != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
            query.value = fields[0].value.integer;
        }
    };
    var query: Query = .{};
    try writer.query(sql, &.{}, .{ .context = &query, .row = Query.row });
    try std.testing.expectEqual(@as(?i64, expected), query.value);
}

const Rank = struct { id: []const u8, rank: u32 };
const Ranked = collection.Collection(Rank);
const RankQuery = reactive.LiveQuery(Rank);
const rank_codec = schema.JsonCodec(Rank, rankKey, rankValid);

fn rankKey(row: Rank) schema.Key {
    return .{ .string = row.id };
}

fn rankValid(_: Rank) bool {
    return true;
}

fn rankField(_: ?*const anyopaque, row: Rank, name: []const u8) planner.Value {
    return if (std.mem.eql(u8, name, "rank")) .{ .number = @floatFromInt(row.rank) } else .missing;
}

pub fn liveQuery(allocator: Allocator, io: std.Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try temp.dir.realPath(io, &path_buffer);
    const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/view.sqlite", .{path_buffer[0..len]}, 0);
    defer allocator.free(filename);
    const definition: collection.Definition = .{ .id = "queries:ranked", .schemaVersion = 1 };
    const rank: planner.Expr = .{ .field = "rank" };
    const zero: planner.Expr = .{ .literal = .{ .number = 0 } };
    const admitted: planner.Expr = .{ .gt = .{ .left = &rank, .right = &zero } };
    const plan: planner.Plan(Rank) = .{
        .fields = .{ .get = rankField },
        .where = &admitted,
        .order = .{ .by = &rank, .direction = .desc },
        .window = .{ .limit = 1 },
    };
    const immediate: std.Io.Clock.Duration = .{ .clock = .awake, .raw = .zero };
    const deadline: std.Io.Clock.Duration = .{ .clock = .awake, .raw = .fromMilliseconds(4000) };

    var connection = try sqlite.Connection.open(&library, io, filename, .{});
    defer connection.close() catch |err| std.log.err("closing SQL live query source: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = connection.service(), .allocator = allocator, .io = io, .observer = observer };
    const store: local.Store = .{ .writer = &writer, .clock = clock };
    {
        var seed = (try Ranked.open(allocator, io, definition, rank_codec, .{}, store.storage())).ok;
        defer seed.deinit();
        const tx = (try seed.insert(&.{
            "{\"id\":\"a\",\"rank\":2}", "{\"id\":\"b\",\"rank\":4}", "{\"id\":\"c\",\"rank\":1}", "{\"id\":\"hidden\",\"rank\":0}",
        })).ok;
        try std.testing.expectEqual(.persisted, try seed.persist(io, tx));
    }

    var source = (try Ranked.open(allocator, io, definition, rank_codec, .{}, store.storage())).ok;
    defer source.deinit();
    const first_mutation: collection.Mutation = .{ .update = .{ .key = .{ .string = "a" }, .value = "{\"id\":\"a\",\"rank\":7}" } };
    const pending = (try source.prepare(&.{first_mutation})).ok;
    const committed = (try RankQuery.open(allocator, io, &source, plan, .{ .result_bytes = 30 })).ok;
    defer committed.deinit() catch |err| std.log.err("closing SQL committed live query: {t}", .{err});
    const optimistic = (try RankQuery.open(allocator, io, &source, plan, .{ .view = .optimistic })).ok;
    defer optimistic.deinit() catch |err| std.log.err("closing SQL optimistic live query: {t}", .{err});

    var settled = try committed.subscribeRows();
    var overlay = try optimistic.subscribeRows();
    var initial = (try settled.next(immediate)).ok;
    defer initial.deinit();
    try std.testing.expectEqual(@as(u64, 0), initial.sourceVersion());
    try std.testing.expectEqualStrings("b", initial.rows()[0].id);
    var initial_overlay = (try overlay.next(immediate)).ok;
    defer initial_overlay.deinit();
    try std.testing.expectEqualStrings("a", initial_overlay.rows()[0].id);
    try std.testing.expectEqual(@as(u32, 7), initial_overlay.rows()[0].rank);

    const table = try wire.tableName(allocator, definition.id, false);
    defer allocator.free(table);
    const failure = try std.fmt.allocPrint(allocator, "CREATE TRIGGER live_forced_failure BEFORE UPDATE ON {s} " ++
        "WHEN NEW.key='s:a' BEGIN SELECT RAISE(ABORT,'synthetic query write failure'); END", .{table});
    defer allocator.free(failure);
    try execute(&writer, failure, &.{});
    try std.testing.expectEqual(error.Constraint, (try source.persist(io, pending)).failed.cause);
    try std.testing.expectError(error.Timeout, settled.next(immediate));
    var rejected = (try overlay.next(immediate)).ok;
    defer rejected.deinit();
    try std.testing.expectEqualStrings("b", rejected.rows()[0].id);
    try execute(&writer, "DROP TRIGGER live_forced_failure", &.{});

    var waiter = try io.concurrent(RankQuery.Rows.next, .{ &settled, deadline });
    defer if (waiter.any_future != null) {
        if (waiter.cancel(io)) |result| {
            if (result == .ok) {
                var owned = result.ok;
                owned.deinit();
            }
        } else |err| switch (err) {
            error.Canceled, error.Closed => {},
            else => std.log.err("canceling SQL live query waiter: {t}", .{err}),
        }
    };
    const saved = (try source.prepare(&.{ first_mutation, .{ .delete = .{ .string = "b" } } })).ok;
    try std.testing.expectEqual(.persisted, try source.persist(io, saved));
    var second_read = (try waiter.await(io)).ok;
    defer second_read.deinit();
    try std.testing.expectEqual(saved.id, second_read.sourceVersion());
    try std.testing.expectEqualStrings("a", second_read.rows()[0].id);
    try std.testing.expectEqual(@as(u32, 7), second_read.rows()[0].rank);
    try std.testing.expectEqualStrings("b", initial.rows()[0].id);
    try std.testing.expectError(error.Timeout, settled.next(immediate));

    for ([_]u32{ 8, 9, 10 }) |number| {
        const next_row = try std.fmt.allocPrint(allocator, "{{\"id\":\"a\",\"rank\":{d}}}", .{number});
        defer allocator.free(next_row);
        const tx = (try source.prepare(&.{.{ .update = .{ .key = .{ .string = "a" }, .value = next_row } }})).ok;
        try std.testing.expectEqual(.persisted, try source.persist(io, tx));
    }
    var latest = (try settled.next(immediate)).ok;
    defer latest.deinit();
    try std.testing.expectEqual(@as(u32, 10), latest.rows()[0].rank);
    try std.testing.expectError(error.Timeout, settled.next(immediate));

    const too_large = try committed.setWindow(null, 2);
    try std.testing.expectEqual(error.ResultLimit, too_large.fail.cause);
    try std.testing.expectEqual(@as(usize, 1), committed.getWindow().?.limit);
    try std.testing.expectError(error.Timeout, settled.next(immediate));
    try std.testing.expectEqual(.ok, try committed.setWindow(1, null));
    var shifted = (try settled.next(immediate)).ok;
    defer shifted.deinit();
    try std.testing.expectEqualStrings("c", shifted.rows()[0].id);

    var closing = try io.concurrent(RankQuery.Rows.next, .{ &settled, deadline });
    defer if (closing.any_future != null) {
        if (closing.cancel(io)) |result| {
            if (result == .ok) {
                var owned = result.ok;
                owned.deinit();
            }
        } else |err| switch (err) {
            error.Canceled, error.Closed => {},
            else => std.log.err("canceling SQL closing query waiter: {t}", .{err}),
        }
    };
    try committed.close();
    try std.testing.expectError(error.Closed, closing.await(io));
    try std.testing.expectEqualStrings("b", initial.rows()[0].id);

    var second_connection = try sqlite.Connection.open(&library, io, filename, .{ .create = false });
    defer second_connection.close() catch |err| std.log.err("closing SQL restored query source: {t}", .{err});
    var second_writer: db.DurableWriter = .{ .client = second_connection.service(), .allocator = allocator, .io = io, .observer = observer };
    const restored_store: local.Store = .{ .writer = &second_writer, .clock = clock };
    var restored = (try Ranked.open(allocator, io, definition, rank_codec, .{}, restored_store.storage())).ok;
    defer restored.deinit();
    const restored_query = (try RankQuery.open(allocator, io, &restored, plan, .{})).ok;
    defer restored_query.deinit() catch |err| std.log.err("closing SQL restored live query: {t}", .{err});
    var newest = (try restored_query.current()).ok;
    defer newest.deinit();
    try std.testing.expectEqual(@as(u64, 0), newest.sourceVersion());
    try std.testing.expectEqualStrings("a", newest.rows()[0].id);
    try std.testing.expectEqual(@as(u32, 10), newest.rows()[0].rank);
}

const OrderedProvider = struct {
    mode: enum { complete, reject, hold } = .complete,
    changed_first: bool = false,
    calls: usize = 0,
    prefixes: [8]usize = @splat(0),
    entered: std.Io.Event = .unset,
    resume_load: std.Io.Event = .unset,

    fn load(context: ?*anyopaque, allocator: Allocator, io: std.Io, demand: reactive.Demand) ![]const []const u8 {
        const self: *OrderedProvider = @ptrCast(@alignCast(context orelse return error.InvalidProvider));
        if (self.calls >= self.prefixes.len) return error.UnexpectedLoad;
        self.prefixes[self.calls] = demand.prefix;
        self.calls += 1;
        if (demand.order.direction != .desc or demand.where == null or demand.prefix != demand.window.offset + demand.window.limit)
            return error.InvalidDemand;
        switch (self.mode) {
            .reject => return error.ProviderRefused,
            .hold => {
                self.entered.set(io);
                try self.resume_load.wait(io);
            },
            .complete => {},
        }
        const rows: []const []const u8 = &.{
            if (self.changed_first) "{\"id\":\"c\",\"rank\":4}" else "{\"id\":\"c\",\"rank\":3}",
            "{\"id\":\"b\",\"rank\":2}",
            "{\"id\":\"a\",\"rank\":1}",
        };
        const chosen = rows[0..@min(demand.prefix, rows.len)];
        const output = try allocator.alloc([]const u8, chosen.len);
        for (chosen, output) |row, *slot| slot.* = try allocator.dupe(u8, row);
        return output;
    }
};

const AppliedSource = struct {
    source: *const Ranked,
    batches: usize = 0,
    count: usize = 0,
    visible_pending: bool = false,
    previous_rank: ?u32 = null,

    fn publish(context: ?*anyopaque, changes: []const Ranked.Change) void {
        const self: *@This() = @ptrCast(@alignCast(context orelse return));
        self.batches += 1;
        self.count = changes.len;
        for (changes) |change| {
            self.visible_pending = self.visible_pending or self.source.pendingWrites(change.key) != null;
            if (change.type == .update) self.previous_rank = change.previousValue.?.rank;
        }
    }
};

pub fn lazyWindow(allocator: Allocator, io: std.Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try temp.dir.realPath(io, &path_buffer);
    const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/lazy-window.sqlite", .{path_buffer[0..len]}, 0);
    defer allocator.free(filename);
    const definition: collection.Definition = .{ .id = "queries:lazy-window", .schemaVersion = 1 };
    var connection = try sqlite.Connection.open(&library, io, filename, .{});
    defer connection.close() catch |err| std.log.err("closing SQL lazy window source: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = connection.service(), .allocator = allocator, .io = io, .observer = observer };
    const store: local.Store = .{ .writer = &writer, .clock = clock };
    var source = (try Ranked.open(allocator, io, definition, rank_codec, .{}, store.storage())).ok;
    defer source.deinit();
    const other = (try source.insert(&.{"{\"id\":\"stale-cache\",\"rank\":100}"})).ok;
    try std.testing.expectEqual(.persisted, try source.persist(io, other));

    var provider: OrderedProvider = .{};
    const rank: planner.Expr = .{ .field = "rank" };
    const zero: planner.Expr = .{ .literal = .{ .number = 0 } };
    const admitted: planner.Expr = .{ .gt = .{ .left = &rank, .right = &zero } };
    const plan: planner.Plan(Rank) = .{
        .fields = .{ .get = rankField },
        .where = &admitted,
        .order = .{ .by = &rank, .direction = .desc },
        .window = .{ .limit = 1 },
    };
    const scope = (try RankQuery.open(allocator, io, &source, plan, .{
        .loader = .{ .context = &provider, .load = OrderedProvider.load },
    })).ok;
    defer scope.deinit() catch |err| std.log.err("closing ordered lazy query: {t}", .{err});
    var rows = try scope.subscribeRows();
    const now_: std.Io.Clock.Duration = .{ .clock = .awake, .raw = .zero };
    const bound: std.Io.Clock.Duration = .{ .clock = .awake, .raw = .fromMilliseconds(4000) };
    try std.testing.expectEqual(error.AwaitingSubset, (try scope.current()).fail.cause);
    try std.testing.expectEqual(@as(usize, 0), provider.calls);
    try std.testing.expectError(error.Timeout, rows.next(now_));
    try std.testing.expectEqual(.ok, try scope.preload());
    var starting = (try rows.next(now_)).ok;
    defer starting.deinit();
    try std.testing.expectEqual(@as(usize, 1), starting.rows().len);
    try std.testing.expectEqualStrings("c", starting.rows()[0].id);
    try std.testing.expectEqual(.ok, try scope.preload());
    try std.testing.expectEqual(@as(usize, 1), provider.calls);
    try std.testing.expect(source.isSynced(.{ .string = "c" }));
    // Existing retained rows can rank above this provider's authoritative prefix.
    try std.testing.expect(source.isSynced(.{ .string = "stale-cache" }));
    var publication: AppliedSource = .{ .source = &source };
    const subscription = try source.subscribe(.{ .context = &publication, .publish = AppliedSource.publish }, false);
    defer _ = source.unsubscribe(subscription) catch |err| std.log.err("closing lazy source subscription: {t}", .{err});

    provider.mode = .hold;
    var widening = try io.concurrent(RankQuery.setWindow, .{ scope, null, @as(?usize, 2) });
    defer if (widening.any_future != null) {
        if (widening.cancel(io)) |_| {} else |err| std.log.err("canceling SQL lazy query refill: {t}", .{err});
    };
    try provider.entered.waitTimeout(io, .{ .duration = bound });
    var held_result = (try scope.current()).ok;
    defer held_result.deinit();
    try std.testing.expectEqualStrings("c", held_result.rows()[0].id);
    try std.testing.expectError(error.Timeout, rows.next(now_));
    try std.testing.expectError(error.Canceled, widening.cancel(io));
    try std.testing.expect(source.get(.{ .string = "b" }) == null);
    try std.testing.expectEqual(@as(usize, 1), scope.getWindow().?.limit);

    provider.mode = .reject;
    try std.testing.expectEqual(error.ProviderRefused, (try scope.setWindow(null, 2)).fail.cause);
    try std.testing.expectError(error.Timeout, rows.next(now_));

    provider.mode = .complete;
    provider.changed_first = true;
    const table = try wire.tableName(allocator, definition.id, false);
    defer allocator.free(table);
    const forced = try std.fmt.allocPrint(allocator, "CREATE TRIGGER fail_lazy BEFORE INSERT ON {s} " ++
        "WHEN NEW.key='s:b' BEGIN SELECT RAISE(ABORT,'synthetic lazy receipt failure'); END", .{table});
    defer allocator.free(forced);
    try execute(&writer, forced, &.{});
    try std.testing.expectEqual(error.Constraint, (try scope.setWindow(null, 2)).fail.cause);
    try std.testing.expectEqual(@as(usize, 1), scope.getWindow().?.limit);
    try std.testing.expect(source.get(.{ .string = "b" }) == null);
    try std.testing.expectEqual(@as(u32, 3), source.get(.{ .string = "c" }).?.rank);
    const previous = try std.fmt.allocPrint(allocator, "SELECT row_version FROM {s} WHERE key = 's:c'", .{table});
    defer allocator.free(previous);
    try expectInt(&writer, previous, 2);
    try std.testing.expectEqual(@as(usize, 0), publication.batches);
    try std.testing.expectError(error.Timeout, rows.next(now_));
    try execute(&writer, "DROP TRIGGER fail_lazy", &.{});

    try std.testing.expectEqual(.ok, try scope.setWindow(null, 2));
    var wide = (try rows.next(now_)).ok;
    defer wide.deinit();
    try std.testing.expectEqual(@as(usize, 2), wide.rows().len);
    try std.testing.expectEqualStrings("c", wide.rows()[0].id);
    try std.testing.expectEqual(@as(u32, 4), wide.rows()[0].rank);
    try std.testing.expectEqualStrings("b", wide.rows()[1].id);
    try std.testing.expect(source.isSynced(.{ .string = "b" }));
    try std.testing.expectEqual(source.committedVersion(), wide.sourceVersion());
    try std.testing.expectEqual(@as(usize, 1), publication.batches);
    try std.testing.expectEqual(@as(usize, 2), publication.count);
    try std.testing.expectEqual(@as(?u32, 3), publication.previous_rank);
    try std.testing.expect(!publication.visible_pending);

    try std.testing.expectEqual(.ok, try scope.setWindow(1, 1));
    var page = (try rows.next(now_)).ok;
    defer page.deinit();
    try std.testing.expectEqual(@as(usize, 1), page.rows().len);
    try std.testing.expectEqualStrings("b", page.rows()[0].id);
    const unrelated = (try source.insert(&.{"{\"id\":\"other-cache\",\"rank\":1000}"})).ok;
    try std.testing.expectEqual(.persisted, try source.persist(io, unrelated));
    try std.testing.expect(scope.needsRefill());
    try std.testing.expectError(error.Timeout, rows.next(now_));
    try std.testing.expectEqual(.ok, try scope.preload());
    try std.testing.expect(!scope.needsRefill());
    var refreshed = (try scope.current()).ok;
    defer refreshed.deinit();
    try std.testing.expectEqualStrings("b", refreshed.rows()[0].id);
    try std.testing.expectEqual(unrelated.id, refreshed.sourceVersion());
    try std.testing.expectEqual(error.ResultLimit, (try scope.setWindow(std.math.maxInt(usize), 1)).fail.cause);
    try std.testing.expectEqual(.ok, try scope.setWindow(null, 0));
    var empty = (try rows.next(now_)).ok;
    defer empty.deinit();
    try std.testing.expectEqual(@as(usize, 0), empty.rows().len);
    try std.testing.expectEqualSlices(usize, &.{ 1, 2, 2, 2, 2, 2, 2 }, provider.prefixes[0..provider.calls]);
    try std.testing.expectEqualStrings("c", held_result.rows()[0].id);
}
