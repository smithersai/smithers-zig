const std = @import("std");
const db = @import("../effect_tanstack_db.zig");
const expect = std.testing.expect;
const equal = std.testing.expectEqual;
const string = std.testing.expectEqualStrings;

const Item = struct {
    id: []const u8,
    n: i32,
    tag: ?[]const u8 = null,
};
const Items = db.Collection(Item);
const codec = db.JsonCodec(Item, keyFor, positive);
const definition: db.Definition = .{ .id = "fixture:items", .schemaVersion = 3 };

fn keyFor(row: Item) db.Key {
    return .{ .string = row.id };
}

fn positive(row: Item) bool {
    return row.n > 0;
}

const a = "{\"id\":\"a\",\"n\":1,\"tag\":\"x\"}";
const b = "{\"id\":\"b\",\"n\":2,\"tag\":null}";
const c = "{\"id\":\"c\",\"n\":3,\"tag\":\"y\"}";

const Recording = struct {
    source: *const Items,
    count: usize = 0,
    lens: [6]usize = @splat(0),
    events: [6]db.Operation = @splat(.insert),
    pending_seen: bool = false,
    deleted_pending: bool = false,
    before_update: ?i32 = null,
    after_update: ?i32 = null,

    fn publish(context: ?*anyopaque, changes: []const Items.Change) void {
        const self: *Recording = @ptrCast(@alignCast(context.?));
        self.lens[self.count] = changes.len;
        self.count += 1;
        for (changes) |change| {
            self.events[self.count - 1] = change.type;
            if (self.source.pendingWrites(change.key) != null) self.pending_seen = true;
            if (change.type == .delete and self.source.get(change.key) == null and self.source.pendingWrites(change.key) != null)
                self.deleted_pending = true;
            if (change.type == .update) {
                self.before_update = change.previousValue.?.n;
                self.after_update = change.value.n;
            }
        }
    }
};

test "TanStack local collection validates schema and publishes atomic optimistic changes" {
    var collection = (try Items.local(std.testing.allocator, definition, codec, .{}, &.{ a, b })).ok;
    defer collection.deinit();
    var events: Recording = .{ .source = &collection };
    const registration = try collection.subscribe(.{ .context = &events, .publish = Recording.publish }, true);
    try equal(@as(usize, 2), events.lens[0]);
    try expect(collection.isSynced(.{ .string = "a" }));
    const attempt = try collection.prepare(&.{
        .{ .insert = c },
        .{ .delete = .{ .string = "missing" } },
    });
    try equal(.missing_key, attempt.fail.cause);
    try equal(.delete, attempt.fail.operation);
    try expect(collection.get(.{ .string = "c" }) == null);
    try equal(@as(usize, 1), events.count);
    const tx = (try collection.prepare(&.{
        .{ .insert = c },
        .{ .delete = .{ .string = "b" } },
    })).ok;
    try expect(events.pending_seen and events.deleted_pending);
    try equal(@as(usize, 2), events.lens[1]);
    try equal(tx.id, collection.pendingWrites(.{ .string = "b" }).?.id);
    try expect(collection.get(.{ .string = "b" }) == null);
    try expect(!collection.isSynced(.{ .string = "c" }));
    try equal(.busy, (try collection.prepare(&.{.{ .insert = b }})).fail.cause);
    try std.testing.expectError(error.UnknownTransaction, collection.persist(std.testing.io, .{ .id = tx.id + 2 }));
    try equal(db.Settlement.persisted, try collection.persist(std.testing.io, tx));
    try expect(collection.isSynced(.{ .string = "c" }));
    try expect(collection.pendingWrites(.{ .string = "b" }) == null);
    const current = try collection.toArray(std.testing.allocator);
    defer std.testing.allocator.free(current);
    try equal(@as(usize, 2), current.len);
    try string("a", current[0].id);
    try string("c", current[1].id);
    const change = (try collection.update(.{ .string = "a" }, .{
        .context = null,
        .apply = struct {
            fn replace(_: ?*const anyopaque, _: std.mem.Allocator, row: Item) error{ InvalidRow, OutOfMemory }!Item {
                return .{ .id = row.id, .n = row.n + 7, .tag = row.tag };
            }
        }.replace,
    })).ok;
    try equal(@as(?i32, 1), events.before_update);
    try equal(@as(?i32, 8), events.after_update);
    try equal(error.Rejected, (try collection.rollback(change, error.Rejected)).cause);
    try equal(@as(?i32, 8), events.before_update);
    try equal(@as(?i32, 1), events.after_update);
    try expect(try collection.unsubscribe(registration));
    try expect(!try collection.unsubscribe(registration));
    try equal(.duplicate_key, (try collection.insert(&.{a})).fail.cause);
    try equal(.missing_key, (try collection.delete(&.{.{ .string = "b" }})).fail.cause);
    try equal(.key_changed, (try collection.prepare(&.{.{ .update = .{ .key = .{ .string = "a" }, .value = b } }})).fail.cause);
    try equal(.repeated_key, (try collection.prepare(&.{ .{ .delete = .{ .string = "a" } }, .{ .delete = .{ .string = "a" } } })).fail.cause);
    try equal(.invalid_row, (try collection.prepare(&.{.{ .insert = "{\"id\":\"z\",\"n\":0}" }})).fail.cause);
    try equal(.invalid_row, (try collection.prepare(&.{.{ .insert = "{\"id\":\"z\",\"n\":\"7\"}" }})).fail.cause);
    try equal(@as(usize, 4), events.count);
}

const Database = struct {
    ready: bool = true,
    refuses: bool = false,
    data: [][]const u8,
    heap: std.mem.Allocator,
    installed: usize = 0,

    fn load(context: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io, desc: db.Definition, limits: db.Limits) anyerror![]const []const u8 {
        const self: *Database = @ptrCast(@alignCast(context.?));
        if (!self.ready or desc.schemaVersion != 3 or !std.mem.eql(u8, desc.id, definition.id)) return error.Unreadable;
        if (self.data.len > limits.rows) return error.CollectionLimit;
        const result = try allocator.alloc([]const u8, self.data.len);
        for (result, self.data) |*out, row| out.* = try allocator.dupe(u8, row);
        return result;
    }

    fn apply(context: ?*anyopaque, _: std.Io, desc: db.Definition, id: u64, changes: []const db.StoredChange) anyerror!void {
        const self: *Database = @ptrCast(@alignCast(context.?));
        if (self.refuses) return error.StorageRejected;
        if (desc.schemaVersion != 3 or id == 0 or changes.len != 2) return error.BadWrite;
        if (changes[0].type != .delete or !changes[0].key.equal(.{ .string = "a" })) return error.BadWrite;
        if (!std.mem.eql(u8, changes[0].value, a) or changes[1].type != .insert or !changes[1].key.equal(.{ .string = "c" })) return error.BadWrite;
        const last = try self.heap.dupe(u8, changes[1].value);
        self.heap.free(self.data[0]);
        self.data[0] = last;
        self.installed += 1;
    }
};

test "TanStack storage restores typed rows and reports the actual rolled back transaction" {
    const allocator = std.testing.allocator;
    var data = [_][]const u8{try allocator.dupe(u8, a)};
    defer allocator.free(data[0]);
    var backend: Database = .{ .data = &data, .heap = allocator };
    const storage: db.Storage = .{ .context = &backend, .load = Database.load, .apply = Database.apply };
    var collection = (try Items.open(allocator, std.testing.io, definition, codec, .{}, storage)).ok;
    defer collection.deinit();
    backend.refuses = true;
    const edits: []const db.Mutation = &.{ .{ .delete = .{ .string = "a" } }, .{ .insert = c } };
    const failed = (try collection.prepare(edits)).ok;
    try expect(collection.get(.{ .string = "a" }) == null);
    try equal(error.StorageRejected, (try collection.persist(std.testing.io, failed)).failed.cause);
    try equal(@as(i32, 1), collection.get(.{ .string = "a" }).?.n);
    try expect(collection.get(.{ .string = "c" }) == null);
    backend.refuses = false;
    const accepted = (try collection.prepare(edits)).ok;
    try expect(accepted.id > failed.id);
    try equal(db.Settlement.persisted, try collection.persist(std.testing.io, accepted));
    try equal(@as(usize, 1), backend.installed);
    var reopened = (try Items.open(allocator, std.testing.io, definition, codec, .{}, storage)).ok;
    defer reopened.deinit();
    try expect(reopened.get(.{ .string = "a" }) == null);
    try string("y", reopened.get(.{ .string = "c" }).?.tag.?);
    backend.ready = false;
    try equal(error.Unreadable, (try Items.open(allocator, std.testing.io, definition, codec, .{}, storage)).fail.cause);
    const malformed = (try Items.local(allocator, definition, codec, .{}, &.{ a, "{\"id\":\"bad\",\"n\":0}" })).fail;
    try equal(error.InvalidRow, malformed.cause);
    try equal(@as(?usize, 1), malformed.row);
    const duplicate = (try Items.local(allocator, definition, codec, .{}, &.{ a, a })).fail;
    try equal(error.DuplicateKey, duplicate.cause);
}

test "TanStack collection refuses every over-limit batch without replacing rows" {
    const limits: db.Limits = .{ .rows = 2, .row_bytes = 128, .collection_bytes = 154, .batch = 2, .listeners = 0 };
    var collection = (try Items.local(std.testing.allocator, definition, codec, limits, &.{ a, b })).ok;
    defer collection.deinit();
    try equal(.limit, (try collection.prepare(&.{.{ .insert = c }})).fail.cause);
    const oversized = "{\"id\":\"c\",\"n\":3,\"ignored\":\"text text text text text text text text text text text text \"}";
    try equal(.limit, (try collection.prepare(&.{ .{ .delete = .{ .string = "a" } }, .{ .insert = oversized } })).fail.cause);
    const replace = (try collection.prepare(&.{ .{ .delete = .{ .string = "a" } }, .{ .insert = c } })).ok;
    try equal(db.Settlement.persisted, try collection.persist(std.testing.io, replace));
    try expect(collection.get(.{ .string = "a" }) == null);
    const noop: Items.Listener = .{ .context = null, .publish = Recording.publish };
    try std.testing.expectError(error.SubscriptionLimit, collection.subscribe(noop, false));
}

fn field(_: ?*const anyopaque, row: Item, name: []const u8) db.query.Value {
    if (std.mem.eql(u8, name, "id")) return .{ .string = row.id };
    if (std.mem.eql(u8, name, "n")) return .{ .number = @floatFromInt(row.n) };
    if (std.mem.eql(u8, name, "tag")) return if (row.tag) |tag| .{ .string = tag } else .null;
    return .missing;
}

const Expr = db.query.Expr;
const id_expr: Expr = .{ .field = "id" };
const n_expr: Expr = .{ .field = "n" };
const tag_expr: Expr = .{ .field = "tag" };
const missing: Expr = .{ .field = "missing" };
const one: Expr = .{ .literal = .{ .number = 1 } };
const two: Expr = .{ .literal = .{ .number = 2 } };
const three: Expr = .{ .literal = .{ .number = 3 } };
const none: Expr = .{ .literal = .{ .string = "none" } };
const is_null: Expr = .{ .isNull = &tag_expr };

test "TanStack query matches the pinned scalar expression fixture and window behavior" {
    const allocator = std.testing.allocator;
    var collection = (try Items.local(allocator, definition, codec, .{}, &.{ c, b, a })).ok;
    defer collection.deinit();
    const Fixture = struct { expr: Expr, ids: []const u8 };
    const fixtures: []const Fixture = &.{
        .{ .expr = .{ .eq = .{ .left = &n_expr, .right = &two } }, .ids = "b" },
        .{ .expr = .{ .gt = .{ .left = &n_expr, .right = &two } }, .ids = "c" },
        .{ .expr = .{ .gte = .{ .left = &n_expr, .right = &two } }, .ids = "bc" },
        .{ .expr = .{ .lt = .{ .left = &n_expr, .right = &two } }, .ids = "a" },
        .{ .expr = .{ .lte = .{ .left = &n_expr, .right = &two } }, .ids = "ab" },
        .{ .expr = .{ .@"and" = &.{ &.{ .gt = .{ .left = &n_expr, .right = &one } }, &.{ .lt = .{ .left = &n_expr, .right = &three } } } }, .ids = "b" },
        .{ .expr = .{ .@"or" = &.{ &.{ .eq = .{ .left = &n_expr, .right = &one } }, &.{ .eq = .{ .left = &n_expr, .right = &three } } } }, .ids = "ac" },
        .{ .expr = .{ .not = &.{ .eq = .{ .left = &n_expr, .right = &one } } }, .ids = "bc" },
        .{ .expr = .{ .isNull = &tag_expr }, .ids = "b" },
        .{ .expr = .{ .isUndefined = &missing }, .ids = "abc" },
        .{ .expr = .{ .eq = .{ .left = &tag_expr, .right = &missing } }, .ids = "" },
    };
    var plan: db.query.Plan(Item) = .{ .fields = .{ .get = field }, .order = .{ .by = &id_expr } };
    for (fixtures) |example| {
        plan.where = &example.expr;
        const rows = try plan.run(allocator, &collection);
        defer allocator.free(rows);
        try equal(example.ids.len, rows.len);
        for (rows, example.ids) |row, id| try equal(id, row.id[0]);
    }
    plan.where = null;
    const case_expr: Expr = .{ .caseWhen = .{ .cases = &.{.{ .left = &is_null, .right = &none }}, .otherwise = &tag_expr } };
    const coalesce_expr: Expr = .{ .coalesce = &.{ &tag_expr, &none } };
    for ([_][]const u8{ "a", "b", "c" }, [_][]const u8{ "x", "none", "y" }) |key, label| {
        const row = collection.get(.{ .string = key }).?;
        try string(label, (try plan.evaluate(row, &case_expr)).string);
        try string(label, (try plan.evaluate(row, &coalesce_expr)).string);
    }
    try std.testing.expectError(error.QueryHasNoWindow, plan.setWindow(1, null));
    plan.window = .{ .limit = 2 };
    try plan.setWindow(1, 1);
    const page = try plan.run(allocator, &collection);
    defer allocator.free(page);
    try equal(@as(usize, 1), page.len);
    try string("b", page[0].id);
    plan.order = .{ .by = &tag_expr };
    try plan.setWindow(0, null);
    const nullable = try plan.run(allocator, &collection);
    defer allocator.free(nullable);
    try string("b", nullable[0].id);
    plan.order = .{ .by = &tag_expr, .nulls = .last };
    const non_null = try plan.run(allocator, &collection);
    defer allocator.free(non_null);
    try string("a", non_null[0].id);
    plan.order = null;
    try std.testing.expectError(error.WindowNeedsOrder, plan.run(allocator, &collection));
    var cycle: Expr = undefined;
    cycle = .{ .not = &cycle };
    try std.testing.expectError(error.ExpressionLimit, plan.evaluate(collection.get(.{ .string = "a" }).?, &cycle));
}

test "TanStack stage and rollback release owned rows at every allocation failure" {
    const Exercise = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var collection = (try Items.local(allocator, definition, codec, .{}, &.{ a, b })).ok;
            defer collection.deinit();
            const changes: []const db.Mutation = &.{ .{ .delete = .{ .string = "a" } }, .{ .insert = c } };
            const tx = (try collection.prepare(changes)).ok;
            _ = try collection.rollback(tx, error.Rejected);
            const next = (try collection.prepare(changes)).ok;
            try equal(db.Settlement.persisted, try collection.persist(std.testing.io, next));
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Exercise.run, .{});
}

test "TanStack live query coalesces optimistic publications and owns retained rows" {
    const allocator = std.testing.allocator;
    const runtime = std.testing.io;
    var source = (try Items.local(allocator, definition, codec, .{}, &.{a})).ok;
    defer source.deinit();
    const order: db.query.Expr = .{ .field = "n" };
    const open = try db.LiveQuery(Item).open(allocator, runtime, &source, .{
        .fields = .{ .get = field },
        .order = .{ .by = &order, .direction = .desc },
    }, .{ .view = .optimistic });
    const live = open.ok;
    var released = false;
    defer if (!released) live.deinit() catch |err| std.log.err("closing local live query: {t}", .{err});
    var stream = try live.subscribeRows();
    const immediate: std.Io.Clock.Duration = .{ .clock = .awake, .raw = .zero };
    var first = (try stream.next(immediate)).ok;
    defer first.deinit();
    try equal(@as(usize, 1), first.rows().len);
    try string("a", first.rows()[0].id);
    const tx = (try source.insert(&.{b})).ok;
    _ = try source.rollback(tx, error.Rejected);
    const later = (try source.insert(&.{c})).ok;
    try equal(.persisted, try source.persist(runtime, later));
    var last = (try stream.next(immediate)).ok;
    defer last.deinit();
    try equal(@as(usize, 2), last.rows().len);
    try string("c", last.rows()[0].id);
    try string("a", last.rows()[1].id);
    try live.deinit();
    released = true;
    try string("a", first.rows()[0].id);
    try string("c", last.rows()[0].id);
}

test "TanStack live query keeps its settled result when a projection fails and recovers on a later commit" {
    const allocator = std.testing.allocator;
    const runtime = std.testing.io;
    var source = (try Items.local(allocator, definition, codec, .{}, &.{a})).ok;
    defer source.deinit();
    const live = (try db.LiveQuery(Item).open(allocator, runtime, &source, .{
        .fields = .{ .get = field },
    }, .{ .result_bytes = 50 })).ok;
    defer live.deinit() catch |err| std.log.err("closing local live query: {t}", .{err});
    var stream = try live.subscribeRows();
    const immediate: std.Io.Clock.Duration = .{ .clock = .awake, .raw = .zero };
    var first = (try stream.next(immediate)).ok;
    defer first.deinit();
    const too_large = (try source.prepare(&.{.{ .update = .{
        .key = .{ .string = "a" },
        .value = "{\"id\":\"a\",\"n\":2,\"tag\":\"This is an ordinary valid source row that exceeds the query budget\"}",
    } }})).ok;
    try equal(.persisted, try source.persist(runtime, too_large));
    const broken = (try stream.next(immediate)).fail;
    try string("LoadFailed", broken._tag);
    try equal(error.ResultLimit, broken.cause);
    var settled = (try live.current()).ok;
    defer settled.deinit();
    try equal(@as(i32, 1), settled.rows()[0].n);
    try equal(@as(i32, 2), source.get(.{ .string = "a" }).?.n);
    const repair = (try source.prepare(&.{.{ .update = .{
        .key = .{ .string = "a" },
        .value = "{\"id\":\"a\",\"n\":3}",
    } }})).ok;
    try equal(.persisted, try source.persist(runtime, repair));
    var recovered = (try stream.next(immediate)).ok;
    defer recovered.deinit();
    try equal(@as(i32, 3), recovered.rows()[0].n);
    try equal(repair.id, recovered.sourceVersion());
}

test "TanStack live query releases projections and subscriptions across allocation failures" {
    const Exercise = struct {
        fn run(allocator: std.mem.Allocator) !void {
            const runtime = std.testing.io;
            var source = (try Items.local(allocator, definition, codec, .{}, &.{a})).ok;
            defer source.deinit();
            const rank: db.query.Expr = .{ .field = "n" };
            const opened = try db.LiveQuery(Item).open(allocator, runtime, &source, .{
                .fields = .{ .get = field },
                .order = .{ .by = &rank },
                .window = .{ .limit = 2 },
            }, .{});
            const live = switch (opened) {
                .ok => |owner| owner,
                .fail => |failure| return failure.cause,
            };
            defer live.deinit() catch |err| std.log.err("closing allocation-test live query: {t}", .{err});
            var stream = try live.subscribeRows();
            const immediate: std.Io.Clock.Duration = .{ .clock = .awake, .raw = .zero };
            var initial = switch (try stream.next(immediate)) {
                .ok => |snapshot| snapshot,
                .fail => |failure| return failure.cause,
            };
            defer initial.deinit();
            const tx = (try source.insert(&.{c})).ok;
            try equal(.persisted, try source.persist(runtime, tx));
            var latest = switch (try stream.next(immediate)) {
                .ok => |snapshot| snapshot,
                .fail => |failure| return failure.cause,
            };
            defer latest.deinit();
            try equal(@as(usize, 2), latest.rows().len);
            switch (try live.setWindow(1, 1)) {
                .ok => {},
                .fail => |failure| return failure.cause,
            }
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Exercise.run, .{});
}

test "TanStack lazy window reports initial loader failure and retries the ordered prefix" {
    const allocator = std.testing.allocator;
    const runtime = std.testing.io;
    const Provider = struct {
        allowing: bool = false,
        calls: usize = 0,

        fn fetch(context: ?*anyopaque, memory: std.mem.Allocator, _: std.Io, demand: db.WindowDemand) ![]const []const u8 {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidProvider));
            self.calls += 1;
            if (demand.prefix != 2 or demand.window.offset != 1 or demand.order.direction != .desc) return error.InvalidDemand;
            if (!self.allowing) return error.ProviderRefused;
            const values = try memory.alloc([]const u8, 2);
            values[0] = try memory.dupe(u8, c);
            values[1] = try memory.dupe(u8, b);
            return values;
        }
    };
    var provider: Provider = .{};
    var source = (try Items.local(allocator, definition, codec, .{}, &.{a})).ok;
    defer source.deinit();
    const rank: db.query.Expr = .{ .field = "n" };
    const live = (try db.LiveQuery(Item).open(allocator, runtime, &source, .{
        .fields = .{ .get = field },
        .order = .{ .by = &rank, .direction = .desc },
        .window = .{ .offset = 1, .limit = 1 },
    }, .{ .loader = .{ .context = &provider, .load = Provider.fetch } })).ok;
    defer live.deinit() catch |err| std.log.err("closing local lazy query: {t}", .{err});
    var rows = try live.subscribeRows();
    const immediate: std.Io.Clock.Duration = .{ .clock = .awake, .raw = .zero };
    try equal(@as(usize, 0), provider.calls);
    try equal(error.ProviderRefused, (try live.preload()).fail.cause);
    try equal(error.ProviderRefused, (try rows.next(immediate)).fail.cause);
    provider.allowing = true;
    try equal(.ok, try live.preload());
    var ready = (try rows.next(immediate)).ok;
    defer ready.deinit();
    try equal(@as(usize, 1), ready.rows().len);
    try string("b", ready.rows()[0].id);
    try equal(.ok, try live.preload());
    try equal(@as(usize, 2), provider.calls);
}
