//! Last-write-wins memory facts, scoped reads, and transactional expiry.
const std = @import("std");
const instrument = @import("instrument.zig");
const db = @import("../database.zig");
const fts = @import("fts.zig");
const rows = @import("row.zig");
const scope = @import("namespace.zig");
const model = @import("model.zig");
const json = @import("json.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Tx = db.Transaction;
const DbError = db.DatabaseError;
const Error = model.Error;
const Json = std.json.Value;
const expire_page = 256;
const columns = "namespace_kind,namespace_id,fact_key,value_json,tags_json,ttl_ms,provenance_json,created_at_ms,updated_at_ms";
const key_predicate = "namespace_kind=?1 AND namespace_id=?2 AND fact_key=?3";

pub const Fact = struct {
    namespace: scope.Namespace,
    key: []const u8,
    value: Json,
    tags: ?[]const []const u8,
    ttl_ms: ?i64,
    provenance: Json,
    created_at_ms: i64,
    updated_at_ms: i64,

    pub fn isExpired(fact: Fact, now_ms: i64) bool {
        return if (fact.ttl_ms) |ttl| fact.updated_at_ms + ttl <= now_ms else false;
    }
};

pub const PutFactInput = struct {
    namespace: scope.Input,
    key: []const u8,
    value: Json,
    tags: ?[]const []const u8 = null,
    ttl_ms: ?i64 = null,
    provenance: Json,
};
pub const GetFactInput = struct { namespace: scope.Input, key: []const u8 };
pub const ListFactsInput = struct {
    namespace: scope.Input,
    prefix: ?[]const u8 = null,
    limit: ?usize = null,
};
pub const ReadOptions = struct {
    newest_first: bool = false,
    keys: ?[]const []const u8 = null,
    after: ?struct { key: []const u8, updated_at_ms: i64 } = null,
    transaction: ?*Tx = null,
};
pub const OwnedFact = model.Owned(Fact);
pub const OwnedFacts = model.Owned([]const Fact);

pub const Administration = model.Administration;

pub const Store = struct {
    observer: ?instrument.Observer = null,
    writer: *db.DurableWriter,
    authority: scope.Authority,
    clock: model.Clock,
    administration: ?Administration = null,

    pub fn putFact(store: Store, allocator: Allocator, input: PutFactInput) Error!void {
        return instrument.invoke(store.observer, store.writer.io, .putFact, instrument.Attributes.input(input.namespace, null), putFactImpl, .{ store, allocator, input });
    }

    fn putFactImpl(store: Store, allocator: Allocator, input: PutFactInput) Error!void {
        const namespace = try store.admit(allocator, input.namespace, .write);
        try model.requireId(input.key);
        if (input.ttl_ms) |ttl| if (!model.validTime(ttl)) return error.InvalidArgument;
        if (input.tags) |tags| try scope.validateTags(tags);
        if (input.provenance != .object and input.provenance != .array) return error.InvalidArgument;

        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const scratch = memory.allocator();
        var detached = try json.admit(scratch, input.value);
        defer detached.deinit();
        const value = detached.ok.value;
        const value_json = try json.render(scratch, value);
        var provenance = try json.admit(scratch, input.provenance);
        defer provenance.deinit();
        const provenance_json = try json.render(scratch, provenance.ok.value);
        const tags_json = if (input.tags) |tags| try std.json.Stringify.valueAlloc(scratch, tags, .{}) else null;
        const current_ms = try store.now();

        var pass: Put = .{
            .namespace = namespace,
            .key = input.key,
            .searchable = searchableString(value) orelse value_json,
            .args = args(namespace, input.key) ++ [_]db.Value{
                .{ .text = value_json },                                textValue(tags_json),
                if (input.ttl_ms) |ttl| .{ .integer = ttl } else .null, .{ .text = provenance_json },
                .{ .integer = current_ms },
            },
        };
        store.writer.write(.{ .context = &pass, .run = Put.run }) catch |err| return model.fromDatabase(err);
    }

    pub fn getFact(store: Store, allocator: Allocator, input: GetFactInput) Error!?OwnedFact {
        return instrument.invoke(store.observer, store.writer.io, .getFact, instrument.Attributes.input(input.namespace, null), getFactImpl, .{ store, allocator, input });
    }

    fn getFactImpl(store: Store, allocator: Allocator, input: GetFactInput) Error!?OwnedFact {
        const namespace = try store.admit(allocator, input.namespace, .read);
        try model.requireId(input.key);
        const arena = try model.newArena(allocator);
        var owned = true;
        defer if (owned) model.release(arena);
        const statement = db.bindSql("SELECT " ++ columns ++ " FROM memory_facts WHERE " ++ key_predicate ++ " LIMIT 1", store.writer.client.dialect);
        var result: Capture = .{ .allocator = arena.allocator(), .namespace = namespace };
        try store.scan(null, statement, &args(namespace, input.key), &result);
        if (result.facts.items.len == 0) return null;
        if (result.facts.items.len != 1) return error.Store;
        const fact = result.facts.items[0];
        if (fact.isExpired(try store.now())) return null;
        owned = false;
        return .{ .arena = arena, .value = fact };
    }

    pub fn deleteFact(store: Store, allocator: Allocator, input: GetFactInput) Error!bool {
        return instrument.invoke(store.observer, store.writer.io, .deleteFact, instrument.Attributes.input(input.namespace, null), deleteFactImpl, .{ store, allocator, input });
    }

    fn deleteFactImpl(store: Store, allocator: Allocator, input: GetFactInput) Error!bool {
        const namespace = try store.admit(allocator, input.namespace, .write);
        try model.requireId(input.key);
        var pass: Delete = .{ .namespace = namespace, .key = input.key };
        store.writer.write(.{ .context = &pass, .run = Delete.run }) catch |err| return model.fromDatabase(err);
        return pass.deleted;
    }

    pub fn listFacts(store: Store, allocator: Allocator, input: ListFactsInput) Error!OwnedFacts {
        return instrument.invoke(store.observer, store.writer.io, .listFacts, instrument.Attributes.input(input.namespace, input.limit), listFactsImpl, .{ store, allocator, input });
    }

    fn listFactsImpl(store: Store, allocator: Allocator, input: ListFactsInput) Error!OwnedFacts {
        return store.readFacts(allocator, input, .{});
    }

    pub fn readFacts(store: Store, allocator: Allocator, input: ListFactsInput, options: ReadOptions) Error!OwnedFacts {
        const namespace = try store.admit(allocator, input.namespace, .read);
        if (input.limit) |count| if (count > model.max_safe_integer) return error.InvalidArgument;
        if (input.prefix) |prefix| if (!scope.validText(prefix)) return error.InvalidArgument;
        if (options.after) |cursor| {
            try model.requireId(cursor.key);
            if (!options.newest_first or !model.validTime(cursor.updated_at_ms)) return error.InvalidArgument;
        }
        const arena = try model.newArena(allocator);
        errdefer model.release(arena);
        if (input.limit == 0 or (options.keys != null and options.keys.?.len == 0))
            return .{ .arena = arena, .value = &.{} };
        const keys = if (options.keys) |selected| encoded: {
            for (selected) |key| if (!scope.validText(key)) return error.InvalidArgument;
            break :encoded try std.json.Stringify.valueAlloc(allocator, selected, .{});
        } else null;
        defer if (keys) |bytes| allocator.free(bytes);
        const statement = switch (store.writer.client.dialect) {
            inline else => |dialect| if (options.newest_first)
                db.bindSql(selectScoped(dialect, true), dialect)
            else
                db.bindSql(selectScoped(dialect, false), dialect),
        };
        var result: Capture = .{ .allocator = arena.allocator(), .namespace = namespace };
        try store.scan(options.transaction, statement, &.{
            .{ .text = @tagName(namespace.kind) },
            .{ .text = namespace.id },
            .{ .integer = try store.now() },
            textValue(input.prefix),
            .{ .integer = if (input.limit) |limit| @intCast(limit) else -1 },
            textValue(keys),
            if (options.after) |cursor| .{ .integer = cursor.updated_at_ms } else .null,
            if (options.after) |cursor| .{ .text = cursor.key } else .null,
        }, &result);
        return .{ .arena = arena, .value = result.facts.items };
    }

    pub fn listAllFacts(store: Store, allocator: Allocator) Error!OwnedFacts {
        return instrument.invoke(store.observer, store.writer.io, .listAllFacts, .{}, listAllFactsImpl, .{ store, allocator });
    }

    fn listAllFactsImpl(store: Store, allocator: Allocator) Error!OwnedFacts {
        try store.administer(.list_all);
        const arena = try model.newArena(allocator);
        errdefer model.release(arena);
        const statement = "SELECT " ++ columns ++ " FROM memory_facts WHERE ttl_ms IS NULL OR updated_at_ms+ttl_ms>?1 " ++
            "ORDER BY namespace_kind,namespace_id,fact_key";
        var result: Capture = .{ .allocator = arena.allocator() };
        try store.scan(null, db.bindSql(statement, store.writer.client.dialect), &.{.{ .integer = try store.now() }}, &result);
        return .{ .arena = arena, .value = result.facts.items };
    }

    pub fn deleteExpiredFacts(store: Store) Error!u64 {
        return instrument.invoke(store.observer, store.writer.io, .deleteExpiredFacts, .{}, deleteExpiredFactsImpl, .{store});
    }

    fn deleteExpiredFactsImpl(store: Store) Error!u64 {
        try store.administer(.expire);
        var pass: Expire = .{ .now = try store.now() };
        store.writer.write(.{ .context = &pass, .run = Expire.run }) catch |err| return model.fromDatabase(err);
        return pass.deleted;
    }

    fn scan(store: Store, transaction: ?*Tx, statement: []const u8, bindings: []const db.Value, capture: *Capture) Error!void {
        store.writer.queryScoped(transaction, statement, bindings, .{ .context = capture, .row = Capture.read }) catch |err|
            return capture.refusal orelse model.fromDatabase(err);
    }

    fn admit(store: Store, allocator: Allocator, input: scope.Input, access: scope.Access) Error!scope.Namespace {
        return model.admitNamespace(store.authority, allocator, store.writer.io, input, access);
    }

    fn administer(store: Store, operation: Administration.Operation) Error!void {
        try Administration.require(store.administration, store.writer.io, operation);
    }

    fn now(store: Store) Error!i64 {
        return store.clock.sample(store.writer.io);
    }
};

const Put = struct {
    namespace: scope.Namespace,
    key: []const u8,
    searchable: []const u8,
    args: [8]db.Value,

    fn run(context: ?*anyopaque, tx: *Tx) DbError!void {
        const pass: *const Put = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const statement = "INSERT INTO memory_facts (" ++ columns ++ ") VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?8) " ++
            "ON CONFLICT(namespace_kind,namespace_id,fact_key) DO UPDATE SET value_json=excluded.value_json," ++
            "tags_json=excluded.tags_json,ttl_ms=excluded.ttl_ms,provenance_json=excluded.provenance_json,updated_at_ms=excluded.updated_at_ms";
        const written = try tx.execute(db.bindSql(statement, tx.writer.client.dialect), &pass.args, null);
        if (written != 1) return error.Constraint;
        try fts.replace(tx, .{ .namespace = pass.namespace, .record_kind = .fact, .id = pass.key }, pass.key, pass.searchable);
    }
};

const Delete = struct {
    namespace: scope.Namespace,
    key: []const u8,
    deleted: bool = false,

    fn run(context: ?*anyopaque, tx: *Tx) DbError!void {
        const pass: *Delete = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const dialect = tx.writer.client.dialect;
        const bindings = args(pass.namespace, pass.key);
        const removed = try tx.execute(db.bindSql("DELETE FROM memory_facts WHERE " ++ key_predicate, dialect), &bindings, null);
        try fts.delete(tx, .{ .namespace = pass.namespace, .record_kind = .fact, .id = pass.key });
        _ = try tx.execute(db.bindSql("DELETE FROM memory_vectors WHERE namespace_kind=?1 AND namespace_id=?2 " ++
            "AND record_kind='fact' AND record_id=?3", dialect), &bindings, null);
        pass.deleted = removed > 0;
    }
};

const Expire = struct {
    now: i64,
    deleted: u64 = 0,

    fn run(context: ?*anyopaque, tx: *Tx) DbError!void {
        const pass: *Expire = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        pass.deleted = 0;
        const dialect = tx.writer.client.dialect;
        while (true) {
            var memory: std.heap.ArenaAllocator = .init(tx.writer.allocator);
            defer memory.deinit();
            var page: Expiring = .{ .arena = memory.allocator() };
            const query = "SELECT namespace_kind,namespace_id,fact_key FROM memory_facts " ++
                "WHERE ttl_ms IS NOT NULL AND updated_at_ms+ttl_ms<=?1 LIMIT 256";
            _ = try tx.execute(db.bindSql(query, dialect), &.{.{ .integer = pass.now }}, .{ .context = &page, .row = Expiring.read });
            const records = page.rows[0..page.count];
            std.mem.sortUnstable(Expiring.Entry, records, {}, Expiring.less);
            var begin: usize = 0;
            while (begin < records.len) {
                const namespace = records[begin].namespace;
                var end = begin + 1;
                while (end < records.len and namespace.eql(records[end].namespace)) : (end += 1) {}
                var keys: [expire_page][]const u8 = undefined;
                for (records[begin..end], keys[0 .. end - begin]) |entry, *key| key.* = entry.key;
                const encoded = try std.json.Stringify.valueAlloc(page.arena, keys[0 .. end - begin], .{});
                try fts.deleteFacts(tx, namespace, encoded);
                const scope_args = args(namespace, encoded);
                const result = switch (dialect) {
                    inline else => |backend| try deleteGroup(tx, backend, scope_args, pass.now),
                };
                if (result != end - begin) return error.Constraint;
                pass.deleted = std.math.add(u64, pass.deleted, result) catch return error.Schema;
                begin = end;
            }
            if (records.len < expire_page) return;
            try tx.writer.io.checkCancel();
        }
    }
};

fn deleteGroup(tx: *Tx, comptime dialect: db.Dialect, bindings: [3]db.Value, now: i64) DbError!u64 {
    const key_set = if (dialect == .sqlite) "SELECT value FROM json_each(?3)" else "SELECT json_array_elements_text(?3::json)";
    const ns = "namespace_kind=?1 AND namespace_id=?2";
    _ = try tx.execute(db.bindSql("DELETE FROM memory_vectors WHERE " ++ ns ++
        " AND record_kind='fact' AND record_id IN (" ++ key_set ++ ")", dialect), &bindings, null);
    return tx.execute(db.bindSql("DELETE FROM memory_facts WHERE " ++ ns ++ " AND fact_key IN (" ++ key_set ++
        ") AND ttl_ms IS NOT NULL AND updated_at_ms+ttl_ms<=?4", dialect), &(bindings ++ [_]db.Value{.{ .integer = now }}), null);
}

const Expiring = struct {
    arena: Allocator,
    rows: [expire_page]Entry = undefined,
    count: usize = 0,

    const Entry = struct { namespace: scope.Namespace, key: []const u8 };

    fn read(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const page: *Expiring = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 3 or page.count >= page.rows.len) return error.Schema;
        page.rows[page.count] = .{
            .namespace = try readNamespace(page.arena, fields),
            .key = try page.arena.dupe(u8, try rows.text(fields[2].value)),
        };
        page.count += 1;
    }

    fn less(_: void, left: Entry, right: Entry) bool {
        if (left.namespace.kind != right.namespace.kind) return @backingInt(left.namespace.kind) < @backingInt(right.namespace.kind);
        return std.mem.lessThan(u8, left.namespace.id, right.namespace.id);
    }
};

const Capture = struct {
    allocator: Allocator,
    namespace: ?scope.Namespace = null,
    facts: std.ArrayList(Fact) = .empty,
    refusal: ?Error = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const result: *Capture = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 9) return error.Schema;
        const allocator = result.allocator;
        const namespace = try readNamespace(allocator, fields);
        if (result.namespace) |expected| if (!expected.eql(namespace)) return error.Schema;
        const key = try rows.text(fields[2].value);
        model.requireId(key) catch return error.Schema;
        const tags = if (fields[4].value != .null) rows.readTags(allocator, try rows.text(fields[4].value)) catch |err| switch (err) {
            error.InvalidTag => {
                result.refusal = error.InvalidTag;
                return error.InvalidStatement;
            },
            else => |db_error| return db_error,
        } else null;
        const provenance = try rows.readJson(allocator, try rows.text(fields[6].value));
        if (provenance != .object and provenance != .array) return error.Schema;
        try result.facts.append(allocator, .{
            .namespace = namespace,
            .key = try allocator.dupe(u8, key),
            .value = try rows.readJson(allocator, try rows.text(fields[3].value)),
            .tags = tags,
            .ttl_ms = if (fields[5].value == .null) null else try rows.millis(fields[5].value),
            .provenance = provenance,
            .created_at_ms = try rows.millis(fields[7].value),
            .updated_at_ms = try rows.millis(fields[8].value),
        });
    }
};

fn readNamespace(allocator: Allocator, fields: []const db.Field) DbError!scope.Namespace {
    const kind = std.meta.stringToEnum(scope.Kind, try rows.text(fields[0].value)) orelse return error.Schema;
    const id = try rows.text(fields[1].value);
    const namespace: scope.Namespace = .{ .kind = kind, .id = id };
    namespace.validate() catch return error.Schema;
    return .{ .kind = kind, .id = try allocator.dupe(u8, id) };
}

fn selectScoped(comptime dialect: db.Dialect, comptime newest_first: bool) []const u8 {
    const key_set = if (dialect == .sqlite) "SELECT value FROM json_each(?6)" else "SELECT json_array_elements_text(CAST(?6 AS JSON))";
    const order = if (newest_first) "updated_at_ms DESC,fact_key" else "fact_key";
    const limit = if (dialect == .sqlite) "?5" else "NULLIF(CAST(?5 AS BIGINT),-1)";
    return "SELECT " ++ columns ++ " FROM memory_facts WHERE namespace_kind=?1 AND namespace_id=?2 AND " ++
        "(ttl_ms IS NULL OR updated_at_ms+ttl_ms>?3) AND (CAST(?4 AS TEXT) IS NULL OR substr(fact_key,1,length(?4))=?4) " ++
        "AND (CAST(?6 AS TEXT) IS NULL OR fact_key IN (" ++ key_set ++ ")) " ++
        "AND (CAST(?7 AS NUMERIC) IS NULL OR updated_at_ms<?7 OR (updated_at_ms=?7 AND fact_key>?8)) " ++
        "ORDER BY " ++ order ++ " LIMIT " ++ limit;
}

pub fn searchableText(allocator: Allocator, value: Json) Error![]const u8 {
    if (searchableString(value)) |text| return allocator.dupe(u8, text);
    return json.render(allocator, value);
}

fn searchableString(value: Json) ?[]const u8 {
    if (value == .string) return value.string;
    if (value == .object) if (value.object.get("content")) |entry| {
        if (entry == .string) return entry.string;
    };
    return null;
}

fn textValue(value: ?[]const u8) db.Value {
    return if (value) |text| .{ .text = text } else .null;
}

fn args(namespace: scope.Namespace, key: []const u8) [3]db.Value {
    return .{ .{ .text = @tagName(namespace.kind) }, .{ .text = namespace.id }, .{ .text = key } };
}
