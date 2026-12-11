//! Pinned local collection persistence and per-collection migration transactions.
const std = @import("std");
const db = @import("../database.zig");
const collection = @import("collection.zig");
const wire = @import("sqlite_wire.zig");

const Allocator = std.mem.Allocator;
const max_row_version = 9_007_199_254_740_991;

pub const Clock = struct {
    context: ?*anyopaque,
    now_ms: *const fn (?*anyopaque, std.Io) i64,
};
pub const Error = db.DatabaseError || wire.Error || error{
    SchemaVersionMismatch,
    WriteConflict,
    InvalidMigration,
    InvalidClock,
    RowVersionExhausted,
};

pub const LocalHistory = struct {
    first: u32,
    discard: bool = false,
    projector: ?Projector = null,

    /// Decodes old schema, applies its history, and validates the target schema.
    /// The adapter independently checks the stored key and encodes the wire row.
    /// May be re-run after a busy transaction. Allocate output in the supplied arena.
    pub const Projector = struct {
        context: ?*const anyopaque = null,
        forward: *const fn (?*const anyopaque, Allocator, u32, []const u8) collection.HostError!Projection,
    };

    pub const Projection = union(enum) {
        row: struct { key: @import("schema.zig").Key, json: []const u8 },
        /// Schema decode, migration defect, target validation, or a declared reason.
        keep: []const u8,
    };
};

pub const MigrationReport = struct {
    outcome: enum { absent, current, migrated, reset },
    from: ?u32,
    to: u32,
    migrated: usize = 0,
    kept: usize = 0,
    dropped: usize = 0,
};
pub const MigrationFailed = struct {
    _tag: []const u8 = "MigrationFailed",
    collection_id: []const u8,
    cause: Error,
};
pub const MigrationResult = union(enum) { ok: MigrationReport, fail: MigrationFailed };

/// The caller owns the writer, clock and their lifetime. Use the connection's
/// same DurableWriter for other operations on the handle.
pub const Store = struct {
    writer: *db.DurableWriter,
    clock: Clock,
    limits: collection.Limits = .{},

    /// Local-only storage. Settlement publishes through Collection after COMMIT.
    /// The collection's transient receipt ID is not a TanStack coordinator ID.
    pub fn storage(store: *const Store) collection.Storage {
        return .{ .context = @constCast(store), .load = load, .apply = apply };
    }

    /// Only existing local collections are migrated. Unreadable or refused
    /// rows retain their original wire bytes unless the declaration discards.
    pub fn migrateLocal(store: *const Store, definition: collection.Definition, history: LocalHistory) collection.HostError!MigrationResult {
        var request: Work(Migration) = .{ .store = store, .definition = definition, .input = .{ .history = history } };
        request.run() catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            else => return .{ .fail = .{ .collection_id = definition.id, .cause = err } },
        };
        return .{ .ok = request.input.result };
    }

    fn load(context: ?*anyopaque, allocator: Allocator, io: std.Io, definition: collection.Definition, limits: collection.Limits) Error![]const []const u8 {
        const store: *const Store = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        try io.checkCancel();
        var result: std.heap.ArenaAllocator = .init(allocator);
        defer result.deinit();
        var request: Work(Load) = .{ .store = store, .definition = definition, .input = .{
            .arena = &result,
            .limits = limits,
        } };
        try request.run();

        const found = request.input.rows.items;
        const rows = try allocator.alloc([]const u8, found.len);
        var copied: usize = 0;
        errdefer {
            for (rows[0..copied]) |row| allocator.free(row);
            allocator.free(rows);
        }
        for (found, rows) |row, *target| {
            target.* = try allocator.dupe(u8, row);
            copied += 1;
        }
        return rows;
    }

    fn apply(context: ?*anyopaque, io: std.Io, definition: collection.Definition, _: u64, changes: []const collection.StoredChange) Error!void {
        const store: *const Store = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        try io.checkCancel();
        if (changes.len == 0 or changes.len > store.limits.batch) return error.CollectionLimit;
        var request: Work(Apply) = .{ .store = store, .definition = definition, .input = .{ .changes = changes } };
        return request.run();
    }
};

fn Work(comptime Input: type) type {
    return struct {
        const Self = @This();
        store: *const Store,
        definition: collection.Definition,
        input: Input,
        failure: ?Error = null,

        fn run(request: *Self) Error!void {
            if (request.store.writer.client.dialect != .sqlite) return error.UnsupportedBackend;
            request.store.writer.write(.{ .context = request, .run = execute }) catch |err| {
                if (err != error.RollbackFailed) return request.failure orelse err;
                return err;
            };
        }

        fn execute(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            const request: *Self = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            request.failure = null;
            var scratch: std.heap.ArenaAllocator = .init(tx.writer.allocator);
            defer scratch.deinit();
            const allocator = scratch.allocator();
            const definition = request.definition;
            const tables = Tables.init(allocator, definition.id) catch |err| return request.project(err);
            var session: Session = .{ .tx = tx, .allocator = allocator, .definition = definition, .tables = tables, .store = request.store };
            request.input.run(&session) catch |err| return request.project(err);
        }

        fn project(request: *Self, err: Error) db.DatabaseError {
            return switch (err) {
                error.InvalidCollection,
                error.InvalidKey,
                error.InvalidStoredRow,
                error.CollectionLimit,
                error.SchemaVersionMismatch,
                error.WriteConflict,
                error.InvalidMigration,
                error.InvalidClock,
                error.RowVersionExhausted,
                => named: {
                    request.failure = err;
                    break :named error.InvalidStatement;
                },
                else => |driver| driver,
            };
        }
    };
}

const Tables = struct {
    rows: []const u8,
    tombstones: []const u8,

    fn init(allocator: Allocator, id: []const u8) Error!Tables {
        return .{ .rows = try wire.tableName(allocator, id, false), .tombstones = try wire.tableName(allocator, id, true) };
    }
};

const Row = struct { key: []const u8, value: []const u8 };
const Rows = struct {
    allocator: Allocator,
    limits: collection.Limits,
    stored: std.ArrayList(Row) = .empty,
    bytes: usize = 0,
    over_limit: bool = false,

    fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const rows: *Rows = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 2) return error.Schema;
        if (fields[0].value == .null or fields[1].value == .null or rows.stored.items.len == rows.limits.rows) {
            rows.over_limit = true;
            return error.InvalidStatement;
        }
        if (fields[0].value != .text or fields[1].value != .text) return error.Schema;
        const key = fields[0].value.text;
        const value = fields[1].value.text;
        const bytes = key.len +| value.len;
        if (bytes > rows.limits.collection_bytes - rows.bytes) {
            rows.over_limit = true;
            return error.InvalidStatement;
        }
        try rows.stored.append(rows.allocator, .{
            .key = try rows.allocator.dupe(u8, key),
            .value = try rows.allocator.dupe(u8, value),
        });
        rows.bytes += bytes;
    }
};

const Registry = struct {
    tables: Tables,
    schema_version: ?u32 = null,

    fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const row: *Registry = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.schema_version != null or fields.len != 3 or fields[0].value != .text or
            fields[1].value != .text or fields[2].value != .integer) return error.Schema;
        if (!std.mem.eql(u8, fields[0].value.text, row.tables.rows) or
            !std.mem.eql(u8, fields[1].value.text, row.tables.tombstones)) return error.Schema;
        row.schema_version = std.math.cast(u32, fields[2].value.integer) orelse return error.Schema;
    }
};

const Version = struct {
    latest: ?i64 = null,
    expected: bool = false,

    fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const row: *Version = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.latest != null or fields.len != 2 or fields[0].value != .integer or fields[1].value != .integer)
            return error.Schema;
        const latest = fields[0].value.integer;
        const expected = fields[1].value.integer;
        if (latest < 0 or latest > max_row_version or (expected != 0 and expected != 1)) return error.Schema;
        row.* = .{ .latest = latest, .expected = expected == 1 };
    }
};

const Session = struct {
    tx: *db.Transaction,
    allocator: Allocator,
    definition: collection.Definition,
    tables: Tables,
    store: *const Store,

    fn exec(self: *Session, sql: []const u8, args: []const db.Value) db.DatabaseError!void {
        _ = try self.tx.execute(sql, args, null);
    }

    fn format(self: *Session, comptime sql: []const u8, args: anytype) Allocator.Error![]const u8 {
        return std.fmt.allocPrint(self.allocator, sql, args);
    }

    fn id(self: *const Session) db.Value {
        return .{ .text = self.definition.id };
    }

    fn clock(self: *Session) Error!i64 {
        const ms = self.store.clock.now_ms(self.store.clock.context, self.tx.writer.io);
        // Unix milliseconds representable by SQLite datetime and JS ISO years.
        if (ms < -62_167_219_200_000 or ms > 253_402_300_799_999) return error.InvalidClock;
        return ms;
    }

    fn hasCatalog(self: *Session) db.DatabaseError!bool {
        const Found = struct {
            fn row(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
                const found: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                if (found.* or fields.len != 1 or fields[0].value != .integer) return error.Schema;
                found.* = true;
            }
        };
        var found = false;
        _ = try self.tx.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'collection_registry'",
            &.{},
            .{ .context = &found, .row = Found.row },
        );
        return found;
    }

    fn schemaVersion(self: *Session) db.DatabaseError!?u32 {
        var registry: Registry = .{ .tables = self.tables };
        _ = try self.tx.execute(
            "SELECT table_name, tombstone_table_name, schema_version FROM collection_registry WHERE collection_id = ?",
            &.{self.id()},
            .{ .context = &registry, .row = Registry.accept },
        );
        return registry.schema_version;
    }

    fn version(self: *Session) db.DatabaseError!Version {
        var row: Version = .{};
        _ = try self.tx.execute(
            "SELECT latest_row_version, key_set_evidence_available FROM collection_version WHERE collection_id = ?",
            &.{self.id()},
            .{ .context = &row, .row = Version.accept },
        );
        return row;
    }

    fn rows(self: *Session, limits: collection.Limits) Error![]const Row {
        var found: Rows = .{ .allocator = self.allocator, .limits = limits };
        const sql = try self.format(
            "SELECT CASE WHEN length(CAST(key AS BLOB)) <= ?1 THEN key END, CASE WHEN length(CAST(value AS BLOB)) <= ?1 THEN value END FROM {s} ORDER BY rowid",
            .{self.tables.rows},
        );
        _ = self.tx.execute(sql, &.{.{ .integer = std.math.cast(i64, limits.row_bytes) orelse std.math.maxInt(i64) }}, .{
            .context = &found,
            .row = Rows.accept,
        }) catch |err| {
            if (found.over_limit and err == error.InvalidStatement) return error.CollectionLimit;
            return err;
        };
        return found.stored.items;
    }

    fn configure(self: *Session) Error!void {
        try self.catalog();
        const version_number = try self.schemaVersion();
        if (version_number) |old| {
            if (old != self.definition.schemaVersion) return error.SchemaVersionMismatch;
        } else {
            const args: []const db.Value = &.{
                self.id(),                                     .{ .text = self.tables.rows },                     .{ .text = self.tables.tombstones },
                .{ .integer = self.definition.schemaVersion }, .{ .integer = @divFloor(try self.clock(), 1000) },
            };
            try self.exec("INSERT INTO collection_registry (collection_id,table_name,tombstone_table_name,schema_version,updated_at) VALUES (?,?,?,?,?)", args);
            try self.createTables();
        }
        // The upstream catalog can have rows but no version record. Derive
        // a safe floor from physical rows while keeping key evidence unknown.
        try self.exec(try self.format(
            "INSERT INTO collection_version (collection_id,latest_row_version,key_set_evidence_available,key_set_evidence_incompatible) " ++
                "SELECT ?1, max(coalesce((SELECT max(row_version) FROM {s}), 0),coalesce((SELECT max(row_version) FROM {s}), 0)),?2,0 WHERE true ON CONFLICT(collection_id) DO NOTHING",
            .{ self.tables.rows, self.tables.tombstones },
        ), &.{ self.id(), .{ .integer = @intFromBool(version_number == null) } });
        try self.exec("INSERT INTO collection_reset_epoch (collection_id,reset_epoch,updated_at) VALUES (?,0,?) ON CONFLICT(collection_id) DO NOTHING", &.{
            self.id(), .{ .integer = @divFloor(try self.clock(), 1000) },
        });
    }

    fn catalog(self: *Session) db.DatabaseError!void {
        const ddl = [_][]const u8{
            "CREATE TABLE IF NOT EXISTS collection_registry (collection_id TEXT PRIMARY KEY,table_name TEXT NOT NULL UNIQUE,tombstone_table_name TEXT NOT NULL UNIQUE,schema_version INTEGER NOT NULL,updated_at INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS collection_version (collection_id TEXT PRIMARY KEY,latest_row_version INTEGER NOT NULL,key_set_evidence_available INTEGER NOT NULL DEFAULT 0,key_set_evidence_incompatible INTEGER NOT NULL DEFAULT 0)",
            "CREATE TABLE IF NOT EXISTS collection_expected_keys (collection_id TEXT NOT NULL,key TEXT NOT NULL,PRIMARY KEY (collection_id,key))",
            "CREATE TABLE IF NOT EXISTS collection_reset_epoch (collection_id TEXT PRIMARY KEY,reset_epoch INTEGER NOT NULL,updated_at INTEGER NOT NULL)",
        };
        for (ddl) |sql| try self.exec(sql, &.{});
    }

    fn createTables(self: *Session) db.DatabaseError!void {
        // Refuse a name collision with orphan physical tables.
        try self.exec(try self.format("CREATE TABLE {s} (key TEXT PRIMARY KEY,value TEXT NOT NULL,metadata TEXT,row_version INTEGER NOT NULL)", .{self.tables.rows}), &.{});
        try self.exec(try self.format("CREATE TABLE {s} (key TEXT PRIMARY KEY,value TEXT,row_version INTEGER NOT NULL,deleted_at TEXT NOT NULL)", .{self.tables.tombstones}), &.{});
        for ([_][]const u8{ self.tables.rows, self.tables.tombstones }) |table| {
            try self.exec(try self.format("CREATE INDEX {s}_row_version_idx ON {s} (row_version)", .{ table, table }), &.{});
        }
        // Keep TanStack's detector for changes made outside the persistence API.
        try self.keyEvidenceTrigger("insert", "INSERT", "AND NOT EXISTS", "NEW.key");
        try self.keyEvidenceTrigger("delete", "DELETE", "AND EXISTS", "OLD.key");
        try self.keyEvidenceTrigger("update", "UPDATE OF key", "AND OLD.key <> NEW.key AND EXISTS", "OLD.key");
    }

    fn keyEvidenceTrigger(self: *Session, suffix: []const u8, event: []const u8, condition: []const u8, key: []const u8) db.DatabaseError!void {
        const source = try self.format("(SELECT collection_id FROM collection_registry WHERE table_name = '{s}')", .{self.tables.rows});
        try self.exec(try self.format(
            "CREATE TRIGGER {s}_key_evidence_{s} AFTER {s} ON {s} " ++
                "WHEN EXISTS (SELECT 1 FROM collection_version WHERE collection_id = {s} AND key_set_evidence_available = 1) " ++
                "{s} (SELECT 1 FROM collection_expected_keys WHERE collection_id = {s} AND key = {s}) " ++
                "BEGIN UPDATE collection_version SET key_set_evidence_incompatible = 1 WHERE collection_id = {s}; END",
            .{ self.tables.rows, suffix, event, self.tables.rows, source, condition, source, key, source },
        ), &.{});
    }

    fn zeroKey(self: *Session, desired: []const u8) Error![]const u8 {
        const Match = struct {
            key: ?[]const u8 = null,
            ambiguous: bool = false,

            fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
                const match: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                if (match.key != null) {
                    match.ambiguous = true;
                    return error.InvalidStatement;
                }
                if (fields.len != 1 or fields[0].value != .text) return error.Schema;
                const key = fields[0].value.text;
                if (std.mem.eql(u8, key, "n:0")) {
                    match.key = "n:0";
                } else if (std.mem.eql(u8, key, "n:-0")) {
                    match.key = "n:-0";
                } else {
                    return error.Schema;
                }
            }
        };
        var match: Match = .{};
        const sql = try self.format("SELECT key FROM {s} WHERE key IN ('n:0','n:-0')", .{self.tables.rows});
        _ = self.tx.execute(sql, &.{}, .{ .context = &match, .row = Match.accept }) catch |err| {
            if (match.ambiguous and err == error.InvalidStatement) return error.WriteConflict;
            return err;
        };
        return match.key orelse desired;
    }

    fn advance(self: *Session, latest: i64) db.DatabaseError!void {
        try self.exec("UPDATE collection_version SET latest_row_version = ? WHERE collection_id = ?", &.{ .{ .integer = latest }, self.id() });
    }
};

const Load = struct {
    arena: *std.heap.ArenaAllocator,
    limits: collection.Limits,
    rows: std.ArrayList([]const u8) = .empty,

    fn run(load: *Load, session: *Session) Error!void {
        _ = load.arena.reset(.free_all);
        load.rows = .empty;
        try session.configure();
        const rows = try session.rows(load.limits);
        const output = load.arena.allocator();
        try load.rows.ensureTotalCapacity(output, rows.len);
        var scratch: std.heap.ArenaAllocator = .init(session.tx.writer.allocator);
        defer scratch.deinit();
        for (rows) |row| {
            defer _ = scratch.reset(.free_all);
            const allocator = scratch.allocator();
            try wire.validateKey(allocator, row.key);
            const decoded = try wire.translate(allocator, row.value, load.limits.row_bytes, .decode);
            load.rows.appendAssumeCapacity(try output.dupe(u8, decoded));
        }
    }
};

const Apply = struct {
    changes: []const collection.StoredChange,

    fn run(batch: *Apply, session: *Session) Error!void {
        const from = try session.schemaVersion() orelse return error.InvalidCollection;
        if (from != session.definition.schemaVersion) return error.SchemaVersionMismatch;
        const version = try session.version();
        const latest = version.latest orelse return error.Schema;
        if (latest == max_row_version) return error.RowVersionExhausted;
        const next: db.Value = .{ .integer = latest + 1 };
        const tables = session.tables;
        const insert = try session.format("INSERT INTO {s}(key,value,metadata,row_version) VALUES (?,?,NULL,?) ON CONFLICT(key) DO NOTHING", .{tables.rows});
        const update = try session.format("UPDATE {s} SET value = ?,row_version = ? WHERE key = ?", .{tables.rows});
        const delete = try session.format("DELETE FROM {s} WHERE key = ?", .{tables.rows});
        const clear = try session.format("DELETE FROM {s} WHERE key = ?", .{tables.tombstones});
        const tombstone = try session.format(
            "INSERT INTO {s}(key,value,row_version,deleted_at) VALUES (?,?,?,strftime('%Y-%m-%dT%H:%M:%fZ',? / 1000.0,'unixepoch')) " ++
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value,row_version = excluded.row_version,deleted_at = excluded.deleted_at",
            .{tables.tombstones},
        );
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer seen.deinit(session.allocator);
        var bytes: usize = 0;
        for (batch.changes) |change| {
            const encoded_key = try wire.encodeKey(session.allocator, change.key, session.store.limits.row_bytes);
            // Collection key identity treats signed zeros as equal. Preserve an
            // existing wire spelling so a round-trip through row JSON can edit it.
            const key_bytes = if (change.key == .number and change.key.number == 0)
                try session.zeroKey(encoded_key)
            else
                encoded_key;
            const row_bytes = try wire.translate(session.allocator, change.value, session.store.limits.row_bytes, .encode);
            bytes +|= key_bytes.len +| row_bytes.len;
            if (bytes > session.store.limits.collection_bytes) return error.CollectionLimit;
            if ((try seen.getOrPut(session.allocator, key_bytes)).found_existing) return error.WriteConflict;
            const key: db.Value = .{ .text = key_bytes };
            const row: db.Value = .{ .text = row_bytes };
            if (version.expected) {
                if (change.type == .delete) {
                    try session.exec("DELETE FROM collection_expected_keys WHERE collection_id = ? AND key = ?", &.{ session.id(), key });
                } else {
                    try session.exec("INSERT INTO collection_expected_keys (collection_id,key) VALUES (?,?) ON CONFLICT(collection_id,key) DO NOTHING", &.{ session.id(), key });
                }
            }
            const affected = switch (change.type) {
                .insert => try session.tx.execute(insert, &.{ key, row, next }, null),
                .update => try session.tx.execute(update, &.{ row, next, key }, null),
                .delete => try session.tx.execute(delete, &.{key}, null),
            };
            if (affected != 1) return error.WriteConflict;
            if (change.type == .delete) {
                try session.exec(tombstone, &.{ key, row, next, .{ .integer = try session.clock() } });
            } else {
                try session.exec(clear, &.{key});
            }
        }
        try session.advance(next.integer);
    }
};

const Migration = struct {
    history: LocalHistory,
    result: MigrationReport = undefined,

    fn run(job: *Migration, session: *Session) Error!void {
        const target = session.definition.schemaVersion;
        if (job.history.first > target or (!job.history.discard and job.history.first < target and job.history.projector == null))
            return error.InvalidMigration;
        job.result = .{ .outcome = .absent, .from = null, .to = target };
        if (!try session.hasCatalog()) return;
        const old = try session.schemaVersion();
        job.result.from = old;
        const from = old orelse return;
        if (from == target) {
            job.result.outcome = .current;
            return;
        }

        const rows = try session.rows(session.store.limits);
        const can_forward = from >= job.history.first and from < target and job.history.projector != null;
        job.result.outcome = if (can_forward) .migrated else .reset;
        if (rows.len > 0) try job.migrateRows(session, rows, from, can_forward);
        try session.exec("UPDATE collection_registry SET schema_version = ? WHERE collection_id = ?", &.{ .{ .integer = target }, session.id() });
    }

    fn migrateRows(job: *Migration, session: *Session, rows: []const Row, from: u32, can_forward: bool) Error!void {
        const version = try session.version();
        const latest = version.latest orelse 0;
        if (latest == max_row_version) return error.RowVersionExhausted;
        const next = latest + 1;
        try session.exec(
            "CREATE TABLE IF NOT EXISTS device_kept (collection_id TEXT NOT NULL,key TEXT NOT NULL,version INTEGER NOT NULL,value TEXT NOT NULL,reason TEXT NOT NULL,kept_at INTEGER NOT NULL,PRIMARY KEY (collection_id,key,version))",
            &.{},
        );
        const change = try session.format("UPDATE {s} SET value = ?,row_version = ? WHERE key = ?", .{session.tables.rows});
        const delete = try session.format("DELETE FROM {s} WHERE key = ?", .{session.tables.rows});
        const at: db.Value = .{ .integer = try session.clock() };
        var scratch: std.heap.ArenaAllocator = .init(session.allocator);
        defer scratch.deinit();

        for (rows) |row| {
            defer _ = scratch.reset(.free_all);
            const arena = scratch.allocator();
            const key: db.Value = .{ .text = row.key };
            const result: Prepared = if (can_forward)
                try job.forward(arena, session.store.limits, from, row)
            else
                .{ .keep = if (from > session.definition.schemaVersion) "newer" else if (from < job.history.first) "unknown" else "discarded" };
            switch (result) {
                .row => |value| {
                    try session.exec(change, &.{ .{ .text = value }, .{ .integer = next }, key });
                    job.result.migrated += 1;
                },
                .keep => |reason| {
                    if (job.history.discard) {
                        job.result.dropped += 1;
                    } else {
                        try session.exec(
                            "INSERT OR REPLACE INTO device_kept (collection_id,key,version,value,reason,kept_at) VALUES (?,?,?,?,?,?)",
                            &.{ session.id(), key, .{ .integer = from }, .{ .text = row.value }, .{ .text = reason }, at },
                        );
                        job.result.kept += 1;
                    }
                    try session.exec("DELETE FROM collection_expected_keys WHERE collection_id = ? AND key = ?", &.{ session.id(), key });
                    try session.exec(delete, &.{key});
                },
            }
        }
        if (version.latest != null) try session.advance(next);
    }

    const Prepared = union(enum) { row: []const u8, keep: []const u8 };

    fn forward(job: *Migration, allocator: Allocator, limits: collection.Limits, from: u32, row: Row) Error!Prepared {
        const decoded = wire.translate(allocator, row.value, limits.row_bytes, .decode) catch |err| switch (err) {
            error.InvalidStoredRow => return .{ .keep = "unreadable" },
            else => return err,
        };
        const projector = job.history.projector.?;
        const result = try projector.forward(projector.context, allocator, from, decoded);
        switch (result) {
            .keep => |reason| {
                if (reason.len > limits.row_bytes or !std.unicode.utf8ValidateSlice(reason)) return error.InvalidMigration;
                return .{ .keep = reason };
            },
            .row => |value| {
                const key = wire.encodeKey(allocator, value.key, limits.row_bytes) catch |err| switch (err) {
                    error.InvalidKey => return .{ .keep = "key" },
                    else => return err,
                };
                if (!std.mem.eql(u8, row.key, key)) return .{ .keep = "key" };
                const encoded = wire.translate(allocator, value.json, limits.row_bytes, .encode) catch |err| switch (err) {
                    error.InvalidStoredRow => return .{ .keep = "invalid" },
                    else => return err,
                };
                return .{ .row = encoded };
            },
        }
    }
};
