//! Smithers migration blocks and the shared `flows_migrations` ledger.
const std = @import("std");
const db = @import("database.zig");

pub const table = "flows_migrations";
pub const id_block = 1000;
const max_id = std.math.maxInt(i32);

pub const MigrationError = db.DatabaseError || error{ BadState, SkippedMigration, NameMismatch };

pub const Migration = struct {
    key: []const u8,
    body: db.Body,
    previous_names: []const []const u8 = &.{},
};

pub const MigrationSet = struct {
    namespace: []const u8,
    id_offset: u32,
    migrations: []const Migration,
};

pub const Entry = struct { id: i32, name: []const u8 };
const Resolved = struct { entry: Entry, body: db.Body, aliases: []const []const u8 };

pub const Applied = struct {
    arena: std.heap.ArenaAllocator,
    entries: []const Entry,

    pub fn deinit(applied: *Applied) void {
        applied.arena.deinit();
        applied.* = undefined;
    }
};

/// A completed result owns its immutable list of migrations applied by this call.
pub fn run(allocator: std.mem.Allocator, writer: *db.DurableWriter, sets: []const MigrationSet) MigrationError!Applied {
    return runWithSetup(allocator, writer, sets, null);
}

/// Runs the caller's prerequisite schema creation alongside the migration receipts.
pub fn runWithSetup(allocator: std.mem.Allocator, writer: *db.DurableWriter, sets: []const MigrationSet, setup: ?db.Body) MigrationError!Applied {
    var storage = std.heap.ArenaAllocator.init(allocator);
    errdefer storage.deinit();
    const arena = storage.allocator();
    const resolved = try resolve(arena, sets);
    const applied = try arena.alloc(Entry, resolved.len);
    var pass: Pass = .{ .entries = resolved, .applied = applied, .setup = setup };
    writer.write(.{ .context = &pass, .run = Pass.apply }) catch |err| {
        if (err == error.Schema) {
            if (pass.issue) |issue| return issue;
        }
        return err;
    };
    return .{ .arena = storage, .entries = applied[0..pass.count] };
}

fn resolve(arena: std.mem.Allocator, sets: []const MigrationSet) MigrationError![]const Resolved {
    var names: std.StringHashMapUnmanaged(void) = .empty;
    var offsets: std.AutoHashMapUnmanaged(u32, void) = .empty;
    var entries: std.ArrayList(Resolved) = .empty;
    for (sets) |set| {
        if (set.id_offset > max_id or set.id_offset % id_block != 0 or set.namespace.len == 0) return error.BadState;
        if ((try names.getOrPut(arena, set.namespace)).found_existing) return error.BadState;
        if ((try offsets.getOrPut(arena, set.id_offset)).found_existing) return error.BadState;
        for (set.migrations) |migration| {
            const separator = std.mem.indexOfScalar(u8, migration.key, '_') orelse return error.BadState;
            if (separator == 0 or separator + 1 == migration.key.len) return error.BadState;
            const local = try parseId(migration.key[0..separator]);
            if (local >= id_block or max_id - set.id_offset < local) return error.BadState;
            const name = try qualify(arena, set.namespace, migration.key[separator + 1 ..]);
            const aliases = try arena.alloc([]const u8, migration.previous_names.len);
            for (migration.previous_names, aliases) |alias, *out| out.* = try qualify(arena, set.namespace, alias);
            try entries.append(arena, .{
                .entry = .{ .id = @intCast(set.id_offset + local), .name = name },
                .body = migration.body,
                .aliases = aliases,
            });
        }
    }
    std.mem.sortUnstable(Resolved, entries.items, {}, lessThan);
    for (entries.items, 0..) |entry, i| {
        if (i != 0 and entry.entry.id == entries.items[i - 1].entry.id) return error.BadState;
    }
    return entries.items;
}

fn parseId(text: []const u8) MigrationError!u32 {
    for (text) |c| if (!std.ascii.isDigit(c)) return error.BadState;
    return std.fmt.parseUnsigned(u32, text, 10) catch error.BadState;
}

fn qualify(arena: std.mem.Allocator, namespace: []const u8, name: []const u8) MigrationError![]const u8 {
    if (name.len == 0 or std.mem.trim(u8, name, " \n\r\t").len != name.len or
        !std.unicode.utf8ValidateSlice(name) or !std.unicode.utf8ValidateSlice(namespace) or
        std.mem.indexOfScalar(u8, name, 0) != null or std.mem.indexOfScalar(u8, namespace, 0) != null) return error.BadState;
    return std.mem.concat(arena, u8, &.{ namespace, "_", name });
}

fn lessThan(_: void, a: Resolved, b: Resolved) bool {
    return a.entry.id < b.entry.id;
}

const Ledger = struct {
    arena: std.mem.Allocator,
    recorded: std.AutoHashMapUnmanaged(i32, []const u8) = .empty,
    blocks: std.AutoHashMapUnmanaged(i32, i32) = .empty,
    high_water: i32 = -1,

    fn read(context: ?*anyopaque, row: []const db.Field) db.DatabaseError!void {
        const ledger: *Ledger = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.len != 2 or row[0].value != .integer or row[1].value != .text) return error.Schema;
        const id = std.math.cast(i32, row[0].value.integer) orelse return error.Schema;
        if (id < 0) return error.Schema;
        const slot = try ledger.recorded.getOrPut(ledger.arena, id);
        if (slot.found_existing) return error.Schema;
        slot.value_ptr.* = try ledger.arena.dupe(u8, row[1].value.text);
        ledger.high_water = @max(ledger.high_water, id);
        const block = @divFloor(id, id_block);
        const head = try ledger.blocks.getOrPut(ledger.arena, block);
        head.value_ptr.* = if (head.found_existing) @max(head.value_ptr.*, id) else id;
    }
};

const Pass = struct {
    entries: []const Resolved,
    applied: []Entry,
    setup: ?db.Body = null,
    count: usize = 0,
    issue: ?MigrationError = null,

    fn apply(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const pass: *Pass = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        pass.issue = null;
        pass.count = 0;
        var storage = std.heap.ArenaAllocator.init(tx.writer.allocator);
        defer storage.deinit();
        var ledger: Ledger = .{ .arena = storage.allocator() };
        const create = switch (tx.writer.client.dialect) {
            .sqlite => "CREATE TABLE IF NOT EXISTS flows_migrations (migration_id INTEGER PRIMARY KEY, " ++
                "created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, name TEXT NOT NULL)",
            .postgres => "CREATE TABLE IF NOT EXISTS flows_migrations (migration_id INTEGER PRIMARY KEY, " ++
                "created_at TIMESTAMPTZ NOT NULL DEFAULT now(), name TEXT NOT NULL)",
        };
        _ = try tx.execute(create, &.{}, null);
        _ = try tx.execute("SELECT migration_id, name FROM flows_migrations", &.{}, .{ .context = &ledger, .row = Ledger.read });
        for (pass.entries) |migration| try pass.validate(&ledger, migration);
        if (pass.setup) |setup| try setup.run(setup.context, tx);
        for (pass.entries) |migration| {
            if (ledger.recorded.contains(migration.entry.id)) continue;
            try migration.body.run(migration.body.context, tx);
            const insert = switch (tx.writer.client.dialect) {
                .sqlite => "INSERT INTO flows_migrations (migration_id, name) VALUES (?1, ?2)",
                .postgres => "INSERT INTO flows_migrations (migration_id, name) VALUES ($1, $2)",
            };
            _ = try tx.execute(insert, &.{ .{ .integer = migration.entry.id }, .{ .text = migration.entry.name } }, null);
            pass.applied[pass.count] = migration.entry;
            pass.count += 1;
        }
    }

    fn validate(pass: *Pass, ledger: *const Ledger, migration: Resolved) db.DatabaseError!void {
        const id = migration.entry.id;
        if (ledger.recorded.get(id)) |name| {
            if (std.mem.eql(u8, migration.entry.name, name)) return;
            for (migration.aliases) |alias| if (std.mem.eql(u8, alias, name)) return;
            pass.issue = error.NameMismatch;
            return error.Schema;
        }
        if (id == 0 or id > ledger.high_water) return;
        if (ledger.blocks.get(@divFloor(id, id_block))) |last| {
            if (id > last) return;
        }
        pass.issue = error.SkippedMigration;
        return error.Schema;
    }
};

test "migration resolution rejects overlapping namespaces, offsets and numeric aliases before execution" {
    const Harness = struct {
        fn body(_: ?*anyopaque, _: *db.Transaction) db.DatabaseError!void {}
    };
    const callback: db.Body = .{ .context = null, .run = Harness.body };
    var storage = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer storage.deinit();
    const arena = storage.allocator();
    try std.testing.expectError(error.BadState, resolve(arena, &.{.{
        .namespace = "test",
        .id_offset = 1000,
        .migrations = &.{ .{ .key = "001_a", .body = callback }, .{ .key = "01_b", .body = callback } },
    }}));
    try std.testing.expectError(error.BadState, resolve(arena, &.{.{ .namespace = "test", .id_offset = 1, .migrations = &.{} }}));
    const empty = try resolve(arena, &.{});
    try std.testing.expectEqual(@as(usize, 0), empty.len);
}
