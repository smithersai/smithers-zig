//! Local identity and atomic installation for the pinned D1 action-cache schema.
const std = @import("std");
const db = @import("../../database.zig");
const admission = @import("../../build_infra/admission.zig");
const schema = @import("schema.zig");

pub const Error = db.DatabaseError || error{
    InvalidNamespace,
    InvalidCacheSchema,
    UnsupportedCacheSchemaVersion,
    CacheNamespaceMismatch,
};

pub const application_id = 0x534d4341; // SMCA
pub const version = schema.migrations.len;
const mount_table =
    \\CREATE TABLE smithers_build_cache_mount (
    \\  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    \\  namespace TEXT NOT NULL CHECK (length(CAST(namespace AS BLOB)) BETWEEN 1 AND 512)
    \\)
;

pub const Outcome = enum { installed, already_current, upgraded };

/// Apply both upstream migrations together on a new cache. Reopening an
/// initialized database verifies the schema and its namespace before use.
pub fn install(writer: *db.DurableWriter, namespace: []const u8) Error!Outcome {
    if (writer.client.dialect != .sqlite or writer.client.read_only) return error.UnsupportedBackend;
    if (!admission.validKey(namespace)) return error.InvalidNamespace;
    var context: Install = .{ .namespace = namespace };
    writer.write(.{ .context = &context, .run = Install.run }) catch |err| {
        if (err == error.Constraint) return context.rejection orelse err;
        return err;
    };
    return context.outcome;
}

const Install = struct {
    namespace: []const u8,
    outcome: Outcome = .already_current,
    rejection: ?Error = null,

    fn run(pointer: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const context: *Install = @ptrCast(@alignCast(pointer orelse return error.InvalidStatement));
        context.rejection = null;
        const current_app = try scalar(tx, "PRAGMA application_id");
        const current_version = try scalar(tx, "PRAGMA user_version");
        if (current_app == 0 and current_version == 0) {
            if (try scalar(tx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema)") != 0)
                return context.refuse(error.InvalidCacheSchema);
            _ = try tx.execute(mount_table, &.{}, null);
            _ = try tx.execute("INSERT INTO smithers_build_cache_mount(singleton, namespace) VALUES (1, ?)", &.{.{ .text = context.namespace }}, null);
            _ = try tx.execute(std.fmt.comptimePrint("PRAGMA application_id = {d}", .{application_id}), &.{}, null);
            try runMigrations(tx, 0);
            if (!try hasSchema(tx, version)) return context.refuse(error.InvalidCacheSchema);
            context.outcome = .installed;
            return;
        }

        if (current_app != application_id) return context.refuse(error.InvalidCacheSchema);
        if (current_version <= 0 or current_version > version)
            return context.refuse(error.UnsupportedCacheSchemaVersion);
        const present: usize = @intCast(current_version);
        if (!try hasSchema(tx, present)) return context.refuse(error.InvalidCacheSchema);
        var namespace: TextRow = .{ .expected = context.namespace };
        _ = try tx.execute("SELECT namespace FROM smithers_build_cache_mount WHERE singleton = 1", &.{}, .{
            .context = &namespace,
            .row = TextRow.row,
        });
        if (!namespace.found) return context.refuse(error.InvalidCacheSchema);
        if (!namespace.matches) return context.refuse(error.CacheNamespaceMismatch);
        if (present == version) {
            context.outcome = .already_current;
            return;
        }

        try runMigrations(tx, present);
        if (!try hasSchema(tx, version)) return context.refuse(error.InvalidCacheSchema);
        context.outcome = .upgraded;
    }

    fn refuse(context: *Install, err: Error) db.DatabaseError {
        context.rejection = err;
        return error.Constraint;
    }
};

fn runMigrations(tx: *db.Transaction, present: usize) db.DatabaseError!void {
    for (schema.migrations[present..]) |migration| {
        for (migration) |command| _ = try tx.execute(command, &.{}, null);
    }
    _ = try tx.execute(std.fmt.comptimePrint("PRAGMA user_version = {d}", .{version}), &.{}, null);
}

const FixedSchema = struct { name: []const u8, definition: []const u8 };
const records = [_]FixedSchema{
    .{ .name = "smithers_build_cache_mount", .definition = mount_table },
    .{ .name = "smithers_build_cache_entry", .definition = schema.migrations[0][0] },
    .{ .name = "smithers_build_cache_entry_lru_idx", .definition = schema.migrations[0][1] },
    .{ .name = "smithers_build_cache_entry_validate_insert", .definition = schema.migrations[1][0] },
    .{ .name = "smithers_build_cache_entry_validate_update", .definition = schema.migrations[1][1] },
};

fn hasSchema(tx: *db.Transaction, installed: usize) db.DatabaseError!bool {
    const rows_expected = if (installed == 1) records[0..3] else &records;
    // The table's implicit primary-key index has a NULL definition.
    if (try scalar(tx, "SELECT COUNT(*) FROM sqlite_schema WHERE sql IS NOT NULL AND substr(name, 1, 7) <> 'sqlite_'") !=
        @as(i64, @intCast(rows_expected.len))) return false;
    for (rows_expected) |item| {
        var text: TextRow = .{ .expected = item.definition };
        _ = try tx.execute("SELECT sql FROM sqlite_schema WHERE name = ?", &.{.{ .text = item.name }}, .{
            .context = &text,
            .row = TextRow.row,
        });
        if (!text.found or !text.matches) return false;
    }
    return true;
}

const TextRow = struct {
    expected: []const u8,
    found: bool = false,
    matches: bool = false,

    fn row(pointer: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const value: *TextRow = @ptrCast(@alignCast(pointer orelse return error.InvalidStatement));
        if (value.found or fields.len != 1 or fields[0].value != .text) return error.Schema;
        value.found = true;
        value.matches = std.mem.eql(u8, value.expected, fields[0].value.text);
    }
};

fn scalar(tx: *db.Transaction, query: []const u8) db.DatabaseError!i64 {
    const Reader = struct {
        value: ?i64 = null,
        fn row(pointer: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const reader: *@This() = @ptrCast(@alignCast(pointer orelse return error.InvalidStatement));
            if (reader.value != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
            reader.value = fields[0].value.integer;
        }
    };
    var reader: Reader = .{};
    _ = try tx.execute(query, &.{}, .{ .context = &reader, .row = Reader.row });
    return reader.value orelse error.Schema;
}
