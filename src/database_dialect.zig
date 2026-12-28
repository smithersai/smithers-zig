//! Trusted trigger and deferred-constraint SQL for Smithers migrations.
const std = @import("std");
const db = @import("database.zig");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const Error = db.DatabaseError;
pub const testing = @import("database/dialect_conformance.zig");

const max_identifier_bytes = 63;
const max_condition_bytes = 16 * 1024;
const max_body_bytes = 64 * 1024;
const max_rejection_bytes = 2048;
const max_trigger_definitions = 256;

/// A migration supplies SQL code through this boundary. Bind application
/// values in SQL statements and use the trigger identifier and message fields
/// for schema names and rejection text.
pub const TrustedSql = struct {
    sqlite: []const u8,
    postgres: []const u8,

    pub fn both(comptime sql: []const u8) TrustedSql {
        return .{ .sqlite = sql, .postgres = sql };
    }

    pub fn byDialect(comptime sqlite: []const u8, comptime postgres: []const u8) TrustedSql {
        return .{ .sqlite = sqlite, .postgres = postgres };
    }

    fn get(sql: TrustedSql, dialect: db.Dialect) []const u8 {
        return switch (dialect) {
            .sqlite => sql.sqlite,
            .postgres => sql.postgres,
        };
    }
};

pub const Timing = enum { before, after };
pub const RowOperation = enum { insert, update, delete };
pub const Event = union(enum) {
    insert,
    update,
    delete,
    update_of: []const []const u8,
};
pub const Action = union(enum) {
    body: TrustedSql,
    reject: []const u8,
    ignore,
};
pub const Trigger = struct {
    name: []const u8,
    table: []const u8,
    timing: Timing,
    event: Event,
    /// An SQL expression that may end with a line comment.
    condition: ?TrustedSql = null,
    action: Action,
};

/// Installs an ordinary row trigger in the caller's migration transaction.
/// Trigger names must be unique across tables in the same schema. Drop the
/// old trigger before reusing a name. PostgreSQL returns error.Schema if any
/// trigger still uses the generated function in the current schema.
/// PostgreSQL's condition runs inside its function, so it can query tables.
pub fn trigger(tx: *db.Transaction, definition: Trigger) Error!void {
    const dialect = tx.writer.client.dialect;
    try validate(definition, dialect);
    const allocator = tx.writer.allocator;
    var statement: Writer.Allocating = .init(allocator);
    defer statement.deinit();
    var function: Writer.Allocating = .init(allocator);
    defer function.deinit();
    switch (dialect) {
        .sqlite => emitSqlite(&statement.writer, definition) catch return error.OutOfMemory,
        .postgres => {
            var body: Writer.Allocating = .init(allocator);
            defer body.deinit();
            emitFunctionBody(&body.writer, definition) catch return error.OutOfMemory;
            emitFunction(&function.writer, definition.name, body.writer.buffered()) catch return error.OutOfMemory;
            triggerHead(&statement.writer, definition) catch return error.OutOfMemory;
            executeFunction(&statement.writer, definition.name) catch return error.OutOfMemory;
        },
    }
    if (dialect == .postgres) try executeBlock(tx, function.writer.buffered());
    _ = try tx.execute(statement.writer.buffered(), &.{}, null);
}

/// PostgreSQL keeps the trigger function available to a later migration.
pub fn dropTrigger(tx: *db.Transaction, name: []const u8, table: []const u8) Error!void {
    if (!identifier(table) or !identifier(name)) return error.InvalidStatement;
    var statement: Writer.Allocating = .init(tx.writer.allocator);
    defer statement.deinit();
    writeDrop(&statement.writer, tx.writer.client.dialect, table, name) catch return error.OutOfMemory;
    _ = try tx.execute(statement.writer.buffered(), &.{}, null);
}

pub const DeferredTrigger = struct {
    table: []const u8,
    name: []const u8,
};

pub const DeferredInstall = struct {
    trigger: DeferredTrigger,
    operation: RowOperation,
};

/// Performs the PostgreSQL run-revision migration's trigger swap as a single
/// statement. Functions installed by `trigger` retain their definition.
pub fn deferExistingTriggers(tx: *db.Transaction, definitions: []const DeferredInstall) Error!void {
    if (tx.writer.client.dialect == .sqlite or definitions.len == 0) return;
    if (definitions.len > max_trigger_definitions) return error.InvalidStatement;
    for (definitions) |item| {
        if (!identifier(item.trigger.table) or !functionName(item.trigger.name)) return error.InvalidStatement;
    }
    const allocator = tx.writer.allocator;
    var commands: Writer.Allocating = .init(allocator);
    defer commands.deinit();
    emitDeferredInstallation(&commands.writer, definitions) catch return error.OutOfMemory;
    try executeBlock(tx, commands.writer.buffered());
}

pub const ConstraintMode = enum { immediate, deferred };

/// Changes the matching deferrable trigger constraints for this transaction.
/// Matches the current schema and both parts of each table/trigger pair.
pub fn setTriggerMode(tx: *db.Transaction, triggers: []const DeferredTrigger, mode: ConstraintMode) Error!void {
    return setModes(tx, triggers, &.{mode});
}

/// Runs queued events in write order, then defers the same triggers again.
pub fn flushDeferredTriggers(tx: *db.Transaction, triggers: []const DeferredTrigger) Error!void {
    return setModes(tx, triggers, &.{ .immediate, .deferred });
}

fn setModes(tx: *db.Transaction, triggers: []const DeferredTrigger, modes: []const ConstraintMode) Error!void {
    if (tx.writer.client.dialect == .sqlite or triggers.len == 0) return;
    if (triggers.len > max_trigger_definitions) return error.InvalidStatement;
    for (triggers) |item| {
        if (!identifier(item.table) or !identifier(item.name)) return error.InvalidStatement;
    }
    var commands: Writer.Allocating = .init(tx.writer.allocator);
    defer commands.deinit();
    emitModes(&commands.writer, triggers, modes) catch return error.OutOfMemory;
    try executeBlock(tx, commands.writer.buffered());
}

fn executeBlock(tx: *db.Transaction, commands: []const u8) Error!void {
    var statement: Writer.Allocating = .init(tx.writer.allocator);
    defer statement.deinit();
    statement.writer.writeAll("DO ") catch return error.OutOfMemory;
    literal(&statement.writer, commands, .postgres) catch return error.OutOfMemory;
    _ = try tx.execute(statement.writer.buffered(), &.{}, null);
}

fn emitDeferredInstallation(out: *Writer, definitions: []const DeferredInstall) Writer.Error!void {
    try out.writeAll("BEGIN\n");
    for (definitions) |item| {
        try writeDrop(out, .postgres, item.trigger.table, item.trigger.name);
        try out.writeAll(";\nCREATE CONSTRAINT TRIGGER ");
        try quoteName(out, item.trigger.name, "");
        try out.print(" AFTER {s} ON ", .{operationSql(item.operation)});
        try quoteName(out, item.trigger.table, "");
        try out.writeAll(" DEFERRABLE INITIALLY DEFERRED");
        try executeFunction(out, item.trigger.name);
        try out.writeAll(";\n");
    }
    try out.writeAll("END");
}

fn emitModes(out: *Writer, triggers: []const DeferredTrigger, modes: []const ConstraintMode) Writer.Error!void {
    try out.writeAll(
        \\DECLARE names text; ambiguous boolean;
        \\BEGIN
        \\  WITH targets AS (
        \\    SELECT t.tgconstraint AS id, t.tgname AS name, n.oid AS schema_id, n.nspname AS schema_name
        \\    FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
        \\      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        \\    WHERE n.nspname = pg_catalog.current_schema() AND t.tgdeferrable
        \\      AND (c.relname, t.tgname) IN (
    );
    for (triggers, 0..) |item, index| {
        if (index != 0) try out.writeByte(',');
        try out.writeByte('(');
        try literal(out, item.table, .postgres);
        try out.writeByte(',');
        try literal(out, item.name, .postgres);
        try out.writeByte(')');
    }
    // PostgreSQL resolves SET CONSTRAINTS by schema and name. A deferrable
    // constraint with the same name can therefore affect a different table.
    try out.writeAll(
        \\)
        \\  ), names_in_scope AS (
        \\    SELECT DISTINCT pg_catalog.format('%I.%I', schema_name, name) AS qualified FROM targets
        \\  )
        \\  SELECT (SELECT pg_catalog.string_agg(qualified, ', ' ORDER BY qualified) FROM names_in_scope),
        \\    EXISTS (SELECT 1 FROM targets t JOIN pg_catalog.pg_constraint c
        \\      ON c.connamespace = t.schema_id AND c.conname = t.name AND c.condeferrable
        \\      WHERE NOT EXISTS (SELECT 1 FROM targets known WHERE known.id = c.oid))
        \\  INTO names, ambiguous;
        \\  IF ambiguous THEN
        \\    RAISE EXCEPTION USING MESSAGE = 'ambiguous deferred trigger name', ERRCODE = '42725';
        \\  END IF;
        \\  IF names IS NOT NULL THEN
        \\
    );
    for (modes) |mode| try out.print("    EXECUTE 'SET CONSTRAINTS ' || names || ' {s}';\n", .{switch (mode) {
        .immediate => "IMMEDIATE",
        .deferred => "DEFERRED",
    }});
    try out.writeAll("  END IF;\nEND");
}

fn emitSqlite(out: *Writer, definition: Trigger) Writer.Error!void {
    try triggerHead(out, definition);
    if (definition.condition) |condition| try out.print(" WHEN {s}", .{condition.get(.sqlite)});
    try out.writeAll("\nBEGIN\n");
    switch (definition.action) {
        .body => |body| try out.writeAll(body.get(.sqlite)),
        .reject => |message| {
            try out.writeAll("SELECT RAISE(ABORT, ");
            try literal(out, message, .sqlite);
            try out.writeAll(");");
        },
        .ignore => try out.writeAll("SELECT RAISE(IGNORE);"),
    }
    try out.writeAll("\nEND");
}

fn emitFunctionBody(out: *Writer, definition: Trigger) Writer.Error!void {
    try out.writeAll("BEGIN\n");
    if (definition.condition) |condition| try out.print("IF {s}\nTHEN\n", .{condition.get(.postgres)});
    switch (definition.action) {
        .body => |body| try out.writeAll(body.get(.postgres)),
        .reject => |message| {
            try out.writeAll("RAISE EXCEPTION USING MESSAGE = ");
            try literal(out, message, .postgres);
            try out.writeAll(", ERRCODE = '23514';");
        },
        .ignore => try out.writeAll("RETURN NULL;"),
    }
    try out.writeByte('\n');
    if (definition.condition != null) try out.writeAll("END IF;\n");
    try out.writeAll(if (definition.event == .delete) "RETURN OLD;\nEND" else "RETURN NEW;\nEND");
}

fn emitFunction(out: *Writer, name: []const u8, body: []const u8) Writer.Error!void {
    // Functions are schema-wide even though PostgreSQL trigger names are
    // table-local. Reuse the function left by dropTrigger only when detached.
    try out.writeAll("DECLARE fn_name text := ");
    try literal(out, name, .postgres);
    try out.writeAll(
        \\ || '_fn';
        \\BEGIN
        \\  IF EXISTS (
        \\    SELECT 1 FROM pg_catalog.pg_trigger t
        \\      JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
        \\      JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        \\    WHERE n.nspname = pg_catalog.current_schema() AND p.proname = fn_name
        \\  ) THEN
        \\    RAISE EXCEPTION 'trigger function % is already in use', fn_name USING ERRCODE = '42710';
        \\  END IF;
        \\
    );
    try out.writeAll("CREATE OR REPLACE FUNCTION ");
    try quoteName(out, name, "_fn");
    try out.writeAll("() RETURNS trigger LANGUAGE plpgsql AS ");
    try literal(out, body, .postgres);
    try out.writeAll(";\nEND");
}

fn executeFunction(out: *Writer, name: []const u8) Writer.Error!void {
    try out.writeAll(" FOR EACH ROW EXECUTE FUNCTION ");
    try quoteName(out, name, "_fn");
    try out.writeAll("()");
}

fn triggerHead(out: *Writer, definition: Trigger) Writer.Error!void {
    try out.writeAll("CREATE TRIGGER ");
    try quoteName(out, definition.name, "");
    try out.writeAll(if (definition.timing == .before) " BEFORE " else " AFTER ");
    switch (definition.event) {
        .insert => try out.writeAll("INSERT"),
        .update => try out.writeAll("UPDATE"),
        .delete => try out.writeAll("DELETE"),
        .update_of => |columns| {
            try out.writeAll("UPDATE OF ");
            for (columns, 0..) |column, index| {
                if (index != 0) try out.writeAll(", ");
                try quoteName(out, column, "");
            }
        },
    }
    try out.writeAll(" ON ");
    try quoteName(out, definition.table, "");
}

fn operationSql(operation: RowOperation) []const u8 {
    return switch (operation) {
        .insert => "INSERT",
        .update => "UPDATE",
        .delete => "DELETE",
    };
}

fn writeDrop(out: *Writer, dialect: db.Dialect, table: []const u8, name: []const u8) Writer.Error!void {
    try out.writeAll("DROP TRIGGER ");
    try quoteName(out, name, "");
    if (dialect == .postgres) {
        try out.writeAll(" ON ");
        try quoteName(out, table, "");
    }
}

fn quoteName(out: *Writer, name: []const u8, suffix: []const u8) Writer.Error!void {
    try out.writeByte('"');
    for (name) |byte| {
        if (byte == '"') try out.writeByte('"');
        try out.writeByte(byte);
    }
    try out.writeAll(suffix);
    try out.writeByte('"');
}

fn literal(out: *Writer, value: []const u8, dialect: db.Dialect) Writer.Error!void {
    if (dialect == .postgres) try out.writeByte('E');
    try out.writeByte('\'');
    for (value) |byte| {
        if (byte == '\'' or (byte == '\\' and dialect == .postgres)) try out.writeByte(byte);
        try out.writeByte(byte);
    }
    try out.writeByte('\'');
}

fn validate(definition: Trigger, dialect: db.Dialect) Error!void {
    if (!identifier(definition.table) or !identifier(definition.name) or
        (dialect == .postgres and !functionName(definition.name))) return error.InvalidStatement;
    if (definition.event == .update_of) {
        const columns = definition.event.update_of;
        if (columns.len == 0 or columns.len > max_trigger_definitions) return error.InvalidStatement;
        for (columns) |column| if (!identifier(column)) return error.InvalidStatement;
    }
    if (definition.condition) |condition| {
        if (!validSql(condition.get(dialect), max_condition_bytes)) return error.InvalidStatement;
    }
    switch (definition.action) {
        .body => |body| if (!validSql(body.get(dialect), max_body_bytes)) return error.InvalidStatement,
        .reject => |message| if (!validText(message, max_rejection_bytes)) return error.InvalidStatement,
        .ignore => if (definition.timing != .before) return error.InvalidStatement,
    }
}

fn identifier(name: []const u8) bool {
    return name.len != 0 and validText(name, max_identifier_bytes);
}

fn functionName(name: []const u8) bool {
    return name.len != 0 and validText(name, max_identifier_bytes - "_fn".len);
}

fn validSql(text: []const u8, maximum: usize) bool {
    return validText(text, maximum) and std.mem.trim(u8, text, " \r\n\t").len != 0;
}

fn validText(text: []const u8, maximum: usize) bool {
    return text.len <= maximum and std.mem.indexOfScalar(u8, text, 0) == null and std.unicode.utf8ValidateSlice(text);
}

test "trigger options reject ambiguous event shapes before executing SQL" {
    const expectError = std.testing.expectError;
    var definition: Trigger = .{
        .table = "runs",
        .name = "revision",
        .timing = .before,
        .event = .{ .update_of = &.{} },
        .action = .{ .reject = "immutable" },
    };
    try expectError(error.InvalidStatement, validate(definition, .sqlite));
    try expectError(error.InvalidStatement, validate(definition, .postgres));
    definition.event = .update;
    definition.action = .ignore;
    definition.timing = .after;
    try expectError(error.InvalidStatement, validate(definition, .sqlite));
    definition.timing = .before;
    definition.condition = TrustedSql.both("\x00");
    try expectError(error.InvalidStatement, validate(definition, .postgres));
}

test "a condition ending in a line comment preserves the next keyword" {
    const definition: Trigger = .{
        .table = "sample",
        .name = "sample_ignore",
        .timing = .before,
        .event = .insert,
        .condition = .both("NEW.value = 999 -- reserved"),
        .action = .ignore,
    };
    var buffer: [256]u8 = undefined;
    var out: Writer = .fixed(&buffer);
    try emitSqlite(&out, definition);
    try std.testing.expect(std.mem.indexOf(u8, out.buffered(), "-- reserved\nBEGIN") != null);
    out = .fixed(&buffer);
    try emitFunctionBody(&out, definition);
    try std.testing.expect(std.mem.indexOf(u8, out.buffered(), "-- reserved\nTHEN") != null);
}

test "trigger quote syntax preserves identifier boundaries and rejection text" {
    var buffer: [256]u8 = undefined;
    var out: Writer = .fixed(&buffer);
    try quoteName(&out, "name\".other", "_fn");
    try std.testing.expectEqualStrings("\"name\"\".other_fn\"", out.buffered());
    out = .fixed(&buffer);
    try literal(&out, "fixture's 100% \\ message", .postgres);
    try std.testing.expectEqualStrings("E'fixture''s 100% \\\\ message'", out.buffered());
    out = .fixed(&buffer);
    try literal(&out, "fixture's 100% \\ message", .sqlite);
    try std.testing.expectEqualStrings("'fixture''s 100% \\ message'", out.buffered());
}
