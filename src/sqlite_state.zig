//! Schema for the native workspace used by the installed Control gateway.
const std = @import("std");
const database = @import("database.zig");
const engine = @import("engine_store_sql.zig");
const journal = @import("journal/sqlite_schema.zig");
const cancel = @import("control/cancel.zig");
const control = @import("control/schema_sql.zig");
const migrations = @import("migrations.zig");

pub fn initialize(allocator: std.mem.Allocator, writer: *database.DurableWriter) migrations.MigrationError!migrations.Applied {
    if (writer.client.dialect != .sqlite or writer.client.read_only) return error.UnsupportedBackend;
    return migrations.runWithSetup(allocator, writer, &.{control.set}, .{ .context = null, .run = install });
}

fn install(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    try engine.initializeInTransaction(tx);
    try journal.initialize(null, tx);
    try cancel.initializeSchema(null, tx);
}
