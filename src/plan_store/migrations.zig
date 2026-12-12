//! The pinned Smithers plan migration block (4001–4004).
const db = @import("../database.zig");
const dialect = @import("../database_dialect.zig");
const migrations = @import("../migrations.zig");

pub const set: migrations.MigrationSet = .{
    .namespace = "plan",
    .id_offset = 4 * migrations.id_block,
    .migrations = &.{
        .{ .key = "0001_initial", .body = .{ .context = null, .run = initial } },
        .{ .key = "0002_append_only_hardening", .body = .{ .context = null, .run = harden } },
        .{ .key = "0003_forward_only_identity", .body = .{ .context = null, .run = pinIdentity } },
        .{ .key = "0004_remove_redundant_index", .body = .{ .context = null, .run = dropIndex } },
    },
};

const forward_trigger = "flows_plans_forward_only";
const plan_table = "flows_plans";
const generations = "NEW.generation <= OLD.generation OR NEW.base_digest <> OLD.base_digest";
const fixed_fields = generations ++ " OR NEW.flow <> OLD.flow OR NEW.created_at_ms <> OLD.created_at_ms";

fn initial(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    switch (tx.writer.client.dialect) {
        inline else => |backend| {
            const header = comptime "CREATE TABLE flows_plans (" ++
                "plan_id TEXT PRIMARY KEY CHECK (length(plan_id) > 0)," ++
                "flow TEXT NOT NULL CHECK (length(flow) > 0)," ++
                "base_digest TEXT NOT NULL CHECK (length(base_digest) > 0)," ++
                "digest TEXT NOT NULL CHECK (length(digest) > 0)," ++
                integer(backend, "generation", "") ++ "," ++
                integer(backend, "created_at_ms", " AND created_at_ms <= 9007199254740991") ++
                ")";
            const json_valid = if (backend == .sqlite) "json_valid(node_json)" else "node_json IS JSON";
            const nodes = comptime "CREATE TABLE flows_plan_nodes (" ++
                "plan_id TEXT NOT NULL CHECK (length(plan_id) > 0)," ++
                "node_id TEXT NOT NULL CHECK (length(node_id) > 0)," ++
                integer(backend, "generation", "") ++ "," ++
                integer(backend, "ordinal", "") ++ "," ++
                "kind TEXT NOT NULL CHECK (kind IN ('step','agent','merge'))," ++
                "key_digest TEXT NOT NULL CHECK (length(key_digest) > 0)," ++
                "node_json TEXT NOT NULL CHECK (" ++ json_valid ++ ")," ++
                "PRIMARY KEY (plan_id,node_id))";
            _ = try tx.execute(header, &.{}, null);
            _ = try tx.execute(nodes, &.{}, null);
        },
    }
    _ = try tx.execute("CREATE TABLE flows_plan_edges (" ++
        "plan_id TEXT NOT NULL CHECK (length(plan_id) > 0)," ++
        "from_node TEXT NOT NULL CHECK (length(from_node) > 0)," ++
        "to_node TEXT NOT NULL CHECK (length(to_node) > 0)," ++
        "PRIMARY KEY (plan_id,from_node,to_node))", &.{}, null);
    _ = try tx.execute("CREATE INDEX flows_plan_nodes_order ON flows_plan_nodes (plan_id, ordinal)", &.{}, null);
    inline for ([_][]const u8{ "flows_plan_nodes", "flows_plan_edges" }) |table| {
        try forbid(tx, table, "_append_only", .update);
        try forbid(tx, table, "_no_delete", .delete);
    }
    try forwardOnly(tx, generations);
}

fn harden(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    try forbid(tx, plan_table, "_no_delete", .delete);
    try dialect.dropTrigger(tx, forward_trigger, plan_table);
    try forwardOnly(tx, fixed_fields);
    _ = try tx.execute("CREATE UNIQUE INDEX flows_plan_nodes_ordinal ON flows_plan_nodes (plan_id, ordinal)", &.{}, null);
}

fn pinIdentity(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    try dialect.dropTrigger(tx, forward_trigger, plan_table);
    try forwardOnly(tx, "NEW.plan_id <> OLD.plan_id OR " ++ fixed_fields);
}

fn dropIndex(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("DROP INDEX flows_plan_nodes_order", &.{}, null);
}

fn integer(comptime backend: db.Dialect, comptime column: []const u8, comptime extra: []const u8) []const u8 {
    const kind = if (backend == .sqlite) "INTEGER" else "NUMERIC";
    const valid = if (backend == .sqlite) "typeof(" ++ column ++ ") = 'integer'" else "trunc(" ++ column ++ ") = " ++ column;
    return column ++ " " ++ kind ++ " NOT NULL CHECK (" ++ valid ++ " AND " ++ column ++ " >= 0" ++ extra ++ ")";
}

fn forbid(tx: *db.Transaction, comptime table: []const u8, comptime suffix: []const u8, event: dialect.Event) db.DatabaseError!void {
    try dialect.trigger(tx, .{
        .name = table ++ suffix,
        .table = table,
        .timing = .before,
        .event = event,
        .action = .{ .reject = table ++ " is append-only" },
    });
}

fn forwardOnly(tx: *db.Transaction, comptime condition: []const u8) db.DatabaseError!void {
    try dialect.trigger(tx, .{
        .name = forward_trigger,
        .table = plan_table,
        .timing = .before,
        .event = .update,
        .condition = .both(condition),
        .action = .{ .reject = "a plan only grows" },
    });
}
