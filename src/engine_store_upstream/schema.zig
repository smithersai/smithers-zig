//! Pinned engine-store 3006 execution listing and 3007 run-parent sequence.
const db = @import("../database.zig");
const dialect = @import("../database_dialect.zig");
const run_sql = @import("../run_store_upstream_sql.zig");
const std = @import("std");

const Tx = db.Transaction;
const Error = db.DatabaseError;

/// The caller owns migration accounting and the outer writer transaction.
pub fn executionListing(tx: *Tx) Error!void {
    try dialect.setTriggerMode(tx, &run_sql.revision_triggers, .immediate);
    const postgres = tx.writer.client.dialect == .postgres;
    const parent_table = "CREATE TABLE IF NOT EXISTS flows_run_parents (" ++
        "child_id TEXT NOT NULL CHECK (length(child_id) > 0), parent_id TEXT NOT NULL CHECK (length(parent_id) > 0), ";
    const sequence_check = " AND seq >= 0 AND seq <= 9007199254740991), PRIMARY KEY (child_id,parent_id))";
    try execute(tx, if (postgres)
        parent_table ++ "seq NUMERIC NOT NULL CHECK (trunc(seq)=seq" ++ sequence_check
    else
        parent_table ++ "seq INTEGER NOT NULL CHECK (typeof(seq)='integer'" ++ sequence_check);
    try execute(tx, "CREATE INDEX IF NOT EXISTS flows_run_parents_parent_idx ON flows_run_parents (parent_id)");
    try execute(tx, "CREATE INDEX flows_run_parents_first_idx ON flows_run_parents (child_id,seq,parent_id)");
    try execute(tx, "CREATE INDEX flows_run_parents_children_idx ON flows_run_parents (parent_id,seq,child_id)");
    try body(tx, "flows_run_parents_gc", "flows_runs", .delete, "DELETE FROM flows_run_parents WHERE child_id=OLD.run_id OR parent_id=OLD.run_id;");
    try execute(tx, "ALTER TABLE flows_runs ADD COLUMN execution_parent_id TEXT");
    try execute(tx, if (postgres)
        "ALTER TABLE flows_runs ADD COLUMN execution_flow TEXT GENERATED ALWAYS AS ((state_json::jsonb #>> '{flowName}')) STORED"
    else
        "ALTER TABLE flows_runs ADD COLUMN execution_flow TEXT GENERATED ALWAYS AS (json_extract(state_json,'$.flowName')) VIRTUAL");
    try execute(tx, if (postgres)
        "ALTER TABLE flows_runs ADD COLUMN execution_lineage TEXT GENERATED ALWAYS AS (COALESCE(lineage_id,run_id)) STORED"
    else
        "ALTER TABLE flows_runs ADD COLUMN execution_lineage TEXT GENERATED ALWAYS AS (COALESCE(lineage_id,run_id)) VIRTUAL");
    try execute(tx, "CREATE INDEX flows_runs_round_page_idx ON flows_runs (execution_lineage,COALESCE(round_ordinal,0),run_id)");
    try dialect.trigger(tx, .{
        .name = "flows_runs_creation_immutable",
        .table = "flows_runs",
        .timing = .before,
        .event = .{ .update_of = &.{"created_at_ms"} },
        .condition = .both("NEW.created_at_ms <> OLD.created_at_ms"),
        .action = .{ .reject = "execution creation key is immutable" },
    });
    try execute(tx, "UPDATE flows_runs SET execution_parent_id=COALESCE(parent_run_id," ++
        "(SELECT parent_id FROM flows_run_parents WHERE child_id=run_id ORDER BY seq,parent_id LIMIT 1))");
    const from_run = "UPDATE flows_runs SET execution_parent_id=COALESCE(NEW.parent_run_id," ++
        "(SELECT parent_id FROM flows_run_parents WHERE child_id=NEW.run_id ORDER BY seq,parent_id LIMIT 1)) WHERE run_id=NEW.run_id;";
    try body(tx, "flows_runs_effective_parent_insert", "flows_runs", .insert, from_run);
    try body(tx, "flows_runs_effective_parent_update", "flows_runs", .{ .update_of = &.{"parent_run_id"} }, from_run);
    const from_edge = "UPDATE flows_runs SET execution_parent_id=COALESCE(parent_run_id," ++
        "(SELECT parent_id FROM flows_run_parents WHERE child_id=run_id ORDER BY seq,parent_id LIMIT 1)) WHERE run_id=";
    try body(tx, "flows_run_parents_revision_insert", "flows_run_parents", .insert, from_edge ++ "NEW.child_id;");
    try body(tx, "flows_run_parents_revision_update", "flows_run_parents", .update, from_edge ++ "NEW.child_id OR run_id=OLD.child_id;");
    try body(tx, "flows_run_parents_revision_delete", "flows_run_parents", .delete, from_edge ++ "OLD.child_id;");
    for (0..32) |mask| {
        var columns: std.ArrayList(u8) = .empty;
        defer columns.deinit(tx.writer.allocator);
        for ([_][]const u8{ "status", "execution_flow", "execution_parent_id", "execution_lineage", "waiting_reason" }, 0..) |column, bit| {
            if (mask & (@as(usize, 1) << @intCast(bit)) == 0) continue;
            try columns.appendSlice(tx.writer.allocator, column);
            try columns.append(tx.writer.allocator, ',');
        }
        var buffer: [256]u8 = undefined;
        const index = std.fmt.bufPrint(&buffer, "CREATE INDEX flows_runs_listing_{d} ON flows_runs ({s}created_at_ms,run_id)", .{ mask, columns.items }) catch return error.InvalidStatement;
        try execute(tx, index);
    }
    try dialect.setTriggerMode(tx, &run_sql.revision_triggers, .deferred);
}

pub fn runParentSequence(tx: *Tx) Error!void {
    try execute(tx, "CREATE INDEX flows_run_parents_seq_idx ON flows_run_parents (seq)");
}

fn body(tx: *Tx, name: []const u8, table: []const u8, event: dialect.Event, comptime text: []const u8) Error!void {
    try dialect.trigger(tx, .{ .name = name, .table = table, .timing = .after, .event = event, .action = .{ .body = .both(text) } });
}

fn execute(tx: *Tx, sql: []const u8) Error!void {
    _ = try tx.execute(sql, &.{}, null);
}
