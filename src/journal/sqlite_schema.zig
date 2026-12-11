//! Shared SQLite schema for the durable journal and its transactional producers.
const db = @import("../database.zig");

pub fn initialize(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    const statements = comptime [_][]const u8{
        "CREATE TABLE IF NOT EXISTS flows_journal_events (" ++ nonEmpty("run_id") ++ ", " ++ integer("seq") ++ ", " ++ nonEmpty("event_id") ++ " UNIQUE, " ++
            nonEmpty("source_id") ++ ", " ++ integer("source_seq") ++ ", " ++ integer("emitted_at_ms") ++ ", " ++ nonEmpty("event_type") ++ ", " ++
            jsonText("payload_json") ++ ", " ++ jsonText("meta_json") ++ ", PRIMARY KEY (run_id, seq), UNIQUE (run_id, source_id, source_seq))",
        "CREATE INDEX IF NOT EXISTS flows_journal_events_event_type_idx ON flows_journal_events (event_type)",
        "CREATE INDEX IF NOT EXISTS flows_journal_events_run_event_type_idx ON flows_journal_events (run_id, event_type, seq)",
        "CREATE TABLE IF NOT EXISTS flows_journal_checkpoints (" ++ nonEmpty("run_id") ++ ", " ++ integer("seq") ++ ", " ++ jsonText("state_json") ++ ", " ++
            integer("created_at_ms") ++ ", compacted_at_ms INTEGER CHECK (compacted_at_ms IS NULL OR (typeof(compacted_at_ms) = 'integer' " ++
            "AND compacted_at_ms BETWEEN 0 AND 9007199254740991)), PRIMARY KEY (run_id, seq))",
        "CREATE TABLE IF NOT EXISTS flows_journal_dedup (" ++ nonEmpty("run_id") ++ ", " ++ nonEmpty("source_id") ++ ", " ++ integer("source_seq") ++ ", " ++
            nonEmpty("event_id") ++ " UNIQUE, " ++ integer("seq") ++ ", content_hash TEXT NOT NULL CHECK (length(content_hash) = 64), " ++
            "PRIMARY KEY (run_id, source_id, source_seq))",
        "CREATE TRIGGER IF NOT EXISTS flows_journal_dedup_insert_guard BEFORE INSERT ON flows_journal_events WHEN EXISTS " ++
            "(SELECT 1 FROM flows_journal_dedup WHERE event_id = NEW.event_id OR (run_id = NEW.run_id AND source_id = NEW.source_id AND source_seq = NEW.source_seq)) " ++
            "BEGIN SELECT RAISE(IGNORE); END",
    };
    for (statements) |query| _ = try tx.execute(query, &.{}, null);
}

fn nonEmpty(comptime name: []const u8) []const u8 {
    return name ++ " TEXT NOT NULL CHECK (length(" ++ name ++ ") > 0)";
}

fn integer(comptime name: []const u8) []const u8 {
    return name ++ " INTEGER NOT NULL CHECK (typeof(" ++ name ++ ") = 'integer' AND " ++ name ++ " BETWEEN 0 AND 9007199254740991)";
}

fn jsonText(comptime name: []const u8) []const u8 {
    return name ++ " TEXT NOT NULL CHECK (json_valid(" ++ name ++ "))";
}
