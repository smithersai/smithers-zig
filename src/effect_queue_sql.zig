//! Parameterized statements for the pinned Effect queue on SQLite and PostgreSQL.
const db = @import("database.zig");

pub const Queries = struct {
    offer: []const u8,
    take: []const u8,
    complete: []const u8,
    retry: []const u8,
    fail: []const u8,
    interrupt: []const u8,
    renew: []const u8,
    recover: []const u8,
    cleanup: []const u8,

    pub fn forDialect(dialect: db.Dialect) Queries {
        return if (dialect == .postgres) postgres else sqlite;
    }
};

const sqlite = make(.sqlite);
const postgres = make(.postgres);

fn make(comptime dialect: db.Dialect) Queries {
    const pg = dialect == .postgres;
    const q = if (pg) "$" else "?";
    const now = if (pg) "NOW()" else "CURRENT_TIMESTAMP";
    const expires = if (pg)
        "NOW() - CAST($3 AS double precision) * interval '1 second'"
    else
        "datetime(CURRENT_TIMESTAMP, printf('-%lld seconds', ?3))";
    const offer_at = if (pg)
        "CASE WHEN $4::bigint=0 THEN NOW() ELSE clock_timestamp() + CAST($4 AS double precision) * interval '1 second' END"
    else
        "CASE WHEN ?4=0 THEN CURRENT_TIMESTAMP ELSE datetime(CURRENT_TIMESTAMP, printf('+%lld seconds', ?4 + 1)) END";
    const retry_at = if (pg)
        now ++ " + CAST($7 AS double precision) * interval '1 second'"
    else
        "datetime(CURRENT_TIMESTAMP, printf('+%lld seconds', ?7))";
    const cutoff = if (pg)
        now ++ " - CAST($2 AS double precision) * interval '1 second'"
    else
        "datetime(CURRENT_TIMESTAMP, printf('-%lld seconds', ?2))";
    const acquire = if (pg) "$5::uuid" else "?5";
    const acknowledge = if (pg) "$4::uuid" else "?4";
    const element_size = if (pg) "octet_length(element)" else "length(CAST(element AS BLOB))";
    const row_order = " ORDER BY visible_at ASC, sequence ASC";
    const select =
        "SELECT sequence FROM effect_queue WHERE queue_name=" ++ q ++ "1 AND state='pending'" ++
        " AND attempts<" ++ q ++ "2 AND visible_at<=" ++ now ++ " AND (acquired_at IS NULL OR acquired_at<" ++ expires ++ ")" ++
        row_order ++ (if (pg) " FOR UPDATE SKIP LOCKED" else "") ++ " LIMIT " ++ q ++ "4";
    const update =
        "UPDATE effect_queue SET acquired_at=" ++ now ++ ",acquired_by=" ++ acquire ++ ",attempts=attempts+1" ++
        " WHERE sequence IN (" ++ select ++ ") RETURNING sequence,id,CASE WHEN " ++ element_size ++ "<=" ++ q ++
        "6 THEN element END AS element,attempts,visible_at";
    const exact =
        " WHERE sequence=" ++ q ++ "1 AND id=" ++ q ++ "2 AND queue_name=" ++ q ++ "3" ++
        " AND acquired_by=" ++ acknowledge ++ " AND attempts=" ++ q ++ "5 AND state='pending' RETURNING sequence";
    const release = "UPDATE effect_queue SET acquired_at=NULL, acquired_by=NULL, updated_at=" ++ now;
    return .{
        .offer = "INSERT INTO effect_queue (id,queue_name,element,state,attempts,visible_at,created_at,updated_at)" ++
            " VALUES (" ++ q ++ "1," ++ q ++ "2," ++ q ++ "3,'pending',0," ++ offer_at ++ "," ++ now ++ "," ++ now ++ ")" ++
            " ON CONFLICT (id,queue_name) DO NOTHING RETURNING sequence",
        .take = if (pg)
            "WITH claimed AS (" ++ update ++ ") SELECT sequence,id,element,attempts,visible_at::text AS visible_text FROM claimed" ++ row_order
        else
            update,
        .complete = release ++ ",state='completed'" ++ exact,
        .fail = release ++ ",state='failed',last_failure=" ++ q ++ "6" ++ exact,
        .retry = release ++ ",visible_at=" ++ retry_at ++ ",last_failure=" ++ q ++ "6" ++ exact,
        .interrupt = "UPDATE effect_queue SET acquired_at=NULL,acquired_by=NULL,attempts=attempts-1" ++ exact,
        .renew = "UPDATE effect_queue SET acquired_at=" ++ now ++ exact,
        .recover = release ++ ",state='failed',last_failure=COALESCE(last_failure,'Lock expired after final attempt')" ++
            " WHERE sequence IN (SELECT sequence FROM effect_queue WHERE queue_name=" ++ q ++ "1 AND state='pending'" ++
            " AND attempts>=" ++ q ++ "2 AND (acquired_at IS NULL OR acquired_at<" ++ expires ++ ")" ++
            " ORDER BY sequence ASC" ++ (if (pg) " FOR UPDATE SKIP LOCKED" else "") ++ " LIMIT " ++ q ++ "4) RETURNING sequence",
        .cleanup = "DELETE FROM effect_queue WHERE sequence IN (SELECT sequence FROM effect_queue WHERE state=" ++ q ++ "1" ++
            " AND updated_at<=" ++ cutoff ++ " ORDER BY sequence ASC" ++ (if (pg) " FOR UPDATE SKIP LOCKED" else "") ++
            " LIMIT " ++ q ++ "3) RETURNING sequence",
    };
}
