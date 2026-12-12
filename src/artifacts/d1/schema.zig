//! Pinned D1 action-cache schema split into one prepared statement per item.
//! Smithers 22e35152 build/infra/worker/migrations/000{1,2}.

pub const migrations = [_][]const []const u8{ &initial, &bounds };

const initial = [_][]const u8{
    \\CREATE TABLE smithers_build_cache_entry (
    \\  key_digest         TEXT    PRIMARY KEY CHECK (length(key_digest) > 0),
    \\  entry_json         TEXT    NOT NULL CHECK (json_valid(entry_json)),
    \\  result_json        TEXT    NOT NULL CHECK (json_valid(result_json)),
    \\  created_at_ms      INTEGER CHECK (
    \\    created_at_ms IS NULL OR created_at_ms BETWEEN 0 AND 9007199254740991
    \\  ),
    \\  recorded_run_id    TEXT    CHECK (recorded_run_id IS NULL OR length(recorded_run_id) > 0),
    \\  recorded_event_seq INTEGER CHECK (
    \\    recorded_event_seq IS NULL OR recorded_event_seq BETWEEN 0 AND 9007199254740991
    \\  ),
    \\  published_at       TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    \\  last_accessed_at   TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    \\  access_count       INTEGER NOT NULL DEFAULT 0 CHECK (access_count >= 0)
    \\)
    ,
    \\CREATE INDEX smithers_build_cache_entry_lru_idx
    \\  ON smithers_build_cache_entry (last_accessed_at)
    ,
};

const predicate =
    \\WHEN length(CAST(NEW.key_digest AS BLOB)) NOT BETWEEN 1 AND 512
    \\  OR length(CAST(NEW.entry_json AS BLOB)) > 1048576
    \\  OR length(CAST(NEW.result_json AS BLOB)) > 2097152
    \\  OR (NEW.recorded_run_id IS NULL) <> (NEW.recorded_event_seq IS NULL)
    \\  OR (
    \\    NEW.recorded_run_id IS NOT NULL
    \\    AND length(CAST(NEW.recorded_run_id AS BLOB)) NOT BETWEEN 1 AND 512
    \\  )
    \\BEGIN
    \\  SELECT RAISE(ABORT, 'cache entry violates protocol bounds');
    \\END
;

const bounds = [_][]const u8{
    "CREATE TRIGGER smithers_build_cache_entry_validate_insert\nBEFORE INSERT ON smithers_build_cache_entry\n" ++ predicate,
    "CREATE TRIGGER smithers_build_cache_entry_validate_update\n" ++
        "BEFORE UPDATE OF key_digest, entry_json, result_json, recorded_run_id, recorded_event_seq\n" ++
        "ON smithers_build_cache_entry\n" ++ predicate,
};
