//! SQLite journal transaction adapter for notification admissions and drains.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const journal_model = @import("../journal/model.zig");
const encoding = @import("../journal/encoding.zig");
const run_store = @import("../run_store.zig");
const model = @import("model.zig");
const store = @import("store.zig");

const Allocator = std.mem.Allocator;
const Error = model.Error;

pub const SqliteJournalStore = struct {
    writer: *db.DurableWriter,
    redactor: journal.Redactor,
    clock: run_store.Clock,
    max_entry_bytes: usize = journal_model.default_max_entry_bytes,

    pub fn initialize(sql: SqliteJournalStore) Error!void {
        if (sql.writer.client.dialect != .sqlite) return error.NotificationUnavailable;
        sql.writer.write(.{ .context = null, .run = initializeSchema }) catch |err| return mapError(err, error.SinkFailed);
    }

    pub fn backend(sql: *const SqliteJournalStore) store.Store {
        return .{ .context = sql, .transact = transact };
    }

    /// Receipts are provisional until the enclosing writer commits.
    pub const InTransaction = struct {
        journal_store: *const SqliteJournalStore,
        transaction: *db.Transaction,

        pub fn backend(binding: *const InTransaction) store.Store {
            return .{ .context = binding, .transact = savepoint };
        }

        fn savepoint(context: *const anyopaque, body: store.Store.Body) Error!void {
            const binding: *const InTransaction = @ptrCast(@alignCast(context));
            if (binding.transaction.writer != binding.journal_store.writer or binding.transaction.writer.client.dialect != .sqlite) return error.NotificationUnavailable;
            var operation: Operation = .{ .sql = binding.journal_store, .body = body };
            binding.transaction.savepoint(.{ .context = &operation, .run = Operation.run }) catch |err|
                return operation.finishError(err);
        }
    };

    fn transact(context: *const anyopaque, body: store.Store.Body) Error!void {
        const sql: *const SqliteJournalStore = @ptrCast(@alignCast(context));
        if (sql.writer.client.dialect != .sqlite) return error.NotificationUnavailable;
        var operation: Operation = .{ .sql = sql, .body = body };
        sql.writer.write(.{ .context = &operation, .run = Operation.run }) catch |err|
            return operation.finishError(err);
    }
};

const Operation = struct {
    sql: *const SqliteJournalStore,
    body: store.Store.Body,
    failure: ?Error = null,

    fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const operation: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        operation.failure = null;
        var session: Session = .{ .tx = tx, .sql = operation.sql };
        operation.body.run(operation.body.context, .{ .context = &session, .entries = Session.entries, .emit_unfenced = Session.emit }) catch |err| {
            operation.failure = err;
            return session.failure orelse error.InvalidStatement;
        };
    }

    fn finishError(operation: Operation, err: db.DatabaseError) Error {
        if (err != error.RollbackFailed) if (operation.failure) |failure| return failure;
        return mapError(err, error.SinkFailed);
    }
};

const Session = struct {
    tx: *db.Transaction,
    sql: *const SqliteJournalStore,
    failure: ?db.DatabaseError = null,

    fn execute(session: *Session, query: []const u8, args: []const db.Value, sink: ?db.RowSink, fallback: Error) Error!u64 {
        return session.tx.execute(query, args, sink) catch |err| {
            session.failure = err;
            return mapError(err, fallback);
        };
    }

    fn entries(context: *anyopaque, allocator: Allocator, options: journal.EntriesOptions) Error!journal.EntriesPage {
        const session: *Session = @ptrCast(@alignCast(context));
        try options.validate();
        const after = try session.sequenceOf("SELECT MAX(seq) FROM flows_journal_checkpoints WHERE run_id = ?1 AND compacted_at_ms IS NOT NULL", options.run_id, error.ReadFailed);
        if (after) |floor| if (options.after == null or options.after.? < floor) return error.ReaderBehind;
        var memory: std.heap.ArenaAllocator = .init(allocator);
        errdefer memory.deinit();
        var reader: PageReader = .{ .allocator = memory.allocator() };
        const list = options.event_types;
        if (list) |types| if (types.len > 2) return error.InvalidEvent;
        const args = [_]db.Value{
            .{ .text = options.run_id },
            .{ .integer = if (options.after) |seq| @intCast(seq) else -1 },
            .{ .integer = @intCast(options.limit + 1) },
        };
        const select = "SELECT " ++ columns ++ " FROM flows_journal_events WHERE run_id = ?1 AND seq > ?2";
        const asc = " ORDER BY seq ASC LIMIT ?3";
        const desc = " ORDER BY seq DESC LIMIT ?3";
        const sink: db.RowSink = .{ .context = &reader, .row = PageReader.read };
        if (list) |types| {
            const filtered = select ++ " AND event_type IN (?4, ?5)";
            const query = if (options.order == .asc) filtered ++ asc else filtered ++ desc;
            _ = try session.execute(query, &(args ++ [_]db.Value{ .{ .text = types[0] }, .{ .text = types[types.len - 1] } }), sink, error.ReadFailed);
        } else {
            const query = if (options.order == .asc) select ++ asc else select ++ desc;
            _ = try session.execute(query, &args, sink, error.ReadFailed);
        }
        return .{ .arena = memory, .entries = reader.rows.items[0..@min(options.limit, reader.rows.items.len)], .has_more = reader.rows.items.len > options.limit };
    }

    fn sequenceOf(session: *Session, query: []const u8, run_id: []const u8, fallback: Error) Error!?journal.Seq {
        var reader: NumberReader = .{};
        _ = try session.execute(query, &.{.{ .text = run_id }}, .{ .context = &reader, .row = NumberReader.read }, fallback);
        return reader.value;
    }

    fn emit(context: *anyopaque, allocator: Allocator, input: journal.Input) Error!journal.DurableReceipt {
        const session: *Session = @ptrCast(@alignCast(context));
        const seq = input.source_seq orelse return error.InvalidEvent;
        if (seq > journal.max_sequence or input.dedupe != .identity) return error.InvalidEvent;
        _ = try journal_model.identifierLength(input.run_id);
        _ = try journal_model.identifierLength(input.source_id);
        _ = try journal_model.identifierLength(input.event_type);
        const identity = [_]db.Value{ .{ .text = input.run_id }, .{ .text = input.source_id }, .{ .integer = @intCast(seq) } };
        var previous: NumberReader = .{};
        _ = try session.execute("SELECT seq FROM flows_journal_events WHERE run_id = ?1 AND source_id = ?2 AND source_seq = ?3 " ++
            "UNION ALL SELECT seq FROM flows_journal_dedup WHERE run_id = ?1 AND source_id = ?2 AND source_seq = ?3 LIMIT 1", &identity, .{ .context = &previous, .row = NumberReader.read }, error.SinkFailed);
        if (previous.value) |saved| return .{ .duplicate = .{ .seq = saved, .source_seq = seq } };

        const maximum = try session.sequenceOf("SELECT MAX(seq) FROM flows_journal_events WHERE run_id = ?1 " ++
            "UNION ALL SELECT MAX(seq) FROM flows_journal_checkpoints WHERE run_id = ?1 AND compacted_at_ms IS NOT NULL", input.run_id, error.SinkFailed);
        const next = if (maximum) |tail| tail + 1 else 0;
        if (next > journal.max_sequence) return error.SequenceConflict;
        const stamp = session.sql.clock.now_ms(session.sql.clock.context, session.sql.writer.io);
        if (stamp < 0 or stamp > journal_model.max_timestamp) return error.InvalidEvent;
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const arena = memory.allocator();
        const event_id = try journal.makeEventId(arena, input.run_id, input.source_id, seq);
        const payload = try session.encode(arena, input.payload);
        const meta = try session.encode(arena, input.meta);
        if (payload.len +| meta.len > session.sql.max_entry_bytes) return error.InvalidEvent;
        const changed = try session.execute("INSERT INTO flows_journal_events (" ++ columns ++ ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)", &.{
            .{ .text = input.run_id },     .{ .integer = @intCast(next) }, .{ .text = event_id },         .{ .text = input.source_id },
            .{ .integer = @intCast(seq) }, .{ .integer = stamp },          .{ .text = input.event_type }, .{ .text = payload },
            .{ .text = meta },
        }, null, error.SinkFailed);
        if (changed != 1) return error.SequenceConflict;
        return .{ .accepted = .{ .seq = next, .source_seq = seq } };
    }

    fn encode(session: *Session, arena: Allocator, value: std.json.Value) Error![]const u8 {
        const limit = session.sql.max_entry_bytes;
        const filtered = try session.sql.redactor.apply(arena, value, limit);
        return encoding.serialize(arena, filtered, limit);
    }
};

const columns = "run_id, seq, event_id, source_id, source_seq, emitted_at_ms, event_type, payload_json, meta_json";

const NumberReader = struct {
    value: ?u64 = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *NumberReader = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 1) return error.InvalidStatement;
        if (fields[0].value != .null) reader.value = @max(reader.value orelse 0, try number(fields[0].value));
    }
};

const PageReader = struct {
    allocator: Allocator,
    rows: std.ArrayList(journal.Entry) = .empty,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *PageReader = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 9) return error.InvalidStatement;
        const entry: journal.Entry = .{
            .run_id = try text(fields[0].value),
            .seq = try number(fields[1].value),
            .event_id = try text(fields[2].value),
            .source_id = try text(fields[3].value),
            .source_seq = try number(fields[4].value),
            .emitted_at_ms = try number(fields[5].value),
            .event_type = try text(fields[6].value),
            .payload_json = try text(fields[7].value),
            .meta_json = try text(fields[8].value),
        };
        try reader.rows.append(reader.allocator, try entry.clone(reader.allocator));
    }
};

fn number(value: db.Value) db.DatabaseError!u64 {
    if (value != .integer or value.integer < 0 or value.integer > journal_model.max_timestamp) return error.InvalidStatement;
    return @intCast(value.integer);
}

fn text(value: db.Value) db.DatabaseError![]const u8 {
    if (value != .text) return error.InvalidStatement;
    return value.text;
}

fn mapError(err: db.DatabaseError, fallback: Error) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |preserved| preserved,
        else => fallback,
    };
}

fn initializeSchema(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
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
