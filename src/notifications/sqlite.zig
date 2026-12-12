//! SQLite journal transaction adapter for notification admissions and drains.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const journal_model = @import("../journal/model.zig");
const encoding = @import("../journal/encoding.zig");
const schema = @import("../journal/sqlite_schema.zig");
const sqlite_rows = @import("../journal/sqlite_rows.zig");
const run_store = @import("../run_store.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const model = @import("model.zig");
const store = @import("store.zig");

const Allocator = std.mem.Allocator;
const Error = model.Error;

pub const SqliteJournalStore = struct {
    writer: *db.DurableWriter,
    redactor: journal.Redactor,
    clock: run_store.Clock,
    max_entry_bytes: usize = journal_model.default_max_entry_bytes,
    generation_fencing: bool = false,

    pub fn initialize(sql: SqliteJournalStore) Error!void {
        if (sql.writer.client.dialect != .sqlite) return error.NotificationUnavailable;
        sql.writer.write(.{ .context = @constCast(&sql), .run = initializeTables }) catch |err| return sqlite_rows.mapError(err, error.SinkFailed);
    }

    pub fn backend(sql: *const SqliteJournalStore) store.Store {
        return .{ .context = sql, .transact = transact, .commits_outermost = true };
    }

    fn initializeTables(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const sql: *const SqliteJournalStore = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        try schema.initialize(null, tx);
        if (sql.generation_fencing) try archive.initialize(null, tx);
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
        var session: Session = .{ .rows = .{ .tx = tx }, .sql = operation.sql };
        operation.body.run(operation.body.context, .{
            .context = &session,
            .entries = Session.entries,
            .emit_unfenced = Session.emit,
            .history = if (operation.sql.generation_fencing) Session.history else null,
        }) catch |err| {
            operation.failure = err;
            return session.rows.db_error orelse error.InvalidStatement;
        };
    }

    fn finishError(operation: Operation, err: db.DatabaseError) Error {
        if (err != error.RollbackFailed) if (operation.failure) |failure| return failure;
        return sqlite_rows.mapError(err, error.SinkFailed);
    }
};

const Session = struct {
    rows: sqlite_rows.Rows,
    sql: *const SqliteJournalStore,

    fn history(context: *anyopaque, run: []const u8) Error!store.History {
        const session: *Session = @ptrCast(@alignCast(context));
        const generation = try session.rows.maximum("SELECT generation FROM flows_journal_generations WHERE run_id = ?1", &.{.{ .text = run }}, error.ReadFailed);
        return .{ .generation = generation orelse 0, .compacted = try session.rows.floor(run) };
    }

    fn entries(context: *anyopaque, allocator: Allocator, options: journal.EntriesOptions) Error!journal.EntriesPage {
        const session: *Session = @ptrCast(@alignCast(context));
        try options.validate();
        const after = try session.rows.floor(options.run_id);
        if (after) |floor| if (options.after == null or options.after.? < floor) return error.ReaderBehind;
        return session.rows.pageFrom(allocator, options, after, null);
    }

    fn emit(context: *anyopaque, allocator: Allocator, input: journal.Input) Error!journal.DurableReceipt {
        const session: *Session = @ptrCast(@alignCast(context));
        const seq = input.source_seq orelse return error.InvalidEvent;
        if (seq > journal.max_sequence or input.dedupe != .identity) return error.InvalidEvent;
        _ = try journal_model.identifierLength(input.run_id);
        _ = try journal_model.identifierLength(input.source_id);
        _ = try journal_model.identifierLength(input.event_type);
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const arena = memory.allocator();
        const id = try journal.makeEventId(arena, input.run_id, input.source_id, seq);
        const previous = try session.rows.existing(arena, id, input.run_id, input.source_id, seq, error.SinkFailed);
        if (previous.seq) |saved| return .{ .duplicate = .{ .seq = saved, .source_seq = seq } };

        const stamp = session.sql.clock.now_ms(session.sql.clock.context, session.sql.writer.io);
        if (stamp < 0 or stamp > journal_model.max_timestamp) return error.InvalidEvent;
        const payload = try session.encode(arena, input.payload);
        const meta = try session.encode(arena, input.meta);
        if (payload.len +| meta.len > session.sql.max_entry_bytes) return error.InvalidEvent;
        return session.rows.insert(.{
            .run_id = input.run_id,
            .source_id = input.source_id,
            .source_seq = seq,
            .dedupe = .identity,
            .emitted_at_ms = @intCast(stamp),
            .event_type = input.event_type,
            .payload_json = payload,
            .meta_json = meta,
        }, id, seq);
    }

    fn encode(session: *Session, arena: Allocator, value: std.json.Value) Error![]const u8 {
        const limit = session.sql.max_entry_bytes;
        const filtered = try session.sql.redactor.apply(arena, value, limit);
        return encoding.serialize(arena, filtered, limit);
    }
};
