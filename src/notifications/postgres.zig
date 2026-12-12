//! PostgreSQL notification transactions over the pinned upstream journal.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const native = @import("../journal_upstream_store.zig");
const journal_schema = @import("../journal_upstream_sql.zig");
const migrations = @import("../migrations.zig");
const model = @import("model.zig");
const store = @import("store.zig");

const Allocator = std.mem.Allocator;
const Error = model.Error;

pub const PostgresJournalStore = struct {
    journal_store: native.Store,
    services: native.AppendServices,
    /// Enable when the same schema has the engine's journal generations
    /// table. The cache stamp is observed inside the locked queue transaction.
    generation_fencing: bool = false,

    /// The queue's durable records share the journal's migration ledger.
    pub fn initialize(sql: PostgresJournalStore, allocator: Allocator) migrations.MigrationError!migrations.Applied {
        if (!sql.writable()) return error.UnsupportedBackend;
        return journal_schema.run(allocator, sql.journal_store.writer);
    }

    /// Supply a native PostgreSQL writer. Its schema advisory lock is held
    /// from before the fold's first read through delivery and COMMIT.
    pub fn backend(sql: *const PostgresJournalStore) store.Store {
        return .{ .context = sql, .transact = transact, .commits_outermost = true };
    }

    /// Queue decisions and their receipts remain provisional until the
    /// caller's write commits. This binding never publishes a cached fold.
    pub const InTransaction = struct {
        journal_store: *const PostgresJournalStore,
        transaction: *db.Transaction,

        pub fn backend(binding: *const InTransaction) store.Store {
            return .{ .context = binding, .transact = savepoint };
        }

        fn savepoint(context: *const anyopaque, body: store.Store.Body) Error!void {
            const binding: *const InTransaction = @ptrCast(@alignCast(context));
            const sql = binding.journal_store;
            const tx = binding.transaction;
            if (!sql.writable() or tx.writer != sql.journal_store.writer or tx.poisoned) return error.NotificationUnavailable;
            var operation: Operation = .{ .sql = sql, .body = body };
            tx.savepoint(.{ .context = &operation, .run = Operation.run }) catch |err| return operation.finishError(err);
        }
    };

    fn writable(sql: PostgresJournalStore) bool {
        const client = sql.journal_store.writer.client;
        return client.dialect == .postgres and !client.read_only;
    }

    fn transact(context: *const anyopaque, body: store.Store.Body) Error!void {
        const sql: *const PostgresJournalStore = @ptrCast(@alignCast(context));
        if (!sql.writable()) return error.NotificationUnavailable;
        var operation: Operation = .{ .sql = sql, .body = body };
        sql.journal_store.writer.write(.{ .context = &operation, .run = Operation.run }) catch |err| return operation.finishError(err);
    }
};

const Operation = struct {
    sql: *const PostgresJournalStore,
    body: store.Store.Body,
    failure: ?Error = null,

    fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const operation: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        operation.failure = null;
        var scoped: Session = .{ .tx = tx, .sql = operation.sql };
        operation.body.run(operation.body.context, .{
            .context = &scoped,
            .entries = Session.entries,
            .emit_unfenced = Session.emit,
            .history = if (operation.sql.generation_fencing) Session.history else null,
        }) catch |err| {
            operation.failure = err;
            return scoped.database_failure orelse switch (err) {
                error.OutOfMemory, error.Canceled => |failure| failure,
                else => error.InvalidStatement,
            };
        };
    }

    fn finishError(operation: Operation, err: db.DatabaseError) Error {
        return switch (err) {
            error.OutOfMemory, error.Canceled => |failure| failure,
            error.InvalidStatement => operation.failure orelse error.SinkFailed,
            else => error.SinkFailed,
        };
    }
};

const Session = struct {
    tx: *db.Transaction,
    sql: *const PostgresJournalStore,
    database_failure: ?db.DatabaseError = null,

    fn entries(context: *anyopaque, allocator: Allocator, options: journal.EntriesOptions) Error!journal.EntriesPage {
        const session: *Session = @ptrCast(@alignCast(context));
        return session.sql.journal_store.entriesInTransaction(session.tx, allocator, options, null) catch |err|
            return session.operationError(err, error.ReadFailed);
    }

    fn emit(context: *anyopaque, allocator: Allocator, input: journal.Input) Error!journal.DurableReceipt {
        const session: *Session = @ptrCast(@alignCast(context));
        if (input.source_seq == null or input.dedupe != .identity) return error.InvalidEvent;
        const saved = session.sql.journal_store.appendInTransaction(session.tx, allocator, input, .unfenced, session.sql.services) catch |err|
            return session.operationError(err, error.SinkFailed);
        // The queue may read the staged evidence inside this session. Only
        // the outer backend can acknowledge its receipt as committed.
        return switch (saved) {
            .accepted => |entry| .{ .accepted = entry },
            .duplicate => |entry| .{ .duplicate = .{ .seq = entry.seq, .source_seq = entry.source_seq } },
        };
    }

    fn history(context: *anyopaque, run: []const u8) Error!store.History {
        const session: *Session = @ptrCast(@alignCast(context));
        const query = "SELECT COALESCE((SELECT generation FROM flows_journal_generations WHERE run_id=$1),0), " ++
            "(SELECT MAX(seq) FROM flows_journal_checkpoints WHERE run_id=$1 AND compacted_at_ms IS NOT NULL)";
        var stamp: ?store.History = null;
        _ = session.tx.execute(query, &.{.{ .text = run }}, .{ .context = &stamp, .row = captureHistory }) catch |err|
            return session.operationError(err, error.ReadFailed);
        return stamp orelse error.ReadFailed;
    }

    fn operationError(session: *Session, err: native.TransactionError, fallback: Error) Error {
        switch (err) {
            error.Busy,
            error.Constraint,
            error.DatabaseIo,
            error.Schema,
            error.UnsupportedBackend,
            error.UnknownDatabaseFailure,
            error.RollbackFailed,
            error.PublicationFailed,
            error.InvalidStatement,
            error.InvalidTransaction,
            => |failure| {
                if (session.database_failure == null) session.database_failure = failure;
                return fallback;
            },
            else => |failure| return failure,
        }
    }
};

fn captureHistory(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const value: *?store.History = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (value.* != null or fields.len != 2) return error.InvalidStatement;
    value.* = .{
        .generation = try sequence(fields[0].value),
        .compacted = if (fields[1].value == .null) null else try sequence(fields[1].value),
    };
}

fn sequence(value: db.Value) db.DatabaseError!u64 {
    if (value != .integer or value.integer < 0 or value.integer > journal.max_sequence) return error.InvalidStatement;
    return @intCast(value.integer);
}
