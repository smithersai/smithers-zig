//! Namespace-scoped durable threads and idempotent message append.
const std = @import("std");
const instrument = @import("instrument.zig");
const db = @import("../database.zig");
const crypto = @import("../crypto.zig");
const json = @import("json.zig");
const model = @import("model.zig");
const rows = @import("row.zig");
const scope = @import("namespace.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const DbError = db.DatabaseError;
const Error = model.Error;
const Json = std.json.Value;
const scoped_thread = "namespace_kind=?1 AND namespace_id=?2 AND thread_id=?3";
const thread_columns = "thread_id,namespace_kind,namespace_id,title,metadata_json,created_at_ms,updated_at_ms";
const message_columns = "thread_id,id,role,text,at_ms";
const insert_message = "INSERT INTO memory_messages(namespace_kind,namespace_id,thread_id,id,role,text,at_ms) VALUES (?1,?2,?3,?4,?5,?6,?7)";
const delete_page = 900;

pub const ThreadRef = struct { namespace: scope.Namespace, thread_id: []const u8 };
pub const Thread = struct {
    id: []const u8,
    namespace: scope.Namespace,
    title: ?[]const u8,
    metadata: ?Json,
    created_at_ms: i64,
    updated_at_ms: i64,
};
pub const Message = struct { thread_id: []const u8, id: []const u8, role: []const u8, text: []const u8, at: i64 };
pub const MessageCursor = struct { at: i64, id: []const u8 };
pub const MessageStats = struct { messages: u64, code_points: u64, bytes: u64 };

pub const GetThreadInput = struct { namespace: scope.Input, thread_id: []const u8 };
pub const CreateThreadInput = struct { namespace: scope.Input, id: ?[]const u8 = null, title: ?[]const u8 = null, metadata: ?Json = null };
pub const AppendMessageOnceInput = struct {
    namespace: scope.Input,
    thread_id: []const u8,
    id: []const u8,
    role: []const u8,
    text: []const u8,
    at: ?i64 = null,
};
pub const AppendMessageInput = struct { namespace: scope.Input, message: Message };
pub const ListMessagesInput = struct { thread: GetThreadInput, limit: ?usize = null, cursor: ?MessageCursor = null };
pub const DeleteMessagesInput = struct { thread: GetThreadInput, ids: []const []const u8 };
pub const CompactMessagesInput = struct { thread: GetThreadInput, summary: Message, source_messages: []const Message };

pub const OwnedThread = model.Owned(Thread);
pub const OwnedThreads = model.Owned([]const Thread);
pub const OwnedThreadRefs = model.Owned([]const ThreadRef);
pub const OwnedMessage = model.Owned(Message);
pub const OwnedMessages = model.Owned([]const Message);

pub const Store = struct {
    observer: ?instrument.Observer = null,
    writer: *db.DurableWriter,
    clock: model.Clock,
    random: crypto.host.SecureRandom,
    authority: scope.Authority,
    administration: ?model.Administration = null,

    pub fn createThread(store: Store, allocator: Allocator, input: CreateThreadInput) Error!OwnedThread {
        return instrument.invoke(store.observer, store.writer.io, .createThread, instrument.Attributes.input(input.namespace, null), createThreadImpl, .{ store, allocator, input });
    }

    fn createThreadImpl(store: Store, allocator: Allocator, input: CreateThreadInput) Error!OwnedThread {
        const namespace = try model.admitNamespace(store.authority, allocator, store.writer.io, input.namespace, .write);
        var generated: [36]u8 = undefined;
        const id = input.id orelse value: {
            const uuid = store.random.uuidV4(store.writer.io) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => return error.Store,
            };
            generated = uuid.text();
            break :value &generated;
        };
        try model.requireId(id);
        if (input.title) |title| if (!std.unicode.utf8ValidateSlice(title)) return error.InvalidArgument;
        const metadata = if (input.metadata) |value| try json.canonicalMetadata(allocator, value) else null;
        defer if (metadata) |bytes| allocator.free(bytes);
        const arena = try model.newArena(allocator);
        errdefer model.release(arena);
        var job: Create = .{
            .arena = arena,
            .id = .{ .namespace = namespace, .thread_id = id },
            .title = input.title,
            .metadata = metadata,
            .time = try store.clock.sample(store.writer.io),
        };
        store.writer.write(.{ .context = &job, .run = Create.run }) catch |err|
            return if (job.conflict and err == error.InvalidStatement) error.IdempotencyConflict else model.fromDatabase(err);
        return .{ .arena = arena, .value = job.thread orelse return error.Store };
    }

    pub fn getThread(store: Store, allocator: Allocator, input: GetThreadInput) Error!?OwnedThread {
        return instrument.invoke(store.observer, store.writer.io, .getThread, instrument.Attributes.input(input.namespace, null), getThreadImpl, .{ store, allocator, input });
    }

    fn getThreadImpl(store: Store, allocator: Allocator, input: GetThreadInput) Error!?OwnedThread {
        const id = try store.admit(allocator, input, .read);
        const arena = try model.newArena(allocator);
        var transfer = false;
        defer if (!transfer) model.release(arena);
        var found: Capture(Thread) = .{ .allocator = arena.allocator() };
        const statement = db.bindSql("SELECT " ++ thread_columns ++ " FROM memory_threads WHERE " ++ scoped_thread ++ " LIMIT 1", store.writer.client.dialect);
        store.writer.query(statement, &args(id), found.sink()) catch |err| return model.fromDatabase(err);
        const thread = one(Thread, found.values.items) catch |err| return model.fromDatabase(err);
        if (thread) |value| {
            transfer = true;
            return .{ .arena = arena, .value = value };
        }
        return null;
    }

    pub fn listThreads(store: Store, allocator: Allocator, input: ?scope.Input) Error!OwnedThreads {
        return instrument.invoke(store.observer, store.writer.io, .listThreads, instrument.Attributes.input(input, null), listThreadsImpl, .{ store, allocator, input });
    }

    fn listThreadsImpl(store: Store, allocator: Allocator, input: ?scope.Input) Error!OwnedThreads {
        const select = "SELECT " ++ thread_columns ++ " FROM memory_threads";
        const order = " ORDER BY created_at_ms,thread_id";
        const arena = try model.newArena(allocator);
        errdefer model.release(arena);
        var found: Capture(Thread) = .{ .allocator = arena.allocator() };
        if (input) |requested| {
            const namespace = try model.admitNamespace(store.authority, allocator, store.writer.io, requested, .read);
            const statement = db.bindSql(select ++ " WHERE namespace_kind=?1 AND namespace_id=?2" ++ order, store.writer.client.dialect);
            store.writer.query(statement, &.{ .{ .text = @tagName(namespace.kind) }, .{ .text = namespace.id } }, found.sink()) catch |err| return model.fromDatabase(err);
        } else {
            try model.Administration.require(store.administration, store.writer.io, .list_threads);
            store.writer.query(select ++ order, &.{}, found.sink()) catch |err| return model.fromDatabase(err);
        }
        return .{ .arena = arena, .value = found.values.items };
    }

    pub fn listThreadRefs(store: Store, allocator: Allocator) Error!OwnedThreadRefs {
        return instrument.invoke(store.observer, store.writer.io, .listThreadRefs, .{}, listThreadRefsImpl, .{ store, allocator });
    }

    fn listThreadRefsImpl(store: Store, allocator: Allocator) Error!OwnedThreadRefs {
        try model.Administration.require(store.administration, store.writer.io, .list_thread_refs);
        const arena = try model.newArena(allocator);
        errdefer model.release(arena);
        var found: Capture(ThreadRef) = .{ .allocator = arena.allocator() };
        const statement = "SELECT thread_id,namespace_kind,namespace_id FROM memory_threads ORDER BY created_at_ms,namespace_kind,namespace_id,thread_id";
        store.writer.query(statement, &.{}, found.sink()) catch |err| return model.fromDatabase(err);
        return .{ .arena = arena, .value = found.values.items };
    }

    pub fn deleteThread(store: Store, allocator: Allocator, input: GetThreadInput) Error!bool {
        return instrument.invoke(store.observer, store.writer.io, .deleteThread, instrument.Attributes.input(input.namespace, null), deleteThreadImpl, .{ store, allocator, input });
    }

    fn deleteThreadImpl(store: Store, allocator: Allocator, input: GetThreadInput) Error!bool {
        const id = try store.admit(allocator, input, .write);
        const Delete = struct {
            id: ThreadRef,
            deleted: bool = false,
            fn run(context: ?*anyopaque, tx: *Tx) DbError!void {
                const job: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                const dialect = tx.writer.client.dialect;
                const bindings = args(job.id);
                _ = try tx.execute(db.bindSql("DELETE FROM memory_messages WHERE " ++ scoped_thread, dialect), &bindings, null);
                job.deleted = try tx.execute(db.bindSql("DELETE FROM memory_threads WHERE " ++ scoped_thread, dialect), &bindings, null) == 1;
            }
        };
        var job: Delete = .{ .id = id };
        store.writer.write(.{ .context = &job, .run = Delete.run }) catch |err| return model.fromDatabase(err);
        return job.deleted;
    }

    pub fn appendMessageOnce(store: Store, allocator: Allocator, input: AppendMessageOnceInput) Error!OwnedMessage {
        return instrument.invoke(store.observer, store.writer.io, .appendMessageOnce, instrument.Attributes.input(input.namespace, null), appendMessageOnceImpl, .{ store, allocator, input });
    }

    fn appendMessageOnceImpl(store: Store, allocator: Allocator, input: AppendMessageOnceInput) Error!OwnedMessage {
        const id = try store.admit(allocator, .{ .namespace = input.namespace, .thread_id = input.thread_id }, .write);
        try model.requireId(input.id);
        try model.requireId(input.role);
        if (!std.unicode.utf8ValidateSlice(input.text)) return error.InvalidArgument;
        if (input.at) |at| if (!model.validTime(at)) return error.InvalidArgument;
        const arena = try model.newArena(allocator);
        errdefer model.release(arena);
        var job: Append = .{ .arena = arena, .thread = id, .clock = store.clock, .input = input };
        store.writer.write(.{ .context = &job, .run = Append.run }) catch |err|
            return if (job.conflict and err == error.InvalidStatement) error.IdempotencyConflict else model.fromDatabase(err);
        return .{ .arena = arena, .value = job.message orelse return error.Store };
    }

    pub fn appendMessage(store: Store, allocator: Allocator, input: AppendMessageInput) Error!void {
        return instrument.invoke(store.observer, store.writer.io, .appendMessage, instrument.Attributes.input(input.namespace, null), appendMessageImpl, .{ store, allocator, input });
    }

    fn appendMessageImpl(store: Store, allocator: Allocator, input: AppendMessageInput) Error!void {
        const message = input.message;
        if (!model.validTime(message.at)) return error.InvalidArgument;
        var receipt = try store.appendMessageOnceImpl(allocator, .{
            .namespace = input.namespace,
            .thread_id = message.thread_id,
            .id = message.id,
            .role = message.role,
            .text = message.text,
            .at = message.at,
        });
        defer receipt.deinit();
    }

    pub fn listMessages(store: Store, allocator: Allocator, input: ListMessagesInput) Error!OwnedMessages {
        return instrument.invoke(store.observer, store.writer.io, .listMessages, instrument.Attributes.input(input.thread.namespace, input.limit), listMessagesImpl, .{ store, allocator, input });
    }

    fn listMessagesImpl(store: Store, allocator: Allocator, input: ListMessagesInput) Error!OwnedMessages {
        const id = try store.admit(allocator, input.thread, .read);
        if (input.limit) |limit| if (limit > model.max_safe_integer) return error.InvalidArgument;
        const arena = try model.newArena(allocator);
        errdefer model.release(arena);
        if (input.limit == 0) return .{ .arena = arena, .value = &.{} };
        if (input.cursor) |cursor| {
            try model.requireId(cursor.id);
            if (!model.validTime(cursor.at)) return error.InvalidArgument;
        }
        const statement = switch (store.writer.client.dialect) {
            inline else => |dialect| db.bindSql(selectMessages(dialect), dialect),
        };
        var result: Capture(Message) = .{ .allocator = arena.allocator() };
        const bindings = args(id) ++ [_]db.Value{
            if (input.cursor) |cursor| .{ .integer = cursor.at } else .null,
            if (input.cursor) |cursor| .{ .text = cursor.id } else .null,
            .{ .integer = if (input.limit) |limit| @intCast(limit) else -1 },
        };
        store.writer.query(statement, &bindings, result.sink()) catch |err| return model.fromDatabase(err);
        return .{ .arena = arena, .value = result.values.items };
    }

    pub fn countMessages(store: Store, allocator: Allocator, input: GetThreadInput) Error!u64 {
        return instrument.invoke(store.observer, store.writer.io, .countMessages, instrument.Attributes.input(input.namespace, null), countMessagesImpl, .{ store, allocator, input });
    }

    fn countMessagesImpl(store: Store, allocator: Allocator, input: GetThreadInput) Error!u64 {
        const id = try store.admit(allocator, input, .read);
        const statement = db.bindSql("SELECT count(*) FROM memory_messages WHERE " ++ scoped_thread, store.writer.client.dialect);
        var result: ?u64 = null;
        store.writer.query(statement, &args(id), .{ .context = &result, .row = readCount }) catch |err| return model.fromDatabase(err);
        return result orelse error.Store;
    }

    pub fn messageStats(store: Store, allocator: Allocator, input: GetThreadInput) Error!MessageStats {
        return instrument.invoke(store.observer, store.writer.io, .messageStats, instrument.Attributes.input(input.namespace, null), messageStatsImpl, .{ store, allocator, input });
    }

    fn messageStatsImpl(store: Store, allocator: Allocator, input: GetThreadInput) Error!MessageStats {
        const id = try store.admit(allocator, input, .read);
        const prefix = "SELECT count(*),COALESCE(SUM(length(text)),0),COALESCE(SUM(";
        const suffix = "),0) FROM memory_messages WHERE " ++ scoped_thread;
        const statement = switch (store.writer.client.dialect) {
            .sqlite => prefix ++ "length(CAST(text AS BLOB))" ++ suffix,
            .postgres => db.bindSql(prefix ++ "octet_length(text)" ++ suffix, .postgres),
        };
        var result: ?MessageStats = null;
        store.writer.query(statement, &args(id), .{ .context = &result, .row = readStats }) catch |err| return model.fromDatabase(err);
        return result orelse error.Store;
    }

    pub fn deleteMessages(store: Store, allocator: Allocator, input: DeleteMessagesInput) Error!u64 {
        return instrument.invoke(store.observer, store.writer.io, .deleteMessages, instrument.Attributes.input(input.thread.namespace, null), deleteMessagesImpl, .{ store, allocator, input });
    }

    fn deleteMessagesImpl(store: Store, allocator: Allocator, input: DeleteMessagesInput) Error!u64 {
        const id = try store.admit(allocator, input.thread, .write);
        for (input.ids) |key| if (!scope.validText(key)) return error.InvalidArgument;
        if (input.ids.len == 0) return 0;
        var job: DeleteMessages = .{ .thread = id, .ids = input.ids };
        store.writer.write(.{ .context = &job, .run = DeleteMessages.run }) catch |err| return model.fromDatabase(err);
        return job.deleted;
    }

    pub fn compactMessages(store: Store, allocator: Allocator, input: CompactMessagesInput) Error!u64 {
        return instrument.invoke(store.observer, store.writer.io, .compactMessages, instrument.Attributes.input(input.thread.namespace, null), compactMessagesImpl, .{ store, allocator, input });
    }

    fn compactMessagesImpl(store: Store, allocator: Allocator, input: CompactMessagesInput) Error!u64 {
        const id = try store.admit(allocator, input.thread, .write);
        try validateMessage(input.summary, id.thread_id);
        var storage: std.heap.ArenaAllocator = .init(allocator);
        defer storage.deinit();
        const scratch = storage.allocator();
        var ids: std.StringArrayHashMapUnmanaged(void) = .empty;
        for (input.source_messages) |source| {
            try validateMessage(source, id.thread_id);
            if (!std.mem.eql(u8, source.id, input.summary.id)) try ids.put(scratch, source.id, {});
        }
        if (ids.count() == 0) return 0;
        var job: Compact = .{ .thread = id, .summary = input.summary, .sources = input.source_messages, .ids = ids.keys() };
        store.writer.write(.{ .context = &job, .run = Compact.run }) catch |err| {
            if (err == error.InvalidStatement) if (job.refusal) |refusal| return refusal;
            return model.fromDatabase(err);
        };
        return job.deleted;
    }

    fn admit(store: Store, allocator: Allocator, input: GetThreadInput, access: scope.Access) Error!ThreadRef {
        const ns = try model.admitNamespace(store.authority, allocator, store.writer.io, input.namespace, access);
        try model.requireId(input.thread_id);
        return .{ .namespace = ns, .thread_id = input.thread_id };
    }
};

const Create = struct {
    arena: *std.heap.ArenaAllocator,
    id: ThreadRef,
    title: ?[]const u8,
    metadata: ?[]const u8,
    time: i64,
    thread: ?Thread = null,
    conflict: bool = false,

    fn run(context: ?*anyopaque, tx: *Tx) DbError!void {
        const job: *Create = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const dialect = tx.writer.client.dialect;
        job.conflict = false;
        _ = job.arena.reset(.free_all);
        const allocator = job.arena.allocator();
        const bindings = args(job.id);
        const insert_thread = "INSERT INTO memory_threads(namespace_kind,namespace_id,thread_id,title,metadata_json,created_at_ms,updated_at_ms) " ++
            "VALUES (?1,?2,?3,?4,?5,?6,?6) ON CONFLICT(namespace_kind,namespace_id,thread_id) DO NOTHING";
        const changes = try tx.execute(db.bindSql(insert_thread, dialect), &(bindings ++ [_]db.Value{
            optionalText(job.title), optionalText(job.metadata), .{ .integer = job.time },
        }), null);
        var capture: Capture(Thread) = .{ .allocator = allocator };
        _ = try tx.execute(db.bindSql("SELECT " ++ thread_columns ++ " FROM memory_threads WHERE " ++ scoped_thread ++ " LIMIT 1", dialect), &bindings, capture.sink());
        const thread = (try one(Thread, capture.values.items)) orelse return error.Schema;
        if (changes == 0) {
            const encoded = if (thread.metadata) |metadata| json.canonicalMetadata(allocator, metadata) catch |err| return databaseFailure(err) else null;
            if (!sameOptional(thread.title, job.title) or !sameOptional(encoded, job.metadata)) {
                job.conflict = true;
                return error.InvalidStatement;
            }
        }
        job.thread = thread;
    }
};

const Append = struct {
    arena: *std.heap.ArenaAllocator,
    thread: ThreadRef,
    clock: model.Clock,
    input: AppendMessageOnceInput,
    message: ?Message = null,
    conflict: bool = false,

    fn run(context: ?*anyopaque, tx: *Tx) DbError!void {
        const job: *Append = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        job.conflict = false;
        _ = job.arena.reset(.free_all);
        const allocator = job.arena.allocator();
        const at = job.input.at orelse job.clock.sample(tx.writer.io) catch |err| return databaseFailure(err);
        const dialect = tx.writer.client.dialect;
        const thread = args(job.thread);
        const create_thread = "INSERT INTO memory_threads(namespace_kind,namespace_id,thread_id,created_at_ms,updated_at_ms) " ++
            "VALUES (?1,?2,?3,?4,?4) ON CONFLICT(namespace_kind,namespace_id,thread_id) DO NOTHING";
        _ = try tx.execute(db.bindSql(create_thread, dialect), &(thread ++ [_]db.Value{.{ .integer = at }}), null);
        const message: Message = .{ .thread_id = job.thread.thread_id, .id = job.input.id, .role = job.input.role, .text = job.input.text, .at = at };
        const inserted = try tx.execute(db.bindSql(insert_message ++ " ON CONFLICT(namespace_kind,namespace_id,thread_id,id) DO NOTHING", dialect), &messageArgs(job.thread, message), null);
        if (inserted == 1) {
            const updated = "UPDATE memory_threads SET updated_at_ms=";
            const suffix = " WHERE " ++ scoped_thread;
            const sql = if (dialect == .sqlite) updated ++ "MAX(updated_at_ms,?4)" ++ suffix else db.bindSql(updated ++ "GREATEST(updated_at_ms,?4)" ++ suffix, .postgres);
            if (try tx.execute(sql, &(thread ++ [_]db.Value{.{ .integer = at }}), null) != 1) return error.Schema;
            job.message = try cloneMessage(allocator, message);
            return;
        }
        var found: Capture(Message) = .{ .allocator = allocator };
        try findMessage(tx, job.thread, message.id, &found);
        const existing = (try one(Message, found.values.items)) orelse return error.Schema;
        if (!std.mem.eql(u8, existing.role, message.role) or !std.mem.eql(u8, existing.text, message.text) or
            (job.input.at != null and existing.at != at))
        {
            job.conflict = true;
            return error.InvalidStatement;
        }
        job.message = existing;
    }
};

const DeleteMessages = struct {
    thread: ThreadRef,
    ids: []const []const u8,
    deleted: u64 = 0,
    fn run(context: ?*anyopaque, tx: *Tx) DbError!void {
        const job: *DeleteMessages = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        job.deleted = try deleteRows(tx, job.thread, job.ids);
    }
};

const Compact = struct {
    thread: ThreadRef,
    summary: Message,
    sources: []const Message,
    ids: []const []const u8,
    deleted: u64 = 0,
    refusal: ?Error = null,

    fn run(context: ?*anyopaque, tx: *Tx) DbError!void {
        const job: *Compact = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        job.refusal = null;
        var memory: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer memory.deinit();
        var existing: Capture(Message) = .{ .allocator = memory.allocator() };
        try findMessage(tx, job.thread, job.summary.id, &existing);
        if (existing.values.items.len != 0) return job.fail(error.IdempotencyConflict);
        var start: usize = 0;
        while (start < job.sources.len) {
            _ = memory.reset(.retain_capacity);
            const scratch = memory.allocator();
            const end = @min(start + delete_page, job.sources.len);
            const chunk = job.sources[start..end];
            var names: [delete_page][]const u8 = undefined;
            for (chunk, names[0..chunk.len]) |message, *name| name.* = message.id;
            const encoded = try std.json.Stringify.valueAlloc(scratch, names[0..chunk.len], .{});
            var matched: Capture(Message) = .{ .allocator = scratch };
            const dialect = tx.writer.client.dialect;
            const sql = switch (dialect) {
                inline else => |backend| db.bindSql("SELECT " ++ message_columns ++ " FROM memory_messages WHERE " ++ scoped_thread ++
                    " AND id IN (" ++ idSet(backend) ++ ")", backend),
            };
            _ = try tx.execute(sql, &(args(job.thread) ++ [_]db.Value{.{ .text = encoded }}), matched.sink());
            var by_id: std.StringHashMapUnmanaged(Message) = .empty;
            for (matched.values.items) |message| try by_id.put(scratch, message.id, message);
            for (chunk) |source| {
                const stored = by_id.get(source.id) orelse return job.fail(error.CompactionConflict);
                if (stored.at != source.at or !std.mem.eql(u8, stored.role, source.role) or !std.mem.eql(u8, stored.text, source.text))
                    return job.fail(error.CompactionConflict);
            }
            start = end;
        }
        if (try tx.execute(db.bindSql(insert_message, tx.writer.client.dialect), &messageArgs(job.thread, job.summary), null) != 1) return error.Constraint;
        job.deleted = try deleteRows(tx, job.thread, job.ids);
        if (job.deleted != job.ids.len) return error.Constraint;
    }

    fn fail(job: *Compact, refusal: Error) DbError {
        job.refusal = refusal;
        return error.InvalidStatement;
    }
};

fn selectMessages(comptime dialect: db.Dialect) []const u8 {
    const order = if (dialect == .sqlite) "id COLLATE BINARY" else "id COLLATE \"C\"";
    const limit = if (dialect == .sqlite) "?6" else "NULLIF(CAST(?6 AS BIGINT),-1)";
    return "SELECT " ++ message_columns ++ " FROM memory_messages WHERE " ++ scoped_thread ++
        " AND (CAST(?4 AS NUMERIC) IS NULL OR at_ms>?4 OR (at_ms=?4 AND " ++ order ++ ">?5))" ++
        " ORDER BY at_ms," ++ order ++ " LIMIT " ++ limit;
}

fn findMessage(tx: *Tx, id: ThreadRef, message_id: []const u8, found: *Capture(Message)) DbError!void {
    const query = "SELECT " ++ message_columns ++ " FROM memory_messages WHERE " ++ scoped_thread ++ " AND id=?4 LIMIT 1";
    _ = try tx.execute(db.bindSql(query, tx.writer.client.dialect), &(args(id) ++ [_]db.Value{.{ .text = message_id }}), found.sink());
}

fn deleteRows(tx: *Tx, id: ThreadRef, ids: []const []const u8) DbError!u64 {
    const dialect = tx.writer.client.dialect;
    const sql = switch (dialect) {
        inline else => |backend| db.bindSql("DELETE FROM memory_messages WHERE " ++ scoped_thread ++ " AND id IN (" ++ idSet(backend) ++ ")", backend),
    };
    const allocator = tx.writer.allocator;
    var deleted: u64 = 0;
    var start: usize = 0;
    while (start < ids.len) {
        const end = @min(start + delete_page, ids.len);
        const payload = try std.json.Stringify.valueAlloc(allocator, ids[start..end], .{});
        defer allocator.free(payload);
        const count = try tx.execute(sql, &(args(id) ++ [_]db.Value{.{ .text = payload }}), null);
        deleted = std.math.add(u64, deleted, count) catch return error.Schema;
        start = end;
    }
    return deleted;
}

fn idSet(comptime dialect: db.Dialect) []const u8 {
    return if (dialect == .sqlite) "SELECT value FROM json_each(?4)" else "SELECT json_array_elements_text(?4::json)";
}

fn readCount(context: ?*anyopaque, fields: []const db.Field) DbError!void {
    const result: *?u64 = @ptrCast(@alignCast(context orelse return error.Schema));
    if (result.* != null or fields.len != 1) return error.Schema;
    result.* = @intCast(try rows.millis(fields[0].value));
}

fn readStats(context: ?*anyopaque, fields: []const db.Field) DbError!void {
    const result: *?MessageStats = @ptrCast(@alignCast(context orelse return error.Schema));
    if (result.* != null or fields.len != 3) return error.Schema;
    result.* = .{
        .messages = @intCast(try rows.millis(fields[0].value)),
        .code_points = @intCast(try rows.millis(fields[1].value)),
        .bytes = @intCast(try rows.millis(fields[2].value)),
    };
}

fn Capture(comptime T: type) type {
    return struct {
        allocator: Allocator,
        values: std.ArrayList(T) = .empty,

        fn sink(capture: *@This()) db.RowSink {
            return .{ .context = capture, .row = read };
        }

        fn read(context: ?*anyopaque, fields: []const db.Field) DbError!void {
            const capture: *@This() = @ptrCast(@alignCast(context orelse return error.Schema));
            const allocator = capture.allocator;
            const entry = switch (T) {
                Thread => try decodeThread(allocator, fields),
                ThreadRef => if (fields.len == 3) try decodeRef(allocator, fields) else return error.Schema,
                Message => try decodeMessage(allocator, fields),
                else => @compileError("Unsupported memory thread projection"),
            };
            try capture.values.append(allocator, entry);
        }
    };
}

fn decodeRef(allocator: Allocator, fields: []const db.Field) DbError!ThreadRef {
    const thread = try rows.text(fields[0].value);
    const kind = std.meta.stringToEnum(scope.Kind, try rows.text(fields[1].value)) orelse return error.Schema;
    const namespace: scope.Namespace = .{ .kind = kind, .id = try rows.text(fields[2].value) };
    namespace.validate() catch return error.Schema;
    model.requireId(thread) catch return error.Schema;
    return .{ .thread_id = try allocator.dupe(u8, thread), .namespace = .{ .kind = kind, .id = try allocator.dupe(u8, namespace.id) } };
}

fn decodeThread(allocator: Allocator, fields: []const db.Field) DbError!Thread {
    if (fields.len != 7) return error.Schema;
    const identity = try decodeRef(allocator, fields);
    return .{
        .id = identity.thread_id,
        .namespace = identity.namespace,
        .title = if (fields[3].value == .null) null else try allocator.dupe(u8, try rows.text(fields[3].value)),
        .metadata = if (fields[4].value == .null) null else try rows.readJson(allocator, try rows.text(fields[4].value)),
        .created_at_ms = try rows.millis(fields[5].value),
        .updated_at_ms = try rows.millis(fields[6].value),
    };
}

fn decodeMessage(allocator: Allocator, fields: []const db.Field) DbError!Message {
    if (fields.len != 5) return error.Schema;
    const message: Message = .{
        .thread_id = try rows.text(fields[0].value),
        .id = try rows.text(fields[1].value),
        .role = try rows.text(fields[2].value),
        .text = try rows.text(fields[3].value),
        .at = try rows.millis(fields[4].value),
    };
    validateMessage(message, message.thread_id) catch return error.Schema;
    return cloneMessage(allocator, message);
}

fn cloneMessage(allocator: Allocator, message: Message) Allocator.Error!Message {
    return .{
        .thread_id = try allocator.dupe(u8, message.thread_id),
        .id = try allocator.dupe(u8, message.id),
        .role = try allocator.dupe(u8, message.role),
        .text = try allocator.dupe(u8, message.text),
        .at = message.at,
    };
}

fn validateMessage(message: Message, thread_id: []const u8) Error!void {
    try model.requireId(message.thread_id);
    try model.requireId(message.id);
    try model.requireId(message.role);
    if (!model.validTime(message.at) or !std.mem.eql(u8, message.thread_id, thread_id) or !std.unicode.utf8ValidateSlice(message.text))
        return error.InvalidArgument;
}

fn one(comptime T: type, items: []const T) DbError!?T {
    return switch (items.len) {
        0 => null,
        1 => items[0],
        else => error.Schema,
    };
}

fn args(id: ThreadRef) [3]db.Value {
    return .{ .{ .text = @tagName(id.namespace.kind) }, .{ .text = id.namespace.id }, .{ .text = id.thread_id } };
}

fn messageArgs(id: ThreadRef, message: Message) [7]db.Value {
    return args(id) ++ [_]db.Value{ .{ .text = message.id }, .{ .text = message.role }, .{ .text = message.text }, .{ .integer = message.at } };
}

fn optionalText(optional: ?[]const u8) db.Value {
    return if (optional) |text| .{ .text = text } else .null;
}

fn sameOptional(left: ?[]const u8, right: ?[]const u8) bool {
    const encoded = left orelse return right == null;
    return std.mem.eql(u8, encoded, right orelse return false);
}

fn databaseFailure(err: Error) DbError {
    return switch (err) {
        error.Canceled, error.OutOfMemory => |failure| failure,
        else => error.Schema,
    };
}
