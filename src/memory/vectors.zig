//! SQL-backed semantic vectors with bounded per-bank scans and authoritative upserts.
const std = @import("std");
const db = @import("../database.zig");
const scope = @import("namespace.zig");
const model = @import("model.zig");
const fts = @import("fts.zig");
const bytes = @import("vector_bytes.zig");
const search = @import("search.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Error = model.Error;
const DbError = db.DatabaseError;
const Tx = db.Transaction;

pub const page_size = 64;
const columns = "record_kind,record_id,namespace_kind,namespace_id,embedding_model,content_digest,dimensions,vector_bytes,updated_at_ms";
const model_scope = "namespace_kind=?1 AND namespace_id=?2 AND embedding_model=?3";

pub const Vector = struct {
    bank: []const u8,
    record_kind: search.Kind,
    record_id: []const u8,
    model: []const u8,
    content_digest: []const u8,
    dimensions: usize,
    vector: []const f32,
    updated_at_ms: i64,
};

pub const Upsert = struct {
    bank: []const u8,
    record_kind: search.Kind,
    record_id: []const u8,
    model: []const u8,
    content_digest: []const u8,
    /// Authoritative searchable text. Direct vectors without text use timestamp ordering.
    text: ?[]const u8 = null,
    dimensions: usize,
    vector: []const f64,
    updated_at_ms: i64,
};

pub const Sink = struct {
    context: ?*anyopaque,
    /// The page and its values borrow the scope of this call.
    receive: *const fn (?*anyopaque, Io, []const Vector) Error!void,
};

pub const Service = struct {
    context: ?*const anyopaque,
    scan: *const fn (?*const anyopaque, Allocator, Io, []const []const u8, []const u8, Sink) Error!void,
    upsert: *const fn (?*const anyopaque, Allocator, Io, Upsert) Error!void,
};

pub const Store = struct {
    writer: *db.DurableWriter,
    authority: scope.Authority,

    pub fn service(store: *const Store) Service {
        return .{ .context = store, .scan = runScan, .upsert = runUpsert };
    }

    fn runScan(context: ?*const anyopaque, allocator: Allocator, io: Io, banks: []const []const u8, embedding: []const u8, sink: Sink) Error!void {
        const store: *const Store = @ptrCast(@alignCast(context orelse return error.Store));
        try io.checkCancel();
        try store.scan(allocator, banks, embedding, sink);
    }

    fn runUpsert(context: ?*const anyopaque, allocator: Allocator, io: Io, input: Upsert) Error!void {
        const store: *const Store = @ptrCast(@alignCast(context orelse return error.Store));
        try io.checkCancel();
        _ = try store.upsert(allocator, input);
    }

    pub fn scan(store: Store, allocator: Allocator, banks: []const []const u8, embedding: []const u8, sink: Sink) Error!void {
        try model.requireId(embedding);
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        for (try scope.resolveBanks(memory.allocator(), banks)) |bank| {
            _ = try model.admitNamespace(store.authority, allocator, store.writer.io, .{ .namespace = bank.namespace }, .read);
            try store.scanBank(allocator, bank, embedding, sink);
        }
    }

    fn scanBank(store: Store, allocator: Allocator, bank: scope.Resolved, embedding: []const u8, sink: Sink) Error!void {
        const dialect = store.writer.client.dialect;
        const owner: [3]db.Value = .{ .{ .text = @tagName(bank.namespace.kind) }, .{ .text = bank.namespace.id }, .{ .text = embedding } };
        const bounds_query = db.bindSql("SELECT COALESCE(MAX(rowid),0),COUNT(*) FROM memory_vectors WHERE " ++ model_scope, dialect);
        var opening: ?Bounds = null;
        store.writer.query(bounds_query, &owner, .{ .context = &opening, .row = Bounds.read }) catch |err| return model.fromDatabase(err);
        const bounds = opening orelse return error.Store;
        const statement = switch (dialect) {
            inline else => |backend| db.bindSql(pageQuery(backend), backend),
        };

        var remaining = bounds.count;
        var cursor: ?search.Record = null;
        var cursor_id: ?[]u8 = null;
        defer if (cursor_id) |owned| allocator.free(owned);
        while (remaining != 0) {
            try store.writer.io.checkCancel();
            var memory: std.heap.ArenaAllocator = .init(allocator);
            defer memory.deinit();
            const requested = @min(page_size, remaining);
            const args = owner ++ [_]db.Value{
                if (cursor) |previous| .{ .text = @tagName(previous.kind) } else .null,
                if (cursor) |previous| .{ .text = previous.id } else .null,
                .{ .integer = bounds.upper },
                .{ .integer = requested },
            };
            var page: Page = .{ .arena = memory.allocator(), .bank = bank, .model = embedding, .limit = @intCast(requested) };
            store.writer.query(statement, &args, .{ .context = &page, .row = Page.read }) catch |err| return model.fromDatabase(err);
            if (page.items.items.len == 0) return;
            try sink.receive(sink.context, store.writer.io, page.items.items);

            if (page.items.items.len < requested) return;
            remaining -= @intCast(page.items.items.len);
            if (remaining == 0) return;
            const last = page.items.items[page.items.items.len - 1];
            if (cursor) |previous| {
                if (last.record_kind == previous.kind and std.mem.eql(u8, last.record_id, previous.id)) return error.Store;
            }
            const id = try allocator.dupe(u8, last.record_id);
            if (cursor_id) |owned| allocator.free(owned);
            cursor_id = id;
            cursor = .{ .kind = last.record_kind, .id = id };
        }
    }

    /// False means a newer vector or a changed authoritative row won the race.
    pub fn upsert(store: Store, allocator: Allocator, input: Upsert) Error!bool {
        try model.requireId(input.record_id);
        try model.requireId(input.model);
        try model.requireId(input.content_digest);
        if (input.dimensions != input.vector.len or !model.validTime(input.updated_at_ms)) return error.InvalidArgument;
        if (input.text) |text| if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidArgument;
        const namespace = try model.admitNamespace(store.authority, allocator, store.writer.io, .{ .bank = input.bank }, .write);
        const data = try bytes.encode(allocator, input.vector);
        defer allocator.free(data);
        var pass: Write = .{ .namespace = namespace, .input = input, .data = data };
        store.writer.write(.{ .context = &pass, .run = Write.run }) catch |err| return model.fromDatabase(err);
        return pass.stored;
    }
};

const Bounds = struct {
    upper: i64,
    count: i64,

    fn read(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const result: *?Bounds = @ptrCast(@alignCast(context orelse return error.Schema));
        if (result.* != null or fields.len != 2 or fields[0].value != .integer or fields[1].value != .integer)
            return error.Schema;
        const upper = fields[0].value.integer;
        const count = fields[1].value.integer;
        if (@abs(upper) > model.max_safe_integer or !model.validTime(count)) return error.Schema;
        result.* = .{ .upper = upper, .count = count };
    }
};

const Page = struct {
    arena: Allocator,
    bank: scope.Resolved,
    model: []const u8,
    limit: usize,
    items: std.ArrayList(Vector) = .empty,

    fn read(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const page: *Page = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 9 or page.items.items.len == page.limit) return error.Schema;
        for (fields[0..6]) |field| if (field.value != .text) return error.Schema;
        if (!std.mem.eql(u8, fields[2].value.text, @tagName(page.bank.namespace.kind)) or
            !std.mem.eql(u8, fields[3].value.text, page.bank.namespace.id) or
            !std.mem.eql(u8, fields[4].value.text, page.model)) return error.Schema;
        const kind = std.meta.stringToEnum(search.Kind, fields[0].value.text) orelse return error.Schema;
        const id = fields[1].value.text;
        const digest = fields[5].value.text;
        model.requireId(id) catch return error.Schema;
        model.requireId(digest) catch return error.Schema;
        if (fields[6].value != .integer or fields[7].value != .blob or fields[8].value != .integer) return error.Schema;
        const dimensions = fields[6].value.integer;
        const time = fields[8].value.integer;
        if (dimensions < 1 or dimensions > bytes.maximum_dimensions or !model.validTime(time)) return error.Schema;
        const vector = bytes.decode(page.arena, @intCast(dimensions), fields[7].value.blob) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.Schema,
        };
        try page.items.append(page.arena, .{
            .bank = page.bank.bank,
            .record_kind = kind,
            .record_id = try page.arena.dupe(u8, id),
            .model = page.model,
            .content_digest = try page.arena.dupe(u8, digest),
            .dimensions = @intCast(dimensions),
            .vector = vector,
            .updated_at_ms = time,
        });
    }
};

fn pageQuery(comptime dialect: db.Dialect) []const u8 {
    const empty = if (dialect == .sqlite) "X''" else "decode('', 'hex')";
    return "SELECT record_kind,record_id,namespace_kind,namespace_id,embedding_model,content_digest,dimensions," ++
        "CASE WHEN length(vector_bytes)<=262144 THEN vector_bytes ELSE " ++ empty ++ " END,updated_at_ms FROM memory_vectors WHERE " ++
        model_scope ++ " AND rowid<=?6 AND (CAST(?4 AS TEXT) IS NULL OR (record_kind,record_id)>(?4,?5))" ++
        " ORDER BY record_kind,record_id LIMIT ?7";
}

const Write = struct {
    namespace: scope.Namespace,
    input: Upsert,
    data: []const u8,
    stored: bool = false,

    fn run(context: ?*anyopaque, tx: *Tx) DbError!void {
        const write: *Write = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const input = write.input;
        const args: [9]db.Value = .{
            .{ .text = @tagName(input.record_kind) },    .{ .text = input.record_id },
            .{ .text = @tagName(write.namespace.kind) }, .{ .text = write.namespace.id },
            .{ .text = input.model },                    .{ .text = input.content_digest },
            .{ .integer = @intCast(input.dimensions) },  .{ .blob = write.data },
            .{ .integer = input.updated_at_ms },
        };
        const dialect = tx.writer.client.dialect;
        const changed = if (input.text) |text| changed: {
            const statement = switch (input.record_kind) {
                .note => db.bindSql(upsertQuery(note_current, note_current), dialect),
                .fact => switch (dialect) {
                    inline else => |backend| {
                        const expression = comptime "EXISTS (SELECT 1 FROM memory_facts WHERE " ++
                            "fact_key=?2 AND namespace_kind=?3 AND namespace_id=?4 AND (" ++ fts.searchableExpression(backend) ++ ")=?10)";
                        break :changed try tx.execute(db.bindSql(upsertQuery(expression, expression), backend), &(args ++ [_]db.Value{.{ .text = text }}), null);
                    },
                },
            };
            break :changed try tx.execute(statement, &(args ++ [_]db.Value{.{ .text = text }}), null);
        } else try tx.execute(db.bindSql(upsertQuery("1=1", "excluded.updated_at_ms>=memory_vectors.updated_at_ms"), dialect), &args, null);
        if (changed > 1) return error.Schema;
        write.stored = changed == 1;
    }
};

const note_current = "EXISTS (SELECT 1 FROM memory_notes WHERE id=?2 AND namespace_kind=?3 AND namespace_id=?4 AND text=?10)";

fn upsertQuery(comptime source_guard: []const u8, comptime revision_guard: []const u8) []const u8 {
    return "INSERT INTO memory_vectors (" ++ columns ++ ") SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE " ++ source_guard ++
        " ON CONFLICT(namespace_kind,namespace_id,record_kind,record_id,embedding_model) DO UPDATE SET " ++
        "content_digest=excluded.content_digest,dimensions=excluded.dimensions,vector_bytes=excluded.vector_bytes,updated_at_ms=excluded.updated_at_ms WHERE " ++
        revision_guard;
}
