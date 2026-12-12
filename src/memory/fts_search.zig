//! Stable ranked FTS pages resolved against authoritative memory rows.
const std = @import("std");
const instrument = @import("instrument.zig");
const db = @import("../database.zig");
const fts = @import("fts.zig");
const scope = @import("namespace.zig");
const model = @import("model.zig");
const search = @import("search.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Tx = db.Transaction;
const DbError = db.DatabaseError;
const Error = model.Error;
const page_size = 512;

pub const Input = struct {
    namespace: scope.Input,
    query: []const u8,
    prefix: ?[]const u8 = null,
    status: model.StatusFilter = .{ .one = .accepted },
    include_superseded: bool = false,
    tag_groups: []const scope.TagGroup = &.{},
    limit: usize = 20,
    records: ?[]const search.Record = null,
};
pub const Ranked = struct { row: search.Row, rank: u64, score: f64 };
pub const Output = model.Owned([]const Ranked);

pub const Reader = struct {
    context: ?*const anyopaque,
    read: *const fn (?*const anyopaque, Allocator, Io, Input) Error!Output,
};

pub const Store = struct {
    search: search.Store,

    pub fn service(store: *const Store) Reader {
        return .{ .context = store, .read = invoke };
    }

    fn invoke(context: ?*const anyopaque, allocator: Allocator, io: Io, input: Input) Error!Output {
        const store: *const Store = @ptrCast(@alignCast(context orelse return error.Store));
        try io.checkCancel();
        return store.searchFts(allocator, input);
    }

    pub fn searchFts(store: Store, allocator: Allocator, input: Input) Error!Output {
        return instrument.invoke(store.search.observer, store.search.notes.writer.io, .searchFts, instrument.Attributes.input(input.namespace, input.limit), searchFtsImpl, .{ store, allocator, input });
    }

    fn searchFtsImpl(store: Store, allocator: Allocator, input: Input) Error!Output {
        const writer = store.search.notes.writer;
        if (writer != store.search.facts.writer) return error.Store;
        if (input.limit > model.max_safe_integer) return error.InvalidArgument;
        if (input.prefix) |prefix| if (!scope.validText(prefix)) return error.InvalidArgument;
        const namespace = try model.admitNamespace(store.search.notes.authority, allocator, writer.io, input.namespace, .read);
        if (input.records) |records| for (records) |record| try model.requireId(record.id);

        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const scratch = memory.allocator();
        const terms = try splitTerms(scratch, input.query);
        const query = switch (writer.client.dialect) {
            .sqlite => try quoteTerms(scratch, terms),
            .postgres => try std.json.Stringify.valueAlloc(scratch, terms, .{}),
        };
        const bank = switch (input.namespace) {
            .bank => |spelling| spelling,
            .namespace => try scope.bankForNamespace(scratch, namespace),
        };
        const arena = try model.newArena(allocator);
        errdefer model.release(arena);
        var pass: Pass = .{
            .store = store,
            .namespace = namespace,
            .input = input,
            .bank = bank,
            .query = query,
            .has_terms = terms.len != 0,
            .arena = arena,
        };
        const body: db.Body = .{ .context = &pass, .run = Pass.run };
        const read = if (writer.client.read_only) writer.readSnapshot(body) else writer.write(body);
        read catch |err| {
            if (err == error.InvalidStatement) if (pass.refusal) |refusal| return refusal;
            return model.fromDatabase(err);
        };
        return .{ .arena = arena, .value = pass.results };
    }
};

pub fn literalFtsQuery(allocator: Allocator, query: []const u8) Error![]const u8 {
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    return quoteTerms(allocator, try splitTerms(memory.allocator(), query));
}

fn splitTerms(allocator: Allocator, query: []const u8) Error![]const []const u8 {
    const view = std.unicode.Utf8View.init(query) catch return error.InvalidArgument;
    var terms: std.ArrayList([]const u8) = .empty;
    defer terms.deinit(allocator);
    var cursor = view.iterator();
    var start: ?usize = null;
    while (true) {
        const offset = cursor.i;
        const point = cursor.nextCodepoint() orelse break;
        if (point != 0 and !whitespace(point)) {
            if (start == null) start = offset;
            continue;
        }
        if (start) |first| try terms.append(allocator, query[first..offset]);
        start = null;
    }
    if (start) |first| try terms.append(allocator, query[first..]);
    return terms.toOwnedSlice(allocator);
}

fn whitespace(point: u21) bool {
    return switch (point) {
        9...13, ' ', 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

fn quoteTerms(allocator: Allocator, terms: []const []const u8) Allocator.Error![]const u8 {
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(allocator);
    for (terms, 0..) |term, index| {
        if (index != 0) try output.append(allocator, ' ');
        try output.append(allocator, '"');
        for (term) |byte| {
            if (byte == '"') try output.append(allocator, '"');
            try output.append(allocator, byte);
        }
        try output.append(allocator, '"');
    }
    return output.toOwnedSlice(allocator);
}

const Match = struct { record: search.Record, raw: f64 };

const Matches = struct {
    arena: Allocator,
    rows: std.ArrayList(Match) = .empty,

    fn read(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const capture: *@This() = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 3 or fields[0].value != .text or fields[1].value != .text or capture.rows.items.len == page_size)
            return error.Schema;
        const id = fields[0].value.text;
        model.requireId(id) catch return error.Schema;
        const kind = std.meta.stringToEnum(search.Kind, fields[1].value.text) orelse return error.Schema;
        const rank = switch (fields[2].value) {
            .integer => |number| @as(f64, @floatFromInt(number)),
            .real => |number| number,
            else => return error.Schema,
        };
        if (!std.math.isFinite(rank)) return error.Schema;
        try capture.rows.append(capture.arena, .{ .record = .{ .kind = kind, .id = try capture.arena.dupe(u8, id) }, .raw = rank });
    }
};

const RowMap = std.StringHashMapUnmanaged(search.Row);
const IdSet = std.StringHashMapUnmanaged(void);
const Pass = struct {
    store: Store,
    namespace: scope.Namespace,
    input: Input,
    bank: []const u8,
    query: []const u8,
    has_terms: bool,
    arena: *std.heap.ArenaAllocator,
    results: []const Ranked = &.{},
    refusal: ?Error = null,

    fn run(context: ?*anyopaque, tx: *Tx) DbError!void {
        const pass: *Pass = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        _ = pass.arena.reset(.free_all);
        pass.results = &.{};
        pass.refusal = null;
        if (!try fts.enabled(tx, pass.namespace.kind)) return pass.refuse(error.FtsNotEnabled);
        if (!pass.has_terms or pass.input.limit == 0 or (pass.input.records != null and pass.input.records.?.len == 0)) return;

        const arena = pass.arena.allocator();
        const bank = try arena.dupe(u8, pass.bank);
        const namespace: scope.Namespace = .{ .kind = pass.namespace.kind, .id = try arena.dupe(u8, pass.namespace.id) };
        var selected: std.ArrayList(Ranked) = .empty;
        var allowed = [2]IdSet{ .empty, .empty };
        if (pass.input.records) |records| for (records) |record| try allowed[@backingInt(record.kind)].put(arena, record.id, {});
        const statement = switch (pass.namespace.kind) {
            inline else => |kind| matchQuery(tx.writer.client.dialect, kind),
        };
        var last_rank: ?f64 = null;
        var rank: u64 = 0;
        var offset: i64 = 0;
        var memory: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer memory.deinit();
        while (selected.items.len < pass.input.limit) {
            _ = memory.reset(.retain_capacity);
            const scratch = memory.allocator();
            var matches: Matches = .{ .arena = scratch };
            _ = try tx.execute(statement, &.{
                .{ .text = pass.query },
                .{ .text = pass.namespace.id },
                .{ .integer = page_size },
                .{ .integer = offset },
            }, .{ .context = &matches, .row = Matches.read });

            var keys: std.ArrayList(search.Record) = .empty;
            for (matches.rows.items) |match| {
                if (pass.input.records == null or allowed[@backingInt(match.record.kind)].contains(match.record.id))
                    try keys.append(scratch, match.record);
            }
            if (keys.items.len != 0) {
                var authoritative = pass.store.search.searchRowsInTransaction(tx.writer.allocator, .{
                    .namespace = .{ .namespace = pass.namespace },
                    .records = keys.items,
                    .prefix = pass.input.prefix,
                    .tag_groups = pass.input.tag_groups,
                    .status = pass.input.status,
                    .include_superseded = pass.input.include_superseded,
                }, tx) catch |err| switch (err) {
                    error.Canceled, error.OutOfMemory => |failure| return failure,
                    else => return pass.refuse(err),
                };
                defer authoritative.deinit();
                var visible = [2]RowMap{ .empty, .empty };
                for (authoritative.value) |row| try visible[@backingInt(row.kind)].put(scratch, row.id, row);
                for (matches.rows.items) |match| {
                    const row = visible[@backingInt(match.record.kind)].get(match.record.id) orelse continue;
                    if (last_rank == null or last_rank.? != match.raw) rank += 1;
                    last_rank = match.raw;
                    try selected.append(arena, .{
                        .row = try cloneRow(arena, row, namespace, bank),
                        .rank = rank,
                        .score = 1 / @as(f64, @floatFromInt(rank)),
                    });
                    if (selected.items.len == pass.input.limit) break;
                }
            }
            if (matches.rows.items.len < page_size) break;
            offset = std.math.add(i64, offset, @intCast(matches.rows.items.len)) catch return error.Schema;
            if (!model.validTime(offset)) return error.Schema;
        }
        pass.results = selected.items;
    }

    fn refuse(pass: *Pass, err: Error) DbError {
        pass.refusal = err;
        return error.InvalidStatement;
    }
};

fn cloneRow(allocator: Allocator, row: search.Row, namespace: scope.Namespace, bank: []const u8) Allocator.Error!search.Row {
    const tags = try allocator.alloc([]const u8, row.tags.len);
    for (row.tags, tags) |tag, *target| target.* = try allocator.dupe(u8, tag);
    const id = try allocator.dupe(u8, row.id);
    return .{
        .namespace = namespace,
        .bank = bank,
        .id = id,
        .kind = row.kind,
        .key = id,
        .text = try allocator.dupe(u8, row.text),
        .tags = tags,
        .updated_at_ms = row.updated_at_ms,
        .status = row.status,
    };
}

fn matchQuery(dialect: db.Dialect, comptime kind: scope.Kind) []const u8 {
    const table = "memory_fts_" ++ @tagName(kind);
    const words = comptime fts.postgresWords("term");
    return switch (dialect) {
        .sqlite => "SELECT record_id,record_kind,bm25(" ++ table ++ ") AS rank FROM " ++ table ++
            " WHERE " ++ table ++ " MATCH ?1 AND namespace_id=?2 ORDER BY rank,record_id LIMIT ?3 OFFSET ?4",
        .postgres => "WITH phrases AS (SELECT phraseto_tsquery('simple'," ++ words ++
            ") AS phrase, position FROM json_array_elements_text($1::json) WITH ORDINALITY AS terms(term,position))," ++
            " combined AS (SELECT COALESCE(string_agg('(' || phrase::text || ')',' & ' ORDER BY position) " ++
            "FILTER (WHERE numnode(phrase)>0),'')::tsquery AS query FROM phrases)" ++
            " SELECT record_id,record_kind,-ts_rank(search,query) AS rank FROM " ++ table ++
            " CROSS JOIN combined WHERE search @@ query AND namespace_id=$2 ORDER BY rank,record_id LIMIT $3 OFFSET $4",
    };
}

test "literal SQLite full-text queries quote operators, NUL and Unicode whitespace" {
    const allocator = std.testing.allocator;
    const query = try literalFtsQuery(allocator, "  abc\x00OR   \"quoted\"\u{feff}col:word*");
    defer allocator.free(query);
    try std.testing.expectEqualStrings("\"abc\" \"OR\" \"\"\"quoted\"\"\" \"col:word*\"", query);
}
