//! Namespace-authorized, transactional note operations over an injected SQL writer.
const std = @import("std");
const instrument = @import("instrument.zig");
const db = @import("../database.zig");
const canonical = @import("../canonical.zig");
const resource = @import("../capability/resource.zig");
const model = @import("model.zig");
const scope = @import("namespace.zig");
const rows = @import("row.zig");

const Allocator = std.mem.Allocator;
const by_id = "namespace_kind = ?1 AND namespace_id = ?2 AND id = ?3";
const select_note = "SELECT " ++ rows.columns ++ " FROM memory_notes WHERE " ++ by_id ++ " LIMIT 1";
const insert_note = "INSERT INTO memory_notes " ++
    "(namespace_kind, namespace_id, id, text, tags_json, provenance_json, status, created_at_ms) " ++
    "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT (namespace_kind, namespace_id, id) DO NOTHING";
const insert_edge = "INSERT INTO memory_note_supersedes " ++
    "(namespace_kind, namespace_id, superseder_id, target_id, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5) " ++
    "ON CONFLICT (namespace_kind, namespace_id, superseder_id, target_id) DO NOTHING";

pub const Clock = model.Clock;
pub const Cursor = struct { ms: i64, id: []const u8 };
pub const ReadOptions = struct { newest_first: bool = false, after: ?Cursor = null, transaction: ?*db.Transaction = null };

pub const Index = struct {
    context: ?*anyopaque,
    /// Updates the host's derived index inside the note creation transaction.
    insert: *const fn (?*anyopaque, *db.Transaction, model.Note) db.DatabaseError!void,
};

pub const Store = struct {
    observer: ?instrument.Observer = null,
    writer: *db.DurableWriter,
    authority: scope.Authority,
    clock: Clock,
    index: ?Index = null,

    pub fn getNote(store: Store, allocator: Allocator, input: model.GetNoteInput) model.Error!?model.OwnedNote {
        return instrument.invoke(store.observer, store.writer.io, .getNote, instrument.Attributes.input(input.namespace, null), getNoteImpl, .{ store, allocator, input });
    }

    fn getNoteImpl(store: Store, allocator: Allocator, input: model.GetNoteInput) model.Error!?model.OwnedNote {
        const namespace = try store.admit(allocator, input.namespace, .read);
        try model.requireId(input.id);
        const arena = try model.newArena(allocator);
        var transfer = false;
        defer if (!transfer) model.release(arena);
        var capture: One = .{ .arena = arena.allocator(), .namespace = namespace };
        store.writer.query(db.bindSql(select_note, store.writer.client.dialect), &idArgs(namespace, input.id), capture.sink()) catch |err|
            return capture.refusal orelse model.fromDatabase(err);
        const note = capture.note orelse return null;
        transfer = true;
        return .{ .arena = arena, .value = note };
    }

    pub fn putNote(store: Store, allocator: Allocator, input: model.PutNoteInput) model.Error!model.OwnedNote {
        return instrument.invoke(store.observer, store.writer.io, .putNote, instrument.Attributes.input(input.namespace, null), putNoteImpl, .{ store, allocator, input });
    }

    fn putNoteImpl(store: Store, allocator: Allocator, input: model.PutNoteInput) model.Error!model.OwnedNote {
        const namespace = try store.admit(allocator, input.namespace, .write);
        try model.requireId(input.id);
        if (!std.unicode.utf8ValidateSlice(input.text)) return error.InvalidArgument;
        try scope.validateTags(input.tags);
        if (input.provenance != .object and input.provenance != .array) return error.InvalidArgument;

        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const temp = scratch.allocator();
        const tags = try std.json.Stringify.valueAlloc(temp, input.tags, .{});
        const provenance = canonical.serialize(temp, input.provenance) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidArgument,
        };
        const targets = try normalizeTargets(temp, input.id, input.supersedes);
        const time = try store.now();
        const storage = try model.newArena(allocator);
        errdefer model.release(storage);
        var job: PutJob = .{
            .store = store,
            .namespace = namespace,
            .id = input.id,
            .text = input.text,
            .tags_json = tags,
            .provenance_json = provenance,
            .status = input.status,
            .targets = targets,
            .time = time,
            .storage = storage,
        };
        store.writer.write(.{ .context = &job, .run = PutJob.run }) catch |err| return writeFailure(err, job.refusal);
        const note = job.note orelse return error.Store;
        return .{ .arena = storage, .value = note };
    }

    pub fn setNoteStatus(store: Store, allocator: Allocator, input: model.SetNoteStatusInput) model.Error!void {
        return instrument.invoke(store.observer, store.writer.io, .setNoteStatus, instrument.Attributes.input(input.namespace, null), setNoteStatusImpl, .{ store, allocator, input });
    }

    fn setNoteStatusImpl(store: Store, allocator: Allocator, input: model.SetNoteStatusInput) model.Error!void {
        const namespace = try store.admit(allocator, input.namespace, .write);
        try model.requireId(input.id);
        if (input.accepted_todo) |todo| {
            try model.requireId(todo);
            if (input.status != .accepted) return error.InvalidArgument;
        }
        var job: StatusJob = .{
            .allocator = allocator,
            .namespace = namespace,
            .id = input.id,
            .status = input.status,
            .todo = input.accepted_todo,
            .time = try store.now(),
        };
        store.writer.write(.{ .context = &job, .run = StatusJob.run }) catch |err|
            return writeFailure(err, job.refusal);
    }

    pub fn supersede(store: Store, allocator: Allocator, input: model.SupersedeInput) model.Error!void {
        return instrument.invoke(store.observer, store.writer.io, .supersede, instrument.Attributes.input(input.namespace, null), supersedeImpl, .{ store, allocator, input });
    }

    fn supersedeImpl(store: Store, allocator: Allocator, input: model.SupersedeInput) model.Error!void {
        const namespace = try store.admit(allocator, input.namespace, .write);
        try model.requireId(input.superseder_id);
        try model.requireId(input.target_id);
        if (std.mem.eql(u8, input.superseder_id, input.target_id)) return error.SupersedeConflict;
        var job: EdgeJob = .{
            .namespace = namespace,
            .source = input.superseder_id,
            .target = input.target_id,
            .time = try store.now(),
        };
        store.writer.write(.{ .context = &job, .run = EdgeJob.run }) catch |err|
            return writeFailure(err, job.refusal);
    }

    pub fn listNotes(store: Store, allocator: Allocator, input: model.ListNotesInput) model.Error!model.OwnedNotes {
        return instrument.invoke(store.observer, store.writer.io, .listNotes, instrument.Attributes.input(input.namespace, input.limit), listNotesImpl, .{ store, allocator, input });
    }

    fn listNotesImpl(store: Store, allocator: Allocator, input: model.ListNotesInput) model.Error!model.OwnedNotes {
        return store.readNotes(allocator, input, .{});
    }

    pub fn readNotes(store: Store, allocator: Allocator, input: model.ListNotesInput, options: ReadOptions) model.Error!model.OwnedNotes {
        const namespace = try store.admit(allocator, input.namespace, .read);
        if (input.prefix) |prefix| if (!scope.validText(prefix)) return error.InvalidArgument;
        if (input.limit) |limit| if (limit > model.max_safe_integer) return error.InvalidArgument;
        if (options.after) |after| {
            if (!options.newest_first or !model.validTime(after.ms)) return error.InvalidArgument;
            try model.requireId(after.id);
        }
        const arena = try model.newArena(allocator);
        errdefer model.release(arena);
        const mask = statusMask(input.status);
        if (input.limit == 0 or mask == 0 or (input.ids != null and input.ids.?.len == 0))
            return .{ .arena = arena, .value = &.{} };
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const ids = if (input.ids) |requested| value: {
            for (requested) |id| if (!scope.validText(id)) return error.InvalidArgument;
            break :value try std.json.Stringify.valueAlloc(allocator, requested, .{});
        } else null;
        defer if (ids) |bytes| allocator.free(bytes);
        var reader: ListRows = .{
            .arena = arena.allocator(),
            .scratch = &scratch,
            .namespace = namespace,
            .groups = input.tag_groups,
            .limit = input.limit,
        };
        const paged = input.limit != null and input.tag_groups.len != 0;
        const row_limit: ?usize = if (paged) @min(256, @max(64, input.limit.?)) else input.limit;
        reader.page_size = if (paged) row_limit else null;
        const statement = switch (store.writer.client.dialect) {
            inline else => |dialect| if (options.newest_first)
                db.bindSql(selectNotes(dialect, true), dialect)
            else
                db.bindSql(selectNotes(dialect, false), dialect),
        };
        var cursor = options.after;
        while (true) {
            reader.count = 0;
            reader.next = null;
            const args = [_]db.Value{
                .{ .text = @tagName(namespace.kind) },
                .{ .text = namespace.id },
                textValue(input.prefix),
                .{ .integer = mask },
                .{ .integer = @intFromBool(input.include_superseded) },
                if (cursor) |key| .{ .integer = key.ms } else .null,
                if (cursor) |key| .{ .text = key.id } else .null,
                .{ .integer = if (row_limit) |limit| @intCast(limit) else -1 },
                textValue(ids),
            };
            store.writer.queryScoped(options.transaction, statement, &args, .{ .context = &reader, .row = ListRows.read }) catch |err|
                return reader.refusal orelse model.fromDatabase(err);
            if (reader.reachedLimit()) break;
            cursor = reader.next orelse break;
        }
        return .{ .arena = arena, .value = reader.notes.items };
    }

    fn admit(store: Store, allocator: Allocator, input: scope.Input, access: scope.Access) model.Error!scope.Namespace {
        return model.admitNamespace(store.authority, allocator, store.writer.io, input, access);
    }

    fn now(store: Store) model.Error!i64 {
        return store.clock.sample(store.writer.io);
    }
};

fn idArgs(namespace: scope.Namespace, id: []const u8) [3]db.Value {
    return .{ .{ .text = @tagName(namespace.kind) }, .{ .text = namespace.id }, .{ .text = id } };
}

fn textValue(text: ?[]const u8) db.Value {
    return if (text) |value| .{ .text = value } else .null;
}

fn writeFailure(err: db.DatabaseError, refusal: ?model.Error) model.Error {
    if (err == error.InvalidStatement) if (refusal) |rejected| return rejected;
    return model.fromDatabase(err);
}

const One = struct {
    arena: Allocator,
    namespace: scope.Namespace,
    note: ?model.Note = null,
    tags_json: ?[]const u8 = null,
    refusal: ?model.Error = null,

    fn sink(one: *One) db.RowSink {
        return .{ .context = one, .row = read };
    }

    fn read(ctx: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const one: *One = @ptrCast(@alignCast(ctx orelse return error.Schema));
        const row = try rows.Row.fromFields(fields);
        if (one.note != null or !one.namespace.eql(row.namespace)) return error.Schema;
        const tags = row.tags(one.arena) catch |err| switch (err) {
            error.InvalidTag => {
                one.refusal = error.InvalidTag;
                return error.InvalidStatement;
            },
            else => |db_error| return db_error,
        };
        one.note = try row.snapshot(one.arena, tags);
        one.tags_json = try one.arena.dupe(u8, row.tags_json);
    }
};

const PutJob = struct {
    store: Store,
    namespace: scope.Namespace,
    id: []const u8,
    text: []const u8,
    tags_json: []const u8,
    provenance_json: []const u8,
    status: model.NoteStatus,
    targets: []const []const u8,
    time: i64,
    storage: *std.heap.ArenaAllocator,
    note: ?model.Note = null,
    refusal: ?model.Error = null,

    fn run(ctx: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const job: *PutJob = @ptrCast(@alignCast(ctx orelse return error.InvalidStatement));
        job.note = null;
        job.refusal = null;
        _ = job.storage.reset(.free_all);
        const arena = job.storage.allocator();
        const dialect = tx.writer.client.dialect;
        const args = idArgs(job.namespace, job.id);
        const created = try tx.execute(db.bindSql(insert_note, dialect), &(args ++ [_]db.Value{
            .{ .text = job.text },
            .{ .text = job.tags_json },
            .{ .text = job.provenance_json },
            .{ .text = @tagName(job.status) },
            .{ .integer = job.time },
        }), null) > 0;
        var capture: One = .{ .arena = arena, .namespace = job.namespace };
        _ = tx.execute(db.bindSql(select_note, dialect), &args, capture.sink()) catch |err| {
            job.refusal = capture.refusal;
            return err;
        };
        const existing = capture.note orelse return error.Schema;
        if (created) {
            for (job.targets) |target| {
                if (!try exists(tx, job.namespace, target)) return job.conflict();
                try persistEdge(tx, job.namespace, job.id, target, job.time);
            }
            if (job.store.index) |index| try index.insert(index.context, tx, existing);
        } else {
            const provenance = canonical.serialize(arena, existing.provenance) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Schema,
            };
            if (!std.mem.eql(u8, existing.text, job.text) or
                !std.mem.eql(u8, capture.tags_json orelse return error.Schema, job.tags_json) or
                !std.mem.eql(u8, provenance, job.provenance_json)) return job.conflict();
            var persisted: Matches = .{ .values = job.targets };
            const statement = "SELECT target_id FROM memory_note_supersedes WHERE " ++
                "namespace_kind = ?1 AND namespace_id = ?2 AND superseder_id = ?3";
            _ = try tx.execute(db.bindSql(statement, dialect), &args, .{
                .context = &persisted,
                .row = Matches.read,
            });
            if (!persisted.ok or persisted.count != job.targets.len) return job.conflict();
        }
        job.note = existing;
    }

    fn conflict(job: *PutJob) db.DatabaseError {
        job.refusal = error.SupersedeConflict;
        return error.InvalidStatement;
    }
};

const StatusJob = struct {
    allocator: Allocator,
    namespace: scope.Namespace,
    id: []const u8,
    status: model.NoteStatus,
    todo: ?[]const u8,
    time: i64,
    refusal: ?model.Error = null,

    fn run(ctx: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const job: *StatusJob = @ptrCast(@alignCast(ctx orelse return error.InvalidStatement));
        job.refusal = null;
        var scratch: std.heap.ArenaAllocator = .init(job.allocator);
        defer scratch.deinit();
        var capture: StatusRow = .{ .arena = scratch.allocator() };
        const args = idArgs(job.namespace, job.id);
        const select = "SELECT status, status_at_ms, accepted_todo FROM memory_notes WHERE " ++ by_id;
        const dialect = tx.writer.client.dialect;
        const statement = if (dialect == .sqlite) select else db.bindSql(select ++ " FOR UPDATE", .postgres);
        _ = try tx.execute(statement, &args, .{
            .context = &capture,
            .row = StatusRow.read,
        });
        const status = capture.status orelse {
            job.refusal = error.NotFound;
            return error.InvalidStatement;
        };
        if (capture.todo) |current| {
            if (job.status != .accepted or (job.todo != null and !std.mem.eql(u8, current, job.todo.?))) {
                job.refusal = error.IdempotencyConflict;
                return error.InvalidStatement;
            }
        }
        if (status == job.status and (job.todo == null or eqlOptional(job.todo, capture.todo))) return;
        const status_at = if (status == job.status) capture.status_at else job.time;
        const changes = try tx.execute(
            db.bindSql("UPDATE memory_notes SET status = ?4, status_at_ms = ?5, accepted_todo = ?6 WHERE " ++ by_id, dialect),
            &(args ++ [_]db.Value{
                .{ .text = @tagName(job.status) },
                if (status_at) |time| .{ .integer = time } else .null,
                textValue(job.todo orelse capture.todo),
            }),
            null,
        );
        if (changes != 1) return error.Schema;
    }
};

const StatusRow = struct {
    arena: Allocator,
    status: ?model.NoteStatus = null,
    status_at: ?i64 = null,
    todo: ?[]const u8 = null,

    fn read(ctx: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const row: *StatusRow = @ptrCast(@alignCast(ctx orelse return error.Schema));
        if (row.status != null or fields.len != 3 or fields[0].value != .text) return error.Schema;
        row.status = std.meta.stringToEnum(model.NoteStatus, fields[0].value.text) orelse return error.Schema;
        row.status_at = switch (fields[1].value) {
            .null => null,
            .integer => |ms| if (model.validTime(ms)) ms else return error.Schema,
            else => return error.Schema,
        };
        row.todo = switch (fields[2].value) {
            .null => null,
            .text => |todo| value: {
                if (!scope.validText(todo) or todo.len == 0) return error.Schema;
                break :value try row.arena.dupe(u8, todo);
            },
            else => return error.Schema,
        };
    }
};

const EdgeJob = struct {
    namespace: scope.Namespace,
    source: []const u8,
    target: []const u8,
    time: i64,
    refusal: ?model.Error = null,

    fn run(ctx: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const job: *EdgeJob = @ptrCast(@alignCast(ctx orelse return error.InvalidStatement));
        job.refusal = null;
        if (!try exists(tx, job.namespace, job.source) or !try exists(tx, job.namespace, job.target))
            return job.conflict();
        var cycle: bool = false;
        _ = try tx.execute(db.bindSql(check_cycle, tx.writer.client.dialect), &(idArgs(job.namespace, job.target) ++ [_]db.Value{.{ .text = job.source }}), .{
            .context = &cycle,
            .row = flag,
        });
        if (cycle) return job.conflict();
        try persistEdge(tx, job.namespace, job.source, job.target, job.time);
    }

    fn conflict(job: *EdgeJob) db.DatabaseError {
        job.refusal = error.SupersedeConflict;
        return error.InvalidStatement;
    }
};

const check_cycle =
    \\WITH RECURSIVE superseded(id) AS (
    \\  SELECT target_id FROM memory_note_supersedes
    \\  WHERE namespace_kind = ?1 AND namespace_id = ?2 AND superseder_id = ?3
    \\  UNION
    \\  SELECT edge.target_id FROM memory_note_supersedes edge
    \\  JOIN superseded previous ON previous.id = edge.superseder_id
    \\  WHERE edge.namespace_kind = ?1 AND edge.namespace_id = ?2
    \\)
    \\SELECT 1 FROM superseded WHERE id = ?4 LIMIT 1
;

fn exists(tx: *db.Transaction, namespace: scope.Namespace, id: []const u8) db.DatabaseError!bool {
    var found: bool = false;
    const statement = "SELECT 1 FROM memory_notes WHERE " ++ by_id ++ " LIMIT 1";
    _ = try tx.execute(db.bindSql(statement, tx.writer.client.dialect), &idArgs(namespace, id), .{
        .context = &found,
        .row = flag,
    });
    return found;
}

fn flag(ctx: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const seen: *bool = @ptrCast(@alignCast(ctx orelse return error.Schema));
    if (seen.* or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
    seen.* = true;
}

fn persistEdge(
    tx: *db.Transaction,
    namespace: scope.Namespace,
    source: []const u8,
    target: []const u8,
    ms: i64,
) db.DatabaseError!void {
    _ = try tx.execute(db.bindSql(insert_edge, tx.writer.client.dialect), &(idArgs(namespace, source) ++ [_]db.Value{
        .{ .text = target }, .{ .integer = ms },
    }), null);
}

const Matches = struct {
    values: []const []const u8,
    count: usize = 0,
    ok: bool = true,

    fn read(ctx: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const match: *Matches = @ptrCast(@alignCast(ctx orelse return error.Schema));
        if (fields.len != 1 or fields[0].value != .text) return error.Schema;
        const value = fields[0].value.text;
        if (!std.unicode.utf8ValidateSlice(value)) return error.Schema;
        if (std.sort.binarySearch([]const u8, match.values, value, resource.utf16Order) == null) match.ok = false;
        match.count += 1;
    }
};

fn normalizeTargets(arena: Allocator, id: []const u8, input: []const []const u8) model.Error![]const []const u8 {
    const targets = try arena.dupe([]const u8, input);
    for (targets) |target| {
        try model.requireId(target);
        if (std.mem.eql(u8, id, target)) return error.SupersedeConflict;
    }
    std.mem.sortUnstable([]const u8, targets, {}, less);
    var count: usize = 0;
    for (targets) |target| {
        if (count != 0 and std.mem.eql(u8, targets[count - 1], target)) continue;
        targets[count] = target;
        count += 1;
    }
    return targets[0..count];
}

fn less(_: void, left: []const u8, right: []const u8) bool {
    return resource.utf16Order(left, right) == .lt;
}

fn eqlOptional(left: ?[]const u8, right: ?[]const u8) bool {
    if (left) |text| return std.mem.eql(u8, text, right orelse return false);
    return right == null;
}

fn selectNotes(comptime backend: db.Dialect, comptime newest_first: bool) []const u8 {
    const id_rows = if (backend == .sqlite) "SELECT value FROM json_each(?9)" else "SELECT json_array_elements_text(CAST(?9 AS JSON))";
    const limit = if (backend == .sqlite) "?8" else "NULLIF(CAST(?8 AS BIGINT), -1)";
    const cursor = if (newest_first)
        "notes.created_at_ms<?6 OR (notes.created_at_ms=?6 AND notes.id>?7)"
    else
        "(notes.created_at_ms,notes.id)>(?6,?7)";
    const order = if (newest_first) "notes.created_at_ms DESC,notes.id" else "notes.created_at_ms,notes.id";
    return "SELECT " ++ rows.columns ++ " FROM memory_notes notes " ++
        \\WHERE notes.namespace_kind = ?1 AND notes.namespace_id = ?2
        \\  AND (CAST(?3 AS TEXT) IS NULL OR substr(notes.id, 1, length(?3)) = ?3)
        \\  AND ((CASE notes.status WHEN 'pending' THEN 1 WHEN 'accepted' THEN 2
        \\    WHEN 'rejected' THEN 4 ELSE 0 END) & ?4) <> 0
        \\  AND (?5 <> 0 OR NOT EXISTS (
        \\    SELECT 1 FROM memory_note_supersedes edges
        \\    JOIN memory_notes superseder ON superseder.namespace_kind = edges.namespace_kind
        \\      AND superseder.namespace_id = edges.namespace_id AND superseder.id = edges.superseder_id
        \\    WHERE edges.namespace_kind = notes.namespace_kind AND edges.namespace_id = notes.namespace_id
        \\      AND edges.target_id = notes.id AND superseder.status = 'accepted'
        \\  ))
    ++ " AND (CAST(?6 AS NUMERIC) IS NULL OR " ++ cursor ++ ")" ++
        " AND (CAST(?9 AS TEXT) IS NULL OR notes.id IN (" ++ id_rows ++ "))" ++
        " ORDER BY " ++ order ++ " LIMIT " ++ limit;
}

fn statusMask(status: model.StatusFilter) u3 {
    switch (status) {
        .any => return 0b111,
        .one => |selected| return @as(u3, 1) << @intCast(@backingInt(selected)),
        .only => |selected| {
            var mask: u3 = 0;
            for (selected) |item| mask |= @as(u3, 1) << @intCast(@backingInt(item));
            return mask;
        },
    }
}

const ListRows = struct {
    arena: Allocator,
    scratch: *std.heap.ArenaAllocator,
    namespace: scope.Namespace,
    groups: []const scope.TagGroup,
    limit: ?usize,
    page_size: ?usize = null,
    count: usize = 0,
    notes: std.ArrayList(model.Note) = .empty,
    next: ?Cursor = null,
    refusal: ?model.Error = null,

    fn reachedLimit(reader: ListRows) bool {
        return if (reader.limit) |limit| reader.notes.items.len >= limit else false;
    }

    fn read(ctx: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *ListRows = @ptrCast(@alignCast(ctx orelse return error.Schema));
        if (reader.reachedLimit()) return;
        _ = reader.scratch.reset(.retain_capacity);
        const row = try rows.Row.fromFields(fields);
        if (!row.namespace.eql(reader.namespace)) return error.Schema;
        reader.count += 1;
        if (reader.count == reader.page_size) reader.next = .{
            .ms = row.created_at_ms,
            .id = try reader.arena.dupe(u8, row.id),
        };
        const tags = row.tags(reader.scratch.allocator()) catch |err| switch (err) {
            error.InvalidTag => {
                reader.refusal = error.InvalidTag;
                return error.InvalidStatement;
            },
            else => |db_error| return db_error,
        };
        for (reader.groups) |*group| if (!scope.matches(group, tags)) return;
        try reader.notes.append(reader.arena, try row.snapshot(reader.arena, tags));
    }
};
