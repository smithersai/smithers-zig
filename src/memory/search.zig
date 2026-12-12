//! Ordered authoritative fact and note rows used by native recall bindings.
const std = @import("std");
const instrument = @import("instrument.zig");
const db = @import("../database.zig");
const resource = @import("../capability/resource.zig");
const scope = @import("namespace.zig");
const model = @import("model.zig");
const facts = @import("facts.zig");
const notes = @import("notes.zig");

const Error = model.Error;
const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Kind = enum { fact, note };

pub const Row = struct {
    namespace: scope.Namespace,
    bank: []const u8,
    id: []const u8,
    kind: Kind,
    key: []const u8,
    text: []const u8,
    tags: []const []const u8,
    updated_at_ms: i64,
    status: ?model.NoteStatus = null,
};

pub const Record = struct { kind: Kind, id: []const u8 };
pub const Cursor = struct { key: []const u8, updated_at_ms: i64 };

pub const Input = struct {
    namespace: scope.Input,
    prefix: ?[]const u8 = null,
    status: model.StatusFilter = .{ .one = .accepted },
    include_superseded: bool = false,
    tag_groups: []const scope.TagGroup = &.{},
    limit: ?usize = null,
    kinds: ?[]const Kind = null,
    records: ?[]const Record = null,
    after: ?Cursor = null,
};

pub const OwnedRows = model.Owned([]const Row);

/// One injected authoritative page reader, returning an independently owned view.
pub const Reader = struct {
    context: ?*const anyopaque,
    read: *const fn (?*const anyopaque, Allocator, Io, Input) Error!OwnedRows,
};

pub const Store = struct {
    observer: ?instrument.Observer = null,
    facts: facts.Store,
    notes: notes.Store,

    pub fn service(store: *const Store) Reader {
        return .{ .context = store, .read = query };
    }

    fn query(context: ?*const anyopaque, allocator: Allocator, io: Io, input: Input) Error!OwnedRows {
        const store: *const Store = @ptrCast(@alignCast(context orelse return error.Store));
        try io.checkCancel();
        return store.searchRows(allocator, input);
    }

    pub fn searchRows(store: Store, allocator: Allocator, input: Input) Error!OwnedRows {
        return instrument.invoke(store.observer, store.facts.writer.io, .searchRows, instrument.Attributes.input(input.namespace, input.limit), read, .{ store, allocator, input, null });
    }

    pub fn searchRowsInTransaction(store: Store, allocator: Allocator, input: Input, transaction: *db.Transaction) Error!OwnedRows {
        return store.read(allocator, input, transaction);
    }

    fn read(store: Store, allocator: Allocator, input: Input, transaction: ?*db.Transaction) Error!OwnedRows {
        if (input.limit) |limit| if (limit > model.max_safe_integer) return error.InvalidArgument;
        const arena = try model.newArena(allocator);
        errdefer model.release(arena);
        if (input.limit == 0) return .{ .arena = arena, .value = &.{} };
        const owner = arena.allocator();
        const resolved = try scope.resolveIdentity(input.namespace);
        const namespace: scope.Namespace = .{ .kind = resolved.kind, .id = try owner.dupe(u8, resolved.id) };
        const requested: scope.Resolved = .{ .namespace = namespace, .bank = switch (input.namespace) {
            .bank => |bank| try owner.dupe(u8, bank),
            .namespace => try scope.bankForNamespace(owner, namespace),
        } };
        const single_kind = if (input.kinds) |kind| kind.len == 1 else false;
        if (input.after != null and !single_kind) return error.InvalidArgument;
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const scratch = memory.allocator();
        var selected: std.ArrayList(Row) = .empty;
        if (includes(input.kinds, .fact)) {
            const keys = try ids(scratch, input.records, .fact);
            try store.readFacts(allocator, owner, requested, input, keys, transaction, &selected);
        }
        if (includes(input.kinds, .note)) {
            var page = try store.notes.readNotes(allocator, .{
                .namespace = .{ .namespace = requested.namespace },
                .prefix = input.prefix,
                .ids = try ids(scratch, input.records, .note),
                .limit = input.limit,
                .tag_groups = input.tag_groups,
                .status = input.status,
                .include_superseded = input.include_superseded,
            }, .{
                .newest_first = true,
                .after = if (input.after) |after| .{ .ms = after.updated_at_ms, .id = after.key } else null,
                .transaction = transaction,
            });
            defer page.deinit();
            for (page.value) |note| {
                const id = try owner.dupe(u8, note.id);
                try selected.append(owner, .{
                    .namespace = requested.namespace,
                    .bank = requested.bank,
                    .kind = .note,
                    .id = id,
                    .key = id,
                    .text = try owner.dupe(u8, note.text),
                    .tags = try cloneTags(owner, note.tags),
                    .updated_at_ms = note.created_at_ms,
                    .status = note.status,
                });
            }
        }
        if (!single_kind) std.mem.sort(Row, selected.items, {}, moreRecent);
        const count = @min(selected.items.len, input.limit orelse selected.items.len);
        return .{ .arena = arena, .value = selected.items[0..count] };
    }

    fn readFacts(store: Store, allocator: Allocator, owner: Allocator, requested: scope.Resolved, input: Input, keys: ?[]const []const u8, transaction: ?*db.Transaction, result: *std.ArrayList(Row)) Error!void {
        const paged = input.limit != null and input.tag_groups.len != 0;
        const page_limit: ?usize = if (paged) @min(512, @max(64, input.limit.?)) else input.limit;
        var cursor = input.after;
        var owned_key: ?[]u8 = null;
        defer if (owned_key) |key| allocator.free(key);
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        while (true) {
            var page = try store.facts.readFacts(allocator, .{
                .namespace = .{ .namespace = requested.namespace },
                .prefix = input.prefix,
                .limit = page_limit,
            }, .{
                .newest_first = true,
                .keys = keys,
                .after = if (cursor) |next| .{ .key = next.key, .updated_at_ms = next.updated_at_ms } else null,
                .transaction = transaction,
            });
            defer page.deinit();
            for (page.value) |fact| {
                if (input.limit) |limit| if (result.items.len >= limit) return;
                _ = memory.reset(.retain_capacity);
                const tags = fact.tags orelse try embeddedTags(memory.allocator(), fact.value);
                if (!matchesTags(input.tag_groups, tags)) continue;
                const id = try owner.dupe(u8, fact.key);
                try result.append(owner, .{
                    .namespace = requested.namespace,
                    .bank = requested.bank,
                    .kind = .fact,
                    .id = id,
                    .key = id,
                    .text = try facts.searchableText(owner, fact.value),
                    .tags = try cloneTags(owner, tags),
                    .updated_at_ms = fact.updated_at_ms,
                });
            }
            if (!paged or page.value.len < page_limit.?) return;
            if (result.items.len >= input.limit.?) return;
            const last = page.value[page.value.len - 1];
            if (cursor) |previous| {
                if (last.updated_at_ms > previous.updated_at_ms or
                    (last.updated_at_ms == previous.updated_at_ms and std.mem.eql(u8, last.key, previous.key))) return error.Store;
            }
            const next = try allocator.dupe(u8, last.key);
            if (owned_key) |key| allocator.free(key);
            owned_key = next;
            cursor = .{ .key = next, .updated_at_ms = last.updated_at_ms };
        }
    }
};

fn includes(kinds: ?[]const Kind, expected: Kind) bool {
    for (kinds orelse return true) |kind| if (kind == expected) return true;
    return false;
}

fn ids(allocator: Allocator, records: ?[]const Record, kind: Kind) Error!?[]const []const u8 {
    var selected: std.ArrayList([]const u8) = .empty;
    for (records orelse return null) |record| {
        try model.requireId(record.id);
        if (record.kind == kind) try selected.append(allocator, record.id);
    }
    return selected.items;
}

fn embeddedTags(allocator: Allocator, value: std.json.Value) Allocator.Error![]const []const u8 {
    if (value != .object) return &.{};
    const tags = value.object.get("tags") orelse return &.{};
    if (tags != .array) return &.{};
    var strings: std.ArrayList([]const u8) = .empty;
    for (tags.array.items) |tag| if (tag == .string) try strings.append(allocator, tag.string);
    return strings.items;
}

fn cloneTags(allocator: Allocator, tags: []const []const u8) Allocator.Error![]const []const u8 {
    const result = try allocator.alloc([]const u8, tags.len);
    for (tags, result) |tag, *entry| entry.* = try allocator.dupe(u8, tag);
    return result;
}

pub fn matchesTags(groups: []const scope.TagGroup, tags: []const []const u8) bool {
    for (groups) |*group| if (!scope.matches(group, tags)) return false;
    return true;
}

fn moreRecent(_: void, left: Row, right: Row) bool {
    if (left.updated_at_ms != right.updated_at_ms) return left.updated_at_ms > right.updated_at_ms;
    return resource.utf16Order(left.key, right.key) == .lt;
}
