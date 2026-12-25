//! The pinned in-memory corpus, shared by every campaign that borrows it.
const std = @import("std");
const corpus = @import("corpus.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

/// Entries load in the order they were first saved, and a replacement keeps
/// its place. The durable stores order by kind and key instead, so a campaign
/// resumed from memory can visit its saved inputs in another order.
///
/// Keep the store at one address while a port is in use.
pub const MemoryStore = struct {
    allocator: Allocator,
    limits: corpus.Limits = .{},
    lock: Io.Mutex = .init,
    targets: std.array_hash_map.String(Entries) = .empty,

    const Entries = struct {
        items: std.ArrayList(corpus.StoredEntry) = .empty,
        bytes: usize = 0,
    };
    const port: corpus.Port.VTable = .{ .load = loadPort, .save = savePort };

    pub fn init(allocator: Allocator) MemoryStore {
        return .{ .allocator = allocator };
    }

    pub fn deinit(store: *MemoryStore) void {
        for (store.targets.keys(), store.targets.values()) |target, *entries| {
            for (entries.items.items) |entry| {
                store.allocator.free(entry.key);
                store.allocator.free(entry.text);
            }
            entries.items.deinit(store.allocator);
            store.allocator.free(target);
        }
        store.targets.deinit(store.allocator);
        store.* = undefined;
    }

    pub fn service(store: *MemoryStore) corpus.Port {
        return .{ .context = store, .vtable = &port };
    }

    fn loadPort(context: *const anyopaque, allocator: Allocator, io: Io, target: []const u8) corpus.FuzzError!corpus.Snapshot {
        const store: *MemoryStore = @ptrCast(@alignCast(@constCast(context)));
        return store.load(allocator, io, target);
    }

    fn savePort(context: *const anyopaque, _: Allocator, io: Io, target: []const u8, entry: corpus.StoredEntry) corpus.FuzzError!void {
        const store: *MemoryStore = @ptrCast(@alignCast(@constCast(context)));
        return store.save(io, target, entry);
    }

    pub fn load(store: *MemoryStore, allocator: Allocator, io: Io, target: []const u8) corpus.FuzzError!corpus.Snapshot {
        try store.lock.lock(io);
        defer store.lock.unlock(io);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const owner = arena.allocator();
        const stored = if (store.targets.getPtr(target)) |entries| entries.items.items else &.{};
        const entries = try owner.alloc(corpus.StoredEntry, stored.len);
        for (stored, entries) |entry, *copy| copy.* = .{
            .kind = entry.kind,
            .key = try owner.dupe(u8, entry.key),
            .text = try owner.dupe(u8, entry.text),
        };
        return .{ .arena = arena, .entries = entries, .revision = null };
    }

    /// Adds or replaces the entry of the same kind and key. A refused save
    /// leaves the stored entries as they were.
    pub fn save(store: *MemoryStore, io: Io, target: []const u8, entry: corpus.StoredEntry) corpus.FuzzError!void {
        if (entry.text.len > store.limits.max_entry_bytes or entry.key.len > store.limits.max_metadata_bytes or
            !std.unicode.utf8ValidateSlice(entry.text) or !std.unicode.utf8ValidateSlice(entry.key)) return error.Corpus;
        try store.lock.lock(io);
        defer store.lock.unlock(io);
        const text = try store.allocator.dupe(u8, entry.text);
        errdefer store.allocator.free(text);
        const known = store.targets.getPtr(target);
        const previous = if (known) |entries| for (entries.items.items) |*item| {
            if (item.kind == entry.kind and std.mem.eql(u8, item.key, entry.key)) break item;
        } else null else null;
        const used = if (known) |entries| entries.bytes else 0;
        const released = if (previous) |item| item.text.len else 0;
        if (text.len > store.limits.max_store_bytes -| (used - released)) return error.Corpus;
        if (previous) |item| {
            store.allocator.free(item.text);
            item.text = text;
            known.?.bytes = used - released + text.len;
            return;
        }
        if (store.limits.max_entries <= if (known) |entries| entries.items.items.len else 0) return error.Corpus;
        const key = try store.allocator.dupe(u8, entry.key);
        errdefer store.allocator.free(key);
        const entries = known orelse created: {
            const name = try store.allocator.dupe(u8, target);
            errdefer store.allocator.free(name);
            const slot = try store.targets.getOrPutValue(store.allocator, name, .{});
            break :created slot.value_ptr;
        };
        // An emptied target would only cost its name, so it is left in place
        // when this last allocation fails.
        try entries.items.append(store.allocator, .{ .kind = entry.kind, .key = key, .text = text });
        entries.bytes = used + text.len;
    }
};
