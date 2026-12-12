//! Owner-scoped opening memory memo and optional replay recorder port.
const std = @import("std");
const snapshot = @import("snapshot.zig");
const source = @import("source.zig");
const recall = @import("recall.zig");
const model = @import("model.zig");
const namespace = @import("namespace.zig");
const crypto = @import("../crypto.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = source.Error;
pub const default_capacity = 1024;

pub const Producer = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, Allocator, Io) Error!snapshot.Snapshot,
};

/// A recorder belongs to the same authorized run as the memo. It may replay
/// the supplied identity or commit one successful evaluation of the producer.
/// It must return failures without publishing, and must finish using the
/// producer before returning.
pub const Recorder = struct {
    context: ?*anyopaque,
    record: *const fn (?*anyopaque, Allocator, Io, snapshot.Identity, Producer) Error!snapshot.Snapshot,

    pub const service_tag = "flows/memory/SnapshotRecorder";
};

pub const Field = enum { query, tag_groups, max_tokens, budget, max_bytes };
const FieldHashes = [std.enums.values(Field).len][32]u8;

pub const Observer = struct {
    context: ?*anyopaque,
    ignored: *const fn (?*anyopaque, []const Field) void,
};

pub const Options = struct {
    reader: source.Reader,
    recorder: ?Recorder = null,
    observer: ?Observer = null,
    capacity: usize = default_capacity,
};

pub const Memo = struct {
    allocator: Allocator,
    io: Io,
    options: Options,
    mutex: Io.Mutex = .init,
    entries: std.StringHashMapUnmanaged(*Entry) = .empty,
    lru: std.DoublyLinkedList = .{},
    active: usize = 0,
    closed: bool = false,

    /// The scoped services, allocator, and observer are shared across callers.
    pub fn init(allocator: Allocator, io: Io, options: Options) Error!Memo {
        if (options.capacity == 0 or options.capacity > model.max_safe_integer) return error.InvalidArgument;
        return .{ .allocator = allocator, .io = io, .options = options };
    }

    /// The owner joins all source callers before releasing their dependencies.
    pub fn deinit(memo: *Memo) error{SnapshotBusy}!void {
        memo.mutex.lockUncancelable(memo.io);
        defer memo.mutex.unlock(memo.io);
        if (memo.active != 0) return error.SnapshotBusy;
        if (memo.closed) return;
        while (memo.lru.first) |node| memo.remove(@fieldParentPtr("node", node));
        memo.entries.deinit(memo.allocator);
        memo.entries = .empty;
        memo.closed = true;
    }

    pub fn read(memo: *Memo, allocator: Allocator, input: source.Input) Error!snapshot.Snapshot {
        _ = try recall.validate(input.recall);
        for (input.recall.tag_groups) |*group| try namespace.validateGroup(group);
        if (!namespace.validText(input.identity.lineage_id) or input.identity.iteration > model.max_safe_integer) return error.InvalidArgument;
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const scratch = memory.allocator();
        const key = try std.json.Stringify.valueAlloc(scratch, .{
            input.identity.lineage_id, input.identity.iteration, input.recall.banks, input.primer_banks,
        }, .{});
        const fields = try hashes(scratch, input, memo.options.reader.digest);
        const selected = try memo.retain(key, fields, input);
        defer memo.release(selected.entry);
        if (!selected.fresh) if (memo.options.observer) |observer| {
            reportChanged(observer, selected.entry.fields, fields);
        };
        try selected.entry.ready.wait(memo.io);
        const outcome = selected.entry.outcome orelse return error.Store;
        const value = try outcome;
        return snapshot.clone(allocator, value.value);
    }

    pub fn declared(memo: *Memo, allocator: Allocator, input: source.Input) Error!snapshot.Declaration {
        var rows = try memo.read(allocator, input);
        errdefer rows.deinit();
        const rendered = try snapshot.render(allocator, rows.value);
        defer allocator.free(rendered);
        const digest = memo.options.reader.digest.digestText(rendered) catch return error.Store;
        return .{ .snapshot = rows, .digest = digest };
    }

    fn produce(memo: *Memo, input: source.Input) Error!snapshot.Snapshot {
        const recorder = memo.options.recorder orelse return memo.options.reader.readRows(memo.allocator, memo.io, input);
        var pending: Production = .{ .reader = memo.options.reader, .input = input };
        var value = try recorder.record(recorder.context, memo.allocator, memo.io, input.identity, .{
            .context = &pending,
            .run = Production.run,
        });
        errdefer value.deinit();
        for (value.value) |row| {
            if (!source.includes(input.recall.banks, row.bank) and
                !source.includes(input.primer_banks orelse &.{}, row.bank)) return error.InvalidNamespace;
        }
        return value;
    }

    const Retained = struct { entry: *Entry, fresh: bool };

    fn retain(memo: *Memo, key: []const u8, fields: FieldHashes, input: source.Input) Error!Retained {
        try memo.mutex.lock(memo.io);
        defer memo.mutex.unlock(memo.io);
        if (memo.closed) return error.Store;
        if (memo.entries.get(key)) |entry| {
            memo.lru.remove(&entry.node);
            memo.lru.prepend(&entry.node);
            entry.refs += 1;
            memo.active += 1;
            return .{ .entry = entry, .fresh = false };
        }
        const evict = if (memo.entries.count() == memo.options.capacity)
            memo.lru.last orelse return error.Store
        else
            null;
        const owned = try memo.allocator.dupe(u8, key);
        errdefer memo.allocator.free(owned);
        const entry = try memo.allocator.create(Entry);
        errdefer memo.allocator.destroy(entry);
        entry.* = .{ .key = owned, .fields = fields, .storage = .init(memo.allocator), .input = undefined };
        errdefer entry.storage.deinit();
        entry.input = try copyInput(entry.storage.allocator(), input);
        try memo.entries.put(memo.allocator, owned, entry);
        errdefer _ = memo.entries.remove(owned);
        entry.worker.concurrent(memo.io, execute, .{ memo, entry }) catch return error.Store;
        memo.lru.prepend(&entry.node);
        if (evict) |oldest| memo.remove(@fieldParentPtr("node", oldest));
        memo.active += 1;
        return .{ .entry = entry, .fresh = true };
    }

    fn execute(memo: *Memo, entry: *Entry) void {
        const outcome = memo.produce(entry.input);
        _ = entry.storage.reset(.free_all);
        memo.complete(entry, outcome);
    }

    fn complete(memo: *Memo, entry: *Entry, outcome: Error!snapshot.Snapshot) void {
        memo.mutex.lockUncancelable(memo.io);
        defer memo.mutex.unlock(memo.io);
        entry.outcome = outcome;
        if (outcome) |_| {} else |_| {
            // A different entry may now be indexed under the same key.
            if (entry.retained) memo.remove(entry);
        }
        entry.ready.set(memo.io);
    }

    fn release(memo: *Memo, entry: *Entry) void {
        memo.mutex.lockUncancelable(memo.io);
        entry.refs -= 1;
        if (entry.refs == 0) {
            if (entry.outcome == null) {
                // Detach before interrupting so new readers can start fresh.
                if (entry.retained) memo.unlink(entry);
                memo.mutex.unlock(memo.io);
                entry.worker.cancel(memo.io);
                memo.mutex.lockUncancelable(memo.io);
            } else {
                // The producer has published and no longer uses the lock.
                entry.worker.cancel(memo.io);
            }
            if (!entry.retained) entry.destroy(memo.allocator);
        }
        memo.active -= 1;
        memo.mutex.unlock(memo.io);
    }

    fn remove(memo: *Memo, entry: *Entry) void {
        memo.unlink(entry);
        if (entry.refs == 0) entry.destroy(memo.allocator);
    }

    fn unlink(memo: *Memo, entry: *Entry) void {
        _ = memo.entries.remove(entry.key);
        memo.lru.remove(&entry.node);
        entry.retained = false;
    }
};

const Entry = struct {
    key: []u8,
    fields: FieldHashes,
    ready: Io.Event = .unset,
    outcome: ?Error!snapshot.Snapshot = null,
    retained: bool = true,
    refs: usize = 1,
    node: std.DoublyLinkedList.Node = .{},
    worker: Io.Group = .init,
    storage: std.heap.ArenaAllocator,
    input: source.Input,

    fn destroy(entry: *Entry, allocator: Allocator) void {
        if (entry.outcome) |outcome| if (outcome) |snapshot_value| {
            var value = snapshot_value;
            value.deinit();
        } else |_| {};
        entry.storage.deinit();
        allocator.free(entry.key);
        allocator.destroy(entry);
    }
};

fn copyInput(allocator: Allocator, input: source.Input) Allocator.Error!source.Input {
    var copied = input;
    copied.identity.lineage_id = try allocator.dupe(u8, input.identity.lineage_id);
    copied.recall.banks = try copyStrings(allocator, input.recall.banks);
    copied.recall.query = try allocator.dupe(u8, input.recall.query);
    copied.recall.tag_groups = try copyGroups(allocator, input.recall.tag_groups);
    if (input.primer_banks) |banks| copied.primer_banks = try copyStrings(allocator, banks);
    return copied;
}

fn copyStrings(allocator: Allocator, strings: []const []const u8) Allocator.Error![]const []const u8 {
    const result = try allocator.alloc([]const u8, strings.len);
    for (strings, result) |text, *entry| entry.* = try allocator.dupe(u8, text);
    return result;
}

fn copyGroups(allocator: Allocator, groups: []const namespace.TagGroup) Allocator.Error![]const namespace.TagGroup {
    const result = try allocator.alloc(namespace.TagGroup, groups.len);
    for (groups, result) |group, *entry| entry.* = try copyGroup(allocator, group);
    return result;
}

fn copyGroup(allocator: Allocator, group: namespace.TagGroup) Allocator.Error!namespace.TagGroup {
    return switch (group) {
        .leaf => |leaf| .{ .leaf = .{ .mode = leaf.mode, .tags = try copyStrings(allocator, leaf.tags) } },
        .@"and" => |items| .{ .@"and" = try copyGroups(allocator, items) },
        .@"or" => |items| .{ .@"or" = try copyGroups(allocator, items) },
        .not => |item| nested: {
            const copy = try allocator.create(namespace.TagGroup);
            copy.* = try copyGroup(allocator, item.*);
            break :nested .{ .not = copy };
        },
    };
}

const Production = struct {
    reader: source.Reader,
    input: source.Input,

    fn run(context: ?*anyopaque, allocator: Allocator, io: Io) Error!snapshot.Snapshot {
        const pending: *const Production = @ptrCast(@alignCast(context orelse return error.Store));
        return pending.reader.readRows(allocator, io, pending.input);
    }
};

fn hashes(allocator: Allocator, input: source.Input, digest: crypto.Digest) Error!FieldHashes {
    var result: FieldHashes = undefined;
    inline for (std.enums.values(Field), &result) |field, *value| {
        const bytes = try std.json.Stringify.valueAlloc(allocator, switch (field) {
            .query => input.recall.query,
            .tag_groups => input.recall.tag_groups,
            .max_tokens => input.recall.max_tokens,
            .budget => input.recall.budget,
            .max_bytes => input.max_bytes,
        }, .{});
        defer allocator.free(bytes);
        value.* = digest.hash(bytes) catch return error.Store;
    }
    return result;
}

fn reportChanged(observer: Observer, frozen: FieldHashes, current: FieldHashes) void {
    var changed: [std.enums.values(Field).len]Field = undefined;
    var count: usize = 0;
    for (std.enums.values(Field), frozen, current) |field, original, next| {
        if (std.mem.eql(u8, &original, &next)) continue;
        changed[count] = field;
        count += 1;
    }
    if (count != 0) observer.ignored(observer.context, changed[0..count]);
}

test "source memo freezes only successful input, reports changed fields, and evicts least recent keys" {
    const Fixture = struct {
        calls: usize = 0,
        warned: usize = 0,

        fn notes(_: ?*const anyopaque, allocator: Allocator, _: Io, _: @import("search.zig").Input) model.Error!@import("search.zig").OwnedRows {
            return .{ .arena = try model.newArena(allocator), .value = &.{} };
        }

        fn recallOnce(context: ?*const anyopaque, allocator: Allocator, _: Io, input: recall.Input) model.Error!recall.Output {
            const fixture: *@This() = @ptrCast(@alignCast(@constCast(context.?)));
            fixture.calls += 1;
            if (fixture.calls == 1) return error.EmbeddingUnavailable;
            return recall.capRecallResults(allocator, &.{.{
                .bank = input.banks[0],
                .key = "recalled",
                .text = input.query,
                .score = 1,
            }}, 1024);
        }

        fn observe(context: ?*anyopaque, changed: []const Field) void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (changed.len == 1 and changed[0] == .query) fixture.warned += 1;
        }
    };
    const allocator = std.testing.allocator;
    var fixture: Fixture = .{};
    var memo = try Memo.init(allocator, std.testing.io, .{
        .reader = .{
            .notes = .{ .context = null, .read = Fixture.notes },
            .recall_service = .{ .context = &fixture, .recall = Fixture.recallOnce },
            .digest = .standard,
        },
        .observer = .{ .context = &fixture, .ignored = Fixture.observe },
        .capacity = 1,
    });
    defer memo.deinit() catch |err| std.log.err("source memo teardown: {t}", .{err});
    var input: source.Input = .{
        .identity = .{ .lineage_id = "fixture", .iteration = 0 },
        .recall = .{ .banks = &.{"main"}, .query = "initial" },
    };
    try std.testing.expectError(error.EmbeddingUnavailable, memo.read(allocator, input));
    var cycle: namespace.TagGroup = undefined;
    cycle = .{ .not = &cycle };
    var invalid = input;
    invalid.recall.tag_groups = &.{cycle};
    try std.testing.expectError(error.InvalidTag, memo.read(allocator, invalid));
    var original = try memo.declared(allocator, input);
    defer original.deinit();
    input.recall.query = "next";
    var replayed = try memo.declared(allocator, input);
    defer replayed.deinit();
    try std.testing.expectEqualStrings("initial", replayed.snapshot.value[0].text);
    try std.testing.expectEqual(original.digest, replayed.digest);
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);
    try std.testing.expectEqual(@as(usize, 1), fixture.warned);
    input.identity.iteration = 1;
    var other = try memo.read(allocator, input);
    defer other.deinit();
    try std.testing.expectEqualStrings("next", other.value[0].text);
    input.identity.iteration = 0;
    var fetched = try memo.read(allocator, input);
    defer fetched.deinit();
    try std.testing.expectEqualStrings("next", fetched.value[0].text);
    try std.testing.expectEqual(@as(usize, 4), fixture.calls);
}

test "a replayed opening snapshot cannot cross the requested bank selection" {
    const Fixture = struct {
        calls: usize = 0,

        fn notes(_: ?*const anyopaque, _: Allocator, _: Io, _: @import("search.zig").Input) model.Error!@import("search.zig").OwnedRows {
            return error.Store;
        }

        fn noRecall(_: ?*const anyopaque, _: Allocator, _: Io, _: recall.Input) model.Error!recall.Output {
            return error.Store;
        }

        fn recorded(context: ?*anyopaque, allocator: Allocator, _: Io, id: snapshot.Identity, _: Producer) Error!snapshot.Snapshot {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (!std.mem.eql(u8, id.lineage_id, "replayed") or id.iteration != 17) return error.Store;
            fixture.calls += 1;
            return snapshot.clone(allocator, &.{.{ .origin = .primer, .bank = "only-other", .key = "note", .text = "stored" }});
        }
    };
    const allocator = std.testing.allocator;
    var fixture: Fixture = .{};
    var memo = try Memo.init(allocator, std.testing.io, .{
        .reader = .{
            .notes = .{ .context = null, .read = Fixture.notes },
            .recall_service = .{ .context = null, .recall = Fixture.noRecall },
            .digest = .standard,
        },
        .recorder = .{ .context = &fixture, .record = Fixture.recorded },
    });
    defer memo.deinit() catch |err| std.log.err("source memo teardown: {t}", .{err});
    var input: source.Input = .{
        .identity = .{ .lineage_id = "replayed", .iteration = 17 },
        .recall = .{ .banks = &.{"requested"}, .query = "query" },
    };
    try std.testing.expectError(error.InvalidNamespace, memo.read(allocator, input));
    try std.testing.expectError(error.InvalidNamespace, memo.read(allocator, input));
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);
    input.primer_banks = &.{"only-other"};
    var found = try memo.read(allocator, input);
    defer found.deinit();
    try std.testing.expectEqualStrings("stored", found.value[0].text);
    try std.testing.expectEqual(@as(usize, 3), fixture.calls);
}

test "the final awaiter owns cancellation of a shared opening snapshot read" {
    const Fixture = struct {
        entered: Io.Event = .unset,
        joined: Io.Event = .unset,
        finish: Io.Event = .unset,
        calls: std.atomic.Value(usize) = .init(0),

        fn notes(_: ?*const anyopaque, _: Allocator, _: Io, _: @import("search.zig").Input) model.Error!@import("search.zig").OwnedRows {
            return error.Store;
        }

        fn noRecall(_: ?*const anyopaque, _: Allocator, _: Io, _: recall.Input) model.Error!recall.Output {
            return error.Store;
        }

        fn record(context: ?*anyopaque, allocator: Allocator, io: Io, _: snapshot.Identity, _: Producer) Error!snapshot.Snapshot {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            _ = fixture.calls.fetchAdd(1, .monotonic);
            fixture.entered.set(io);
            try fixture.finish.wait(io);
            return snapshot.clone(allocator, &.{.{ .origin = .recall, .bank = "memory", .key = "cached", .text = "value" }});
        }

        fn observe(context: ?*anyopaque, fields: []const Field) void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (fields.len == 1 and fields[0] == .query) fixture.joined.set(std.testing.io);
        }

        fn read(memo: *Memo, input: source.Input) Error!void {
            var cached = try memo.read(std.heap.smp_allocator, input);
            defer cached.deinit();
            if (cached.value.len != 1 or !std.mem.eql(u8, cached.value[0].text, "value")) return error.Store;
        }
    };
    var fixture: Fixture = .{};
    const io = std.testing.io;
    const limit: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } };
    var memo = try Memo.init(std.heap.smp_allocator, io, .{
        .reader = .{
            .notes = .{ .context = null, .read = Fixture.notes },
            .recall_service = .{ .context = null, .recall = Fixture.noRecall },
            .digest = .standard,
        },
        .observer = .{ .context = &fixture, .ignored = Fixture.observe },
        .recorder = .{ .context = &fixture, .record = Fixture.record },
    });
    defer memo.deinit() catch |err| std.log.err("source memo teardown: {t}", .{err});
    var input: source.Input = .{
        .identity = .{ .lineage_id = "shared", .iteration = 1 },
        .recall = .{ .banks = &.{"memory"}, .query = "first" },
    };
    var first = try io.concurrent(Fixture.read, .{ &memo, input });
    defer first.cancel(io) catch |err| if (err != error.Canceled) std.log.err("source waiter: {t}", .{err});
    try fixture.entered.waitTimeout(io, limit);
    try std.testing.expectError(error.SnapshotBusy, memo.deinit());
    input.recall.query = "second";
    var second = try io.concurrent(Fixture.read, .{ &memo, input });
    defer second.cancel(io) catch |err| if (err != error.Canceled) std.log.err("source waiter: {t}", .{err});
    try fixture.joined.waitTimeout(io, limit);
    try std.testing.expectError(error.Canceled, first.cancel(io));
    fixture.finish.set(io);
    try second.await(io);
    try std.testing.expectEqual(@as(usize, 1), fixture.calls.load(.monotonic));

    fixture.finish.reset();
    fixture.entered.reset();
    input.identity.iteration = 2;
    var abandoned = try io.concurrent(Fixture.read, .{ &memo, input });
    defer abandoned.cancel(io) catch |err| if (err != error.Canceled) std.log.err("source waiter: {t}", .{err});
    try fixture.entered.waitTimeout(io, limit);
    try std.testing.expectError(error.Canceled, abandoned.cancel(io));
    fixture.finish.set(io);
    try Fixture.read(&memo, input);
    try std.testing.expectEqual(@as(usize, 3), fixture.calls.load(.monotonic));
}
