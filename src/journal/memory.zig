//! Process-local journal store. A shared lock covers ownership and append ordering.
const std = @import("std");
const model = @import("model.zig");

const MemoryStore = @This();
const Allocator = std.mem.Allocator;
const Error = model.JournalError;

allocator: Allocator,
mutex: std.Io.Mutex = .init,
changed: std.Io.Condition = .init,
subscribers: u16 = 0,
runs: std.StringHashMapUnmanaged(Run) = .empty,

const Run = struct {
    id: model.RunId,
    owner: ?model.OwnerId = null,
    rows: std.ArrayList(Row) = .empty,
    producers: std.StringHashMapUnmanaged(Producer) = .empty,
    checkpoints: std.ArrayList(SavedCheckpoint) = .empty,
    readers: std.ArrayList(*Reader) = .empty,
    floor: ?model.Seq = null,

    fn deinit(run: *Run, allocator: Allocator) void {
        allocator.free(run.id);
        if (run.owner) |owner| freeOwner(allocator, owner);
        for (run.rows.items) |row| switch (row) {
            .live => |entry| freeEntry(allocator, entry),
            .retired => {},
        };
        run.rows.deinit(allocator);
        var producers = run.producers.valueIterator();
        while (producers.next()) |producer| {
            allocator.free(producer.id);
            producer.sequences.deinit(allocator);
        }
        run.producers.deinit(allocator);
        for (run.checkpoints.items) |saved| allocator.free(saved.state_json);
        run.checkpoints.deinit(allocator);
        for (run.readers.items) |reader| allocator.destroy(reader);
        run.readers.deinit(allocator);
    }

    fn getProducer(run: *Run, allocator: Allocator, id: model.SourceId) Allocator.Error!*Producer {
        if (run.producers.getPtr(id)) |found| return found;
        const owned = try allocator.dupe(u8, id);
        errdefer allocator.free(owned);
        const slot = try run.producers.getOrPut(allocator, owned);
        slot.value_ptr.* = .{ .id = owned };
        return slot.value_ptr;
    }

    fn latest(run: Run) ?usize {
        var result: ?usize = null;
        for (run.checkpoints.items, 0..) |saved, i| {
            if (result == null or saved.seq > run.checkpoints.items[result.?].seq) result = i;
        }
        return result;
    }

    fn checkpointAt(run: Run, seq: model.Seq) ?usize {
        for (run.checkpoints.items, 0..) |saved, i| if (saved.seq == seq) return i;
        return null;
    }
};

const Producer = struct {
    id: model.SourceId,
    next: model.SourceSeq = 0,
    sequences: std.AutoHashMapUnmanaged(model.SourceSeq, model.Seq) = .empty,
};

const Row = union(enum) { live: model.Entry, retired: [32]u8 };

const Reader = struct { options: model.EntriesOptions };

const SavedCheckpoint = struct {
    seq: model.Seq,
    state_json: []const u8,
    created_at_ms: model.TimestampMs,
    compacted_at_ms: ?model.TimestampMs = null,

    fn clone(saved: SavedCheckpoint, allocator: Allocator, run_id: model.RunId) Allocator.Error!model.Checkpoint {
        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        const id = try scratch.dupe(u8, run_id);
        const state = try scratch.dupe(u8, saved.state_json);
        return .{
            .arena = arena,
            .run_id = id,
            .seq = saved.seq,
            .state_json = state,
            .created_at_ms = saved.created_at_ms,
            .compacted_at_ms = saved.compacted_at_ms,
        };
    }
};

pub fn init(allocator: Allocator) MemoryStore {
    return .{ .allocator = allocator };
}

/// Requires the caller to have joined all users of the store.
pub fn deinit(memory: *MemoryStore) void {
    var runs = memory.runs.valueIterator();
    while (runs.next()) |run| run.deinit(memory.allocator);
    memory.runs.deinit(memory.allocator);
    memory.* = undefined;
}

pub fn store(memory: *MemoryStore) model.Store {
    return .{ .context = memory, .vtable = &vtable };
}

const vtable: model.Store.Vtable = .{
    .append = append,
    .entries = entries,
    .head = head,
    .retained_count = retainedCount,
    .automatic_compaction = .{ .candidate = compactionCandidate, .commit = checkpointAndCompact },
    .checkpoint = checkpoint,
    .latest_checkpoint = latestCheckpoint,
    .compact = compact,
    .subscribe = subscribe,
    .follow = follow,
    .unsubscribe = unsubscribe,
};

/// Changes the process-local fence under the same lock that protects writes.
pub fn setOwner(memory: *MemoryStore, io: std.Io, id: model.RunId, owner: ?model.OwnerId) Error!void {
    _ = try model.identifierLength(id);
    try memory.mutex.lock(io);
    defer memory.mutex.unlock(io);
    const run = try memory.getRun(id);
    const new = if (owner) |value| try copyOwner(memory.allocator, value) else null;
    if (run.owner) |previous| freeOwner(memory.allocator, previous);
    run.owner = new;
}

fn getRun(memory: *MemoryStore, id: model.RunId) Allocator.Error!*Run {
    if (memory.runs.getPtr(id)) |found| return found;
    const owned = try memory.allocator.dupe(u8, id);
    errdefer memory.allocator.free(owned);
    const slot = try memory.runs.getOrPut(memory.allocator, owned);
    slot.value_ptr.* = .{ .id = owned };
    return slot.value_ptr;
}

fn requireOwner(run: ?*Run, owner: model.OwnerId) Error!*Run {
    const current = run orelse return error.FenceLost;
    const holder = current.owner orelse return error.FenceLost;
    if (!holder.eql(owner)) return error.FenceLost;
    return current;
}

fn copyOwner(allocator: Allocator, owner: model.OwnerId) Allocator.Error!model.OwnerId {
    const host = try allocator.dupe(u8, owner.host_id);
    errdefer allocator.free(host);
    const nonce = try allocator.dupe(u8, owner.nonce);
    return .{ .host_id = host, .pid = owner.pid, .nonce = nonce };
}

fn freeOwner(allocator: Allocator, owner: model.OwnerId) void {
    allocator.free(owner.host_id);
    allocator.free(owner.nonce);
}

fn append(
    context: *anyopaque,
    io: std.Io,
    event: model.PreparedAppend,
    fence: model.Fence,
    fingerprint: model.Fingerprint,
) Error!model.DurableReceipt {
    const memory: *MemoryStore = @ptrCast(@alignCast(context));
    try memory.mutex.lock(io);
    defer memory.mutex.unlock(io);
    const run = switch (fence) {
        .owned => |owner| try requireOwner(memory.runs.getPtr(event.run_id), owner),
        .unfenced => try memory.getRun(event.run_id),
    };
    const gpa = memory.allocator;
    const producer = try run.getProducer(gpa, event.source_id);
    const source_seq = event.source_seq orelse producer.next;
    if (source_seq > model.max_sequence) return error.InvalidEvent;
    if (producer.sequences.get(source_seq)) |seq| {
        if (event.dedupe == .content) try compareContent(gpa, event, run.rows.items[@intCast(seq)], fingerprint);
        return .{ .duplicate = .{ .seq = seq, .source_seq = source_seq } };
    }

    const seq = run.rows.items.len;
    if (seq > model.max_sequence) return error.InvalidEvent;
    try run.rows.ensureUnusedCapacity(gpa, 1);
    try producer.sequences.ensureUnusedCapacity(gpa, 1);
    const stored = try copyEntry(gpa, run.id, producer.id, seq, source_seq, event);
    run.rows.appendAssumeCapacity(.{ .live = stored });
    producer.sequences.putAssumeCapacityNoClobber(source_seq, seq);
    producer.next = @max(producer.next, source_seq + 1);
    memory.changed.broadcast(io);
    return .{ .accepted = .{ .seq = seq, .source_seq = source_seq } };
}

fn compareContent(
    allocator: Allocator,
    event: model.PreparedAppend,
    row: Row,
    fingerprint: model.Fingerprint,
) Error!void {
    const eql = switch (row) {
        .live => |entry| std.mem.eql(u8, entry.event_type, event.event_type) and
            std.mem.eql(u8, entry.payload_json, event.payload_json) and std.mem.eql(u8, entry.meta_json, event.meta_json),
        .retired => |digest| blk: {
            const actual = try fingerprint.hash(allocator, event.event_type, event.payload_json, event.meta_json);
            break :blk std.mem.eql(u8, &digest, &actual);
        },
    };
    if (!eql) return error.IdempotencyConflict;
}

fn copyEntry(
    allocator: Allocator,
    run: model.RunId,
    source: model.SourceId,
    seq: model.Seq,
    source_seq: model.SourceSeq,
    input: model.PreparedAppend,
) Error!model.Entry {
    const event_id = try model.makeEventId(allocator, run, source, source_seq);
    errdefer allocator.free(event_id);
    const event_type = try allocator.dupe(u8, input.event_type);
    errdefer allocator.free(event_type);
    const payload = try allocator.dupe(u8, input.payload_json);
    errdefer allocator.free(payload);
    const meta = try allocator.dupe(u8, input.meta_json);
    return .{
        .run_id = run,
        .seq = seq,
        .event_id = event_id,
        .source_id = source,
        .source_seq = source_seq,
        .emitted_at_ms = input.emitted_at_ms,
        .event_type = event_type,
        .payload_json = payload,
        .meta_json = meta,
    };
}

fn freeEntry(allocator: Allocator, entry: model.Entry) void {
    allocator.free(entry.event_id);
    allocator.free(entry.event_type);
    allocator.free(entry.payload_json);
    allocator.free(entry.meta_json);
}

fn entries(
    context: *anyopaque,
    io: std.Io,
    allocator: Allocator,
    options: model.EntriesOptions,
    detail: ?*model.ErrorDetail,
) Error!model.EntriesPage {
    const memory: *MemoryStore = @ptrCast(@alignCast(context));
    try memory.mutex.lock(io);
    defer memory.mutex.unlock(io);
    const run = memory.runs.getPtr(options.run_id) orelse {
        return .{ .arena = .init(allocator), .entries = &.{}, .has_more = false };
    };
    return readPage(run, allocator, options, detail);
}

fn readPage(
    run: *Run,
    allocator: Allocator,
    options: model.EntriesOptions,
    detail: ?*model.ErrorDetail,
) Error!model.EntriesPage {
    if (options.order == .asc) try model.requirePageHistory(run.floor, options.after, options.order, false, detail);
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    var page: std.ArrayList(model.Entry) = .empty;
    const after = if (options.after) |seq| seq + 1 else 0;
    const rows = run.rows.items[@min(after, run.rows.items.len)..];
    var has_more = false;
    for (0..rows.len) |i| {
        const row = rows[if (options.order == .asc) i else rows.len - 1 - i];
        if (row != .live or !options.matches(row.live)) continue;
        if (page.items.len == options.limit) {
            has_more = true;
            break;
        }
        try page.append(scratch, try row.live.clone(scratch));
    }
    if (options.order == .desc) try model.requirePageHistory(run.floor, options.after, .desc, has_more, detail);
    return .{ .arena = arena, .entries = page.items, .has_more = has_more };
}

fn subscribe(context: *anyopaque, io: std.Io, options: model.StreamOptions, detail: ?*model.ErrorDetail) Error!*anyopaque {
    const memory: *MemoryStore = @ptrCast(@alignCast(context));
    try memory.mutex.lock(io);
    defer memory.mutex.unlock(io);
    if (memory.subscribers == std.math.maxInt(u16)) return error.QueueOverflow;
    const run = try memory.getRun(options.run_id);
    try model.requirePageHistory(run.floor, options.after_sequence, .asc, false, detail);
    const reader = try memory.allocator.create(Reader);
    errdefer memory.allocator.destroy(reader);
    reader.* = .{ .options = options.entries() };
    reader.options.run_id = run.id;
    try run.readers.append(memory.allocator, reader);
    memory.subscribers += 1;
    return reader;
}

fn follow(
    context: *anyopaque,
    io: std.Io,
    handle: *anyopaque,
    allocator: Allocator,
    timeout: std.Io.Timeout,
    detail: ?*model.ErrorDetail,
) Error!?model.EntriesPage {
    const memory: *MemoryStore = @ptrCast(@alignCast(context));
    const reader: *Reader = @ptrCast(@alignCast(handle));
    const deadline = timeout.toDeadline(io);
    try memory.mutex.lock(io);
    defer memory.mutex.unlock(io);
    while (true) {
        const run = memory.runs.getPtr(reader.options.run_id) orelse return error.ReadFailed;
        var page = try readPage(run, allocator, reader.options, detail);
        if (page.entries.len != 0) {
            reader.options.after = page.entries[page.entries.len - 1].seq;
            return page;
        }
        page.deinit();
        memory.changed.waitTimeout(io, &memory.mutex, deadline) catch |err| switch (err) {
            error.Timeout => return null,
            error.Canceled => return error.Canceled,
        };
    }
}

fn unsubscribe(context: *anyopaque, io: std.Io, handle: *anyopaque) void {
    const memory: *MemoryStore = @ptrCast(@alignCast(context));
    const reader: *Reader = @ptrCast(@alignCast(handle));
    memory.mutex.lockUncancelable(io);
    defer memory.mutex.unlock(io);
    const run = memory.runs.getPtr(reader.options.run_id) orelse return;
    for (run.readers.items, 0..) |active, index| {
        if (active == reader) {
            _ = run.readers.swapRemove(index);
            memory.allocator.destroy(active);
            memory.subscribers -= 1;
            return;
        }
    }
}

fn retainedCount(context: *anyopaque, io: std.Io, id: model.RunId) Error!u64 {
    const memory: *MemoryStore = @ptrCast(@alignCast(context));
    try memory.mutex.lock(io);
    defer memory.mutex.unlock(io);
    const run = memory.runs.getPtr(id) orelse return 0;
    return @as(u64, @intCast(run.rows.items.len)) -| (run.floor orelse 0);
}

fn head(context: *anyopaque, io: std.Io, run_id: model.RunId) Error!model.Head {
    const memory: *MemoryStore = @ptrCast(@alignCast(context));
    try memory.mutex.lock(io);
    defer memory.mutex.unlock(io);
    const run = memory.runs.getPtr(run_id) orelse return .{};
    const floor = run.floor orelse 0;
    return .{
        .after_seq = if (floor == 0) null else floor - 1,
        .max_seq = if (run.rows.items.len != 0) run.rows.items.len - 1 else null,
    };
}

fn checkpoint(
    context: *anyopaque,
    io: std.Io,
    allocator: Allocator,
    options: model.CheckpointOptions,
    owner: model.OwnerId,
    now: model.TimestampMs,
    detail: ?*model.ErrorDetail,
) Error!model.Checkpoint {
    const memory: *MemoryStore = @ptrCast(@alignCast(context));
    try memory.mutex.lock(io);
    defer memory.mutex.unlock(io);
    const run = try requireOwner(memory.runs.getPtr(options.run_id), owner);
    if (options.seq >= run.rows.items.len or run.rows.items[@intCast(options.seq)] != .live) {
        return error.CheckpointInvalid;
    }
    if (run.floor) |floor| {
        if (options.seq <= floor) {
            if (detail) |out| out.checkpoint_seq = floor;
            return error.CheckpointInvalid;
        }
    }
    const gpa = memory.allocator;
    const index = run.checkpointAt(options.seq);
    if (index == null) try run.checkpoints.ensureUnusedCapacity(gpa, 1);
    const state = try gpa.dupe(u8, options.state_json);
    errdefer gpa.free(state);
    const saved: SavedCheckpoint = .{ .seq = options.seq, .state_json = state, .created_at_ms = now };
    const result = try saved.clone(allocator, run.id);
    if (index) |slot| {
        gpa.free(run.checkpoints.items[slot].state_json);
        run.checkpoints.items[slot] = saved;
    } else {
        run.checkpoints.appendAssumeCapacity(saved);
    }
    return result;
}

fn latestCheckpoint(context: *anyopaque, io: std.Io, allocator: Allocator, run_id: model.RunId) Error!?model.Checkpoint {
    const memory: *MemoryStore = @ptrCast(@alignCast(context));
    try memory.mutex.lock(io);
    defer memory.mutex.unlock(io);
    const run = memory.runs.getPtr(run_id) orelse return null;
    const latest = run.latest() orelse return null;
    return try run.checkpoints.items[latest].clone(allocator, run.id);
}

fn compact(
    context: *anyopaque,
    io: std.Io,
    options: model.CompactOptions,
    owner: model.OwnerId,
    now: model.TimestampMs,
    fingerprint: model.Fingerprint,
    detail: ?*model.ErrorDetail,
) Error!model.Compacted {
    const memory: *MemoryStore = @ptrCast(@alignCast(context));
    try memory.mutex.lock(io);
    defer memory.mutex.unlock(io);
    const run = try requireOwner(memory.runs.getPtr(options.run_id), owner);
    const index = (if (options.up_to) |seq| run.checkpointAt(seq) else run.latest()) orelse {
        return error.CheckpointInvalid;
    };
    const saved = run.checkpoints.items[index];
    if (saved.compacted_at_ms != null) return .{ .checkpoint_seq = saved.seq, .deleted = 0 };
    try requireReaders(run, saved.seq, detail);
    return retire(memory.allocator, run, saved.seq, now, fingerprint);
}

fn requireReaders(run: *const Run, target: model.Seq, detail: ?*model.ErrorDetail) Error!void {
    for (run.readers.items) |reader| {
        if (model.cursorBehind(reader.options.after, target)) {
            if (detail) |out| out.checkpoint_seq = target;
            return error.ReaderBehind;
        }
    }
}

fn compactionCandidate(context: *anyopaque, io: std.Io, id: model.RunId, max_retired: u32) Error!?model.Seq {
    const memory: *MemoryStore = @ptrCast(@alignCast(context));
    try memory.mutex.lock(io);
    defer memory.mutex.unlock(io);
    const run = memory.runs.getPtr(id) orelse return null;
    if (run.rows.items.len == 0) return null;
    const seq = model.compactionTarget(run.floor, run.rows.items.len - 1, max_retired) orelse return null;
    try requireReaders(run, seq, null);
    return seq;
}

fn checkpointAndCompact(context: *anyopaque, io: std.Io, _: Allocator, options: model.CheckpointOptions, owner: model.OwnerId, now: model.TimestampMs, fingerprint: model.Fingerprint) Error!model.Compacted {
    const memory: *MemoryStore = @ptrCast(@alignCast(context));
    try memory.mutex.lock(io);
    defer memory.mutex.unlock(io);
    const run = try requireOwner(memory.runs.getPtr(options.run_id), owner);
    if (options.seq >= run.rows.items.len or run.rows.items[@intCast(options.seq)] != .live) return error.CheckpointInvalid;
    if (run.floor) |floor| if (options.seq <= floor) return error.CheckpointInvalid;
    try requireReaders(run, options.seq, null);

    const gpa = memory.allocator;
    if (run.checkpointAt(options.seq) != null) return retire(gpa, run, options.seq, now, fingerprint);
    try run.checkpoints.ensureUnusedCapacity(gpa, 1);
    const state = try gpa.dupe(u8, options.state_json);
    errdefer gpa.free(state);
    run.checkpoints.appendAssumeCapacity(.{ .seq = options.seq, .state_json = state, .created_at_ms = now });
    errdefer _ = run.checkpoints.pop();
    return retire(gpa, run, options.seq, now, fingerprint);
}

fn retire(gpa: Allocator, run: *Run, target: model.Seq, now: model.TimestampMs, fingerprint: model.Fingerprint) Error!model.Compacted {
    const index = run.checkpointAt(target) orelse return error.CheckpointInvalid;
    const floor = run.floor orelse 0;
    const retiring = run.rows.items[@intCast(floor)..@intCast(target)];
    const hashes = try gpa.alloc([32]u8, retiring.len);
    defer gpa.free(hashes);
    for (retiring, hashes) |row, *hash| {
        if (row != .live) return error.SequenceConflict;
        const entry = row.live;
        hash.* = try fingerprint.hash(gpa, entry.event_type, entry.payload_json, entry.meta_json);
    }
    for (retiring, hashes) |*row, hash| {
        freeEntry(gpa, row.live);
        row.* = .{ .retired = hash };
    }
    run.checkpoints.items[index].compacted_at_ms = now;
    var i: usize = 0;
    while (i < run.checkpoints.items.len) {
        if (run.checkpoints.items[i].seq < target) {
            const removed = run.checkpoints.swapRemove(i);
            gpa.free(removed.state_json);
        } else {
            i += 1;
        }
    }
    run.floor = target;
    return .{ .checkpoint_seq = target, .deleted = retiring.len };
}
