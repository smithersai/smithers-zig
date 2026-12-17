const std = @import("std");

pub const max_identifier_length = 1024;
pub const max_entries_limit = 10_000;
pub const max_sequence: u64 = (1 << 53) - 2;
pub const max_timestamp: u64 = max_sequence + 1;
pub const default_max_entry_bytes = 2 * 1024 * 1024 - 64 * 1024;

pub const RunId = []const u8;
pub const SourceId = []const u8;
pub const Seq = u64;
pub const SourceSeq = u64;
pub const TimestampMs = u64;

pub const JournalErrorCode = enum {
    invalid_event,
    idempotency_conflict,
    sequence_conflict,
    fence_lost,
    queue_overflow,
    journal_closed,
    sink_failed,
    read_failed,
    decode_failed,
    projection_failed,
    checkpoint_invalid,
    reader_behind,
    compacted,
    unknown,
};

pub const JournalError = std.mem.Allocator.Error || std.Io.Cancelable || error{
    InvalidEvent,
    IdempotencyConflict,
    SequenceConflict,
    FenceLost,
    QueueOverflow,
    JournalClosed,
    SinkFailed,
    ReadFailed,
    DecodeFailed,
    ProjectionFailed,
    CheckpointInvalid,
    ReaderBehind,
    Compacted,
    Unknown,
};

pub fn errorCode(err: JournalError) ?JournalErrorCode {
    return switch (err) {
        error.InvalidEvent => .invalid_event,
        error.IdempotencyConflict => .idempotency_conflict,
        error.SequenceConflict => .sequence_conflict,
        error.FenceLost => .fence_lost,
        error.QueueOverflow => .queue_overflow,
        error.JournalClosed => .journal_closed,
        error.SinkFailed => .sink_failed,
        error.ReadFailed => .read_failed,
        error.DecodeFailed => .decode_failed,
        error.ProjectionFailed => .projection_failed,
        error.CheckpointInvalid => .checkpoint_invalid,
        error.ReaderBehind => .reader_behind,
        error.Compacted => .compacted,
        error.Unknown => .unknown,
        error.Canceled, error.OutOfMemory => null,
    };
}

pub const OwnerId = struct {
    host_id: []const u8,
    pid: u64,
    nonce: []const u8,

    pub fn eql(a: OwnerId, b: OwnerId) bool {
        return a.pid == b.pid and std.mem.eql(u8, a.host_id, b.host_id) and std.mem.eql(u8, a.nonce, b.nonce);
    }
};

pub const Dedupe = enum { content, identity };

/// All caller-owned values and strings need to live through the call only.
pub const Input = struct {
    run_id: RunId,
    source_id: SourceId,
    source_seq: ?SourceSeq = null,
    dedupe: Dedupe = .content,
    event_type: []const u8,
    payload: std.json.Value,
    meta: std.json.Value = .null,
};

pub const Entry = struct {
    run_id: RunId,
    seq: Seq,
    event_id: []const u8,
    source_id: SourceId,
    source_seq: SourceSeq,
    emitted_at_ms: TimestampMs,
    event_type: []const u8,
    payload_json: []const u8,
    meta_json: []const u8,

    /// Copies the entry and its strings into the supplied arena.
    pub fn clone(entry: Entry, arena: std.mem.Allocator) std.mem.Allocator.Error!Entry {
        var copy = entry;
        copy.run_id = try arena.dupe(u8, entry.run_id);
        copy.source_id = try arena.dupe(u8, entry.source_id);
        copy.event_id = try arena.dupe(u8, entry.event_id);
        copy.event_type = try arena.dupe(u8, entry.event_type);
        copy.payload_json = try arena.dupe(u8, entry.payload_json);
        copy.meta_json = try arena.dupe(u8, entry.meta_json);
        return copy;
    }
};

pub const Accepted = struct { seq: Seq, source_seq: SourceSeq };
pub const Duplicate = struct {
    seq: Seq,
    source_seq: SourceSeq,
    status: enum { pending, committed } = .committed,
};
pub const DurableReceipt = union(enum) { accepted: Accepted, duplicate: Duplicate };

pub const EntriesOrder = enum { asc, desc };
pub const EntriesOptions = struct {
    run_id: RunId,
    after: ?Seq = null,
    order: EntriesOrder = .asc,
    event_types: ?[]const []const u8 = null,
    limit: usize,

    pub fn validate(options: EntriesOptions) JournalError!void {
        _ = try identifierLength(options.run_id);
        if (options.limit == 0 or options.limit > max_entries_limit) return error.InvalidEvent;
        if (options.after) |after| if (after > max_sequence) return error.InvalidEvent;
        if (options.event_types) |types| {
            if (types.len == 0 or types.len > 64) return error.InvalidEvent;
            for (types) |event_type| _ = try identifierLength(event_type);
        }
    }

    pub fn matches(options: EntriesOptions, entry: Entry) bool {
        if (options.after) |after| if (entry.seq <= after) return false;
        const types = options.event_types orelse return true;
        for (types) |event_type| if (std.mem.eql(u8, event_type, entry.event_type)) return true;
        return false;
    }
};

pub const EntriesPage = struct {
    arena: std.heap.ArenaAllocator,
    entries: []const Entry,
    has_more: bool,

    pub fn deinit(page: *EntriesPage) void {
        page.arena.deinit();
        page.* = undefined;
    }
};

pub const StreamOptions = struct {
    run_id: RunId,
    after_sequence: ?Seq = null,
    limit: usize = 128,

    pub fn entries(options: StreamOptions) EntriesOptions {
        return .{ .run_id = options.run_id, .after = options.after_sequence, .limit = options.limit };
    }
};

/// Compaction and read refusals can report the relevant checkpoint atomically.
pub const ErrorDetail = struct { checkpoint_seq: ?Seq = null };

/// The sequence following an exclusive cursor is the first one it needs.
pub fn cursorBehind(after: ?Seq, floor: Seq) bool {
    const next = if (after) |seq| seq +| 1 else 0;
    return next < floor;
}

/// A newest-first page with more retained matches has not reached the floor.
pub fn requirePageHistory(floor: ?Seq, after: ?Seq, order: EntriesOrder, has_more: bool, detail: ?*ErrorDetail) JournalError!void {
    const boundary = floor orelse return;
    if ((order == .desc and has_more) or !cursorBehind(after, boundary)) return;
    if (detail) |out| out.checkpoint_seq = boundary;
    return error.Compacted;
}

pub const CheckpointOptions = struct { run_id: RunId, seq: Seq, state_json: []const u8 };
pub const Checkpoint = struct {
    arena: std.heap.ArenaAllocator,
    run_id: RunId,
    seq: Seq,
    state_json: []const u8,
    created_at_ms: TimestampMs,
    compacted_at_ms: ?TimestampMs = null,

    pub fn deinit(checkpoint: *Checkpoint) void {
        checkpoint.arena.deinit();
        checkpoint.* = undefined;
    }
};

pub const CompactOptions = struct { run_id: RunId, up_to: ?Seq = null };
pub const Compacted = struct { checkpoint_seq: Seq, deleted: usize };
pub const Head = struct { generation: u64 = 0, after_seq: ?Seq = null, max_seq: ?Seq = null };

/// Selects a retained row while bounding the number of dense rows retired.
pub fn compactionTarget(floor: ?Seq, tail: Seq, max_retired: u32) ?Seq {
    const target = @min(tail, (floor orelse 0) +| max_retired);
    if (floor) |seq| if (target <= seq) return null;
    return target;
}

pub const PreparedAppend = struct {
    run_id: RunId,
    source_id: SourceId,
    source_seq: ?SourceSeq,
    dedupe: Dedupe,
    emitted_at_ms: TimestampMs,
    event_type: []const u8,
    payload_json: []const u8,
    meta_json: []const u8,
};

pub const Fingerprint = struct {
    context: *const anyopaque,
    hash_fn: *const fn (*const anyopaque, std.mem.Allocator, []const u8, []const u8, []const u8) JournalError![32]u8,

    pub fn hash(
        fingerprint: Fingerprint,
        allocator: std.mem.Allocator,
        event_type: []const u8,
        payload_json: []const u8,
        meta_json: []const u8,
    ) JournalError![32]u8 {
        return fingerprint.hash_fn(fingerprint.context, allocator, event_type, payload_json, meta_json);
    }
};

pub const Fence = union(enum) { owned: OwnerId, unfenced };

/// The adapter checks fences, reserves sequences, and records events in one write.
/// Its methods consume the borrowed input synchronously and return owned pages and checkpoints.
pub const Store = struct {
    context: *anyopaque,
    vtable: *const Vtable,

    pub const AutomaticCompaction = struct {
        candidate: *const fn (*anyopaque, std.Io, RunId, u32) JournalError!?Seq,
        commit: *const fn (*anyopaque, std.Io, std.mem.Allocator, CheckpointOptions, OwnerId, TimestampMs, Fingerprint) JournalError!Compacted,
    };

    pub const Vtable = struct {
        append: *const fn (*anyopaque, std.Io, PreparedAppend, Fence, Fingerprint) JournalError!DurableReceipt,
        entries: *const fn (*anyopaque, std.Io, std.mem.Allocator, EntriesOptions, ?*ErrorDetail) JournalError!EntriesPage,
        head: *const fn (*anyopaque, std.Io, RunId) JournalError!Head,
        retained_count: ?*const fn (*anyopaque, std.Io, RunId) JournalError!u64 = null,
        automatic_compaction: ?AutomaticCompaction = null,
        checkpoint: *const fn (
            *anyopaque,
            std.Io,
            std.mem.Allocator,
            CheckpointOptions,
            OwnerId,
            TimestampMs,
            ?*ErrorDetail,
        ) JournalError!Checkpoint,
        latest_checkpoint: *const fn (*anyopaque, std.Io, std.mem.Allocator, RunId) JournalError!?Checkpoint,
        compact: *const fn (
            *anyopaque,
            std.Io,
            CompactOptions,
            OwnerId,
            TimestampMs,
            Fingerprint,
            ?*ErrorDetail,
        ) JournalError!Compacted,
        subscribe: *const fn (*anyopaque, std.Io, StreamOptions, ?*ErrorDetail) JournalError!*anyopaque,
        follow: *const fn (
            *anyopaque,
            std.Io,
            *anyopaque,
            std.mem.Allocator,
            std.Io.Timeout,
            ?*ErrorDetail,
        ) JournalError!?EntriesPage,
        unsubscribe: *const fn (*anyopaque, std.Io, *anyopaque) void,
    };
};

/// Counts the UTF-16 code units used by JS string length and persisted event IDs.
pub fn identifierLength(identifier: []const u8) JournalError!usize {
    if (identifier.len == 0 or identifier.len > max_identifier_length * 3) return error.InvalidEvent;
    const view = std.unicode.Utf8View.init(identifier) catch return error.InvalidEvent;
    var iterator = view.iterator();
    var length: usize = 0;
    while (iterator.nextCodepoint()) |cp| {
        if (cp == 0) return error.InvalidEvent;
        length += if (cp <= 0xffff) @as(usize, 1) else 2;
        if (length > max_identifier_length) return error.InvalidEvent;
    }
    return length;
}

/// Caller owns the returned UTF-8 event ID.
pub fn makeEventId(allocator: std.mem.Allocator, run: RunId, source: SourceId, seq: SourceSeq) JournalError![]u8 {
    const run_len = try identifierLength(run);
    const source_len = try identifierLength(source);
    if (seq > max_sequence) return error.InvalidEvent;
    return std.fmt.allocPrint(allocator, "flows:event:{d}:{s}{d}:{s}{d}", .{ run_len, run, source_len, source, seq });
}

test "identifiers are bounded in UTF-16 and cannot alias across tuple boundaries" {
    const allocator = std.testing.allocator;
    const event = try makeEventId(allocator, "🧪:run", "α", 7);
    defer allocator.free(event);
    try std.testing.expectEqualStrings("flows:event:6:🧪:run1:α7", event);
    try std.testing.expectError(error.InvalidEvent, identifierLength("a\x00b"));
    try std.testing.expectError(error.InvalidEvent, identifierLength("\xed\xa0\x80"));
    try std.testing.expectError(error.InvalidEvent, makeEventId(allocator, "run", "source", max_sequence + 1));
}
