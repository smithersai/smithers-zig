//! Scoped append, cursors, and checkpoint maintenance over the pinned SQL journal schema.
const std = @import("std");
const database = @import("database.zig");
const crypto = @import("crypto.zig");
const model = @import("journal/model.zig");
const encoding = @import("journal/encoding.zig");
const redaction = @import("journal/redaction.zig");
const write = @import("journal_upstream_store/append.zig");
const page = @import("journal_upstream_store/page.zig");
const maintenance = @import("journal_upstream_store/maintenance.zig");
const follower = @import("journal_upstream_store/follower.zig");
const deferred = @import("journal_upstream_store/deferred.zig");
const automatic = @import("journal_upstream_store/automatic.zig");
const reservations = @import("journal_upstream_store/reservations.zig");
const wake = @import("journal_upstream_store/wake.zig");
const lossy = @import("journal_upstream_store/lossy.zig");

const Allocator = std.mem.Allocator;
const Error = model.JournalError;

pub const testing = @import("journal_upstream_store/conformance.zig");
pub const follower_testing = @import("journal_upstream_store/follower_conformance.zig");
pub const deferred_testing = @import("journal_upstream_store/deferred_conformance.zig");
pub const Consensus = write.Consensus;
pub const StagedReceipt = write.StagedReceipt;
pub const ReaderGuard = maintenance.ReaderGuard;
pub const TransactionError = Error || database.DatabaseError;
pub const ReaderRegistry = follower.Registry;
pub const RetentionLease = follower.RetentionLease;
pub const Follower = follower.Follower;
pub const FollowerWait = follower.Wait;
pub const DeferredQueue = deferred.Queue;
pub const DeferredLimits = deferred.Limits;
pub const DeferredLoss = deferred.Loss;
pub const AutomaticCompaction = automatic.Options;
pub const Reservations = reservations.Reservations;
pub const ReservationLimits = reservations.Limits;
pub const WakeHub = wake.Hub;
pub const LossyQueue = lossy.Queue;
pub const LossyOptions = lossy.Options;
pub const LossyReceipt = lossy.Receipt;
pub const LossyLoss = lossy.Loss;
pub const LossyCompactionError = lossy.CompactionError;

pub const Clock = struct {
    context: ?*anyopaque,
    now: *const fn (?*anyopaque, std.Io) Error!model.TimestampMs,

    pub const real: Clock = .{ .context = null, .now = wallTime };

    fn wallTime(_: ?*anyopaque, io: std.Io) Error!model.TimestampMs {
        try io.checkCancel();
        const elapsed = std.Io.Clock.real.now(io).toMilliseconds();
        if (elapsed < 0 or elapsed > model.max_timestamp) return error.InvalidEvent;
        return @intCast(elapsed);
    }
};

pub const AppendServices = struct {
    clock: Clock,
    redactor: redaction.Redactor,
    digest: crypto.Digest,
};

pub const CompactServices = struct {
    clock: Clock,
    readers: ReaderGuard,
    digest: crypto.Digest,
    max_events: usize = 65_536,
};

pub const Store = struct {
    writer: *database.DurableWriter,
    consensus: Consensus,
    max_entry_bytes: usize = model.default_max_entry_bytes,
    max_page_bytes: usize = 64 * 1024 * 1024,
    max_checkpoint_bytes: usize = 16 * 1024 * 1024,
    compaction: ?AutomaticCompaction = null,
    reservations: ?*Reservations = null,
    wakes: ?*WakeHub = null,

    pub fn append(store: Store, allocator: Allocator, input: model.Input, fence: model.Fence, services: AppendServices) Error!model.DurableReceipt {
        const receipt = append_row: {
            var arena: std.heap.ArenaAllocator = .init(allocator);
            defer arena.deinit();
            const scratch = arena.allocator();
            break :append_row try write.append(store.writer, scratch, try store.prepare(scratch, input, fence, services), fence, store.appendOptions(services.digest, false));
        };
        if (receipt == .accepted) automatic.notify(store, input.run_id, 1, fence);
        return receipt;
    }

    /// Admits an event in a savepoint. Settle its receipt only after outer COMMIT.
    pub fn appendInTransaction(store: Store, tx: *database.Transaction, allocator: Allocator, input: model.Input, fence: model.Fence, services: AppendServices) TransactionError!StagedReceipt {
        try store.validateScope(tx);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        return write.inTransaction(tx, scratch, try store.prepare(scratch, input, fence, services), fence, store.appendOptions(services.digest, true));
    }

    /// Prepares redacted persisted bytes in the caller's scratch allocator.
    /// Input identifier slices borrow the input until append or a detached copy.
    pub fn prepare(store: Store, scratch: Allocator, input: model.Input, fence: model.Fence, services: AppendServices) Error!model.PreparedAppend {
        try store.validateLimits();
        try validateIdentity(input.run_id, input.source_id, input.event_type, input.source_seq, fence);
        const event: model.PreparedAppend = .{
            .run_id = input.run_id,
            .source_id = input.source_id,
            .source_seq = input.source_seq,
            .dedupe = input.dedupe,
            .emitted_at_ms = try store.timestamp(services.clock),
            .event_type = input.event_type,
            .payload_json = try encode(scratch, services.redactor, input.payload, store.max_entry_bytes),
            .meta_json = try encode(scratch, services.redactor, input.meta, store.max_entry_bytes),
        };
        if (event.payload_json.len +| event.meta_json.len > store.max_entry_bytes) return error.InvalidEvent;
        return event;
    }

    /// Consumes trusted, already-redacted JSON in its persisted byte representation.
    pub fn appendPrepared(store: Store, allocator: Allocator, event: model.PreparedAppend, fence: model.Fence, digest: crypto.Digest) Error!model.DurableReceipt {
        try store.validatePrepared(allocator, event, fence);
        const receipt = try write.append(store.writer, allocator, event, fence, store.appendOptions(digest, false));
        if (receipt == .accepted) automatic.notify(store, event.run_id, 1, fence);
        return receipt;
    }

    /// Consumes trusted, already-redacted JSON and admits it in the caller's savepoint.
    pub fn appendPreparedInTransaction(store: Store, tx: *database.Transaction, allocator: Allocator, event: model.PreparedAppend, fence: model.Fence, digest: crypto.Digest) TransactionError!StagedReceipt {
        try store.validateScope(tx);
        try store.validatePrepared(allocator, event, fence);
        return write.inTransaction(tx, allocator, event, fence, store.appendOptions(digest, true));
    }

    fn appendOptions(store: *const Store, digest: crypto.Digest, scoped: bool) write.Options {
        return .{
            .consensus = store.consensus,
            .digest = digest,
            .reservations = store.reservations,
            .settlement = if (scoped and store.observesCommits()) .{ .context = store, .attach = automatic.register } else null,
        };
    }

    pub fn observesCommits(store: Store) bool {
        return store.compaction != null or store.wakes != null;
    }

    /// Supplies floors to a cold queued producer. A caller-owned transaction
    /// provides its own snapshot so admission never waits on its writer gate.
    pub fn allocationFloors(store: Store, tx: ?*database.Transaction, event: model.PreparedAppend) TransactionError!reservations.LowerBounds {
        if (tx) |scope| try store.validateScope(scope);
        return write.floors(store.writer, tx, event);
    }

    /// Uses an already-admitted producer identity and may move only the run
    /// coordinate forward. An admission overtaken by the retention floor is
    /// refused with InvalidEvent. The queue publishes after the outer commit.
    pub fn stageReserved(store: Store, tx: *database.Transaction, allocator: Allocator, event: model.PreparedAppend, seq: model.Seq, digest: crypto.Digest) TransactionError!StagedReceipt {
        return store.stageReservedWithDetail(tx, allocator, event, seq, digest, null) catch |err| switch (err) {
            error.Compacted => error.InvalidEvent,
            else => |cause| cause,
        };
    }

    /// Returns the retained checkpoint when a cursor has been overtaken.
    pub fn stageReservedWithDetail(store: Store, tx: *database.Transaction, allocator: Allocator, event: model.PreparedAppend, seq: model.Seq, digest: crypto.Digest, detail: ?*model.ErrorDetail) TransactionError!StagedReceipt {
        if (detail) |out| out.* = .{};
        try store.validateScope(tx);
        try store.validatePrepared(allocator, event, .unfenced);
        if (event.source_seq == null or seq > model.max_sequence) return error.InvalidEvent;
        const options: write.Options = .{ .consensus = store.consensus, .digest = digest, .queued_sequence = seq, .detail = detail };
        return write.inTransaction(tx, allocator, event, .unfenced, options);
    }

    fn validatePrepared(store: Store, allocator: Allocator, event: model.PreparedAppend, fence: model.Fence) Error!void {
        try store.validateLimits();
        try validateIdentity(event.run_id, event.source_id, event.event_type, event.source_seq, fence);
        if (event.emitted_at_ms > model.max_timestamp or event.payload_json.len +| event.meta_json.len > store.max_entry_bytes) return error.InvalidEvent;
        if (!try std.json.validate(allocator, event.payload_json) or !try std.json.validate(allocator, event.meta_json)) return error.InvalidEvent;
    }

    /// Returns a run-scoped page with the compaction floor from the same statement snapshot.
    /// A page exceeding the configured byte budget fails with ReadFailed.
    pub fn entries(store: Store, allocator: Allocator, options: model.EntriesOptions, detail: ?*model.ErrorDetail) Error!model.EntriesPage {
        if (detail) |out| out.* = .{};
        try store.validateLimits();
        try options.validate();
        return page.read(store.writer, allocator, options, store.max_entry_bytes, store.max_page_bytes, detail);
    }

    /// Reads the page in the caller's snapshot without reacquiring the writer.
    pub fn entriesInTransaction(store: Store, tx: *database.Transaction, allocator: Allocator, options: model.EntriesOptions, detail: ?*model.ErrorDetail) TransactionError!model.EntriesPage {
        if (detail) |out| out.* = .{};
        try store.validateScope(tx);
        try store.validateLimits();
        try options.validate();
        return page.readInTransaction(tx, allocator, options, store.max_entry_bytes, store.max_page_bytes, detail);
    }

    /// Opens an ascending follower owned by the caller. Close it when finished.
    pub fn follow(store: Store, registry: *ReaderRegistry, options: model.StreamOptions, wait: FollowerWait) Error!Follower {
        try store.validateLimits();
        return Follower.open(store, registry, options, wait);
    }

    /// Uses local commit notifications when a hub is attached, with polling
    /// for writes committed by other processes or other independent hubs.
    pub fn followPublished(store: Store, registry: *ReaderRegistry, options: model.StreamOptions) Error!Follower {
        const wait = if (store.wakes) |hub| hub.waiter(FollowerWait.poll.poll_ms) else FollowerWait.poll;
        return store.follow(registry, options, wait);
    }

    /// Checkpoint JSON is replay state. Its encoded bytes are preserved verbatim.
    pub fn checkpoint(store: Store, allocator: Allocator, options: model.CheckpointOptions, owner: model.OwnerId, clock: Clock, detail: ?*model.ErrorDetail) Error!model.Checkpoint {
        return store.saveCheckpoint(null, allocator, options, owner, clock, detail) catch |err| return maintenance.mapWriteError(err);
    }

    /// Checkpoints may reference an event staged in this transaction.
    pub fn checkpointInTransaction(store: Store, tx: *database.Transaction, allocator: Allocator, options: model.CheckpointOptions, owner: model.OwnerId, clock: Clock, detail: ?*model.ErrorDetail) TransactionError!model.Checkpoint {
        if (detail) |out| out.* = .{};
        try store.validateScope(tx);
        return store.saveCheckpoint(tx, allocator, options, owner, clock, detail);
    }

    fn saveCheckpoint(store: Store, tx: ?*database.Transaction, allocator: Allocator, options: model.CheckpointOptions, owner: model.OwnerId, clock: Clock, detail: ?*model.ErrorDetail) TransactionError!model.Checkpoint {
        if (detail) |out| out.* = .{};
        try store.validateCheckpointLimit();
        try validateMaintenance(options.run_id, options.seq, owner);
        if (options.state_json.len > store.max_checkpoint_bytes or !try std.json.validate(allocator, options.state_json)) return error.InvalidEvent;
        return maintenance.checkpoint(store.writer, tx, allocator, options, owner, store.consensus, try store.timestamp(clock), detail);
    }

    pub fn latestCheckpoint(store: Store, allocator: Allocator, run: model.RunId) Error!?model.Checkpoint {
        _ = try model.identifierLength(run);
        try store.validateCheckpointLimit();
        return maintenance.latest(store.writer, allocator, run, store.max_checkpoint_bytes);
    }

    /// Retires a bounded event range and advances the floor in one transaction.
    /// The caller owns the reader-registration exclusion described by ReaderGuard.
    /// A store with a lossy queue uses LossyQueue.compact to drain admissions.
    pub fn compact(store: Store, allocator: Allocator, options: model.CompactOptions, owner: model.OwnerId, services: CompactServices, detail: ?*model.ErrorDetail) Error!model.Compacted {
        return store.compactScoped(null, allocator, options, owner, services, detail) catch |err| return maintenance.mapWriteError(err);
    }

    /// Stages retirement in the caller's transaction. The reader-registration
    /// exclusion must cover settlement of the enclosing transaction.
    /// Use LossyQueue.compactInTransaction to stage that queue's admissions.
    pub fn compactInTransaction(store: Store, tx: *database.Transaction, allocator: Allocator, options: model.CompactOptions, owner: model.OwnerId, services: CompactServices, detail: ?*model.ErrorDetail) TransactionError!model.Compacted {
        if (detail) |out| out.* = .{};
        try store.validateScope(tx);
        return store.compactScoped(tx, allocator, options, owner, services, detail);
    }

    fn compactScoped(store: Store, tx: ?*database.Transaction, allocator: Allocator, options: model.CompactOptions, owner: model.OwnerId, services: CompactServices, detail: ?*model.ErrorDetail) TransactionError!model.Compacted {
        if (detail) |out| out.* = .{};
        try store.validateLimits();
        try validateMaintenance(options.run_id, options.up_to, owner);
        if (services.max_events >= std.math.maxInt(i32)) return error.InvalidEvent;
        return maintenance.compact(store.writer, tx, options, owner, store.consensus, try store.timestamp(services.clock), store.retirement(allocator, services), detail);
    }

    pub fn retirement(store: Store, allocator: Allocator, services: CompactServices) maintenance.Retirement {
        const row_bytes = @min(store.max_page_bytes, store.max_entry_bytes +| 4 * model.max_identifier_length * 3);
        return .{
            .allocator = allocator,
            .readers = services.readers,
            .digest = services.digest,
            .max_events = services.max_events,
            .max_row_bytes = row_bytes,
            .page_rows = @min(16, store.max_page_bytes / row_bytes),
        };
    }

    pub fn validateCompaction(store: Store, snapshot: model.CheckpointOptions, owner: model.OwnerId) Error!void {
        try store.validateLimits();
        try store.validateCheckpointLimit();
        try validateMaintenance(snapshot.run_id, snapshot.seq, owner);
        if (snapshot.state_json.len > store.max_checkpoint_bytes) return error.CheckpointInvalid;
    }

    fn validateScope(store: Store, tx: *const database.Transaction) database.DatabaseError!void {
        if (tx.writer != store.writer or store.writer.client.read_only or tx.poisoned) return error.InvalidTransaction;
    }

    pub fn timestamp(store: Store, clock: Clock) Error!model.TimestampMs {
        const millis = try clock.now(clock.context, store.writer.io);
        if (millis > model.max_timestamp) return error.InvalidEvent;
        return millis;
    }

    fn validateCheckpointLimit(store: Store) Error!void {
        if (store.max_checkpoint_bytes == 0 or store.max_checkpoint_bytes > std.math.maxInt(i32)) return error.InvalidEvent;
    }

    fn validateLimits(store: Store) Error!void {
        if (store.max_entry_bytes == 0 or store.max_entry_bytes > std.math.maxInt(i32) or
            store.max_page_bytes == 0 or store.max_page_bytes > std.math.maxInt(i32)) return error.InvalidEvent;
    }
};

fn validateIdentity(run: model.RunId, source: model.SourceId, event_type: []const u8, sequence: ?model.SourceSeq, fence: model.Fence) Error!void {
    _ = try model.identifierLength(run);
    _ = try model.identifierLength(source);
    _ = try model.identifierLength(event_type);
    if (sequence) |seq| if (seq > model.max_sequence) return error.InvalidEvent;
    if (fence == .owned) try validateOwner(fence.owned);
}

test {
    _ = wake;
}

fn validateMaintenance(run: model.RunId, sequence: ?model.Seq, owner: model.OwnerId) Error!void {
    _ = try model.identifierLength(run);
    if (sequence) |seq| if (seq > model.max_sequence) return error.InvalidEvent;
    try validateOwner(owner);
}

fn validateOwner(owner: model.OwnerId) Error!void {
    _ = model.identifierLength(owner.host_id) catch return error.FenceLost;
    _ = model.identifierLength(owner.nonce) catch return error.FenceLost;
    if (owner.pid > model.max_timestamp) return error.FenceLost;
}

fn encode(allocator: Allocator, redactor: redaction.Redactor, value: std.json.Value, limit: usize) Error![]const u8 {
    const sanitized = redactor.apply(allocator, value, limit) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |cause| return cause,
        else => return error.InvalidEvent,
    };
    return encoding.serialize(allocator, sanitized, limit);
}
