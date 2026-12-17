//! The Smithers lifecycle journal and its storage injection port.
const std = @import("std");
const crypto = @import("crypto.zig");
const model = @import("journal/model.zig");
const redaction = @import("journal/redaction.zig");
const lines = @import("journal/line_redactor.zig");
const encoding = @import("journal/encoding.zig");

pub const MemoryStore = @import("journal/memory.zig");
pub const SqliteStore = @import("journal/sqlite_store.zig").SqliteStore;
pub const NativeConsensus = @import("journal/sqlite_consensus.zig").NativeConsensus;
pub const sqlite_testing = if (@import("builtin").is_test) @import("journal/sqlite_conformance.zig") else void;
pub const engine_event = @import("journal/engine_event.zig");
pub const engine_projection = @import("journal/engine_projection.zig");
pub const engine_supervisor = @import("journal/engine_supervisor.zig");
pub const engine_projection_graph = @import("journal/engine_projection_graph.zig");
pub const engine_supervisor_graph = @import("journal/engine_supervisor_graph.zig");
pub const engine_supervisor_recovery = @import("journal/engine_supervisor_recovery.zig");
pub const engine_supervisor_ordering = @import("journal/engine_supervisor_ordering.zig");
pub const execution_fact = @import("journal/execution_fact.zig");
pub const step_fact = @import("journal/step_fact.zig");
pub const call_fact = @import("journal/call_fact.zig");
pub const action_fact_projection = @import("journal/action_fact_projection.zig");
pub const Redactor = redaction.Redactor;
pub const RedactionMode = redaction.RedactionMode;
pub const redactTokenSpans = redaction.redactTokenSpans;
pub const redactText = redaction.redactText;
pub const LineRedactor = lines.LineRedactor;
pub const LineRedactionPolicy = lines.Policy;
pub const CompactionPolicy = @import("journal/compaction_policy.zig").Policy;
pub const CompactionPolicyError = @import("journal/compaction_policy.zig").Error;
pub const JsonStringLimits = redaction.JsonStringLimits;
pub const redactJsonString = redaction.redactJsonString;
pub const RunId = model.RunId;
pub const SourceId = model.SourceId;
pub const Seq = model.Seq;
pub const SourceSeq = model.SourceSeq;
pub const OwnerId = model.OwnerId;
pub const Dedupe = model.Dedupe;
pub const Input = model.Input;
pub const Entry = model.Entry;
pub const Accepted = model.Accepted;
pub const Duplicate = model.Duplicate;
pub const DurableReceipt = model.DurableReceipt;
pub const EntriesOrder = model.EntriesOrder;
pub const EntriesOptions = model.EntriesOptions;
pub const EntriesPage = model.EntriesPage;
pub const StreamOptions = model.StreamOptions;
pub const JournalError = model.JournalError;
pub const JournalErrorCode = model.JournalErrorCode;
pub const ErrorDetail = model.ErrorDetail;
pub const CheckpointOptions = model.CheckpointOptions;
pub const Checkpoint = model.Checkpoint;
pub const CompactOptions = model.CompactOptions;
pub const Compacted = model.Compacted;
pub const Head = model.Head;
pub const Store = model.Store;
pub const Fence = model.Fence;
pub const PreparedAppend = model.PreparedAppend;
pub const Fingerprint = model.Fingerprint;
pub const errorCode = model.errorCode;
pub const makeEventId = model.makeEventId;
pub const max_entries_limit = model.max_entries_limit;
pub const max_sequence = model.max_sequence;
pub const companion_prefix = "flows.companion/";

pub fn isCompanionRunId(run: RunId) bool {
    return std.mem.startsWith(u8, run, companion_prefix);
}

/// Caller owns the returned ID. An ordinary run's cursor never includes companion entries.
pub fn companionRunId(allocator: std.mem.Allocator, digest: crypto.Digest, stream: []const u8, run: RunId) JournalError![]u8 {
    _ = try model.identifierLength(run);
    _ = try model.identifierLength(stream);
    const hash = digest.digest(run) catch return error.SinkFailed;
    const identifier = try std.fmt.allocPrint(allocator, "{s}{s}/{s}", .{ companion_prefix, stream, &hash });
    errdefer allocator.free(identifier);
    _ = try model.identifierLength(identifier);
    return identifier;
}

pub const Journal = struct {
    io: std.Io,
    store: Store,
    redactor: Redactor,
    digest: crypto.Digest,
    max_entry_bytes: usize = model.default_max_entry_bytes,
    compaction: ?*CompactionPolicy = null,

    pub fn emitDurable(journal: Journal, allocator: std.mem.Allocator, input: Input, owner: OwnerId) JournalError!DurableReceipt {
        return journal.emit(allocator, input, .{ .owned = owner });
    }

    /// Only admissions that are inherently ownerless may use this method.
    pub fn emitDurableUnfenced(journal: Journal, allocator: std.mem.Allocator, input: Input) JournalError!DurableReceipt {
        return journal.emit(allocator, input, .unfenced);
    }

    fn emit(journal: Journal, allocator: std.mem.Allocator, input: Input, fence: Fence) JournalError!DurableReceipt {
        const receipt = commit: {
            var arena = std.heap.ArenaAllocator.init(allocator);
            defer arena.deinit();
            const event = try journal.prepare(arena.allocator(), input);
            break :commit try journal.store.vtable.append(journal.store.context, journal.io, event, fence, journal.fingerprint());
        };
        if (journal.compaction) |policy| {
            if (receipt == .accepted) policy.noteCommitted(journal, input.run_id, 1, fence);
        }
        return receipt;
    }

    /// Prepares an event for a caller-owned transaction. Input identifiers
    /// borrow the input and serialized data borrows the supplied arena.
    pub fn prepare(journal: Journal, scratch: std.mem.Allocator, input: Input) JournalError!PreparedAppend {
        _ = try model.identifierLength(input.run_id);
        _ = try model.identifierLength(input.source_id);
        _ = try model.identifierLength(input.event_type);
        if (input.source_seq) |seq| if (seq > max_sequence) return error.InvalidEvent;
        const timestamp = try journal.currentTime();

        const payload = try journal.encode(scratch, input.payload);
        const meta = try journal.encode(scratch, input.meta);
        if (payload.len +| meta.len > journal.max_entry_bytes) return error.InvalidEvent;
        return .{
            .run_id = input.run_id,
            .source_id = input.source_id,
            .source_seq = input.source_seq,
            .dedupe = input.dedupe,
            .emitted_at_ms = timestamp,
            .event_type = input.event_type,
            .payload_json = payload,
            .meta_json = meta,
        };
    }

    fn encode(journal: Journal, arena: std.mem.Allocator, value: std.json.Value) JournalError![]const u8 {
        const redacted = journal.redactor.apply(arena, value, journal.max_entry_bytes) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |other| return other,
            else => return error.InvalidEvent,
        };
        return encoding.serialize(arena, redacted, journal.max_entry_bytes);
    }

    pub fn entries(journal: Journal, allocator: std.mem.Allocator, options: EntriesOptions) JournalError!EntriesPage {
        return journal.entriesWithDetail(allocator, options, null);
    }

    pub fn entriesWithDetail(
        journal: Journal,
        allocator: std.mem.Allocator,
        options: EntriesOptions,
        detail: ?*ErrorDetail,
    ) JournalError!EntriesPage {
        if (detail) |out| out.* = .{};
        try options.validate();
        return journal.store.vtable.entries(journal.store.context, journal.io, allocator, options, detail);
    }

    pub fn head(journal: Journal, id: RunId) JournalError!Head {
        _ = try model.identifierLength(id);
        return journal.store.vtable.head(journal.store.context, journal.io, id);
    }

    /// Opens a lossless paged follower. Close it when the consumer is finished.
    pub fn stream(journal: Journal, options: StreamOptions, detail: ?*ErrorDetail) JournalError!Follower {
        if (detail) |out| out.* = .{};
        try options.entries().validate();
        const handle = try journal.store.vtable.subscribe(journal.store.context, journal.io, options, detail);
        return .{ .io = journal.io, .store = journal.store, .handle = handle };
    }

    pub fn checkpoint(
        journal: Journal,
        allocator: std.mem.Allocator,
        options: CheckpointOptions,
        owner: OwnerId,
        detail: ?*ErrorDetail,
    ) JournalError!Checkpoint {
        if (detail) |out| out.* = .{};
        _ = try model.identifierLength(options.run_id);
        if (options.seq > max_sequence) return error.InvalidEvent;
        const parsed = std.json.parseFromSlice(std.json.Value, allocator, options.state_json, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidEvent,
        };
        defer parsed.deinit();
        return journal.store.vtable.checkpoint(
            journal.store.context,
            journal.io,
            allocator,
            options,
            owner,
            try journal.currentTime(),
            detail,
        );
    }

    pub fn latestCheckpoint(journal: Journal, allocator: std.mem.Allocator, id: RunId) JournalError!?Checkpoint {
        _ = try model.identifierLength(id);
        return journal.store.vtable.latest_checkpoint(journal.store.context, journal.io, allocator, id);
    }

    pub fn compact(journal: Journal, options: CompactOptions, owner: OwnerId, detail: ?*ErrorDetail) JournalError!Compacted {
        if (detail) |out| out.* = .{};
        _ = try model.identifierLength(options.run_id);
        if (options.up_to) |seq| if (seq > max_sequence) return error.InvalidEvent;
        return journal.store.vtable.compact(
            journal.store.context,
            journal.io,
            options,
            owner,
            try journal.currentTime(),
            journal.fingerprint(),
            detail,
        );
    }

    pub fn currentTime(journal: Journal) JournalError!model.TimestampMs {
        const clock: std.Io.Clock = .real;
        const ms = clock.now(journal.io).toMilliseconds();
        if (ms < 0 or ms > model.max_timestamp) return error.InvalidEvent;
        return @intCast(ms);
    }

    pub fn fingerprint(journal: *const Journal) Fingerprint {
        return .{ .context = &journal.digest, .hash_fn = hashEvent };
    }
};

/// An owned subscription to committed entries for a single run.
pub const Follower = struct {
    io: std.Io,
    store: Store,
    handle: *anyopaque,

    /// Advances the cursor after a successful read. Null means the deadline elapsed.
    /// Calls to next and deinit must be serialized by the owner of the follower.
    pub fn next(
        follower: *Follower,
        allocator: std.mem.Allocator,
        timeout: std.Io.Timeout,
        detail: ?*ErrorDetail,
    ) JournalError!?EntriesPage {
        if (detail) |out| out.* = .{};
        return follower.store.vtable.follow(follower.store.context, follower.io, follower.handle, allocator, timeout, detail);
    }

    pub fn deinit(follower: *Follower) void {
        follower.store.vtable.unsubscribe(follower.store.context, follower.io, follower.handle);
        follower.* = undefined;
    }
};

fn hashEvent(
    context: *const anyopaque,
    allocator: std.mem.Allocator,
    event_type: []const u8,
    payload_json: []const u8,
    meta_json: []const u8,
) JournalError![32]u8 {
    const digest: *const crypto.Digest = @ptrCast(@alignCast(context));
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    std.json.Stringify.value([_]([]const u8){ event_type, payload_json, meta_json }, .{}, &output.writer) catch {
        return error.OutOfMemory;
    };
    return digest.hash(output.written()) catch return error.SinkFailed;
}

test {
    _ = @import("journal/conformance.zig");
    _ = redaction;
    _ = lines;
    _ = @import("journal/compaction_policy_conformance.zig");
    _ = engine_event;
    _ = engine_projection.testing;
    _ = engine_supervisor.testing;
    _ = engine_projection_graph.testing;
    _ = engine_supervisor_graph.testing;
    _ = engine_supervisor_recovery.testing;
    _ = engine_supervisor_ordering.testing;
    _ = execution_fact;
}
