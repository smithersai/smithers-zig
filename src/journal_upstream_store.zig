//! Scoped append and entry cursors over the pinned SQL journal schema.
const std = @import("std");
const database = @import("database.zig");
const crypto = @import("crypto.zig");
const model = @import("journal/model.zig");
const encoding = @import("journal/encoding.zig");
const redaction = @import("journal/redaction.zig");
const write = @import("journal_upstream_store/append.zig");
const page = @import("journal_upstream_store/page.zig");

const Allocator = std.mem.Allocator;
const Error = model.JournalError;

pub const testing = @import("journal_upstream_store/conformance.zig");
pub const Consensus = write.Consensus;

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

pub const Store = struct {
    writer: *database.DurableWriter,
    consensus: Consensus,
    max_entry_bytes: usize = model.default_max_entry_bytes,
    max_page_bytes: usize = 64 * 1024 * 1024,

    pub fn append(store: Store, allocator: Allocator, input: model.Input, fence: model.Fence, services: AppendServices) Error!model.DurableReceipt {
        try store.validateLimits();
        try validateIdentity(input.run_id, input.source_id, input.event_type, input.source_seq, fence);
        const now = try services.clock.now(services.clock.context, store.writer.io);
        if (now > model.max_timestamp) return error.InvalidEvent;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const event: model.PreparedAppend = .{
            .run_id = input.run_id,
            .source_id = input.source_id,
            .source_seq = input.source_seq,
            .dedupe = input.dedupe,
            .emitted_at_ms = now,
            .event_type = input.event_type,
            .payload_json = try encode(scratch, services.redactor, input.payload, store.max_entry_bytes),
            .meta_json = try encode(scratch, services.redactor, input.meta, store.max_entry_bytes),
        };
        if (event.payload_json.len +| event.meta_json.len > store.max_entry_bytes) return error.InvalidEvent;
        return write.append(store.writer, scratch, event, fence, store.consensus, services.digest);
    }

    /// Consumes trusted, already-redacted JSON in its persisted byte representation.
    pub fn appendPrepared(store: Store, allocator: Allocator, event: model.PreparedAppend, fence: model.Fence, digest: crypto.Digest) Error!model.DurableReceipt {
        try store.validateLimits();
        try validateIdentity(event.run_id, event.source_id, event.event_type, event.source_seq, fence);
        if (event.emitted_at_ms > model.max_timestamp or event.payload_json.len +| event.meta_json.len > store.max_entry_bytes) return error.InvalidEvent;
        if (!try std.json.validate(allocator, event.payload_json) or !try std.json.validate(allocator, event.meta_json)) return error.InvalidEvent;
        return write.append(store.writer, allocator, event, fence, store.consensus, digest);
    }

    /// Returns a run-scoped page with the compaction floor from the same statement snapshot.
    /// A page exceeding the configured byte budget fails with ReadFailed.
    pub fn entries(store: Store, allocator: Allocator, options: model.EntriesOptions, detail: ?*model.ErrorDetail) Error!model.EntriesPage {
        if (detail) |out| out.* = .{};
        try store.validateLimits();
        try options.validate();
        return page.read(store.writer, allocator, options, store.max_entry_bytes, store.max_page_bytes, detail);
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
    if (fence == .owned) {
        _ = model.identifierLength(fence.owned.host_id) catch return error.FenceLost;
        _ = model.identifierLength(fence.owned.nonce) catch return error.FenceLost;
        if (fence.owned.pid > model.max_timestamp) return error.FenceLost;
    }
}

fn encode(allocator: Allocator, redactor: redaction.Redactor, value: std.json.Value, limit: usize) Error![]const u8 {
    const sanitized = redactor.apply(allocator, value, limit) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |cause| return cause,
        else => return error.InvalidEvent,
    };
    return encoding.serialize(allocator, sanitized, limit);
}
