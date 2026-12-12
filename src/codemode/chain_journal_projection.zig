//! Projects exact committed Chain evidence into an independent event journal.
const std = @import("std");
const events = @import("chain_events.zig");
const journal = @import("../journal/model.zig");
const crypto = @import("../crypto.zig");
const fields = @import("../journal/action_fact_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = journal.JournalError || error{ InvalidCursor, ConflictingEvidence, InvalidReceipt };
pub const sql = @import("chain_journal_projection_sql.zig");
pub const testing = @import("chain_journal_conformance.zig");

/// Native category for this optional projection. The payload retains the
/// exact pinned Chain tag and data, independently of the physical envelope.
pub const event_type = "flows.chain.event";
const producer_prefix = "chain-journal:";
pub const max_events_per_pass = 256;
pub const max_bytes_per_pass = 16 * 1024 * 1024;
const past_end = @as(u64, journal.max_sequence) + 1;

pub const Scope = struct {
    run_id: journal.RunId,
    lineage_id: []const u8,
    chain: []const u8,
    generation: u53 = 0,

    pub fn eql(left: Scope, right: Scope) bool {
        return left.generation == right.generation and same(left.run_id, right.run_id) and
            same(left.lineage_id, right.lineage_id) and same(left.chain, right.chain);
    }

    fn validate(scope: Scope) Error!void {
        _ = try journal.identifierLength(scope.run_id);
        _ = try journal.identifierLength(scope.lineage_id);
        if (scope.chain.len != 0) _ = try journal.identifierLength(scope.chain);
    }
};

pub const Authority = struct {
    context: ?*const anyopaque,
    /// Proves that the caller may project this exact runtime and journal scope.
    verify: *const fn (?*const anyopaque, Allocator, Io, Scope) Error!bool,
};

pub const Record = struct {
    scope: Scope,
    position: u53,
    revision: u53,
    event_json: []const u8,
};

pub const Lookup = union(enum) { committed: Record, missing, pending, stale };

/// The source supplies detached bytes of a committed, immutable event outbox.
/// Latest runtime state, pending claims, and payload hashes confer no evidence.
pub const Source = struct {
    context: ?*const anyopaque,
    exact: *const fn (?*const anyopaque, Allocator, Io, Scope, u53) Error!Lookup,
};

pub const Destination = struct {
    context: ?*const anyopaque,
    /// Atomically append or confirm an exact content duplicate of the
    /// physical producer tuple. Committed acknowledgements alone are final.
    append: *const fn (?*const anyopaque, Allocator, Io, journal.Input) Error!journal.DurableReceipt,
};

pub const Options = struct { scope: Scope, authority: Authority, source: Source, destination: Destination, digest: crypto.Digest };
pub const Cursor = struct { stream: [64]u8, next: u64 = 0 };
pub const Status = enum { missing, pending, stale, destination_pending, limited, complete };
pub const Receipt = struct { seq: journal.Seq, source_seq: journal.SourceSeq };
pub const Progress = struct { status: Status, copied: usize, last: ?Receipt = null };

pub const Projector = struct {
    arena: std.heap.ArenaAllocator,
    options: Options,
    stream: [64]u8,
    source_id: [producer_prefix.len + 64]u8,

    pub fn init(allocator: Allocator, options: Options) Error!Projector {
        try options.scope.validate();
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        var owned = options;
        owned.scope = .{
            .run_id = try scratch.dupe(u8, options.scope.run_id),
            .lineage_id = try scratch.dupe(u8, options.scope.lineage_id),
            .chain = try scratch.dupe(u8, options.scope.chain),
            .generation = options.scope.generation,
        };
        const stream = try streamDigest(scratch, options.digest, owned.scope);
        return .{ .arena = arena, .options = owned, .stream = stream, .source_id = producer_prefix.* ++ stream };
    }

    pub fn deinit(projector: *Projector) void {
        projector.arena.deinit();
        projector.* = undefined;
    }

    pub fn cursor(projector: *const Projector) Cursor {
        return .{ .stream = projector.stream };
    }

    /// Earlier confirmed records keep their positions when a later write
    /// loses its acknowledgement. That exact record remains the next retry.
    pub fn catchUp(projector: *const Projector, allocator: Allocator, io: Io, current: *Cursor, limit: usize) Error!Progress {
        if (limit == 0 or limit > max_events_per_pass) return error.InvalidEvent;
        try projector.validateCursor(current.*);
        var copied: usize = 0;
        var remaining: usize = max_bytes_per_pass;
        var last: ?Receipt = null;
        while (copied < limit) : (copied += 1) {
            if (current.next == past_end) return .{ .status = .complete, .copied = copied, .last = last };
            var arena: std.heap.ArenaAllocator = .init(allocator);
            defer arena.deinit();
            const observed = try projector.step(arena.allocator(), allocator, io, @intCast(current.next), remaining);
            switch (observed) {
                .paused => |status| return .{ .status = status, .copied = copied, .last = last },
                .committed => |receipt| {
                    last = receipt.receipt;
                    remaining -= receipt.bytes;
                    current.next += 1;
                },
            }
        }
        return .{ .status = .limited, .copied = copied, .last = last };
    }

    fn validateCursor(projector: *const Projector, current: Cursor) Error!void {
        if (current.next > past_end or !std.crypto.timing_safe.eql([64]u8, current.stream, projector.stream)) return error.InvalidCursor;
    }

    const Step = union(enum) { paused: Status, committed: struct { receipt: Receipt, bytes: usize } };

    fn step(projector: *const Projector, arena: Allocator, owner: Allocator, io: Io, position: u53, remaining: usize) Error!Step {
        try projector.authorize(arena, io);
        const options = projector.options;
        const record = switch (try options.source.exact(options.source.context, arena, io, options.scope, position)) {
            .committed => |value| value,
            .pending => return .{ .paused = .pending },
            .missing => return .{ .paused = .missing },
            .stale => return .{ .paused = .stale },
        };
        try projector.validateRecord(record, position);
        if (record.event_json.len > remaining) return .{ .paused = .limited };
        const checksum = options.digest.digest(record.event_json) catch return error.SinkFailed;
        var decoded = events.decode(arena, record.event_json) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.DecodeFailed,
        };
        defer decoded.deinit();
        try validateEvent(decoded.event, options.scope.chain, options.digest);
        const request = try projector.prepare(arena, record, decoded.event, checksum);

        try projector.authorize(arena, io);
        const confirmed = switch (try options.source.exact(options.source.context, arena, io, options.scope, position)) {
            .committed => |value| value,
            .pending => return .{ .paused = .pending },
            .missing => return .{ .paused = .missing },
            .stale => return .{ .paused = .stale },
        };
        try projector.validateRecord(confirmed, position);
        const fresh_checksum = options.digest.digest(confirmed.event_json) catch return error.SinkFailed;
        if (confirmed.revision != record.revision or !std.crypto.timing_safe.eql([64]u8, checksum, fresh_checksum))
            return error.ConflictingEvidence;
        // A fresh grant after the source read fences revocation while the
        // source is assembling its detached evidence.
        try projector.authorize(arena, io);
        const accepted = switch (try options.destination.append(options.destination.context, owner, io, request)) {
            .accepted => |value| value,
            .duplicate => |value| if (value.status == .committed)
                journal.Accepted{ .seq = value.seq, .source_seq = value.source_seq }
            else
                return .{ .paused = .destination_pending },
        };
        if (accepted.source_seq != position or accepted.seq > journal.max_sequence) return error.InvalidReceipt;
        return .{ .committed = .{ .receipt = .{ .seq = accepted.seq, .source_seq = accepted.source_seq }, .bytes = record.event_json.len } };
    }

    fn authorize(projector: *const Projector, arena: Allocator, io: Io) Error!void {
        try io.checkCancel();
        const authority = projector.options.authority;
        if (!try authority.verify(authority.context, arena, io, projector.options.scope)) return error.FenceLost;
    }

    fn validateRecord(projector: *const Projector, record: Record, position: u53) Error!void {
        if (!record.scope.eql(projector.options.scope) or record.position != position) return error.ConflictingEvidence;
        if (record.revision == 0 or record.event_json.len == 0 or record.event_json.len > events.max_event_bytes)
            return error.DecodeFailed;
    }

    fn prepare(projector: *const Projector, arena: Allocator, record: Record, event: events.Event, checksum: [64]u8) Error!journal.Input {
        const encoded = events.toValue(arena, event) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.DecodeFailed,
        };
        const projection = try fields.record(arena, &.{
            .{ "version", fields.natural(1) },
            .{ "chain", fields.text(projector.options.scope.chain) },
            .{ "generation", fields.natural(projector.options.scope.generation) },
            .{ "position", fields.natural(record.position) },
            .{ "revision", fields.natural(record.revision) },
            .{ "evidenceDigest", fields.text(try arena.dupe(u8, &checksum)) },
        });
        return .{
            .run_id = projector.options.scope.run_id,
            .source_id = &projector.source_id,
            .source_seq = record.position,
            .event_type = event_type,
            .payload = encoded,
            .dedupe = .content,
            .meta = try fields.record(arena, &.{
                .{ "lineageId", fields.text(projector.options.scope.lineage_id) },
                .{ "chainJournal", projection },
            }),
        };
    }
};

fn streamDigest(arena: Allocator, digest: crypto.Digest, scope: Scope) Error![64]u8 {
    const identity = try std.json.Stringify.valueAlloc(arena, .{
        "chain-journal/v1", scope.run_id, scope.lineage_id, scope.chain, scope.generation,
    }, .{});
    defer arena.free(identity);
    return digest.digest(identity) catch error.SinkFailed;
}

fn validateEvent(event: events.Event, scope: []const u8, digest: crypto.Digest) Error!void {
    if (!event.inScope(scope)) return error.ConflictingEvidence;
    switch (event.data) {
        .LinkAuthored => |item| try verifyScript(digest, item.script),
        .CallSettled => |item| {
            if (item.link != item.key.link or item.name.len == 0) return error.DecodeFailed;
            try validateCallKey(item.key);
        },
        .LinkEnded => |item| if (item.outcome == .To) try verifyScript(digest, item.outcome.To),
        .SteeringDrained => |item| if (item.messages.len == 0) return error.DecodeFailed,
        else => {},
    }
}

pub fn validateCallKey(key: events.CallKey) Error!void {
    if (!hashText(key.entryDigest) or (key.scriptDigest.len != 0 and !hashText(key.scriptDigest))) return error.DecodeFailed;
}

fn verifyScript(digest: crypto.Digest, script: events.Script) Error!void {
    if (!hashText(script.digest)) return error.DecodeFailed;
    const expected = digest.digestText(script.text) catch return error.DecodeFailed;
    if (!same(&expected, script.digest)) return error.ConflictingEvidence;
}

fn hashText(text: []const u8) bool {
    if (text.len != 64) return false;
    for (text) |codepoint| switch (codepoint) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
