//! Durable records of external effects and the guard that writes them.
const std = @import("std");
const journal = @import("../journal.zig");
const travel = @import("../time_travel.zig");
const wire = @import("wire.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = travel.TimeTravelError;
const Operation = travel.Operation;

pub const event_type = "flows.time-travel.effect-boundary";
/// The engine writes this kind itself when a run spawns a child.
pub const child_spawn_kind = "flows/engine-store/child-spawn";
/// A terminal record needs one more sequence below the journal's bound.
const max_guard_source_seq = travel.max_safe_integer - 2;

pub const EffectTier = enum { sealed, compensable, irreversible };
pub const EffectStatus = enum { intended, succeeded, unknown };

pub const EffectRecord = struct {
    id: []const u8,
    kind: []const u8,
    tier: EffectTier,
    status: EffectStatus,
    run_id: journal.RunId,
    lineage_id: []const u8,
    seq: journal.Seq,
    input: ?Json = null,
    output: ?Json = null,
    cache_key: ?[]const u8 = null,
    change_id: ?[]const u8 = null,
    idempotency_key: ?[]const u8 = null,
    residue: ?[]const u8 = null,
    /// Names the compensation the adapter owns for this effect.
    compensation: ?[]const u8 = null,
    durable_boundary: bool = true,
    provider_stream: bool = false,
    attempt: ?u64 = null,
    nonce: ?[]const u8 = null,

    pub fn toJson(record: EffectRecord, arena: Allocator) Allocator.Error!Json {
        var fields = try record.members(arena);
        try fields.number("seq", record.seq);
        return fields.build();
    }

    /// Reads a record a receipt carries. Its sequence is part of the record.
    pub fn fromJson(value: ?Json) error{Malformed}!EffectRecord {
        const fields: wire.Reader = try .init(value);
        var record = try decodeMembers(fields);
        record.seq = try wire.required(try fields.integer("seq"));
        _ = try wire.required(fields.raw("durableBoundary"));
        _ = try wire.required(fields.raw("providerStream"));
        return record;
    }

    fn members(record: EffectRecord, arena: Allocator) Allocator.Error!wire.Builder {
        var fields: wire.Builder = .{ .arena = arena };
        try fields.text("id", record.id);
        try fields.text("kind", record.kind);
        try fields.text("tier", @tagName(record.tier));
        try fields.text("status", @tagName(record.status));
        try fields.text("runId", record.run_id);
        try fields.text("lineageId", record.lineage_id);
        try fields.any("input", record.input);
        try fields.any("output", record.output);
        try fields.text("cacheKey", record.cache_key);
        try fields.text("changeId", record.change_id);
        try fields.text("idempotencyKey", record.idempotency_key);
        try fields.text("residue", record.residue);
        try fields.text("compensation", record.compensation);
        try fields.put("durableBoundary", .{ .bool = record.durable_boundary });
        try fields.put("providerStream", .{ .bool = record.provider_stream });
        try fields.number("attempt", record.attempt);
        try fields.text("nonce", record.nonce);
        return fields;
    }
};

pub const Description = struct {
    id: []const u8,
    kind: []const u8,
    tier: EffectTier,
    run_id: journal.RunId,
    lineage_id: []const u8,
    input: ?Json = null,
    cache_key: ?[]const u8 = null,
    change_id: ?[]const u8 = null,
    idempotency_key: ?[]const u8 = null,
    compensation: ?[]const u8 = null,
    residue: ?[]const u8 = null,
    attempt: ?u64 = null,
    nonce: ?[]const u8 = null,
    owner: journal.OwnerId,
    source_id: journal.SourceId,
    /// The terminal record takes the sequence after this one.
    source_seq: journal.SourceSeq,
    durable_boundary: bool = true,
    provider_stream: bool = false,
    /// An object merges into the entry metadata. Any other value nests under
    /// `upstream`.
    metadata: ?Json = null,

    fn valid(description: Description) bool {
        for ([_][]const u8{ description.id, description.kind, description.run_id, description.lineage_id, description.source_id }) |name| {
            if (name.len == 0) return false;
        }
        for ([_]?[]const u8{ description.cache_key, description.change_id, description.idempotency_key, description.compensation, description.nonce }) |optional| {
            if (optional) |name| if (name.len == 0) return false;
        }
        if (description.attempt) |attempt| if (attempt > travel.max_safe_integer) return false;
        return description.source_seq <= travel.max_safe_integer;
    }
};

pub const Sink = struct {
    context: *const anyopaque,
    emit_fn: *const fn (*const anyopaque, std.Io, Allocator, journal.Input, journal.OwnerId) journal.JournalError!journal.DurableReceipt,

    pub fn fromJournal(log: *const journal.Journal) Sink {
        return .{ .context = log, .emit_fn = emit };
    }

    fn emit(context: *const anyopaque, io: std.Io, allocator: Allocator, input: journal.Input, owner: journal.OwnerId) journal.JournalError!journal.DurableReceipt {
        var log = @as(*const journal.Journal, @ptrCast(@alignCast(context))).*;
        log.io = io;
        return log.emitDurable(allocator, input, owner);
    }
};

/// Records intent, runs `action`, then records its outcome. The action returns
/// the JSON its terminal record stores. A boundary that already exists refuses
/// the action, so a retry can never perform the effect twice.
pub fn guard(
    op: *Operation,
    sink: Sink,
    description: Description,
    comptime action: anytype,
    args: anytype,
) (Error || ActionError(action))!Json {
    if (!description.valid()) return op.refuse(error.Invalid, "effect boundary description is invalid", .{});
    if (std.mem.eql(u8, description.kind, child_spawn_kind))
        return op.refuse(error.Invalid, "effect {s} uses the reserved kind {s}", .{ description.id, description.kind });
    if (description.source_seq > max_guard_source_seq)
        return op.refuse(error.Invalid, "effect {s} has no terminal source sequence", .{description.id});
    if (description.tier == .irreversible and description.idempotency_key == null)
        return op.refuse(error.Invalid, "irreversible effect {s} requires an idempotency key", .{description.id});

    const caller = op.io.swapCancelProtection(.blocked);
    defer _ = op.io.swapCancelProtection(caller);
    const intended = emitStatus(op, sink, description, .intended, null) catch |err| return unrecorded(op, description, .intended, err);
    if (intended == .duplicate) return op.refuse(
        error.AlreadyCrossed,
        "effect {s} already crossed its durable boundary; refusing to execute it again",
        .{description.id},
    );

    _ = op.io.swapCancelProtection(caller);
    const outcome = @call(.auto, action, args);
    _ = op.io.swapCancelProtection(.blocked);
    const value = outcome catch |failure| {
        _ = emitStatus(op, sink, description, .unknown, null) catch |err|
            std.log.warn("time travel could not record the unknown boundary of an effect: {t}", .{err});
        return failure;
    };
    _ = emitStatus(op, sink, description, .succeeded, value) catch return settle(op, sink, description, value);
    return value;
}

fn ActionError(comptime action: anytype) type {
    const Result = @typeInfo(@TypeOf(action)).@"fn".return_type.?;
    return @typeInfo(Result).error_union.error_set;
}

/// The first write may have landed before it failed. An unknown record that
/// conflicts proves another terminal record holds the slot, and repeating the
/// success tells whether it is this one.
fn settle(op: *Operation, sink: Sink, description: Description, value: Json) Error!Json {
    if (emitStatus(op, sink, description, .unknown, null)) |_| {
        return op.refuse(
            error.Unknown,
            "effect {s} succeeded, but its succeeded boundary could not be recorded; it is recorded unknown",
            .{description.id},
        );
    } else |err| if (err != error.IdempotencyConflict) return op.refuse(
        error.Unknown,
        "effect {s} succeeded, but neither its succeeded nor its unknown boundary could be recorded",
        .{description.id},
    );
    _ = emitStatus(op, sink, description, .succeeded, value) catch return op.refuse(
        error.Unknown,
        "effect {s} succeeded, but its succeeded boundary could not be confirmed",
        .{description.id},
    );
    return value;
}

fn unrecorded(op: *Operation, description: Description, status: EffectStatus, cause: journal.JournalError) Error {
    return op.wrap(cause, error.Unknown, "could not record {t} boundary for effect {s}", .{ status, description.id });
}

fn emitStatus(op: *Operation, sink: Sink, description: Description, status: EffectStatus, output: ?Json) journal.JournalError!journal.DurableReceipt {
    var scratch: std.heap.ArenaAllocator = .init(op.arena);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const record: EffectRecord = .{
        .id = description.id,
        .kind = description.kind,
        .tier = description.tier,
        .status = status,
        .run_id = description.run_id,
        .lineage_id = description.lineage_id,
        .seq = 0,
        .input = description.input,
        .output = output,
        .cache_key = description.cache_key,
        .change_id = description.change_id,
        .idempotency_key = description.idempotency_key,
        .residue = description.residue,
        .compensation = description.compensation,
        .durable_boundary = description.durable_boundary,
        .provider_stream = description.provider_stream,
        .attempt = description.attempt,
        .nonce = description.nonce,
    };
    var payload: wire.Builder = .{ .arena = arena };
    try payload.number("version", 1);
    try payload.put("effect", (try record.members(arena)).build());
    return sink.emit_fn(sink.context, op.io, op.arena, .{
        .run_id = description.run_id,
        .source_id = description.source_id,
        .source_seq = description.source_seq + @intFromBool(status != .intended),
        .event_type = event_type,
        .payload = payload.build(),
        .meta = try metadata(arena, description, status),
    }, description.owner);
}

fn metadata(arena: Allocator, description: Description, status: EffectStatus) Allocator.Error!Json {
    var meta: wire.Builder = .{ .arena = arena };
    if (description.metadata) |extra| {
        if (extra == .object) {
            for (extra.object.keys(), extra.object.values()) |name, value| try meta.put(name, value);
        } else try meta.put("upstream", extra);
    }
    try meta.text("lineageId", description.lineage_id);
    try meta.text("cacheKey", description.cache_key);
    var effect: wire.Builder = .{ .arena = arena };
    try effect.text("effectId", description.id);
    try effect.text("kind", description.kind);
    try effect.text("tier", @tagName(description.tier));
    try effect.text("status", @tagName(status));
    try meta.put("timeTravel", effect.build());
    return meta.build();
}

/// Returns null for an entry of another type. The record's strings live in the
/// operation arena.
pub fn decodeEntry(op: *Operation, entry: journal.Entry) Error!?EffectRecord {
    if (!std.mem.eql(u8, entry.event_type, event_type)) return null;
    return decodePayload(op.arena, entry) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Malformed => op.refuse(error.Invalid, "boundary event {s} has an invalid or unsupported payload", .{entry.event_id}),
    };
}

fn decodePayload(arena: Allocator, entry: journal.Entry) wire.DecodeError!EffectRecord {
    const payload: wire.Reader = try .init(try wire.parse(arena, entry.payload_json));
    if (try payload.integer("version") != 1) return error.Malformed;
    var record = try decodeMembers(try .init(payload.raw("effect")));
    record.seq = entry.seq;
    return record;
}

fn decodeMembers(fields: wire.Reader) error{Malformed}!EffectRecord {
    return .{
        .id = try wire.required(try fields.identifier("id")),
        .kind = try wire.required(try fields.identifier("kind")),
        .tier = try wire.required(try fields.literal(EffectTier, "tier")),
        .status = try wire.required(try fields.literal(EffectStatus, "status")),
        .run_id = try wire.required(try fields.identifier("runId")),
        .lineage_id = try wire.required(try fields.identifier("lineageId")),
        .seq = 0,
        .input = fields.raw("input"),
        .output = fields.raw("output"),
        .cache_key = try fields.identifier("cacheKey"),
        .change_id = try fields.identifier("changeId"),
        .idempotency_key = try fields.identifier("idempotencyKey"),
        .residue = try fields.string("residue"),
        .compensation = try fields.identifier("compensation"),
        .durable_boundary = try fields.boolean("durableBoundary") orelse true,
        .provider_stream = try fields.boolean("providerStream") orelse false,
        .attempt = try fields.integer("attempt"),
        .nonce = try fields.identifier("nonce"),
    };
}

/// Folds each effect's boundary records into its latest state, ordered by
/// sequence. Records that contradict each other refuse the whole fold.
pub fn fromRecords(op: *Operation, records: []const EffectRecord) Error![]const EffectRecord {
    var groups: std.StringArrayHashMapUnmanaged(std.ArrayList(EffectRecord)) = .empty;
    for (records) |record| {
        const group = try groups.getOrPut(op.arena, record.id);
        if (!group.found_existing) group.value_ptr.* = .empty;
        try group.value_ptr.append(op.arena, record);
    }
    const folded = try op.arena.alloc(EffectRecord, groups.count());
    for (folded, groups.values()) |*latest, group| {
        std.mem.sort(EffectRecord, group.items, {}, bySeq);
        latest.* = group.items[0];
        for (group.items[1..]) |next| {
            if (try supersedes(op, latest.*, next)) latest.* = next;
        }
    }
    std.mem.sort(EffectRecord, folded, {}, bySeq);
    return folded;
}

pub fn fromEntries(op: *Operation, entries: []const journal.Entry) Error![]const EffectRecord {
    var records: std.ArrayList(EffectRecord) = .empty;
    for (entries) |entry| if (try decodeEntry(op, entry)) |record| try records.append(op.arena, record);
    return fromRecords(op, records.items);
}

pub fn bySeq(_: void, left: EffectRecord, right: EffectRecord) bool {
    return left.seq < right.seq;
}

/// Reports whether `next` replaces `latest`. A repeated record does not.
fn supersedes(op: *Operation, latest: EffectRecord, next: EffectRecord) Error!bool {
    const identity = .{
        .{ "kind", "kind" },
        .{ "tier", "tier" },
        .{ "runId", "run_id" },
        .{ "lineageId", "lineage_id" },
        .{ "cacheKey", "cache_key" },
        .{ "changeId", "change_id" },
        .{ "idempotencyKey", "idempotency_key" },
        .{ "compensation", "compensation" },
        .{ "attempt", "attempt" },
        .{ "nonce", "nonce" },
        .{ "durableBoundary", "durable_boundary" },
        .{ "providerStream", "provider_stream" },
    };
    inline for (identity) |field| {
        const before = @field(latest, field[1]);
        const after = @field(next, field[1]);
        if (!same(before, after)) return conflict(op, latest.id, field[0] ++ " is {s} at seq {d} and {s} at seq {d}", .{
            try display(op.arena, before), latest.seq, try display(op.arena, after), next.seq,
        });
    }
    if (next.seq == latest.seq) {
        if (next.status != latest.status) return conflict(op, latest.id, "records at seq {d} report both {t} and {t}", .{ next.seq, latest.status, next.status });
        const repeated = same(latest.residue, next.residue) and sameJson(latest.input, next.input) and sameJson(latest.output, next.output);
        return if (repeated) false else conflict(op, latest.id, "records at seq {d} differ", .{next.seq});
    }
    if (latest.status != .intended) return conflict(op, latest.id, "{t} at seq {d} follows terminal {t} at seq {d}", .{ next.status, next.seq, latest.status, latest.seq });
    if (next.status == .intended) return conflict(op, latest.id, "intended at seq {d} repeats intended at seq {d}", .{ next.seq, latest.seq });
    return true;
}

fn conflict(op: *Operation, id: []const u8, comptime format: []const u8, args: anytype) Error {
    return op.refuse(error.Invalid, "effect {s} has conflicting boundary evidence: " ++ format, .{id} ++ args);
}

fn same(left: anytype, right: @TypeOf(left)) bool {
    return switch (@TypeOf(left)) {
        []const u8 => std.mem.eql(u8, left, right),
        ?[]const u8 => if (left) |value| right != null and std.mem.eql(u8, value, right.?) else right == null,
        else => left == right,
    };
}

fn sameJson(left: ?Json, right: ?Json) bool {
    return if (left) |value| right != null and wire.equal(value, right.?) else right == null;
}

fn display(arena: Allocator, value: anytype) Allocator.Error![]const u8 {
    return switch (@TypeOf(value)) {
        []const u8 => value,
        ?[]const u8 => value orelse "undefined",
        EffectTier => @tagName(value),
        bool => if (value) "true" else "false",
        ?u64 => if (value) |number| std.fmt.allocPrint(arena, "{d}", .{number}) else "undefined",
        else => comptime unreachable,
    };
}
