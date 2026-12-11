//! The headless app-state machine, shard authority, and replica reducer.
const std = @import("std");
const codec = @import("codec.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const json = @import("../rpc/json.zig");
const plan = @import("plan_tree.zig");
const chat = @import("chat.zig");

const Allocator = std.mem.Allocator;
pub const Error = codec.DecodeError || canonical.CanonicalError || plan.Error || error{ SequenceOverflow, EpochOverflow };

pub const Command = union(enum) {
    plan: plan.Command,
    chat: chat.Command,

    pub fn read(arena: Allocator, value: codec.Json) codec.DecodeError!Command {
        const tag = try json.field(try json.object(value), "_tag");
        if (std.meta.stringToEnum(std.meta.Tag(chat.Command), tag) != null) return .{ .chat = try chat.Command.read(arena, value) };
        return .{ .plan = try codec.read(plan.Command, arena, value) };
    }

    pub fn decode(allocator: Allocator, input: []const u8, limits: codec.Limits) codec.DecodeError!std.json.Parsed(Command) {
        return parse(Command, allocator, input, limits);
    }

    pub fn jsonStringify(command: Command, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (command) {
            inline else => |value| try stream.write(value),
        }
    }
};

pub const Event = union(enum) {
    plan: plan.Event,
    chat: chat.Event,

    pub fn read(arena: Allocator, value: codec.Json) codec.DecodeError!Event {
        const tag = try json.field(try json.object(value), "_tag");
        if (std.meta.stringToEnum(std.meta.Tag(chat.Event), tag) != null) return .{ .chat = try chat.Event.read(arena, value) };
        return .{ .plan = try codec.read(plan.Event, arena, value) };
    }

    pub fn decode(allocator: Allocator, input: []const u8, limits: codec.Limits) codec.DecodeError!std.json.Parsed(Event) {
        return parse(Event, allocator, input, limits);
    }

    pub fn jsonStringify(event: Event, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (event) {
            inline else => |value| try stream.write(value),
        }
    }
};

pub const DomainRefusal = union(enum) {
    plan: plan.Refusal,
    chat: chat.Refusal,

    pub fn code(refusal: DomainRefusal) []const u8 {
        return switch (refusal) {
            inline else => |value| @tagName(value),
        };
    }
};
pub const Decision = union(enum) {
    Accepted: ?Event,
    Refused: DomainRefusal,

    pub fn jsonStringify(decision: Decision, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (decision) {
            .Accepted => |maybe| {
                if (maybe) |event| return stream.write(.{ ._tag = "Accepted", .events = @as([]const Event, &.{event}) });
                try stream.write(.{ ._tag = "Accepted", .events = @as([]const Event, &.{}) });
            },
            .Refused => |reason| try stream.write(.{ ._tag = "Refused", .reason = reason.code() }),
        }
    }
};

pub const Envelope = struct {
    epoch: i64,
    origin: []const u8,
    commandId: []const u8,
    command: Command,

    pub fn decode(allocator: Allocator, input: []const u8, limits: codec.Limits) codec.DecodeError!std.json.Parsed(Envelope) {
        return parse(Envelope, allocator, input, limits);
    }

    pub fn read(arena: Allocator, value: codec.Json) codec.DecodeError!Envelope {
        const record = try json.object(value);
        return .{
            .epoch = try readInt(record, "epoch"),
            .origin = try json.field(record, "origin"),
            .commandId = try json.field(record, "commandId"),
            .command = try Command.read(arena, try json.require(record, "command")),
        };
    }
};

pub const Commit = struct {
    hubSeq: i64,
    epoch: i64,
    origin: []const u8,
    commandId: []const u8,
    event: Event,

    pub fn decode(allocator: Allocator, input: []const u8, limits: codec.Limits) codec.DecodeError!std.json.Parsed(Commit) {
        return parse(Commit, allocator, input, limits);
    }

    pub fn read(arena: Allocator, value: codec.Json) codec.DecodeError!Commit {
        const record = try json.object(value);
        return .{
            .hubSeq = try readInt(record, "hubSeq"),
            .epoch = try readInt(record, "epoch"),
            .origin = try json.field(record, "origin"),
            .commandId = try json.field(record, "commandId"),
            .event = try Event.read(arena, try json.require(record, "event")),
        };
    }
};

pub const State = struct {
    plan: plan.Tree,
    chat: chat.Chat,

    pub fn init(allocator: Allocator) State {
        return .{ .plan = .init(allocator), .chat = .init(allocator) };
    }

    pub fn deinit(state: *State) void {
        state.chat.deinit();
        state.plan.deinit();
        state.* = undefined;
    }

    pub fn clone(state: *const State, allocator: Allocator) Error!State {
        var copy = try state.plan.clone(allocator);
        errdefer copy.deinit();
        return .{ .plan = copy, .chat = try state.chat.clone(allocator) };
    }

    pub fn decide(state: *const State, command: Command) Decision {
        return switch (command) {
            inline else => |domain, tag| switch (@field(state, @tagName(tag)).decide(domain)) {
                .Refused => |reason| .{ .Refused = @unionInit(DomainRefusal, @tagName(tag), reason) },
                .Accepted => |event| .{ .Accepted = if (event) |value| @unionInit(Event, @tagName(tag), value) else null },
            },
        };
    }

    pub fn evolve(state: *State, commit: Commit) Error!void {
        return state.foldEvent(commit.hubSeq, commit.event);
    }

    pub fn applyOptimistic(state: *State, events: []const Event) Error!void {
        for (events) |event| try state.foldEvent(0, event);
    }

    fn foldEvent(state: *State, hub_seq: i64, event: Event) Error!void {
        switch (event) {
            .plan => |plan_event| try state.plan.evolve(plan_event),
            .chat => |chat_event| try state.chat.evolve(hub_seq, chat_event),
        }
    }

    pub fn decode(allocator: Allocator, input: []const u8, limits: codec.Limits) Error!State {
        const doc = try json.parse(allocator, input, limits);
        defer doc.deinit();
        return read(allocator, doc.value, limits);
    }

    fn read(allocator: Allocator, value: codec.Json, limits: codec.Limits) Error!State {
        const record = try json.object(value);
        const plan_bytes = try std.json.Stringify.valueAlloc(allocator, try json.require(record, "plan"), .{});
        defer allocator.free(plan_bytes);
        const chat_bytes = try std.json.Stringify.valueAlloc(allocator, try json.require(record, "chat"), .{});
        defer allocator.free(chat_bytes);
        var plan_state = try plan.Tree.decode(allocator, plan_bytes, limits);
        errdefer plan_state.deinit();
        return .{ .plan = plan_state, .chat = try chat.Chat.decode(allocator, chat_bytes, limits) };
    }

    pub fn canonicalHash(state: *const State, allocator: Allocator, digest: crypto.Digest) (Error || crypto.DigestError)![64]u8 {
        const bytes = try canonicalJson(allocator, state.*);
        defer allocator.free(bytes);
        return digest.digest(bytes);
    }
};

pub const Rebased = struct {
    allocator: Allocator,
    state: State,
    /// Accepted events in the decisions borrow the pending command data.
    decisions: []const Decision,

    pub fn deinit(rebased: *Rebased) void {
        rebased.state.deinit();
        rebased.allocator.free(rebased.decisions);
        rebased.* = undefined;
    }
};

pub fn rebasePending(allocator: Allocator, confirmed: *const State, pending: []const Command) Error!Rebased {
    var state = try confirmed.clone(allocator);
    errdefer state.deinit();
    const decisions = try allocator.alloc(Decision, pending.len);
    errdefer allocator.free(decisions);
    for (pending, decisions) |command, *slot| {
        const decision = state.decide(command);
        if (decision == .Accepted) {
            if (decision.Accepted) |event| try state.foldEvent(0, event);
        }
        slot.* = decision;
    }
    return .{ .allocator = allocator, .state = state, .decisions = decisions };
}

pub const Receipt = struct {
    origin: []const u8,
    commandId: []const u8,
    command: Command,
    firstSeq: i64,
    count: i64,
};
const StoredReceipt = struct {
    arena: *std.heap.ArenaAllocator,
    value: Receipt,
    fingerprint: []const u8,

    fn init(allocator: Allocator, envelope: Envelope, fingerprint: []const u8, limits: codec.Limits) Error!StoredReceipt {
        const doc = try Command.decode(allocator, fingerprint, limits);
        errdefer doc.deinit();
        const scratch = doc.arena.allocator();
        return .{
            .arena = doc.arena,
            .value = .{
                .origin = try scratch.dupe(u8, envelope.origin),
                .commandId = try scratch.dupe(u8, envelope.commandId),
                .command = doc.value,
                .firstSeq = 0,
                .count = 0,
            },
            .fingerprint = try scratch.dupe(u8, fingerprint),
        };
    }

    fn deinit(record: StoredReceipt) void {
        closeArena(record.arena);
    }
};

pub const SubmitRefusal = union(enum) {
    domain: DomainRefusal,
    idempotency_conflict,

    pub fn code(refusal: SubmitRefusal) []const u8 {
        return switch (refusal) {
            .domain => |reason| reason.code(),
            .idempotency_conflict => "idempotency_conflict",
        };
    }
};
pub const Range = struct { firstSeq: i64, count: i64 };
pub const SubmitResult = union(enum) {
    Accepted: Range,
    Duplicate: Range,
    Refused: SubmitRefusal,
    EpochMismatch: struct { current: i64 },

    pub fn jsonStringify(result: SubmitResult, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (result) {
            .Refused => |refused| try stream.write(.{ ._tag = "Refused", .reason = refused.code() }),
            .Accepted, .Duplicate => |range| try stream.write(.{ ._tag = @tagName(result), .firstSeq = range.firstSeq, .count = range.count }),
            .EpochMismatch => |mismatch| try stream.write(.{ ._tag = "EpochMismatch", .current = mismatch.current }),
        }
    }
};

pub const Shard = struct {
    allocator: Allocator,
    epoch: i64 = 0,
    head_seq: i64 = 0,
    state: State,
    receipts: std.StringHashMapUnmanaged(StoredReceipt) = .empty,
    log: std.ArrayList(Commit) = .empty,
    restored_log: ?*std.heap.ArenaAllocator = null,

    pub fn init(allocator: Allocator) Shard {
        return .{ .allocator = allocator, .state = .init(allocator) };
    }

    pub fn deinit(shard: *Shard) void {
        shard.log.deinit(shard.allocator);
        if (shard.restored_log) |arena| closeArena(arena);
        var items = shard.receipts.iterator();
        while (items.next()) |entry| {
            shard.allocator.free(entry.key_ptr.*);
            entry.value_ptr.deinit();
        }
        shard.receipts.deinit(shard.allocator);
        shard.state.deinit();
        shard.* = undefined;
    }

    /// Mutating the shard can invalidate the slice. Commit text remains owned
    /// by the shard and survives later submissions.
    pub fn commits(shard: *const Shard) []const Commit {
        return shard.log.items;
    }

    pub fn bumpEpoch(shard: *Shard) error{EpochOverflow}!void {
        if (shard.epoch >= codec.max_safe_integer) return error.EpochOverflow;
        shard.epoch += 1;
    }

    /// Fences generations before checking receipts, even for known commands.
    /// Reserves log and ledger storage before evolving the state, so a failure
    /// cannot publish a commit, receipt, or sequence without the others.
    pub fn submit(shard: *Shard, envelope: Envelope) Error!SubmitResult {
        if (envelope.epoch != shard.epoch) return .{ .EpochMismatch = .{ .current = shard.epoch } };
        const allocator = shard.allocator;
        const key = try receiptKey(allocator, envelope.origin, envelope.commandId);
        var key_transferred = false;
        defer if (!key_transferred) allocator.free(key);
        const wire = try std.json.Stringify.valueAlloc(allocator, envelope.command, .{});
        defer allocator.free(wire);
        if (shard.receipts.get(key)) |previous| {
            if (!std.mem.eql(u8, wire, previous.fingerprint)) return .{ .Refused = .idempotency_conflict };
            return .{ .Duplicate = .{ .firstSeq = previous.value.firstSeq, .count = previous.value.count } };
        }
        var record = try StoredReceipt.init(allocator, envelope, wire, .{ .max_frame = wire.len, .max_tokens = wire.len });
        var stored = false;
        defer if (!stored) record.deinit();
        const decision = shard.state.decide(record.value.command);
        if (decision == .Refused) return .{ .Refused = .{ .domain = decision.Refused } };
        if (shard.head_seq >= codec.max_safe_integer) return error.SequenceOverflow;
        const seq = shard.head_seq + 1;
        try shard.receipts.ensureUnusedCapacity(allocator, 1);
        if (decision.Accepted) |event| {
            try shard.log.ensureUnusedCapacity(allocator, 1);
            const commit: Commit = .{
                .hubSeq = seq,
                .epoch = shard.epoch,
                .origin = record.value.origin,
                .commandId = record.value.commandId,
                .event = event,
            };
            try shard.state.evolve(commit);
            shard.log.appendAssumeCapacity(commit);
            shard.head_seq = seq;
            record.value.count = 1;
        }
        record.value.firstSeq = seq;
        shard.receipts.putAssumeCapacity(key, record);
        stored = true;
        key_transferred = true;
        return .{ .Accepted = .{ .firstSeq = seq, .count = record.value.count } };
    }

    /// Restores a serialized authority while preserving its historical receipts.
    pub fn decode(allocator: Allocator, input: []const u8, limits: codec.Limits) Error!Shard {
        const doc = try json.parse(allocator, input, limits);
        var retained = false;
        defer if (!retained) doc.deinit();
        const root = try json.object(doc.value);
        var shard: Shard = .{
            .allocator = allocator,
            .epoch = try readInt(root, "epoch"),
            .head_seq = try readInt(root, "headSeq"),
            .state = try State.read(allocator, try json.require(root, "state"), limits),
        };
        errdefer shard.deinit();
        const log = try json.require(root, "log");
        if (log != .array) return error.InvalidPayload;
        try shard.log.ensureTotalCapacity(allocator, log.array.items.len);
        for (log.array.items) |raw| shard.log.appendAssumeCapacity(try Commit.read(doc.arena.allocator(), raw));
        const records = try json.object(try json.require(root, "receipts"));
        for (records.keys(), records.values()) |key, raw| {
            const record = try json.object(raw);
            const first = try readInt(record, "firstSeq");
            const count = try readInt(record, "count");
            const envelope: Envelope = .{
                .epoch = shard.epoch,
                .origin = try json.field(record, "origin"),
                .commandId = try json.field(record, "commandId"),
                .command = try Command.read(doc.arena.allocator(), try json.require(record, "command")),
            };
            const bytes = try std.json.Stringify.valueAlloc(allocator, envelope.command, .{});
            defer allocator.free(bytes);
            var stored = try StoredReceipt.init(allocator, envelope, bytes, limits);
            errdefer stored.deinit();
            stored.value.firstSeq = first;
            stored.value.count = count;
            const owned_key = try allocator.dupe(u8, key);
            errdefer allocator.free(owned_key);
            try shard.receipts.put(allocator, owned_key, stored);
        }
        shard.restored_log = doc.arena;
        retained = true;
        return shard;
    }

    pub fn jsonStringify(shard: Shard, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try field(stream, "epoch", shard.epoch);
        try field(stream, "headSeq", shard.head_seq);
        try field(stream, "state", shard.state);
        try stream.objectField("receipts");
        try stream.beginObject();
        var receipts = shard.receipts.iterator();
        while (receipts.next()) |entry| try field(stream, entry.key_ptr.*, entry.value_ptr.value);
        try stream.endObject();
        try field(stream, "log", shard.log.items);
        try stream.endObject();
    }
};

pub const ApplyResult = enum { Applied, Duplicate, Gap, StaleEpoch, EpochAhead };

pub const Replica = struct {
    epoch: i64 = 0,
    cursor: i64 = 0,
    confirmed: State,

    pub fn init(allocator: Allocator) Replica {
        return .{ .confirmed = .init(allocator) };
    }

    pub fn deinit(replica: *Replica) void {
        replica.confirmed.deinit();
        replica.* = undefined;
    }

    pub fn applyCommit(replica: *Replica, commit: Commit) Error!ApplyResult {
        if (commit.epoch < replica.epoch) return .StaleEpoch;
        if (commit.epoch > replica.epoch) return .EpochAhead;
        if (commit.hubSeq <= replica.cursor) return .Duplicate;
        if (commit.hubSeq != replica.cursor +| 1) return .Gap;
        if (commit.hubSeq > codec.max_safe_integer) return error.SequenceOverflow;
        try replica.confirmed.evolve(commit);
        replica.cursor = commit.hubSeq;
        return .Applied;
    }

    /// Advances per commit. A caller can retry the same batch after an error;
    /// commits successfully applied before the error are now duplicates.
    pub fn applyAll(replica: *Replica, commits_to_apply: []const Commit) Error!void {
        for (commits_to_apply) |commit| _ = try replica.applyCommit(commit);
    }

    pub fn installSnapshot(replica: *Replica, epoch: i64, seq: i64, state: *const State) Error!bool {
        if (epoch <= replica.epoch) return false;
        if (epoch > codec.max_safe_integer) return error.EpochOverflow;
        if (seq < -codec.max_safe_integer or seq > codec.max_safe_integer) return error.SequenceOverflow;
        const snapshot = try state.clone(replica.confirmed.plan.allocator);
        replica.confirmed.deinit();
        replica.* = .{ .epoch = epoch, .cursor = seq, .confirmed = snapshot };
        return true;
    }

    pub fn decode(allocator: Allocator, input: []const u8, limits: codec.Limits) Error!Replica {
        const doc = try json.parse(allocator, input, limits);
        defer doc.deinit();
        const record = try json.object(doc.value);
        return .{
            .epoch = try readInt(record, "epoch"),
            .cursor = try readInt(record, "cursor"),
            .confirmed = try State.read(allocator, try json.require(record, "confirmed"), limits),
        };
    }
};

pub fn receiptKey(allocator: Allocator, origin: []const u8, command_id: []const u8) canonical.CanonicalError![]u8 {
    var members = [_]codec.Json{ .{ .string = origin }, .{ .string = command_id } };
    var array: std.json.Array = .init(allocator);
    array.items = &members;
    return canonical.serialize(allocator, .{ .array = array });
}

pub fn canonicalJson(allocator: Allocator, value: anytype) Error![]u8 {
    const raw = try std.json.Stringify.valueAlloc(allocator, value, .{});
    defer allocator.free(raw);
    const doc = std.json.parseFromSlice(codec.Json, allocator, raw, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidJson,
    };
    defer doc.deinit();
    return canonical.serialize(allocator, doc.value);
}

fn parse(comptime T: type, allocator: Allocator, input: []const u8, limits: codec.Limits) codec.DecodeError!std.json.Parsed(T) {
    const doc = try json.parse(allocator, input, limits);
    errdefer doc.deinit();
    return .{ .arena = doc.arena, .value = try T.read(doc.arena.allocator(), doc.value) };
}
fn field(stream: *std.json.Stringify, key: []const u8, value: anytype) std.Io.Writer.Error!void {
    try stream.objectField(key);
    try stream.write(value);
}
fn readInt(record: json.Object, key: []const u8) error{InvalidPayload}!i64 {
    return json.integer(try json.require(record, key));
}
fn closeArena(arena: *std.heap.ArenaAllocator) void {
    const allocator = arena.child_allocator;
    arena.deinit();
    allocator.destroy(arena);
}

test {
    _ = @import("sync_conformance.zig");
}
