//! Durable author-boundary steering for a single admitted root Chain.
const std = @import("std");
const author = @import("author.zig");
const runner = @import("runner.zig");
const catalog = @import("catalog.zig");
const events = @import("chain_events.zig");
const commit_port = @import("chain_commit.zig");
const projection = @import("chain_journal_projection.zig");
const lineage = @import("chain_lineage_wire.zig");
const storage = @import("../engine_store.zig");
const crypto = @import("../crypto.zig");
const notifications = @import("../notifications/model.zig");
const fold = @import("../notifications/fold.zig");
const redaction = @import("../journal/redaction.zig");
const journal = @import("../journal/model.zig");
const fields = @import("../journal/action_fact_wire.zig");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Error = runner.ScriptFailure;
const PackedError = storage.StoreError;
const max_receipts = 4096;
const max_text_bytes = 1024 * 1024;
const max_ledger_bytes = 4 * 1024 * 1024;
const marker = "[steering] ";
const same = std.mem.eql;
pub const key_prefix = "chain-steer/v1/";
pub const Key = [key_prefix.len + 64]u8;
pub const testing = @import("chain_steering_conformance.zig");

pub const Options = struct {
    queue: notifications.NotificationQueue,
    /// Stable identity of the caller-pinned notification catalog.
    queue_id: []const u8,
    authority: projection.Authority,
};

pub const Request = struct {
    slot: catalog.CallSlot,
    payload: Json,
    payload_digest: []const u8,
};

pub const Port = struct {
    context: *const anyopaque,
    /// Applies only after a fresh grant to invoke the author declaration.
    prepare: *const fn (*const anyopaque, Allocator, Io, Request) Error!Json,
    verify: *const fn (*const anyopaque, Allocator, Io, []const u8) Error!void,
};

pub const Stage = struct {
    scope: projection.Scope,
    digest: crypto.Digest,
    redactor: redaction.Redactor,
    state: storage.Store,
    commit: commit_port.Port,
    options: Options,

    pub fn prepare(stage: Stage, arena: Allocator, io: Io, request: Request) Error!Json {
        const call = request.slot.key;
        if (!same(u8, request.slot.chain, stage.scope.chain) or !stage.commit.binds(stage.state, request.slot.chain))
            return error.SteeringUnavailable;
        const declaration = author.declaration.digest(stage.digest) catch return error.InvalidJournal;
        if (!same(u8, call.entryDigest, &declaration) or !lineage.hashText(request.payload_digest)) return error.ReplayDivergence;
        const key = address(arena, stage.scope, stage.digest, call.link) catch |failure| return storageError(failure);
        const context = try author.contextOf(arena, request.payload);

        for (0..8) |_| {
            var scratch_memory: std.heap.ArenaAllocator = .init(arena);
            defer scratch_memory.deinit();
            const scratch = scratch_memory.allocator();
            try authorize(stage.options.authority, scratch, io, stage.scope);
            var current: Ledger = .{ .scope = stage.scope, .link = call.link };
            var revision: ?u64 = null;
            if (stage.state.load(scratch, io, &key) catch |failure| return storageError(failure)) |saved| {
                var blob = saved;
                defer blob.deinit(scratch);
                revision = blob.revision;
                current = decode(scratch, blob.bytes, stage.scope, call.link) catch |failure| return storageError(failure);
            }
            for (current.receipts, 0..) |receipt, index| {
                if (receipt.ordinal > call.ordinal) return error.ReplayDivergence;
                if (receipt.ordinal != call.ordinal) continue;
                if (!same(u8, receipt.script_digest, call.scriptDigest) or !same(u8, receipt.entry_digest, call.entryDigest) or
                    !same(u8, receipt.payload_digest, request.payload_digest)) return error.ReplayDivergence;
                try authorize(stage.options.authority, scratch, io, stage.scope);
                return augment(arena, request.payload, context, current.receipts[0 .. index + 1]);
            }
            if (current.receipts.len >= max_receipts) return error.ResourceLimit;
            const lines, var bytes = try remaining(context, current.receipts);
            const boundary = try std.fmt.allocPrint(scratch, "chain-v1:{s}:{d}/{d}", .{
                key[key_prefix.len..], call.link, call.ordinal,
            });
            try authorize(stage.options.authority, scratch, io, stage.scope);
            var promoted = stage.options.queue.drain(scratch, .{
                .run_id = stage.scope.run_id,
                .target_lineage_id = stage.scope.lineage_id,
                .boundary = boundary,
                .would_idle = false,
                .selection = .chain_messages,
                .chain_limits = .{ .messages = lines, .bytes = bytes, .message_overhead = marker.len },
            }) catch |failure| return switch (failure) {
                error.Canceled, error.OutOfMemory => |host| host,
                error.NotificationFull => error.ResourceLimit,
                else => error.SteeringUnavailable,
            };
            defer promoted.deinit();
            try authorize(stage.options.authority, scratch, io, stage.scope);
            const cutoff = promoted.chain_cutoff_seq orelse return error.SteeringUnavailable;
            if (cutoff > journal.max_sequence or !same(u8, promoted.boundary, boundary) or promoted.notifications.len > lines)
                return error.SteeringUnavailable;
            const messages = try scratch.alloc([]const u8, promoted.notifications.len);
            for (promoted.notifications, messages) |notice, *message| {
                if (!same(u8, notice.target_lineage_id, stage.scope.lineage_id)) return error.SteeringUnavailable;
                const text = fold.chainMessage(notice) orelse return error.SteeringUnavailable;
                message.* = try safeText(stage.redactor, scratch, text);
                bytes = std.math.sub(usize, bytes, message.len +| marker.len) catch return error.ResourceLimit;
            }
            const receipt: Receipt = .{
                .ordinal = call.ordinal,
                .script_digest = call.scriptDigest,
                .entry_digest = call.entryDigest,
                .payload_digest = request.payload_digest,
                .cutoff_seq = cutoff,
                .messages = messages,
            };
            current.receipts = try std.mem.concat(scratch, Receipt, &.{ current.receipts, &.{receipt} });
            const encoded = try std.json.Stringify.valueAlloc(scratch, current, .{});
            if (encoded.len > max_ledger_bytes) return error.ResourceLimit;
            const event: events.Event = .{
                .chain = if (stage.scope.chain.len == 0) null else stage.scope.chain,
                .data = .{ .SteeringDrained = .{ .link = call.link, .ordinal = call.ordinal, .messages = messages } },
            };
            try authorize(stage.options.authority, scratch, io, stage.scope);
            _ = stage.commit.commit(stage.commit.context, scratch, io, &key, revision, encoded, .{
                .events = if (messages.len == 0) &.{} else &.{event},
            }) catch |failure| switch (failure) {
                error.RevisionConflict => continue,
                else => return storageError(failure),
            };
            try authorize(stage.options.authority, scratch, io, stage.scope);
            return augment(arena, request.payload, context, current.receipts);
        }
        return error.SteeringUnavailable;
    }
};

const Receipt = struct {
    ordinal: u32,
    script_digest: []const u8,
    entry_digest: []const u8,
    payload_digest: []const u8,
    cutoff_seq: journal.Seq,
    messages: []const []const u8,

    fn eql(left: Receipt, right: Receipt) bool {
        return left.ordinal == right.ordinal and left.cutoff_seq == right.cutoff_seq and
            same(u8, left.script_digest, right.script_digest) and same(u8, left.entry_digest, right.entry_digest) and
            same(u8, left.payload_digest, right.payload_digest) and linesEqual(left.messages, right.messages);
    }
};

const Ledger = struct {
    version: u8 = 1,
    scope: projection.Scope,
    link: u32,
    receipts: []const Receipt = &.{},
};

/// Only a link receipt with an exact preserved history can own steering evidence.
pub fn verifyUpdate(arena: Allocator, scope: projection.Scope, digest: crypto.Digest, key: []const u8, prior: ?[]const u8, body: []const u8, batch: []const events.Event) PackedError!void {
    const next = try decodeLedger(arena, body, scope);
    const expected = try address(arena, scope, digest, next.link);
    if (!same(u8, key, &expected)) return error.IntegrityMismatch;
    const previous: []const Receipt = if (prior) |bytes| (try decode(arena, bytes, scope, next.link)).receipts else &.{};
    if (next.receipts.len != previous.len + 1) return error.IntegrityMismatch;
    for (previous, next.receipts[0..previous.len]) |before, after| if (!before.eql(after)) return error.IntegrityMismatch;
    const receipt = next.receipts[previous.len];
    if (receipt.messages.len == 0) {
        if (batch.len != 0) return error.IntegrityMismatch;
        return;
    }
    if (batch.len != 1 or batch[0].data != .SteeringDrained or !batch[0].inScope(scope.chain)) return error.IntegrityMismatch;
    const event = batch[0].data.SteeringDrained;
    if (event.link != next.link or event.ordinal != receipt.ordinal or !linesEqual(event.messages, receipt.messages))
        return error.IntegrityMismatch;
}

pub fn authorize(authority: projection.Authority, arena: Allocator, io: Io, scope: projection.Scope) Error!void {
    try io.checkCancel();
    const granted = authority.verify(authority.context, arena, io, scope) catch |failure| return switch (failure) {
        error.Canceled, error.OutOfMemory => |host| host,
        else => error.SteeringUnavailable,
    };
    if (!granted) return error.SteeringUnavailable;
}

fn address(arena: Allocator, scope: projection.Scope, digest: crypto.Digest, link: u32) PackedError!Key {
    const material = try std.json.Stringify.valueAlloc(arena, .{ scope, link }, .{});
    defer arena.free(material);
    const hash = digest.digest(material) catch return error.IntegrityMismatch;
    return key_prefix.* ++ hash;
}

fn decode(arena: Allocator, body: []const u8, scope: projection.Scope, link: u32) PackedError!Ledger {
    const ledger = try decodeLedger(arena, body, scope);
    if (ledger.link != link) return error.IntegrityMismatch;
    return ledger;
}

fn decodeLedger(arena: Allocator, body: []const u8, scope: projection.Scope) PackedError!Ledger {
    json.preflight(arena, body, .{ .max_frame = max_ledger_bytes, .max_depth = 8, .max_tokens = 128 * 1024 }) catch |failure| switch (failure) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.IntegrityMismatch,
    };
    const ledger = std.json.parseFromSliceLeaky(Ledger, arena, body, .{ .allocate = .alloc_always }) catch |failure| switch (failure) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.IntegrityMismatch,
    };
    if (ledger.version != 1 or !scope.eql(ledger.scope) or ledger.receipts.len == 0 or ledger.receipts.len > max_receipts)
        return error.IntegrityMismatch;
    var ordinal: ?u32 = null;
    var cutoff: journal.Seq = 0;
    for (ledger.receipts) |receipt| {
        if (ordinal != null and ordinal.? >= receipt.ordinal) return error.IntegrityMismatch;
        if (cutoff > receipt.cutoff_seq or receipt.cutoff_seq > journal.max_sequence) return error.IntegrityMismatch;
        if ((receipt.script_digest.len != 0 and !lineage.hashText(receipt.script_digest)) or
            !lineage.hashText(receipt.entry_digest) or !lineage.hashText(receipt.payload_digest)) return error.IntegrityMismatch;
        ordinal = receipt.ordinal;
        cutoff = receipt.cutoff_seq;
    }
    _ = remaining(&.{}, ledger.receipts) catch return error.IntegrityMismatch;
    return ledger;
}

fn remaining(context: []const []const u8, receipts: []const Receipt) Error!struct { usize, usize } {
    var lines = std.math.sub(usize, author.max_context_lines, context.len) catch return error.ResourceLimit;
    var prompt_bytes: usize = author.max_output_bytes;
    for (context) |line| prompt_bytes = std.math.sub(usize, prompt_bytes, line.len) catch return error.ResourceLimit;
    var bytes: usize = @min(prompt_bytes, max_text_bytes);
    for (receipts) |receipt| {
        lines = std.math.sub(usize, lines, receipt.messages.len) catch return error.ResourceLimit;
        for (receipt.messages) |message| {
            if (!std.unicode.utf8ValidateSlice(message)) return error.InvalidJournal;
            bytes = std.math.sub(usize, bytes, message.len +| marker.len) catch return error.ResourceLimit;
        }
    }
    return .{ lines, bytes };
}

fn augment(arena: Allocator, original: Json, context: []const []const u8, receipts: []const Receipt) Error!Json {
    const vacant, _ = try remaining(context, receipts);
    const filled = author.max_context_lines - vacant;
    if (filled == context.len) return original;
    var lines = try std.json.Array.initCapacity(arena, filled);
    for (context) |line| lines.appendAssumeCapacity(fields.text(line));
    for (receipts) |receipt| for (receipt.messages) |message| {
        lines.appendAssumeCapacity(fields.text(try std.mem.concat(arena, u8, &.{ marker, message })));
    };
    return fields.record(arena, &.{.{ "context", .{ .array = lines } }});
}

fn safeText(policy: redaction.Redactor, arena: Allocator, value: []const u8) Error![]const u8 {
    const scrubbed = policy.apply(arena, .{ .string = value }, max_text_bytes) catch |failure| return switch (failure) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.SteeringUnavailable,
    };
    if (scrubbed != .string or !std.unicode.utf8ValidateSlice(scrubbed.string)) return error.SteeringUnavailable;
    return try arena.dupe(u8, scrubbed.string);
}

fn linesEqual(left: []const []const u8, right: []const []const u8) bool {
    if (left.len != right.len) return false;
    for (left, right) |a, b| if (!same(u8, a, b)) return false;
    return true;
}

fn storageError(failure: PackedError) Error {
    return switch (failure) {
        error.OutOfMemory, error.Canceled => |host| host,
        error.IntegrityMismatch, error.InvalidExecutionId => error.InvalidJournal,
        error.StateTooLarge, error.RevisionOverflow => error.ResourceLimit,
        else => error.SteeringUnavailable,
    };
}
