//! Native outbox projections for annotated, owner-fenced action attempts.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal_upstream_store.zig");
const keys = @import("../keys.zig");
const calls = @import("../journal/call_fact.zig");
const steps = @import("../journal/step_fact.zig");
const wire = @import("../journal/action_fact_wire.zig");
const runs = @import("../run_store_upstream.zig");
const attempt = @import("action_attempt.zig");
const cache = @import("step_cache_replay.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Json = std.json.Value;
pub const Error = attempt.FactError;
pub const max_field_bytes = 65_536;
pub const testing = @import("action_facts_conformance.zig");

pub const CallAnnotation = struct {
    phase: calls.Phase,
    /// Data carried by the authorized action declaration.
    call: Json,
};

/// The harness's service-free codec for the controller result. This runs
/// against the saved encoded outcome before the public result vocabulary.
pub const SuccessCodec = struct {
    context: ?*anyopaque,
    validate: *const fn (?*anyopaque, Allocator, Json) (wire.Error || std.Io.Cancelable)!void,
};

pub const Annotations = struct {
    step_checkpoint: bool = false,
    call: ?CallAnnotation = null,
    success_codec: ?SuccessCodec = null,
};

pub const Publisher = struct {
    store: journal.Store,
    services: journal.AppendServices,

    fn invoked(publisher: Publisher, tx: *Tx, scratch: Allocator, run: []const u8, owner: runs.OwnerId, annotation: CallAnnotation) Error!void {
        const call = try calls.Call.decode(scratch, annotation.call);
        try publisher.callFact(tx, scratch, run, owner, .{
            .coordinates = call.coordinates,
            .phase = .{ .invoked = .{
                .input = try publisher.bounded(scratch, call.data.input),
                .descriptor = call.data.descriptor,
            } },
        });
    }

    fn stepSettled(publisher: Publisher, tx: *Tx, scratch: Allocator, run: []const u8, owner: runs.OwnerId, raw: []const u8) Error!void {
        const fact = try steps.Fact.decode(scratch, try wire.parse(scratch, raw));
        _ = try publisher.store.appendInTransaction(tx, scratch, .{
            .run_id = run,
            .source_id = try fact.step.sourceId(scratch),
            .source_seq = fact.source_sequence,
            .event_type = steps.event_type,
            .payload = try fact.encode(scratch),
        }, .{ .owned = owner }, publisher.services);
    }

    fn callSettled(publisher: Publisher, tx: *Tx, scratch: Allocator, run: []const u8, owner: runs.OwnerId, annotation: CallAnnotation, codec: ?SuccessCodec, raw: []const u8) Error!void {
        const call = try calls.Call.decode(scratch, annotation.call);
        const saved = try wire.parse(scratch, raw);
        if (codec) |validator| try validator.validate(validator.context, scratch, saved);
        const result = try calls.Result.decode(scratch, saved);
        try publisher.callFact(tx, scratch, run, owner, .{
            .coordinates = call.coordinates,
            .phase = .{ .settled = .{
                .outcome = result.outcome,
                .value = try publisher.bounded(scratch, result.value),
                .message = if (result.message) |message| try publisher.bounded(scratch, wire.text(message)) else null,
                .code = result.code,
            } },
        });
    }

    fn callFact(publisher: Publisher, tx: *Tx, scratch: Allocator, run: []const u8, owner: runs.OwnerId, fact: calls.Fact) Error!void {
        _ = try publisher.store.appendInTransaction(tx, scratch, .{
            .run_id = run,
            .source_id = try fact.coordinates.sourceId(scratch, fact.phase),
            .source_seq = 0,
            .event_type = calls.event_type,
            .payload = try fact.encode(scratch),
        }, .{ .owned = owner }, publisher.services);
    }

    fn bounded(publisher: Publisher, scratch: Allocator, value: Json) Error!Json {
        const bytes = if (value == .string) value.string.len else try wire.jsonSize(scratch, value);
        if (bytes <= max_field_bytes) return value;
        const result = try keys.deriveDetailed(scratch, publisher.services.digest, value);
        const digest = switch (result) {
            .key => |key| keys.digest(key),
            .refused => |failure| switch (failure.code) {
                .canonicalization_failed => return error.InvalidActionFact,
                .digest_failed => return error.DigestFailed,
            },
        };
        return wire.record(scratch, &.{
            .{ "truncated", .{ .bool = true } },
            .{ "bytes", wire.natural(std.math.cast(i64, bytes) orelse return error.InvalidActionFact) },
            .{ "digest", wire.text(try scratch.dupe(u8, &digest)) },
        });
    }
};

/// Bind a declaration to the exact native dispatch. A binding borrows the
/// annotation and its owner for the whole attempt or cache replay.
pub const Binding = struct {
    publisher: Publisher,
    invocation: attempt.Invocation,
    owner: runs.OwnerId,
    annotations: Annotations,

    pub fn attemptFacts(binding: *Binding) attempt.Facts {
        return .{
            .context = binding,
            .invoked = if (binding.hasCall(.invoked)) invoke else null,
            .step_settled = if (binding.annotations.step_checkpoint) settleStep else null,
            .call_settled = if (binding.hasCall(.settled)) settleCall else null,
        };
    }

    pub fn cacheFacts(binding: *Binding) cache.Facts {
        return .{
            .context = binding,
            .invoked = if (binding.hasCall(.invoked)) invokeCache else null,
            .step_settled = if (binding.annotations.step_checkpoint) settleCacheStep else null,
            .settled = if (binding.hasCall(.settled)) settleCacheCall else null,
        };
    }

    fn hasCall(binding: Binding, phase: calls.Phase) bool {
        return if (binding.annotations.call) |annotation| annotation.phase == phase else false;
    }

    fn validate(binding: Binding, tx: *Tx, invocation: attempt.Invocation, owner: runs.OwnerId) Error!void {
        if (tx.writer != binding.publisher.store.writer) return error.InvalidTransaction;
        if (!binding.owner.eql(owner)) return error.FenceLost;
        const target = binding.invocation;
        if (!std.mem.eql(u8, target.run, invocation.run) or !std.mem.eql(u8, target.flow, invocation.flow) or
            !std.mem.eql(u8, &target.key.hash, &invocation.key.hash) or target.number != invocation.number or target.tier != invocation.tier or
            target.nondeterministic != invocation.nondeterministic) return error.InvalidActionFact;
        if ((target.cache_key == null) != (invocation.cache_key == null)) return error.InvalidActionFact;
        if (target.cache_key) |key| if (!std.mem.eql(u8, &key, &invocation.cache_key.?)) return error.InvalidActionFact;
    }

    fn invoke(context: ?*anyopaque, tx: *Tx, scratch: Allocator, invocation: attempt.Invocation, owner: runs.OwnerId) Error!void {
        const binding = try fromContext(context);
        try binding.validate(tx, invocation, owner);
        const annotation = binding.annotations.call orelse return error.InvalidActionFact;
        if (annotation.phase != .invoked) return error.InvalidActionFact;
        try binding.publisher.invoked(tx, scratch, invocation.run, owner, annotation);
    }

    fn settleStep(context: ?*anyopaque, tx: *Tx, scratch: Allocator, invocation: attempt.Invocation, owner: runs.OwnerId, raw: []const u8) Error!void {
        const binding = try fromContext(context);
        try binding.validate(tx, invocation, owner);
        if (!binding.annotations.step_checkpoint) return error.InvalidActionFact;
        try binding.publisher.stepSettled(tx, scratch, invocation.run, owner, raw);
    }

    fn settleCall(context: ?*anyopaque, tx: *Tx, scratch: Allocator, invocation: attempt.Invocation, owner: runs.OwnerId, raw: []const u8) Error!void {
        const binding = try fromContext(context);
        try binding.validate(tx, invocation, owner);
        const annotation = binding.annotations.call orelse return error.InvalidActionFact;
        if (annotation.phase != .settled) return error.InvalidActionFact;
        try binding.publisher.callSettled(tx, scratch, invocation.run, owner, annotation, binding.annotations.success_codec, raw);
    }

    fn invokeCache(context: ?*anyopaque, tx: *Tx, scratch: Allocator, invocation: attempt.Invocation) cache.Error!void {
        const binding = try fromContext(context);
        try invoke(context, tx, scratch, invocation, binding.owner);
    }

    fn settleCacheStep(context: ?*anyopaque, tx: *Tx, scratch: Allocator, invocation: attempt.Invocation, raw: []const u8) cache.Error!void {
        const binding = try fromContext(context);
        try settleStep(context, tx, scratch, invocation, binding.owner, raw);
    }

    fn settleCacheCall(context: ?*anyopaque, tx: *Tx, scratch: Allocator, invocation: attempt.Invocation, raw: []const u8) cache.Error!void {
        const binding = try fromContext(context);
        try settleCall(context, tx, scratch, invocation, binding.owner, raw);
    }

    fn fromContext(context: ?*anyopaque) Error!*const Binding {
        return @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
    }
};
