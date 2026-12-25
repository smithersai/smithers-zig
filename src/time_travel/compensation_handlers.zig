//! Contributed handlers that reverse one kind of external effect each.
const std = @import("std");
const travel = @import("../time_travel.zig");
const boundary = @import("effect_boundary.zig");
const wire = @import("wire.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = travel.TimeTravelError;
const Operation = travel.Operation;
const EffectRecord = boundary.EffectRecord;

pub const Classification = enum { revertible, warning, blocking };

pub const Verdict = struct {
    classification: Classification,
    reason: []const u8,
    /// What stays outside the journal when the rewind crosses the effect.
    residue: []const u8,
};

pub const HandlerError = Allocator.Error || std.Io.Cancelable || error{HandlerFailed};

/// Results live in the supplied arena. `revert` and `rollback` run on their
/// own task and must return once that task is canceled at its deadline.
pub const Handler = struct {
    kind: []const u8,
    tier: boundary.EffectTier,
    requires_idempotency_key: bool = false,
    /// An effect that recorded a compensation accepts only its own handler.
    compensation: ?[]const u8 = null,
    context: ?*anyopaque = null,
    residue_fn: *const fn (?*anyopaque, Allocator, EffectRecord) Allocator.Error![]const u8,
    assess_fn: ?*const fn (?*anyopaque, *Operation, EffectRecord) Error!Verdict = null,
    /// Returns everything `rollback` needs to undo the reversal later.
    revert_fn: *const fn (?*anyopaque, std.Io, Allocator, EffectRecord) HandlerError!Json,
    rollback_fn: *const fn (?*anyopaque, std.Io, Allocator, EffectRecord, Json) HandlerError!void,
};

/// Durable evidence that one handler reversed an effect.
pub const RollbackReceipt = struct {
    id: []const u8,
    effect: EffectRecord,
    data: Json,

    pub fn toJson(receipt: RollbackReceipt, arena: Allocator) Allocator.Error!Json {
        var fields: wire.Builder = .{ .arena = arena };
        try fields.text("id", receipt.id);
        try fields.put("effect", try receipt.effect.toJson(arena));
        try fields.put("data", receipt.data);
        return fields.build();
    }

    pub fn fromJson(value: ?Json) error{Malformed}!RollbackReceipt {
        const fields: wire.Reader = try .init(value);
        return .{
            .id = try wire.required(try fields.identifier("id")),
            .effect = try .fromJson(fields.raw("effect")),
            .data = try wire.required(fields.raw("data")),
        };
    }
};

/// Looks handlers up by effect kind. It borrows the handlers it was made from.
pub const Registry = struct {
    handlers: []const Handler = &.{},

    pub fn init(op: *Operation, handlers: []const Handler) Error!Registry {
        for (handlers, 0..) |handler, index| {
            const unnamed = if (handler.compensation) |name| name.len == 0 else false;
            if (handler.kind.len == 0 or unnamed) return op.refuse(error.Invalid, "effect handler declaration is invalid", .{});
            const earlier: Registry = .{ .handlers = handlers[0..index] };
            if (earlier.resolve(handler.kind) != null) return op.refuse(error.Unknown, "effect handler {s} is already registered", .{handler.kind});
        }
        return .{ .handlers = handlers };
    }

    pub fn resolve(registry: Registry, kind: []const u8) ?Handler {
        for (registry.handlers) |handler| if (std.mem.eql(u8, handler.kind, kind)) return handler;
        return null;
    }

    pub fn assess(registry: Registry, op: *Operation, effect: EffectRecord) Error!Verdict {
        const arena = op.arena;
        const handler = registry.resolve(effect.kind) orelse return .{
            .classification = .blocking,
            .reason = try std.fmt.allocPrint(arena, "No compensation handler is registered for {s}.", .{effect.kind}),
            .residue = effect.residue orelse try std.fmt.allocPrint(arena, "The {s} effect remains outside the journal.", .{effect.kind}),
        };
        const refusal = if (handler.tier != effect.tier)
            try std.fmt.allocPrint(arena, "Handler {s} is registered for {t}, not {t}.", .{ effect.kind, handler.tier, effect.tier })
        else if (effect.status != .succeeded)
            try std.fmt.allocPrint(arena, "Effect {s} has {t} completion state.", .{ effect.id, effect.status })
        else
            try foreign(arena, handler, effect) orelse try missingKey(arena, handler, effect);
        if (refusal == null) if (handler.assess_fn) |assess_fn| return assess_fn(handler.context, op, effect);
        return .{
            .classification = if (refusal == null) .revertible else .blocking,
            .reason = refusal orelse try std.fmt.allocPrint(arena, "Handler {s} can compensate the recorded effect.", .{effect.kind}),
            .residue = try handler.residue_fn(handler.context, arena, effect),
        };
    }

    pub fn revert(registry: Registry, op: *Operation, effect: EffectRecord) Error!RollbackReceipt {
        const handler = registry.resolve(effect.kind) orelse return missing(op, effect);
        if (handler.tier != effect.tier)
            return op.refuse(error.Irreversible, "handler {s} cannot compensate {t} effect {s}", .{ effect.kind, effect.tier, effect.id });
        if (try foreign(op.arena, handler, effect) orelse try missingKey(op.arena, handler, effect)) |reason|
            return op.refuse(error.Irreversible, "handler {s} cannot compensate {s}: {s}", .{ effect.kind, effect.id, reason });
        // Named first, because a reversal without a receipt cannot be undone.
        const id = try op.text("{s}:rollback", .{effect.id});
        const data = handler.revert_fn(handler.context, op.io, op.arena, effect) catch |err|
            return op.wrap(err, error.CompensationFailed, "handler {s} could not revert {s}", .{ effect.kind, effect.id });
        return .{ .id = id, .effect = effect, .data = data };
    }

    /// A durable receipt outlives the composition that wrote it, so a handler
    /// that did not write the receipt never acts on it.
    pub fn rollback(registry: Registry, op: *Operation, receipt: RollbackReceipt) Error!void {
        const effect = receipt.effect;
        const handler = registry.resolve(effect.kind) orelse return missing(op, effect);
        const reason = if (handler.tier != effect.tier)
            try op.text("handler {s} is registered for {t}, and the receipt records {t}", .{ effect.kind, handler.tier, effect.tier })
        else
            try foreign(op.arena, handler, effect);
        if (reason) |text| return op.refuse(error.CompensationFailed, "handler {s} cannot roll back {s}: {s}", .{ effect.kind, effect.id, text });
        handler.rollback_fn(handler.context, op.io, op.arena, effect, receipt.data) catch |err|
            return op.wrap(err, error.CompensationFailed, "handler {s} could not roll back compensation for {s}", .{ effect.kind, effect.id });
    }
};

fn missing(op: *Operation, effect: EffectRecord) Error {
    return op.refuse(error.Irreversible, "no compensation handler is registered for effect kind {s}", .{effect.kind});
}

fn foreign(arena: Allocator, handler: Handler, effect: EffectRecord) Allocator.Error!?[]const u8 {
    const recorded = effect.compensation orelse return null;
    const declared = handler.compensation orelse return try std.fmt.allocPrint(
        arena,
        "Effect {s} recorded compensation {s}, which handler {s} does not declare.",
        .{ effect.id, recorded, handler.kind },
    );
    if (std.mem.eql(u8, declared, recorded)) return null;
    return try std.fmt.allocPrint(
        arena,
        "Effect {s} recorded compensation {s}, but handler {s} implements {s}.",
        .{ effect.id, recorded, handler.kind, declared },
    );
}

fn missingKey(arena: Allocator, handler: Handler, effect: EffectRecord) Allocator.Error!?[]const u8 {
    if (!handler.requires_idempotency_key or effect.idempotency_key != null) return null;
    return try std.fmt.allocPrint(arena, "Effect {s} recorded no idempotency key, which handler {s} requires.", .{ effect.id, handler.kind });
}
