//! Target result admission, remeasurement, and cache publication.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const crypto = @import("../crypto.zig");
const scope = @import("../scope.zig");
const executor = @import("executor.zig");
const key = @import("key.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const undefined_tag = "smithers-build/cache-output/undefined-v1";
pub const value_tag = "smithers-build/cache-output/value-v1";
pub const max_entry_bytes = 16 * 1024 * 1024;
pub const max_output_members = 500_000;
pub const max_output_depth = 256;

pub const Output = union(enum) { undefined, value: Json };
pub const CacheError = Allocator.Error || Io.Cancelable || error{ CacheReadFailed, CacheWriteFailed, InvalidCacheResult, CacheConflict };

pub const Envelope = struct {
    arena: std.heap.ArenaAllocator,
    admitted: ?bounded.Result = null,
    value: Json,

    pub fn encode(allocator: Allocator, input: Output) CacheError!Envelope {
        var envelope: Envelope = .{ .arena = .init(allocator), .value = .null };
        errdefer envelope.deinit();
        const arena = envelope.arena.allocator();
        var object: std.json.ObjectMap = .{};
        try object.put(arena, "_tag", .{ .string = if (input == .undefined) undefined_tag else value_tag });
        if (input == .value) {
            envelope.admitted = try admit(input.value, allocator);
            const detached = envelope.admitted.?.ok;
            if (detached.bytes > max_entry_bytes - "{\"_tag\":\"\",\"value\":}".len - value_tag.len) return error.InvalidCacheResult;
            try object.put(arena, "value", detached.value);
        }
        envelope.value = .{ .object = object };
        return envelope;
    }

    pub fn decode(allocator: Allocator, input: Json) CacheError!Envelope {
        if (input != .object) return error.InvalidCacheResult;
        const object = input.object;
        const tag = object.get("_tag") orelse return error.InvalidCacheResult;
        if (tag != .string) return error.InvalidCacheResult;
        if (object.count() == 1 and std.mem.eql(u8, tag.string, undefined_tag)) return encode(allocator, .undefined);
        if (object.count() != 2 or !std.mem.eql(u8, tag.string, value_tag)) return error.InvalidCacheResult;
        return encode(allocator, .{ .value = object.get("value") orelse return error.InvalidCacheResult });
    }

    pub fn output(envelope: Envelope) Output {
        if (envelope.admitted) |admitted| return .{ .value = admitted.ok.value };
        return .undefined;
    }

    pub fn deinit(envelope: *Envelope) void {
        envelope.arena.deinit();
        if (envelope.admitted) |*admitted| admitted.deinit();
        envelope.* = undefined;
    }

    fn admit(value: Json, allocator: Allocator) CacheError!bounded.Result {
        var admitted = try bounded.admit(allocator, value, .{
            .max_bytes = max_entry_bytes,
            .max_depth = max_output_depth - 1,
            .max_members = max_output_members - 1,
            .max_total_members = max_output_members - 1,
            .max_nodes = max_output_members,
        }, .{ .lossless_numbers = true });
        if (admitted == .ok) return admitted;
        admitted.deinit();
        return error.InvalidCacheResult;
    }
};

pub const Record = struct {
    key: executor.Key,
    label: []const u8,
    target: []const u8,
    exitOk: bool,
    output: Json,
    created_at_ms: i64,
};

pub const Store = struct {
    context: ?*anyopaque,
    /// Returned records are owned by the supplied request arena.
    get: *const fn (?*anyopaque, Allocator, Io, executor.Key) CacheError!?Record,
    /// Implementations copy borrowed data before returning. Shared writes
    /// require independently attested execution confinement.
    put: *const fn (?*anyopaque, Io, Record, bool) CacheError!void,
};

pub const Measurement = struct { material: key.Material, reusable: bool };
pub const Phase = enum { before, after };
pub const Served = union(enum) {
    success: struct { output: Output, confined: bool = false },
    failed: struct { cause: anyerror, blocking: bool = true },
    skipped: anyerror,
};

pub const Rule = struct {
    context: ?*anyopaque,
    measure: *const fn (?*anyopaque, Allocator, Io, executor.Invocation, Phase) anyerror!Measurement,
    /// Validate slot identity, inputs, and exact declared outputs before
    /// restoring a hit. False leaves the target ready for normal execution.
    /// Output borrows the envelope for this call only.
    restore: *const fn (?*anyopaque, Allocator, Io, *scope.Scope, executor.Invocation, executor.Key, Output) anyerror!bool,
    execute: *const fn (?*anyopaque, Allocator, Io, *scope.Scope, executor.Invocation) anyerror!Served,
};

pub const Event = enum { lookup_failed, invalid_result, restore_refused, input_drift, publish_failed };
pub const Observer = struct {
    context: ?*anyopaque,
    record: *const fn (?*anyopaque, Io, Event, ?anyerror) void,
};

pub const Runner = struct {
    rule: Rule,
    store: Store,
    digest: crypto.Digest,
    clock: executor.Clock,
    read_cache: bool = true,
    observer: ?Observer = null,

    pub fn driver(runner: *Runner) executor.Driver {
        return .{ .context = runner, .run = run };
    }

    fn run(context: ?*anyopaque, allocator: Allocator, io: Io, lifetime: *scope.Scope, invocation: executor.Invocation) !executor.Decision {
        const runner: *const Runner = @ptrCast(@alignCast(context orelse return error.TargetDriverUnavailable));
        const measured = try runner.rule.measure(runner.rule.context, allocator, io, invocation, .before);
        const before = try key.keyOf(allocator, runner.digest, measured.material);
        if (measured.reusable and runner.read_cache and try runner.reuse(allocator, io, lifetime, invocation, before))
            return .{ .hit = before };
        const verdict = try runner.rule.execute(runner.rule.context, allocator, io, lifetime, invocation);
        switch (verdict) {
            .failed => |failure| return .{ .failed = .{ .cause = failure.cause, .key = before, .blocking = failure.blocking } },
            .skipped => |reason| return .{ .skipped = reason },
            .success => |success| return if (measured.reusable)
                runner.stage(allocator, io, invocation, before, success.output, success.confined)
            else
                .{ .ran = before },
        }
    }

    fn reuse(runner: Runner, allocator: Allocator, io: Io, lifetime: *scope.Scope, invocation: executor.Invocation, before: executor.Key) !bool {
        const record = (runner.store.get(runner.store.context, allocator, io, before) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => return err,
            else => {
                runner.note(io, .lookup_failed, err);
                return false;
            },
        }) orelse return false;
        if (!record.exitOk or !std.mem.eql(u8, &record.key, &before) or !std.mem.eql(u8, record.label, invocation.target.label) or
            !std.mem.eql(u8, record.target, invocation.target.rule))
        {
            runner.note(io, .invalid_result, error.InvalidCacheResult);
            return false;
        }
        var envelope = Envelope.decode(allocator, record.output) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => return err,
            else => {
                runner.note(io, .invalid_result, err);
                return false;
            },
        };
        defer envelope.deinit();
        const restored = try runner.rule.restore(runner.rule.context, allocator, io, lifetime, invocation, before, envelope.output());
        if (!restored) runner.note(io, .restore_refused, null);
        return restored;
    }

    fn stage(runner: Runner, allocator: Allocator, io: Io, invocation: executor.Invocation, before: executor.Key, output: Output, confined: bool) !executor.Decision {
        var envelope = Envelope.encode(allocator, output) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => return err,
            else => {
                runner.note(io, .invalid_result, err);
                return .{ .ran = before };
            },
        };
        errdefer envelope.deinit();
        const pending = try allocator.create(Pending);
        pending.* = .{ .runner = runner, .envelope = envelope, .before = before, .invocation = invocation, .confined = confined };
        return .{ .ran_deferred = .{ .key = before, .publication = .{ .context = pending, .publish = Pending.publish } } };
    }

    fn note(runner: Runner, io: Io, event: Event, err: ?anyerror) void {
        if (runner.observer) |observer| observer.record(observer.context, io, event, err);
    }
};

const Pending = struct {
    runner: Runner,
    envelope: Envelope,
    before: executor.Key,
    invocation: executor.Invocation,
    confined: bool,

    fn publish(context: ?*anyopaque, allocator: Allocator, io: Io) !void {
        const entry: *Pending = @ptrCast(@alignCast(context orelse return error.InvalidCacheResult));
        defer allocator.destroy(entry);
        defer entry.envelope.deinit();
        const runner = entry.runner;
        const invocation = entry.invocation;
        const measured = try runner.rule.measure(runner.rule.context, allocator, io, invocation, .after);
        const after = try key.keyOf(allocator, runner.digest, measured.material);
        if (!measured.reusable or !std.mem.eql(u8, &entry.before, &after)) {
            runner.note(io, .input_drift, null);
            return;
        }
        try io.checkCancel();
        runner.store.put(runner.store.context, io, .{
            .key = entry.before,
            .label = invocation.target.label,
            .target = invocation.target.rule,
            .exitOk = true,
            .output = entry.envelope.value,
            .created_at_ms = runner.clock.now_ms(runner.clock.context, io),
        }, entry.confined) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => return err,
            else => runner.note(io, .publish_failed, err),
        };
    }
};
