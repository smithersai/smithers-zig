//! Owned recording snapshots and one-shot replay of typed model events.
const std = @import("std");
pub const file = @import("recorded_file.zig");
const fixture_request = @import("fixture_request.zig");
const route = @import("../model/route.zig");
const model_failure = @import("../model/failure.zig");
const scopes = @import("../scope.zig");
const scripted = @import("scripted_model.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const ReplayHarnessMismatchError = error{ReplayHarnessMismatchError};
pub const UnscriptedModelError = scripted.UnscriptedModelError;
pub const FixtureEncodingError = fixture_request.FixtureEncodingError;
pub const Error = fixture_request.Error || error{ InvalidFixture, FixtureClosed };
pub const canonicalRequestDigest = fixture_request.canonicalRequestDigest;

pub const RecordedCall = struct {
    request: Json,
    model: []const u8,
    events: []const route.ModelEvent,
    failure: ?model_failure.ModelError = null,
};

pub const Call = struct {
    request: []const u8,
    model: []const u8,
    events: []const route.ModelEvent,
    failure: ?model_failure.ModelError,
    shape: []const u8,
};

/// An owned, stable snapshot of supplied fixture data. Replay borrows it.
pub const Fixture = struct {
    arena: std.heap.ArenaAllocator,
    calls: []const Call,
    index: std.StringHashMapUnmanaged(usize),

    pub const Options = struct {
        max_calls: usize = 4096,
        max_events: usize = 262_144,
        max_bytes: usize = 256 * 1024 * 1024,
    };

    pub fn init(allocator: Allocator, calls: []const RecordedCall, limits: Options) Error!Fixture {
        if (calls.len > limits.max_calls) return error.InvalidFixture;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const owner = arena.allocator();
        const snapshots = try owner.alloc(Call, calls.len);
        var index: std.StringHashMapUnmanaged(usize) = .empty;
        var remaining = limits.max_events;
        var bytes = limits.max_bytes;
        for (calls, snapshots, 0..) |call, *snapshot, position| {
            if (call.events.len > remaining) return error.InvalidFixture;
            remaining -= call.events.len;
            const keys = try fixture_request.requestKeys(owner, call.request);
            if (!std.mem.eql(u8, call.model, keys.model)) return error.InvalidFixture;
            try spend(&bytes, keys.full.len);
            try spend(&bytes, keys.shape.len);
            const events = try owner.alloc(route.ModelEvent, call.events.len);
            for (call.events, events) |event, *copy| {
                copy.* = try snapshotEvent(owner, &bytes, event);
            }
            snapshot.* = .{
                .request = keys.full,
                .model = keys.model,
                .shape = keys.shape,
                .events = events,
                .failure = if (call.failure) |failure|
                    try snapshotFailure(owner, &bytes, failure)
                else
                    null,
            };
            const slot = try index.getOrPut(owner, keys.full);
            if (!slot.found_existing) slot.value_ptr.* = position;
        }
        return .{ .arena = arena, .calls = snapshots, .index = index };
    }

    pub fn deinit(fixture: *Fixture) void {
        fixture.arena.deinit();
        fixture.* = undefined;
    }

    /// Cache-style lookup includes the model and finds the first recorded call.
    pub fn find(fixture: *const Fixture, allocator: Allocator, request: Json) Error!?*const Call {
        const encoded = try canonicalRequestDigest(allocator, request);
        defer allocator.free(encoded);
        const index = fixture.index.get(encoded) orelse return null;
        return &fixture.calls[index];
    }
};

/// Detach borrowed event or refusal data into the caller's arena.
pub fn snapshotEvent(arena: Allocator, bytes: *usize, event: route.ModelEvent) Error!route.ModelEvent {
    return switch (event) {
        inline else => |payload, tag| @unionInit(route.ModelEvent, @tagName(tag), try clone(@TypeOf(payload), arena, bytes, payload)),
    };
}

pub fn snapshotFailure(arena: Allocator, bytes: *usize, failure: model_failure.ModelError) Error!model_failure.ModelError {
    return .fromWire(try clone(model_failure.ModelError.Wire, arena, bytes, failure.wire()));
}

fn spend(bytes: *usize, n: usize) Error!void {
    if (n > bytes.*) return error.InvalidFixture;
    bytes.* -= n;
}

fn clone(comptime T: type, allocator: Allocator, bytes: *usize, value: T) Error!T {
    switch (@typeInfo(T)) {
        .@"struct" => |t| {
            var result = value;
            inline for (t.field_names, t.field_types) |field, Field| {
                @field(result, field) = try clone(Field, allocator, bytes, @field(value, field));
            }
            return result;
        },
        .optional => |t| return if (value) |present| try clone(t.child, allocator, bytes, present) else null,
        .pointer => |t| {
            if (t.size == .one) {
                try spend(bytes, @sizeOf(t.child));
                const copy = try allocator.create(t.child);
                errdefer allocator.destroy(copy);
                copy.* = try clone(t.child, allocator, bytes, value.*);
                return copy;
            }
            if (t.child == u8) {
                if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidFixture;
                try spend(bytes, value.len);
                return allocator.dupe(u8, value);
            }
            try spend(bytes, std.math.mul(usize, value.len, @sizeOf(t.child)) catch return error.InvalidFixture);
            const values = try allocator.alloc(t.child, value.len);
            for (values, value) |*output, input| output.* = try clone(t.child, allocator, bytes, input);
            return values;
        },
        .float => {
            if (!std.math.isFinite(value)) return error.InvalidFixture;
            return value;
        },
        .bool, .int, .@"enum" => return value,
        else => @compileError("unsupported native model fixture field"),
    }
}

pub const Selection = union(enum) {
    call: *const Call,
    unscripted,
    mismatch: struct { expected: []const u8, actual: []const u8 },
};

/// One replay controller. Keep the borrowed fixture alive through any streams
/// or controller results. Keep the controller address stable through scope close.
pub const RecordedModel = struct {
    allocator: Allocator,
    io: std.Io,
    fixture: *const Fixture,
    consumed: ?[]bool,
    strict: bool,
    mutex: std.Io.Mutex = .init,

    pub const Options = struct { strict_request_order: bool = false };

    pub fn init(allocator: Allocator, io: std.Io, fixture: *const Fixture, options: Options) Allocator.Error!RecordedModel {
        const consumed = try allocator.alloc(bool, fixture.calls.len);
        @memset(consumed, false);
        return .{ .allocator = allocator, .io = io, .fixture = fixture, .consumed = consumed, .strict = options.strict_request_order };
    }

    /// Register with an injected Scope after moving the controller to its final address.
    pub fn bindScope(replay: *RecordedModel, scope: *scopes.Scope) anyerror!void {
        try scope.addFinalizerExit(.{ .context = replay, .run = closeFinalizer });
    }

    pub fn close(replay: *RecordedModel) void {
        replay.mutex.lockUncancelable(replay.io);
        defer replay.mutex.unlock(replay.io);
        const consumed = replay.consumed orelse return;
        replay.allocator.free(consumed);
        replay.consumed = null;
    }

    pub fn service(replay: *RecordedModel) route.Model {
        return .{ .context = replay, .provider_name = "recorded", .stream = stream };
    }

    /// Takes a snapshot of the unconsumed positions. The caller frees the result.
    pub fn unconsumed(replay: *RecordedModel, allocator: Allocator) Error![]usize {
        replay.mutex.lockUncancelable(replay.io);
        defer replay.mutex.unlock(replay.io);
        const consumed = replay.consumed orelse return error.FixtureClosed;
        var open: std.ArrayList(usize) = .empty;
        defer open.deinit(allocator);
        for (consumed, 0..) |used, index| {
            if (!used) try open.append(allocator, index);
        }
        return open.toOwnedSlice(allocator);
    }

    /// Claim before delivering any events. Misses and mismatches consume nothing.
    pub fn claim(replay: *RecordedModel, allocator: Allocator, request: Json) Error!Selection {
        const actual = try fixture_request.requestModelId(request);
        const shape = try fixture_request.requestShape(allocator, request);
        defer allocator.free(shape);
        replay.mutex.lockUncancelable(replay.io);
        defer replay.mutex.unlock(replay.io);
        const consumed = replay.consumed orelse return error.FixtureClosed;
        var mismatch: ?[]const u8 = null;
        for (replay.fixture.calls, consumed) |*call, *used| {
            if (used.*) continue;
            if (!std.mem.eql(u8, shape, call.shape)) {
                if (replay.strict) return .unscripted;
                continue;
            }
            if (std.mem.eql(u8, call.model, actual)) {
                used.* = true;
                return .{ .call = call };
            }
            if (replay.strict) return .{ .mismatch = .{ .expected = call.model, .actual = actual } };
            if (mismatch == null) mismatch = call.model;
        }
        return if (mismatch) |expected| .{ .mismatch = .{ .expected = expected, .actual = actual } } else .unscripted;
    }

    fn closeFinalizer(context: ?*anyopaque, _: std.Io, _: scopes.Exit) anyerror!void {
        const replay: *RecordedModel = @ptrCast(@alignCast(context.?));
        replay.close();
    }

    fn stream(context: ?*anyopaque, allocator: Allocator, _: std.Io, request: Json, sink: route.EventSink, _: ?route.Liveness) anyerror!?model_failure.ModelError {
        const replay: *RecordedModel = @ptrCast(@alignCast(context.?));
        switch (try replay.claim(allocator, request)) {
            .call => |call| {
                for (call.events) |event| try sink.receive(sink.context, event);
                return call.failure;
            },
            .mismatch => return error.ReplayHarnessMismatchError,
            .unscripted => return error.UnscriptedModelError,
        }
    }
};

test {
    _ = file;
}
