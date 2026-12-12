//! Provider-neutral recording with the pinned RecordingModel completion rules.
const std = @import("std");
const credentials = @import("recording_credentials.zig");
const recorded = @import("recorded_model.zig");
const fixture_request = @import("fixture_request.zig");
const route = @import("../model/route.zig");
const failure = @import("../model/failure.zig");
const scopes = @import("../scope.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const CredentialRule = credentials.Rule;
pub const Error = recorded.Error || error{ RecordingClosed, RecordingLimit, RecordingCredential };

/// Call data borrows the recording lease and is valid only during append.
/// A sink retaining it must take an owned snapshot, as the file store does.
pub const Sink = struct {
    context: ?*anyopaque,
    append: *const fn (?*anyopaque, Allocator, Io, recorded.RecordedCall) anyerror!void,

    pub fn fileStore(store: *recorded.file.Store) Sink {
        return .{ .context = store, .append = appendFile };
    }

    fn appendFile(context: ?*anyopaque, _: Allocator, _: Io, call: recorded.RecordedCall) anyerror!void {
        const store: *recorded.file.Store = @ptrCast(@alignCast(context.?));
        try store.append(call);
    }
};

/// Refusal evidence contains the static rule name and no request data.
pub const CredentialRefusal = struct {
    context: ?*anyopaque = null,
    receive: *const fn (?*anyopaque, CredentialRule) void,
};

/// The wrapped model completes synchronously with a provider failure or an
/// exhausted stream. A failing event sink stops consumption. Keep the
/// recorder and its injected model and sink alive until close returns.
pub const RecordingModel = struct {
    io: Io,
    live: route.Model,
    sink: Sink,
    options: Options,
    mutex: Io.Mutex = .init,
    drained: Io.Condition = .init,
    closing: bool = false,
    active: usize = 0,

    pub const Options = struct {
        max_inflight: usize = 16,
        max_events: usize = 65_536,
        /// Bounds each projected request, event snapshot and failure capture.
        max_capture_bytes: usize = 32 * 1024 * 1024,
        credential_detector: credentials.Detector = .{},
        on_credential: ?CredentialRefusal = null,
    };

    pub fn init(io: Io, live: route.Model, sink: Sink, options: Options) RecordingModel {
        return .{ .io = io, .live = live, .sink = sink, .options = options };
    }

    pub fn service(recorder: *RecordingModel) route.Model {
        return .{ .context = recorder, .provider_name = recorder.live.provider_name, .stream = stream };
    }

    /// Register after the store finalizer so a sequential scope drains capture
    /// leases before flushing the fixture. Finalize from outside a stream.
    pub fn bindScope(recorder: *RecordingModel, scope: *scopes.Scope) anyerror!void {
        try scope.addFinalizerExit(.{ .context = recorder, .run = closeFinalizer });
    }

    /// Reject new calls and wait for active provider and sink calls to finish.
    /// Do not close from a callback currently holding a recording lease.
    pub fn close(recorder: *RecordingModel) void {
        recorder.mutex.lockUncancelable(recorder.io);
        defer recorder.mutex.unlock(recorder.io);
        recorder.closing = true;
        while (recorder.active != 0) recorder.drained.waitUncancelable(recorder.io, &recorder.mutex);
    }

    fn closeFinalizer(context: ?*anyopaque, _: Io, _: scopes.Exit) anyerror!void {
        const recorder: *RecordingModel = @ptrCast(@alignCast(context.?));
        recorder.close();
    }

    fn acquire(recorder: *RecordingModel) Error!void {
        recorder.mutex.lockUncancelable(recorder.io);
        defer recorder.mutex.unlock(recorder.io);
        if (recorder.closing) return error.RecordingClosed;
        if (recorder.active == recorder.options.max_inflight) return error.RecordingLimit;
        recorder.active += 1;
    }

    fn release(recorder: *RecordingModel) void {
        recorder.mutex.lockUncancelable(recorder.io);
        defer recorder.mutex.unlock(recorder.io);
        recorder.active -= 1;
        if (recorder.active == 0 and recorder.closing) recorder.drained.broadcast(recorder.io);
    }

    fn stream(context: ?*anyopaque, allocator: Allocator, io: Io, request: Json, downstream: route.EventSink, liveness: ?route.Liveness) anyerror!?failure.ModelError {
        const recorder: *RecordingModel = @ptrCast(@alignCast(context.?));
        try io.checkCancel();
        try recorder.acquire();
        defer recorder.release();
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const owner = arena.allocator();
        var remaining = recorder.options.max_capture_bytes;
        const snapshot = try snapshotRequest(allocator, owner, request, &remaining);
        var capture: Capture = .{
            .io = io,
            .arena = owner,
            .downstream = downstream,
            .remaining = remaining,
            .max_events = recorder.options.max_events,
        };
        const live = recorder.live;
        const result = live.stream(live.context, allocator, io, request, .{ .context = &capture, .receive = Capture.receive }, liveness) catch |err| {
            return capture.stopped orelse err;
        };
        // Returning success after a failed downstream delivery is still a
        // prefix consumption, even if an adapter swallows the sink error.
        if (capture.stopped) |err| return err;
        if (result == null) try io.checkCancel();
        const recorded_failure = if (result) |model_error|
            try recorded.snapshotFailure(owner, &capture.remaining, model_error)
        else
            null;
        const call: recorded.RecordedCall = .{
            .request = snapshot,
            .model = try fixture_request.requestModelId(snapshot),
            .events = capture.events.items,
            .failure = recorded_failure,
        };
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const guard: Scan = .{ .options = recorder.options, .allocator = allocator };
        try guard.call(call);
        try recorder.sink.append(recorder.sink.context, allocator, io, call);
        return result;
    }
};

fn snapshotRequest(allocator: Allocator, owner: Allocator, request: Json, remaining: *usize) Error!Json {
    const projection = try fixture_request.canonicalRequestDigest(allocator, request);
    defer allocator.free(projection);
    try charge(remaining, projection.len);
    return std.json.parseFromSliceLeaky(Json, owner, projection, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.FixtureEncodingError,
    };
}

fn charge(remaining: *usize, amount: usize) Error!void {
    if (amount > remaining.*) return error.RecordingLimit;
    remaining.* -= amount;
}

const Capture = struct {
    io: Io,
    arena: Allocator,
    downstream: route.EventSink,
    remaining: usize,
    max_events: usize,
    events: std.ArrayList(route.ModelEvent) = .empty,
    stopped: ?anyerror = null,
    mutex: Io.Mutex = .init,

    fn receive(context: ?*anyopaque, event: route.ModelEvent) anyerror!void {
        const capture: *Capture = @ptrCast(@alignCast(context.?));
        capture.mutex.lockUncancelable(capture.io);
        defer capture.mutex.unlock(capture.io);
        if (capture.stopped) |err| return err;
        capture.deliver(event) catch |err| {
            capture.stopped = err;
            return err;
        };
    }

    fn deliver(capture: *Capture, event: route.ModelEvent) anyerror!void {
        try capture.io.checkCancel();
        if (capture.events.items.len == capture.max_events) return error.RecordingLimit;
        try charge(&capture.remaining, @sizeOf(route.ModelEvent));
        const copy = try recorded.snapshotEvent(capture.arena, &capture.remaining, event);
        try capture.events.append(capture.arena, copy);
        return capture.downstream.receive(capture.downstream.context, event);
    }
};

const Scan = struct {
    options: RecordingModel.Options,
    allocator: Allocator,

    fn call(guard: Scan, item: recorded.RecordedCall) Error!void {
        try guard.json(item.request);
        try guard.text(item.model);
        for (item.events) |event| {
            switch (event) {
                inline else => |payload| try guard.typed(@TypeOf(payload), payload),
            }
        }
        if (item.failure) |model_error| try guard.typed(failure.ModelError.Wire, model_error.wire());

        var scratch: std.heap.ArenaAllocator = .init(guard.allocator);
        defer scratch.deinit();
        const owner = scratch.allocator();
        var streams: DeltaStreams = .empty;
        for (item.events) |event| {
            switch (event) {
                .@"text-delta" => |part| try appendDelta(&streams, owner, .{ .kind = .text, .id = part.id }, part.text),
                .@"thinking-delta" => |part| try appendDelta(&streams, owner, .{ .kind = .thinking, .id = part.id }, part.text),
                .@"tool-call-delta" => |part| try appendDelta(&streams, owner, .{ .kind = .tool_call, .id = part.id }, part.arguments),
                .retry => {
                    for (streams.values()) |stream_text| try guard.text(stream_text.items);
                    streams.clearRetainingCapacity();
                },
                else => {},
            }
        }
        for (streams.values()) |stream_text| try guard.text(stream_text.items);
    }

    fn json(guard: Scan, value: Json) Error!void {
        switch (value) {
            .string => |value_text| try guard.text(value_text),
            .array => |items| for (items.items) |item| try guard.json(item),
            .object => |object| {
                for (object.keys(), object.values()) |key, item| {
                    try guard.text(key);
                    try guard.json(item);
                }
            },
            else => {},
        }
    }

    fn typed(guard: Scan, comptime T: type, value: T) Error!void {
        switch (@typeInfo(T)) {
            .@"struct" => |shape| inline for (shape.field_names, shape.field_types) |name, Field| {
                try guard.typed(Field, @field(value, name));
            },
            .optional => |shape| if (value) |present| try guard.typed(shape.child, present),
            .pointer => |shape| {
                if (shape.size == .one) return guard.typed(shape.child, value.*);
                if (shape.child == u8) return guard.text(value);
                for (value) |item| try guard.typed(shape.child, item);
            },
            .int, .float, .bool, .@"enum" => {},
            else => @compileError("unsupported fixture text field " ++ @typeName(T)),
        }
    }

    fn text(guard: Scan, value: []const u8) Error!void {
        const detector = guard.options.credential_detector;
        if (detector.scan(detector.context, value)) |rule| return guard.refuse(rule);
        if (std.mem.findScalar(u8, value, '\\') == null) return;
        const cleaned = try guard.allocator.dupe(u8, value);
        defer guard.allocator.free(cleaned);
        blankEscapes(cleaned);
        if (detector.scan(detector.context, cleaned)) |rule| return guard.refuse(rule);
    }

    fn refuse(guard: Scan, rule: CredentialRule) Error {
        if (guard.options.on_credential) |refusal| refusal.receive(refusal.context, rule);
        return error.RecordingCredential;
    }
};

const StreamKey = struct {
    kind: enum { text, thinking, tool_call },
    id: []const u8,
};

const DeltaStreams = std.array_hash_map.Custom(StreamKey, std.ArrayList(u8), struct {
    pub fn hash(_: @This(), key: StreamKey) u32 {
        return @truncate(std.hash.Wyhash.hash(@backingInt(key.kind), key.id));
    }

    pub fn eql(_: @This(), a: StreamKey, b: StreamKey, _: usize) bool {
        return a.kind == b.kind and std.mem.eql(u8, a.id, b.id);
    }
}, true);

fn appendDelta(streams: *DeltaStreams, arena: Allocator, key: StreamKey, text: []const u8) Allocator.Error!void {
    const entry = try streams.getOrPut(arena, key);
    if (!entry.found_existing) entry.value_ptr.* = .empty;
    try entry.value_ptr.appendSlice(arena, text);
}

fn blankEscapes(text: []u8) void {
    var offset: usize = 0;
    while (std.mem.findScalarPos(u8, text, offset, '\\')) |start| {
        if (start + 1 == text.len) return;
        var len: usize = 2;
        if (text.len - start >= 6 and text[start + 1] == 'u') {
            const digits = text[start + 2 ..][0..4];
            for (digits) |digit| {
                if (!std.ascii.isHex(digit)) break;
            } else len = 6;
        }
        @memset(text[start..][0..len], ' ');
        offset = start + len;
    }
}

test {
    _ = @import("recording_model_conformance.zig");
}
