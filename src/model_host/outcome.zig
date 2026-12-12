//! Durably records a single credential-safe provider attempt for replay.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const model = @import("../model.zig");
const engine_store = @import("../engine_store.zig");
const safe_model = @import("safe_model.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Event = model.route.ModelEvent;
const Sink = model.route.EventSink;
const claimed = "SMITHERS_MODEL_CLAIM1";
const ready = "SMITHERS_MODEL_READY1";
const saved = "SMITHERS_MODEL_OUTCOME1\n";
const max_record_bytes = 16 * 1024 * 1024;
const max_events = 100_000;
const max_material_bytes = 64 * 1024 * 1024;

pub const OutcomeError = engine_store.StoreError || error{
    StreamTooLarge,
    InvalidModelRequest,
    InvalidModelOutcome,
    ModelOutcomeInFlight,
    DigestFailed,
};

pub const Observer = struct {
    context: ?*anyopaque,
    releaseFailed: *const fn (?*anyopaque, engine_store.StoreError) void,
};

pub const StartHook = struct {
    context: ?*anyopaque,
    notify: *const fn (?*anyopaque, std.Io) anyerror!void,
};

pub const Call = struct {
    scope: []const u8,
    name: []const u8,
    prepared: *const model.route.PreparedRequest,
    source: *safe_model.Source,
    sink: Sink,
    liveness: ?model.route.Liveness = null,
    on_start: ?StartHook = null,
};

pub const Result = struct {
    arena: *std.heap.ArenaAllocator,
    replayed: bool,
    failure: ?model.ModelError,

    pub fn deinit(result: *Result) void {
        const allocator = result.arena.child_allocator;
        result.arena.deinit();
        allocator.destroy(result.arena);
        result.* = undefined;
    }
};

pub const Durable = struct {
    allocator: Allocator,
    io: std.Io,
    digest: crypto.Digest,
    store: engine_store.Store,
    observer: Observer,
    max_bytes: usize = max_record_bytes,

    pub fn call(durable: Durable, request: Call) anyerror!Result {
        if (durable.max_bytes <= saved.len or durable.max_bytes > max_material_bytes) return error.InvalidModelRequest;
        const material = try requestKey(durable.allocator, durable.digest, request.prepared);
        const id = try storageId(durable.allocator, durable.digest, request.scope, request.name, &material);
        const key = "model-outcome:".* ++ id;
        const admission = try durable.reserve(&key);
        switch (admission) {
            .record => |value| {
                var existing = value;
                defer existing.deinit(durable.allocator);
                const replay = try durable.decode(existing.bytes, request.sink);
                return replay;
            },
            .claim => |revision| return durable.run(&key, revision, request),
        }
    }

    const Admission = union(enum) { claim: u64, record: engine_store.Snapshot };

    fn reserve(durable: Durable, key: []const u8) OutcomeError!Admission {
        // A race may turn an absent row into a completed record. Re-read to
        // distinguish that replay from a presently running attempt.
        var attempt: usize = 0;
        while (attempt < 4) : (attempt += 1) {
            var snapshot = try durable.store.load(durable.allocator, durable.io, key);
            var owned = true;
            defer if (owned) {
                if (snapshot) |*value| value.deinit(durable.allocator);
            };
            if (snapshot) |value| {
                if (std.mem.eql(u8, value.bytes, claimed)) return error.ModelOutcomeInFlight;
                if (std.mem.startsWith(u8, value.bytes, saved)) {
                    owned = false;
                    return .{ .record = value };
                }
                if (!std.mem.eql(u8, value.bytes, ready)) return error.InvalidModelOutcome;
            }
            const revision = durable.store.commit(
                durable.allocator,
                durable.io,
                key,
                if (snapshot) |value| value.revision else null,
                claimed,
            ) catch |err| switch (err) {
                error.RevisionConflict => continue,
                else => return err,
            };
            return .{ .claim = revision };
        }
        return error.ModelOutcomeInFlight;
    }

    fn run(durable: Durable, key: []const u8, revision: u64, request: Call) anyerror!Result {
        var retryable = true;
        errdefer if (retryable) durable.release(key, revision);
        if (request.on_start) |hook| try hook.notify(hook.context, durable.io);
        var record: Recorder = .{
            .writer = .init(durable.allocator),
            .sink = request.sink,
            .limit = durable.max_bytes,
        };
        defer record.writer.deinit();
        try record.append(saved ++ "{\"events\":[");
        const provider = request.source.safeModel();
        const refusal = try provider.stream(
            provider.context,
            durable.allocator,
            durable.io,
            request.prepared.request.ok.value,
            .{ .context = &record, .receive = Recorder.receive },
            request.liveness,
        );
        try record.append("]");
        if (refusal) |value| {
            try record.append(",\"error\":");
            std.json.Stringify.value(value, .{}, &record.writer.writer) catch return error.OutOfMemory;
        }
        try record.append("}");
        const bytes = record.writer.written();
        const result = try durable.decode(bytes, null);
        errdefer {
            var owned = result;
            owned.deinit();
        }
        // Once final publication begins, an uncertain write must be recovered
        // by reading the outcome row rather than releasing the claim.
        retryable = false;
        _ = try durable.store.commit(durable.allocator, durable.io, key, revision, bytes);
        return result;
    }

    fn release(durable: Durable, key: []const u8, revision: u64) void {
        const prior = durable.io.swapCancelProtection(.blocked);
        defer _ = durable.io.swapCancelProtection(prior);
        _ = durable.store.commit(durable.allocator, durable.io, key, revision, ready) catch |err| {
            durable.observer.releaseFailed(durable.observer.context, err);
            return;
        };
    }

    fn decode(durable: Durable, bytes: []const u8, sink: ?Sink) anyerror!Result {
        if (!std.mem.startsWith(u8, bytes, saved) or bytes.len > durable.max_bytes) return error.InvalidModelOutcome;
        const allocator = durable.allocator;
        const arena = try allocator.create(std.heap.ArenaAllocator);
        arena.* = .init(allocator);
        errdefer {
            arena.deinit();
            allocator.destroy(arena);
        }
        const owned = arena.allocator();
        const root = std.json.parseFromSliceLeaky(Json, owned, bytes[saved.len..], .{ .allocate = .alloc_always }) catch |err| return malformed(err);
        if (root != .object) return error.InvalidModelOutcome;
        const events = root.object.get("events") orelse return error.InvalidModelOutcome;
        if (events != .array or events.array.items.len > max_events) return error.InvalidModelOutcome;
        const refusal = if (root.object.get("error")) |entry| try decodeFailure(owned, entry) else null;
        const frames = try owned.alloc(Event, events.array.items.len);
        for (events.array.items, frames) |entry, *frame| frame.* = try decodeEvent(owned, entry);
        if (sink) |listener| for (frames) |frame| try listener.receive(listener.context, frame);
        return .{ .arena = arena, .failure = refusal, .replayed = sink != null };
    }
};

const Recorder = struct {
    writer: std.Io.Writer.Allocating,
    sink: Sink,
    limit: usize,
    count: usize = 0,

    fn append(record: *Recorder, bytes: []const u8) OutcomeError!void {
        const current = record.writer.written().len;
        if (current > record.limit or bytes.len > record.limit - current) return error.StreamTooLarge;
        record.writer.writer.writeAll(bytes) catch return error.OutOfMemory;
    }

    fn receive(context: ?*anyopaque, event: Event) anyerror!void {
        const record: *Recorder = @ptrCast(@alignCast(context.?));
        if (record.count >= max_events) return error.StreamTooLarge;
        if (record.count != 0) try record.append(",");
        std.json.Stringify.value(event, .{}, &record.writer.writer) catch return error.OutOfMemory;
        if (record.writer.written().len > record.limit) return error.StreamTooLarge;
        record.count += 1;
        try record.sink.receive(record.sink.context, event);
    }
};

fn decodeFailure(allocator: Allocator, value: Json) OutcomeError!model.ModelError {
    if (value != .object) return error.InvalidModelOutcome;
    const tag = value.object.get("_tag") orelse return error.InvalidModelOutcome;
    if (tag != .string or !std.mem.eql(u8, tag.string, model.ModelError.tag)) return error.InvalidModelOutcome;
    return std.json.parseFromValueLeaky(model.ModelError, allocator, value, .{ .ignore_unknown_fields = true }) catch |err| return malformed(err);
}

fn decodeEvent(allocator: Allocator, value: Json) OutcomeError!Event {
    if (value != .object) return error.InvalidModelOutcome;
    const tag = value.object.get("type") orelse return error.InvalidModelOutcome;
    if (tag != .string) return error.InvalidModelOutcome;
    const kind = std.meta.stringToEnum(std.meta.Tag(Event), tag.string) orelse return error.InvalidModelOutcome;
    return switch (kind) {
        inline else => |item| blk: {
            const name = @tagName(item);
            const payload = std.json.parseFromValueLeaky(@FieldType(Event, name), allocator, value, .{
                .ignore_unknown_fields = true,
            }) catch |err| return malformed(err);
            break :blk @unionInit(Event, name, payload);
        },
    };
}

fn malformed(err: anyerror) OutcomeError {
    return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidModelOutcome;
}

test "outcome codec retains retry defaults and detached timing without requiring newer fields" {
    var scratch: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const legacy = try std.json.parseFromSliceLeaky(Json, arena, "{\"type\":\"retry\",\"attempt\":2,\"code\":\"transport\"}", .{});
    const retry = (try decodeEvent(arena, legacy)).retry;
    try std.testing.expectEqual(@as(f64, 0), retry.delayMillis);
    try std.testing.expect(retry.elapsedMs == null);
    const settlement: Event = .{ .settle = .{
        .stopReason = .stop,
        .timing = &.{ .attempts = 2, .headersMs = 67, .failedTries = &.{.{ .failedMs = 21, .code = "provider_internal", .httpStatus = 503 }} },
    } };
    const wire = try std.json.Stringify.valueAlloc(arena, settlement, .{});
    const input = try std.json.parseFromSliceLeaky(Json, arena, wire, .{});
    const replay = (try decodeEvent(arena, input)).settle;
    try std.testing.expectEqual(@as(i64, 2), replay.timing.?.attempts.?);
    try std.testing.expectEqual(@as(f64, 67), replay.timing.?.headersMs.?);
    try std.testing.expectEqual(@as(u16, 503), replay.timing.?.failedTries.?[0].httpStatus.?);
    try std.testing.expect(replay.timing.?.closedMs == null);
}

/// Upstream hashes the canonical request and prepared material with body bytes
/// represented as a JSON array. Write that array directly to avoid an extra
/// heap object for every request byte.
pub fn requestKey(allocator: Allocator, digest: crypto.Digest, prepared: *const model.route.PreparedRequest) OutcomeError![64]u8 {
    if (prepared.method != .POST or prepared.body.len > max_material_bytes) return error.InvalidModelRequest;
    var bytes: std.Io.Writer.Allocating = .init(allocator);
    defer bytes.deinit();
    const writer = &bytes.writer;
    writer.writeAll("{\"prepared\":{\"body\":[") catch return error.OutOfMemory;
    for (prepared.body, 0..) |byte, i| {
        if (i != 0) writer.writeByte(',') catch return error.OutOfMemory;
        writer.print("{d}", .{byte}) catch return error.OutOfMemory;
    }
    writer.writeAll("],\"bodyText\":") catch return error.OutOfMemory;
    try canonicalValue(allocator, writer, .{ .string = prepared.body });
    writer.writeAll(",\"method\":\"POST\",\"protocolId\":") catch return error.OutOfMemory;
    try canonicalValue(allocator, writer, .{ .string = prepared.protocolId });
    writer.writeAll(",\"publicHeaders\":") catch return error.OutOfMemory;
    var headers: std.json.ObjectMap = .empty;
    defer headers.deinit(allocator);
    for (prepared.publicHeaders) |header| try headers.put(allocator, header.name, .{ .string = header.value });
    try canonicalValue(allocator, writer, .{ .object = headers });
    writer.writeAll(",\"routeId\":") catch return error.OutOfMemory;
    try canonicalValue(allocator, writer, .{ .string = prepared.routeId });
    writer.writeAll(",\"url\":") catch return error.OutOfMemory;
    try canonicalValue(allocator, writer, .{ .string = prepared.url });
    writer.writeAll("},\"request\":") catch return error.OutOfMemory;
    if (prepared.request != .ok) return error.InvalidModelRequest;
    try canonicalValue(allocator, writer, prepared.request.ok.value);
    writer.writeByte('}') catch return error.OutOfMemory;
    return digest.digest(bytes.written()) catch error.DigestFailed;
}

fn canonicalValue(allocator: Allocator, writer: *std.Io.Writer, json: Json) OutcomeError!void {
    canonical.write(allocator, writer, json) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.WriteFailed => return error.OutOfMemory,
        else => return error.InvalidModelRequest,
    };
}

fn storageId(allocator: Allocator, digester: crypto.Digest, scope: []const u8, name: []const u8, material: []const u8) OutcomeError![64]u8 {
    if (!validIdentity(scope) or !validIdentity(name)) return error.InvalidModelRequest;
    const bytes = try std.fmt.allocPrint(allocator, "{d}:{s}{d}:{s}/outcome:{s}", .{ scope.len, scope, name.len, name, material });
    defer allocator.free(bytes);
    return digester.digest(bytes) catch error.DigestFailed;
}

fn validIdentity(text: []const u8) bool {
    return text.len > 0 and text.len <= 4096 and std.unicode.utf8ValidateSlice(text) and std.mem.findScalar(u8, text, 0) == null;
}

test "durable outcome replays partial redacted events and the same failure without calling the provider" {
    const Probe = struct {
        calls: usize = 0,
        starts: usize = 0,
        events: usize = 0,
        release_errors: usize = 0,
        reject_notification: bool = false,

        fn state(context: ?*anyopaque) *@This() {
            return @ptrCast(@alignCast(context.?));
        }

        fn providerCall(context: ?*anyopaque, _: Allocator, _: std.Io, _: Json, sink: Sink, _: ?model.route.Liveness) anyerror!?model.ModelError {
            state(context).calls += 1;
            try sink.receive(sink.context, .{ .@"text-delta" = .{ .id = "one", .text = "partial fixture-secret output" } });
            return .{ .code = .provider_internal, .message = "Refusal for fixture-secret", .httpStatus = 502 };
        }

        fn start(context: ?*anyopaque, _: std.Io) anyerror!void {
            const probe = state(context);
            probe.starts += 1;
            if (probe.reject_notification) return error.TransientHookFailure;
        }

        fn observe(context: ?*anyopaque, _: engine_store.StoreError) void {
            state(context).release_errors += 1;
        }

        fn receive(context: ?*anyopaque, event: Event) anyerror!void {
            state(context).events += 1;
            try std.testing.expectEqualStrings("partial  output", event.@"text-delta".text);
        }
    };

    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const backend: engine_store.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const input = try std.json.parseFromSlice(Json, allocator, "{\"modelId\":\"fixture\",\"system\":[],\"messages\":[],\"tools\":[],\"params\":{}}", .{});
    defer input.deinit();
    const route: model.route.Route = .{
        .id = "test",
        .provider_name = "fixture",
        .protocol = model.openai_chat.standard.protocol(),
        .endpoint_options = .{ .url = "https://model.invalid", .path = "/v1/chat/completions" },
        .auth = undefined,
        .transport = undefined,
        .permission = undefined,
    };
    var prepared = try route.prepare(allocator, input.value);
    defer prepared.deinit();
    var probe: Probe = .{};
    var source: safe_model.Source = .{
        .model = .{ .context = &probe, .provider_name = "fixture", .stream = Probe.providerCall },
        .credentials = &.{.init("fixture-secret")},
    };
    const durable: Durable = .{
        .allocator = allocator,
        .io = io,
        .digest = .standard,
        .store = backend.service(),
        .observer = .{ .context = &probe, .releaseFailed = Probe.observe },
    };
    var request: Call = .{
        .scope = "test-run",
        .name = "attempt-1",
        .source = &source,
        .prepared = &prepared,
        .sink = .{ .context = &probe, .receive = Probe.receive },
        .on_start = .{ .context = &probe, .notify = Probe.start },
    };
    const key = try requestKey(allocator, .standard, &prepared);
    const expected_key = "de0dfea26992084e3168b8b0610a59b292f5c3afe76a1c465d518981b34ab797";
    try std.testing.expectEqualStrings(expected_key, &key);

    var live = try durable.call(request);
    defer live.deinit();
    try std.testing.expect(!live.replayed);
    try std.testing.expectEqual(model.ModelErrorCode.provider_internal, live.failure.?.code);
    try std.testing.expectEqualStrings("", live.failure.?.message);
    var replay = try durable.call(request);
    defer replay.deinit();
    try std.testing.expect(replay.replayed);
    try std.testing.expectEqual(model.ModelErrorCode.provider_internal, replay.failure.?.code);
    try std.testing.expectEqual(@as(usize, 1), probe.calls);
    try std.testing.expectEqual(@as(usize, 1), probe.starts);
    try std.testing.expectEqual(@as(usize, 2), probe.events);

    request.name = "attempt-2";
    probe.reject_notification = true;
    try std.testing.expectError(error.TransientHookFailure, durable.call(request));
    probe.reject_notification = false;
    var resumed = try durable.call(request);
    defer resumed.deinit();
    try std.testing.expect(!resumed.replayed);
    try std.testing.expectEqual(@as(usize, 2), probe.calls);
    try std.testing.expectEqual(@as(usize, 0), probe.release_errors);
}
