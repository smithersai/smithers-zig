//! Authored durable queue items, scoped invocation keys and worker token admission.
const std = @import("std");
const bounded = @import("bounded_json.zig");
const canonical = @import("canonical.zig");
const crypto = @import("crypto.zig");
const deferred = @import("durable_deferred.zig");
const effect_queue = @import("effect_queue.zig");
const identity = @import("step_identity.zig");
const trace = @import("observability/trace.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const type_id = "@smthrs/flow/DurableQueue";
pub const namespace = "DurableQueue/";
pub const max_packet_bytes = 1024 * 1024;
pub const Error = canonical.CanonicalError || identity.IdentityError || deferred.DeferredError ||
    effect_queue.Error || error{ InvalidQueuePayload, InvalidQueueDelivery };

pub const Codec = struct {
    context: ?*anyopaque,
    /// Constructs the typed payload in the caller's arena.
    make: *const fn (?*anyopaque, Allocator, Io, Json) Error!Json,
    /// Supplies the declared parent scope for the constructed payload.
    idempotency: *const fn (?*anyopaque, Allocator, Json) Error![]const u8,
    /// Projects the typed payload to the persisted JSON wire.
    encode: *const fn (?*anyopaque, Allocator, Io, Json) Error!Json,
};

pub const Queue = struct {
    name: []const u8,
    codec: Codec,
};

pub const Caller = struct { flow: []const u8, execution: []const u8 };
pub const Span = struct { trace_id: []const u8, span_id: []const u8, sampled: bool };
pub const Services = struct { digest: crypto.Digest, ordinals: identity.Ordinals };

pub const Prepared = struct {
    arena: std.heap.ArenaAllocator,
    offer: effect_queue.Offer,
    address: deferred.Address,
    token: []const u8,

    pub fn deinit(prepared: *Prepared) void {
        prepared.arena.deinit();
        prepared.* = undefined;
    }

    /// Offers exactly this invocation once. The host controls retry scheduling.
    pub fn submit(prepared: Prepared, allocator: Allocator, store: effect_queue.Store) Error!bool {
        var receipt = try store.apply(allocator, .{ .offer = prepared.offer });
        defer receipt.deinit();
        return receipt.outcome.offered == .inserted;
    }
};

pub fn prepare(allocator: Allocator, io: Io, services: Services, queue: Queue, caller: Caller, fields: Json, span: Span) Error!Prepared {
    try io.checkCancel();
    if (caller.flow.len == 0 or caller.execution.len == 0) return error.InvalidIdentity;
    if (!textFits(span.trace_id, 256) or !textFits(span.span_id, 256)) return error.InvalidQueuePayload;
    var owned: std.heap.ArenaAllocator = .init(allocator);
    errdefer owned.deinit();
    const arena = owned.allocator();
    const declaration = try queueName(arena, queue.name);
    const payload = try queue.codec.make(queue.codec.context, arena, io, fields);
    const parent = try queue.codec.idempotency(queue.codec.context, arena, payload);
    const key = try identity.internalKey(arena, services.digest, services.ordinals, .{
        .run_id = caller.execution,
        .name = declaration,
        .parent_scope = parent,
    });
    const id = try arena.dupe(u8, &key.text());
    const address: deferred.Address = .{
        .flow_name = try arena.dupe(u8, caller.flow),
        .execution_id = try arena.dupe(u8, caller.execution),
        .deferred_name = try itemName(arena, declaration, id),
    };
    const token = try address.encode(arena);
    const encoded = try queue.codec.encode(queue.codec.context, arena, io, payload);
    const packet = try encodePacket(allocator, arena, token, span, encoded);
    return .{
        .arena = owned,
        .offer = .{ .queue = declaration, .id = id, .element_json = packet },
        .address = address,
        .token = token,
    };
}

fn encodePacket(scratch: Allocator, arena: Allocator, token: []const u8, span: Span, value: Json) Error![]u8 {
    var payload = try bounded.admit(scratch, value, .{
        .max_bytes = max_packet_bytes,
        .max_depth = 64,
        .max_members = 10_000,
        .max_nodes = 100_000,
    }, .{});
    defer payload.deinit();
    if (payload == .refused) return error.InvalidQueuePayload;
    var output: Io.Writer.Allocating = .init(arena);
    defer output.deinit();
    var json: std.json.Stringify = .{ .writer = &output.writer };
    try json.beginObject();
    try json.objectField("token");
    try json.write(token);
    try json.objectField("traceId");
    try json.write(span.trace_id);
    try json.objectField("spanId");
    try json.write(span.span_id);
    try json.objectField("sampled");
    try json.write(span.sampled);
    try json.objectField("payload");
    try json.beginWriteRaw();
    try bounded.writeAdmitted(&output.writer, payload.ok.value);
    json.endWriteRaw();
    try json.endObject();
    if (output.written().len > max_packet_bytes) return error.InvalidQueuePayload;
    return output.toOwnedSlice();
}

fn queueName(allocator: Allocator, name: []const u8) Error![]u8 {
    if (!textFits(name, 255 * 4) or (std.unicode.utf8CountCodepoints(name) catch return error.InvalidQueuePayload) > 255 - namespace.len)
        return error.InvalidQueuePayload;
    return std.mem.concat(allocator, u8, &.{ namespace, name });
}

fn itemName(allocator: Allocator, declaration: []const u8, id: []const u8) Allocator.Error![]u8 {
    return std.mem.concat(allocator, u8, &.{ declaration, "/", id });
}

fn textFits(value: []const u8, maximum: usize) bool {
    return value.len <= maximum and std.mem.indexOfScalar(u8, value, 0) == null and std.unicode.utf8ValidateSlice(value);
}

pub const Delivery = struct {
    parsed: std.json.Parsed(Json),
    token: deferred.TokenParsed,
    payload: Json,
    parent: ?trace.Context,

    pub fn deinit(delivery: *Delivery) void {
        delivery.token.deinit();
        delivery.parsed.deinit();
        delivery.* = undefined;
    }
};

/// An item token must address exactly its queue's deferred and persisted item ID.
pub fn openDelivery(allocator: Allocator, name: []const u8, item: effect_queue.Item) Error!Delivery {
    const declaration = try queueName(allocator, name);
    defer allocator.free(declaration);
    if (!std.mem.eql(u8, declaration, item.claim.queue)) return error.InvalidQueueDelivery;
    const parsed = canonical.parseLegacyDocument(allocator, item.element_json, .{ .max_bytes = max_packet_bytes }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidQueuePayload,
    };
    errdefer parsed.deinit();
    if (parsed.value != .object) return error.InvalidQueuePayload;
    const fields = parsed.value.object;
    const payload = fields.get("payload") orelse return error.InvalidQueuePayload;
    const encoded = try fieldText(fields, "token");
    const trace_id = try fieldText(fields, "traceId");
    const span_id = try fieldText(fields, "spanId");
    const sampled = fields.get("sampled") orelse return error.InvalidQueuePayload;
    if (sampled != .bool) return error.InvalidQueuePayload;
    var token = try deferred.TokenParsed.parse(allocator, encoded);
    errdefer token.deinit();
    const expected = try itemName(allocator, declaration, item.claim.id);
    defer allocator.free(expected);
    if (!std.mem.eql(u8, token.address.deferred_name, expected)) return error.DeferredMismatch;
    if (token.address.flow_name.len == 0 or token.address.execution_id.len == 0) return error.MalformedToken;
    return .{ .parsed = parsed, .token = token, .payload = payload, .parent = traceParent(trace_id, span_id, sampled.bool) };
}

fn fieldText(fields: std.json.ObjectMap, name: []const u8) error{InvalidQueuePayload}![]const u8 {
    const field = fields.get(name) orelse return error.InvalidQueuePayload;
    return if (field == .string) field.string else error.InvalidQueuePayload;
}

fn traceParent(trace_id: []const u8, span_id: []const u8, sampled: bool) ?trace.Context {
    if (!lowerHex(trace_id) or !lowerHex(span_id)) return null;
    return trace.Context.external(trace_id, span_id, sampled) catch |err| switch (err) {
        error.InvalidSpanIdentity => null,
    };
}

fn lowerHex(value: []const u8) bool {
    for (value) |c| {
        if (!std.ascii.isDigit(c) and !(c >= 'a' and c <= 'f')) return false;
    }
    return true;
}

pub const CompletionUnavailable = struct {
    pub const tag = "@smthrs/flow/DurableQueue/CompletionUnavailable";
    queue: []const u8,
};

test "DurableQueue uses its declared parent scope and admits only the item's own wait" {
    const Fixture = struct {
        fn construct(_: ?*anyopaque, _: Allocator, _: Io, value: Json) Error!Json {
            if (value != .string) return error.InvalidQueuePayload;
            return value;
        }

        fn key(_: ?*anyopaque, _: Allocator, value: Json) Error![]const u8 {
            return value.string;
        }

        fn ordinal(_: ?*anyopaque, _: Allocator, scope: []const u8) identity.IdentityError!u64 {
            const prefix = "internal/19:DurableQueue/verify/s:";
            const hash = try crypto.Digest.standard.digest("item-a");
            if (!std.mem.startsWith(u8, scope, prefix) or !std.mem.eql(u8, scope[prefix.len..], &hash))
                return error.InvalidIdentity;
            return 4;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const services: Services = .{ .digest = .standard, .ordinals = .{ .context = null, .next = Fixture.ordinal } };
    const queue: Queue = .{
        .name = "verify",
        .codec = .{ .context = null, .make = Fixture.construct, .idempotency = Fixture.key, .encode = Fixture.construct },
    };
    const caller: Caller = .{ .flow = "Flow", .execution = "run-7" };
    const span: Span = .{ .trace_id = "0123456789abcdef0123456789abcdef", .span_id = "1122334455667788", .sampled = false };
    var prepared = try prepare(allocator, io, services, queue, caller, .{ .string = "item-a" }, span);
    defer prepared.deinit();
    const expected_wire =
        "{\"kind\":\"invocation\",\"ordinal\":4,\"parentScope\":\"[\\\"DurableQueue/verify\\\",\\\"item-a\\\"]\",\"runId\":\"run-7\",\"tier\":\"unsealed\"}";
    const expected_key = "key1_".* ++ try crypto.Digest.standard.digestText(expected_wire);
    try std.testing.expectEqualStrings(&expected_key, prepared.offer.id);
    try std.testing.expect(std.mem.endsWith(u8, prepared.address.deferred_name, &expected_key));
    var item: effect_queue.Item = .{
        .claim = .{
            .queue = prepared.offer.queue,
            .id = prepared.offer.id,
            .sequence = 1,
            .lock = .{ .bytes = @splat(0) },
            .attempt = 1,
            .max_attempts = 10,
        },
        .element_json = prepared.offer.element_json,
        .visible_at = "",
    };
    var admitted = try openDelivery(allocator, "verify", item);
    defer admitted.deinit();
    try std.testing.expectEqualStrings(prepared.address.deferred_name, admitted.token.address.deferred_name);
    try std.testing.expectEqualStrings("item-a", admitted.payload.string);
    try std.testing.expect(!admitted.parent.?.sampled);
    item.claim.id = "another";
    try std.testing.expectError(error.DeferredMismatch, openDelivery(allocator, "verify", item));
}
