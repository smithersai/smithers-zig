//! One Vercel evaluation request over an explicitly authorized transport.
const std = @import("std");
const canonical = @import("../canonical.zig");
const secrets = @import("../secrets/binding.zig");
const endpoint = @import("endpoint.zig");
const evaluator = @import("evaluator.zig");
const framing = @import("framing.zig");
const retry = @import("retry.zig");
const route = @import("route.zig");
const wire = @import("responses/request_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Error = evaluator.Error;
pub const default_base_url = "https://ai-gateway.vercel.sh/v4/ai/evaluation-model";
pub const default_model = "typesafe-ai/jev";
pub const default_timeout_ms = 3000;
pub const default_attempts = 1;
pub const retry_backoff_ms = 100;
pub const protocol_version = "0.0.1";
pub const specification_version = "4";
pub const max_response_bytes = 1_048_576;
const max_request_bytes = 64 * 1024 * 1024;
const wrap_instruction = "The original JSON state is wrapped in the object's state property. Answer about that original value, not the wrapper.\n\n";

pub const Secret = struct {
    context: ?*anyopaque,
    read: *const fn (?*anyopaque, Io) route.RuntimeError!?secrets.Redacted,
};

pub const Gateway = struct {
    permission: route.Permission,
    credential: Secret,
    transport: route.Transport,
    clock: retry.Clock,
    base_url: []const u8 = default_base_url,
    model_id: []const u8 = default_model,
    timeout_ms: u32 = default_timeout_ms,
    zero_data_retention: bool = true,

    pub fn service(gateway: *Gateway) evaluator.Evaluator {
        return .{ .context = gateway, .evaluate = evaluate };
    }

    fn evaluate(pointer: ?*anyopaque, output: Allocator, io: Io, request: evaluator.Request) Error!evaluator.Result {
        const gateway: *const Gateway = @ptrCast(@alignCast(pointer.?));
        try io.checkCancel();
        const started = gateway.now(io);
        const timeout: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(gateway.timeout_ms) } };
        const deadline = timeout.toDeadline(io);
        var delivery: std.heap.ArenaAllocator = .init(output);
        defer delivery.deinit();
        const owned = delivery.allocator();
        var address = endpoint.make(owned, .{ .url = gateway.base_url }, true) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidRequest => return .{ .failure = .{
                .code = .@"unreachable",
                .message = "Invalid baseUrl: the evaluation endpoint was refused",
            } },
        };
        defer address.deinit();
        const url = try address.render(owned);
        const model_header: route.Header = .{ .name = "ai-model-id", .value = gateway.model_id };
        if (!route.validHeader(model_header) or gateway.model_id.len == 0)
            return .{ .failure = .{ .code = .invalid_question, .message = "The evaluator model identity is invalid" } };
        const material = payload(owned, request, gateway.zero_data_retention) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => return error.Canceled,
            error.InvalidQuestion => return invalidState(),
        };
        const bytes = encodeBody(owned, material) catch |err| switch (err) {
            error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
            else => return invalidState(),
        };
        const prepared_at = gateway.now(io);
        if (expired(io, deadline)) return gateway.timedOut(output);
        try io.checkCancel();
        gateway.permission.check(gateway.permission.context, io, gateway.model_id, url) catch |err|
            return gateway.transportFailure(output, err);
        const secret = (gateway.credential.read(gateway.credential.context, io) catch |err|
            return gateway.transportFailure(output, err)) orelse
            return .{ .failure = .{ .code = .unconfigured, .message = evaluator.unconfigured_message } };
        if (!validCredential(secret.reveal()))
            return .{ .failure = .{ .code = .unconfigured, .message = evaluator.unconfigured_message } };
        const token = try std.mem.concat(owned, u8, &.{ "Bearer ", secret.reveal() });
        defer std.crypto.secureZero(u8, token);
        const signed_at = gateway.now(io);
        if (expired(io, deadline)) return gateway.timedOut(output);
        const headers = [_]route.Header{
            .{ .name = "ai-gateway-protocol-version", .value = protocol_version },
            .{ .name = "ai-gateway-auth-method", .value = "api-key" },
            .{ .name = "ai-evaluation-model-specification-version", .value = specification_version },
            model_header,
            .{ .name = "content-type", .value = "application/json" },
        };
        // The transport borrows this view. The enclosing delivery arena owns
        // it and every signed byte until the response has closed.
        const prepared: route.PreparedRequest = .{
            .arena = &delivery,
            .request = .{ .ok = .{ .arena = &delivery, .value = material, .bytes = bytes.len } },
            .routeId = "vercel-evaluator",
            .protocolId = "vercel-evaluation-v4",
            .modelId = gateway.model_id,
            .url = url,
            .publicHeaders = &headers,
            .body = bytes,
        };
        const sent_at = gateway.now(io);
        const response = gateway.transport.send(gateway.transport.context, io, .{
            .public = &prepared,
            .signed = &.{.{ .name = "authorization", .value = token }},
        }, deadline) catch |err| return gateway.transportFailure(output, err);
        defer response.close(response.context, io);
        if (expired(io, deadline)) return gateway.timedOut(output);
        if (response.status != 200) return .{ .failure = .{
            .code = if (response.status == 400 or response.status == 422) .invalid_question else .refused,
            .status = response.status,
            .message = try std.fmt.allocPrint(output, "The gateway answered {d}", .{response.status}),
        } };
        const headers_at = gateway.now(io);
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(owned);
        var buffer: [8192]u8 = undefined;
        while (true) {
            if (expired(io, deadline)) return gateway.timedOut(output);
            const count = response.read(response.context, io, &buffer, deadline) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Canceled => return error.Canceled,
                error.CallTimeout => return gateway.timedOut(output),
                else => return empty("Unreadable body: Transport", null),
            };
            if (count > buffer.len) return empty("Unreadable body: Transport", null);
            if (count == 0) break;
            if (count > max_response_bytes - body.items.len)
                return empty("The body exceeds 1048576 bytes", null);
            try body.appendSlice(owned, buffer[0..count]);
        }
        if (expired(io, deadline)) return gateway.timedOut(output);
        const closed_at = gateway.now(io);
        var replaced: std.ArrayList(u8) = .empty;
        defer replaced.deinit(owned);
        const text = try framing.replaceInvalidText(owned, &replaced, framing.stripBom(body.items));
        var decoded = canonical.parseDocumentWith(owned, text, .{ .lone_surrogates = .escape }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return empty("Unreadable body: Decode", null),
        };
        defer decoded.deinit();
        const usage = try usageOf(output, decoded.value, gateway.model_id);
        const raw = wire.field(decoded.value, "answers") orelse return empty("The body carried no answers", usage);
        if (raw != .object) return empty("The body carried no answers", usage);
        const answers = evaluator.decodeRawAnswers(output, raw) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidAnswer => return .{ .failure = .{
                .code = .invalid_answer,
                .status = 200,
                .message = "The gateway returned an invalid evaluation answer",
                .usage = usage,
            } },
        };
        const confidence = try confidenceOf(output, decoded.value);
        const timing = try wire.object(output, .{
            .startedAt = Json{ .integer = started },
            .attempts = Json{ .integer = default_attempts },
            .requestBytes = Json{ .integer = @intCast(bytes.len) },
            .preparedMs = Json{ .integer = prepared_at -| started },
            .signedMs = Json{ .integer = signed_at -| started },
            .sentMs = Json{ .integer = sent_at -| started },
            .headersMs = Json{ .integer = headers_at -| started },
            .closedMs = Json{ .integer = closed_at -| started },
        });
        return .{ .ok = .{
            .answers = answers,
            .usage = usage,
            .confidence = confidence,
            .latency_ms = gateway.now(io) -| started,
            .timing = timing,
        } };
    }

    fn timedOut(gateway: *const Gateway, arena: Allocator) Error!evaluator.Result {
        return .{ .failure = .{
            .code = .timeout,
            .message = try std.fmt.allocPrint(arena, "The gateway did not answer within {d} ms", .{gateway.timeout_ms}),
        } };
    }

    fn transportFailure(gateway: *const Gateway, arena: Allocator, err: route.RuntimeError) Error!evaluator.Result {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            error.CallTimeout => gateway.timedOut(arena),
            error.PermissionRequired => .{ .failure = .{ .code = .unconfigured, .message = "The evaluator requires approval for model:call.", .permission = .required } },
            error.PermissionDenied => .{ .failure = .{ .code = .unconfigured, .message = "The evaluator was refused model:call.", .permission = .denied } },
            error.GrantStoreError => .{ .failure = .{ .code = .unconfigured, .message = "The evaluator could not verify model:call.", .permission = .unavailable } },
            error.Transport => .{ .failure = .{ .code = .@"unreachable", .message = evaluator.unreachable_message } },
        };
    }

    fn now(gateway: *const Gateway, io: Io) i64 {
        return gateway.clock.now(gateway.clock.context, io);
    }
};

fn payload(arena: Allocator, request: evaluator.Request, retention: bool) Error!Json {
    var questions = try evaluator.encodeQuestions(arena, request.questions);
    const wrapped = switch (request.state) {
        .object, .array, .string => false,
        else => true,
    };
    if (wrapped) {
        var entries = questions.object.iterator();
        while (entries.next()) |entry| {
            const instruction = entry.value_ptr.object.getPtr("instructions") orelse return error.InvalidQuestion;
            instruction.* = .{ .string = try std.mem.concat(arena, u8, &.{ wrap_instruction, instruction.string }) };
        }
    }
    const state = if (wrapped) try wire.object(arena, .{ .state = request.state }) else request.state;
    return wire.object(arena, .{
        .state = state,
        .questions = questions,
        .providerOptions = try wire.object(arena, .{ .gateway = try wire.object(arena, .{ .zeroDataRetention = Json{ .bool = retention } }) }),
    });
}

fn encodeBody(arena: Allocator, value: Json) (canonical.CanonicalError || error{BodyLimit})![]const u8 {
    const options: canonical.Options = .{ .lone_surrogates = .escape, .object_order = .javascript_insertion };
    var temporary: [4096]u8 = undefined;
    var sizing = std.Io.Writer.Discarding.init(&temporary);
    try canonical.writeWith(arena, &sizing.writer, value, options);
    if (sizing.fullCount() > max_request_bytes) return error.BodyLimit;
    var encoding: std.Io.Writer.Allocating = .init(arena);
    defer encoding.deinit();
    try canonical.writeWith(arena, &encoding.writer, value, options);
    return encoding.toOwnedSlice();
}

fn validCredential(value: []const u8) bool {
    if (value.len == 0 or value.len > secrets.maximum_value_bytes - "Bearer ".len) return false;
    for (value) |byte| switch (byte) {
        0x21...0x7e => {},
        else => return false,
    };
    return true;
}

fn expired(io: Io, deadline: Io.Timeout) bool {
    const remaining = deadline.toDurationFromNow(io) orelse return false;
    return remaining.raw.nanoseconds <= 0;
}

fn invalidState() evaluator.Result {
    return .{ .failure = .{ .code = .invalid_question, .message = "The evaluation state must be a JSON value" } };
}

fn empty(message: []const u8, usage: ?evaluator.Usage) evaluator.Result {
    return .{ .failure = .{ .code = .empty, .status = 200, .message = message, .usage = usage } };
}

fn usageOf(arena: Allocator, body: Json, model_id: []const u8) Allocator.Error!?evaluator.Usage {
    const usage = wire.field(body, "usage") orelse return null;
    const input = numericField(usage, "inputTokens") orelse return null;
    const output = numericField(usage, "outputTokens") orelse return null;
    return .{ .inputTokens = input, .outputTokens = output, .modelId = try arena.dupe(u8, model_id) };
}

fn numericField(value: Json, name: []const u8) ?f64 {
    const field = wire.field(value, name) orelse return null;
    return evaluator.numberOf(field) catch |err| switch (err) {
        error.InvalidAnswer => null,
    };
}

fn confidenceOf(arena: Allocator, body: Json) Allocator.Error!?[]const evaluator.Probability {
    const metadata = wire.field(body, "providerMetadata") orelse return null;
    const typesafe = wire.field(metadata, "typesafe") orelse return null;
    const raw = wire.field(typesafe, "confidence") orelse return null;
    if (raw != .object) return null;
    var probabilities: std.ArrayList(evaluator.Probability) = .empty;
    var entries = raw.object.iterator();
    while (entries.next()) |entry| {
        const number = evaluator.numberOf(entry.value_ptr.*) catch continue;
        try probabilities.append(arena, .{ .key = try arena.dupe(u8, entry.key_ptr.*), .value = number });
    }
    return if (probabilities.items.len == 0) null else probabilities.items;
}

test {
    _ = @import("evaluator_gateway_conformance.zig");
}
