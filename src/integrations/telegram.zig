//! One Telegram long-poll turn with a proposed cursor and normalized events.
const std = @import("std");
const canonical = @import("../canonical.zig");
const core = @import("core.zig");
const http = @import("credential_http.zig");

const Allocator = core.Allocator;
const Text = core.Text;
const Json = core.Json;
const Error = core.IntegrationError;

pub const service_name = "telegram";
pub const message_event = "integration:telegram:message";
pub const edited_message_event = "integration:telegram:edited_message";
pub const default_api_base_url = "https://api.telegram.org";
pub const token_env = "SMITHERS_TELEGRAM_BOT_TOKEN";
pub const default_poll_timeout_seconds = 25;
pub const max_poll_timeout_seconds = 50;
pub const default_request_timeout_ms = 10_000;
pub const max_body_bytes = 4 * 1024 * 1024;
pub const max_updates = 1_000;

const allowed_updates = [_]Text{ "message", "edited_message" };
const max_safe_integer = 9_007_199_254_740_991;

pub const ChatId = union(enum) { number: i64, text: Text };

pub const Options = struct {
    allowed_chat_ids: []const ChatId,
    bot_token: ?Text = null,
    source_id: Text = service_name,
    poll_timeout_seconds: u8 = default_poll_timeout_seconds,
    request_timeout_ms: u64 = default_request_timeout_ms,
    api_base_url: Text = default_api_base_url,
};

pub const Batch = struct {
    arena: *std.heap.ArenaAllocator,
    events: []const core.ExternalEvent,
    cursor: ?Text,

    pub fn deinit(batch: *Batch) void {
        core.release(batch.arena);
        batch.* = undefined;
    }

    pub fn jsonStringify(batch: Batch, stream: anytype) !void {
        try stream.beginObject();
        try stream.objectField("events");
        try stream.write(batch.events);
        if (batch.cursor) |offset| {
            try stream.objectField("cursor");
            try stream.write(offset);
        }
        try stream.endObject();
    }
};

pub const Failure = struct {
    reason: core.Reason,
    retryable: bool = false,
    status: ?u16 = null,
    retry_after_ms: ?u64 = null,
    timed_out: bool = false,
    update_index: ?usize = null,
};

pub const PollResult = union(enum) {
    batch: Batch,
    failure: Failure,

    pub fn deinit(result: *PollResult) void {
        if (result.* == .batch) result.batch.deinit();
        result.* = undefined;
    }
};

pub const Source = struct {
    arena: *std.heap.ArenaAllocator,
    allocator: Allocator,
    io: std.Io,
    clock: core.Clock,
    transport: http.Transport,
    origin: Text,
    source_id: Text,
    allowed: std.StringHashMapUnmanaged(void),
    token: http.Secret,
    poll_timeout: u8,
    deadline_ms: u64,

    pub fn init(
        allocator: Allocator,
        io: std.Io,
        clock: core.Clock,
        transport: http.Transport,
        credentials: http.Credentials,
        options: Options,
    ) Error!Source {
        if (options.source_id.len == 0 or !core.validText(options.source_id) or
            core.trim(options.source_id).len != options.source_id.len) return error.InvalidConfig;
        if (options.allowed_chat_ids.len == 0 or options.poll_timeout_seconds > max_poll_timeout_seconds or
            options.request_timeout_ms == 0) return error.InvalidConfig;
        const origin = try http.endpoint(options.api_base_url);
        const deadline = std.math.add(u64, options.request_timeout_ms, @as(u64, options.poll_timeout_seconds) * 1000) catch return error.InvalidConfig;

        var token: http.Secret = if (options.bot_token) |value|
            .{ .bytes = try allocator.dupe(u8, value) }
        else
            (try credentials.load(credentials.context, allocator, io, token_env)) orelse return error.CredentialsMissing;
        errdefer token.deinit(allocator);
        if (!validToken(token.bytes)) return error.CredentialsMissing;

        const arena = try core.own(allocator);
        errdefer core.release(arena);
        const gpa = arena.allocator();
        var allowed: std.StringHashMapUnmanaged(void) = .empty;
        for (options.allowed_chat_ids) |id| {
            const key = switch (id) {
                .number => |number| try std.fmt.allocPrint(gpa, "{d}", .{number}),
                .text => |text| block: {
                    if (!core.validText(text)) return error.InvalidConfig;
                    break :block try gpa.dupe(u8, text);
                },
            };
            try allowed.put(gpa, key, {});
        }
        return .{
            .arena = arena,
            .allocator = allocator,
            .io = io,
            .clock = clock,
            .transport = transport,
            .origin = try gpa.dupe(u8, origin),
            .source_id = try gpa.dupe(u8, options.source_id),
            .allowed = allowed,
            .token = token,
            .poll_timeout = options.poll_timeout_seconds,
            .deadline_ms = deadline,
        };
    }

    pub fn deinit(source: *Source) void {
        source.token.deinit(source.allocator);
        core.release(source.arena);
        source.* = undefined;
    }

    /// The caller commits a successful batch's cursor only after handling it.
    pub fn poll(source: Source, allocator: Allocator, stored_cursor: ?Text) Error!PollResult {
        const offset = if (stored_cursor) |text| try parseOffset(text) else null;
        const arena = try core.own(allocator);
        var retained = false;
        defer if (!retained) core.release(arena);
        const gpa = arena.allocator();
        const body = if (offset) |number|
            try std.json.Stringify.valueAlloc(gpa, .{
                .timeout = source.poll_timeout,
                .allowed_updates = allowed_updates,
                .offset = number,
            }, .{})
        else
            try std.json.Stringify.valueAlloc(gpa, .{
                .timeout = source.poll_timeout,
                .allowed_updates = allowed_updates,
            }, .{});
        var url: http.Secret = .{ .bytes = try std.mem.concat(allocator, u8, &.{
            source.origin, "/bot", source.token.bytes, "/getUpdates",
        }) };
        defer url.deinit(allocator);

        const response = source.transport.send(source.transport.context, gpa, source.io, .{
            .method = .POST,
            .url = url,
            .body = body,
            .max_body_bytes = max_body_bytes,
            .deadline_ms = source.deadline_ms,
        }) catch |failure| switch (failure) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            error.Timeout => return .{ .failure = .{ .reason = .@"poll-failed", .retryable = true, .timed_out = true } },
            error.Unreachable => return .{ .failure = .{ .reason = .@"poll-failed", .retryable = true } },
        };

        const value = try parseBody(gpa, response.body);
        if (response.status < 200 or response.status >= 300) return badResponse(response.status, value);
        if (!core.active(value, "ok")) return malformed(null);
        const updates = core.readPath(value, "result") orelse return malformed(null);
        if (updates != .array or updates.array.items.len > max_updates) return malformed(null);

        const now = try source.clock.now_millis(source.clock.context, source.io);
        var events: std.ArrayList(core.ExternalEvent) = .empty;
        var next: ?i64 = null;
        for (updates.array.items, 0..) |update, index| {
            const update_id = core.readInt(update, "update_id") orelse return malformed(index);
            if (update_id < 0 or update_id >= max_safe_integer) return malformed(index);
            next = @max(next orelse 0, update_id + 1);
            const message = pickMessage(update) orelse continue;
            const chat = try fieldText(gpa, message.payload, "chat.id") orelse continue;
            if (!source.allowed.contains(chat)) continue;
            try appendEvents(gpa, source.source_id, &events, message, chat, update_id, now);
        }
        const cursor = if (next) |number| try std.fmt.allocPrint(gpa, "{d}", .{number}) else null;
        const owned = try events.toOwnedSlice(gpa);
        retained = true;
        return .{ .batch = .{ .arena = arena, .events = owned, .cursor = cursor } };
    }
};

pub fn validToken(token: Text) bool {
    const colon = std.mem.findScalar(u8, token, ':') orelse return false;
    if (colon == 0 or colon > 20 or token.len - colon - 1 == 0 or token.len - colon - 1 > 200) return false;
    for (token[0..colon]) |byte| if (!std.ascii.isDigit(byte)) return false;
    for (token[colon + 1 ..]) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_') return false;
    }
    return true;
}

fn parseOffset(text: Text) Error!i64 {
    if (text.len == 0 or text.len > 16) return error.InvalidConfig;
    for (text) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidConfig;
    const value = std.fmt.parseInt(i64, text, 10) catch return error.InvalidConfig;
    return if (value <= max_safe_integer) value else error.InvalidConfig;
}

fn parseBody(allocator: Allocator, bytes: Text) Error!Json {
    if (bytes.len > max_body_bytes or !std.unicode.utf8ValidateSlice(bytes)) return .null;
    return std.json.parseFromSliceLeaky(Json, allocator, bytes, .{
        .allocate = .alloc_always,
        .duplicate_field_behavior = .use_last,
        .max_value_len = max_body_bytes,
    }) catch |failure| switch (failure) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .null,
    };
}

fn badResponse(status: u16, value: Json) PollResult {
    var retry: ?u64 = null;
    if (status == 429) {
        const seconds = core.readInt(value, "parameters.retry_after") orelse -1;
        if (seconds >= 0 and seconds <= max_safe_integer) {
            retry = @as(u64, @intCast(@min(seconds, http.max_retry_after_ms / 1000))) * 1000;
        }
    }
    return .{ .failure = .{
        .reason = .@"poll-failed",
        .status = status,
        .retryable = status == 429 or status >= 500 or status == 408,
        .retry_after_ms = retry,
    } };
}

fn malformed(index: ?usize) PollResult {
    return .{ .failure = .{ .reason = .@"decode-failed", .update_index = index } };
}

const Message = struct { name: Text, payload: Json };

fn pickMessage(update: Json) ?Message {
    for (allowed_updates, [_]Text{ message_event, edited_message_event }) |field, name| {
        const value = core.readPath(update, field) orelse continue;
        if (value == .object) return .{ .name = name, .payload = value };
    }
    return null;
}

fn fieldText(allocator: Allocator, message: Json, field: Text) Error!?Text {
    const value = core.readPath(message, field) orelse return null;
    return switch (value) {
        .string => |text| if (core.validText(text)) text else null,
        .integer => |number| try std.fmt.allocPrint(allocator, "{d}", .{number}),
        .float => canonical.serialize(allocator, value) catch |failure| switch (failure) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.DecodeFailed,
        },
        else => null,
    };
}

fn utf16Units(text: Text) usize {
    var it = (std.unicode.Utf8View.initUnchecked(text)).iterator();
    var size: usize = 0;
    while (it.nextCodepoint()) |point| size += if (point > 0xffff) @as(usize, 2) else 1;
    return size;
}

fn appendEvents(
    allocator: Allocator,
    source: Text,
    output: *std.ArrayList(core.ExternalEvent),
    message: Message,
    chat: Text,
    update_id: i64,
    now: i64,
) Error!void {
    const key = try std.fmt.allocPrint(allocator, "update:{d}:{s}:{d}", .{ utf16Units(source), source, update_id });
    const correlation = try std.mem.concat(allocator, u8, &.{ "chat:", chat });
    const event: core.ExternalEvent = .{
        .source = try allocator.dupe(u8, source),
        .event_name = message.name,
        .correlation_id = correlation,
        .dedupe_key = key,
        .received_at_ms = now,
        .payload = message.payload,
    };
    try output.append(allocator, event);
    const thread = try fieldText(allocator, message.payload, "message_thread_id") orelse return;
    var threaded = event;
    threaded.correlation_id = try std.mem.concat(allocator, u8, &.{ correlation, ":thread:", thread });
    threaded.dedupe_key = try std.mem.concat(allocator, u8, &.{ key, ":thread" });
    try output.append(allocator, threaded);
}
