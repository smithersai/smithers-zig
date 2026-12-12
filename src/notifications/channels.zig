//! Native Resend and Telegram channel contracts over an injected HTTP port.
const std = @import("std");
const http = @import("channel_http.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const service_id = "@smthrs/notifications/Channels";
pub const span_name = "notifications.channel.send";
pub const default_email_url = "https://api.resend.com";
pub const default_telegram_url = "https://api.telegram.org";
pub const default_timeout: Io.Duration = .fromSeconds(10);
pub const max_email_recipients = 50;
pub const max_response_bytes = 64 * 1024;

pub const Channel = enum { email, telegram };
pub const Destination = union(Channel) { email: []const []const u8, telegram: []const u8 };
pub const Message = struct { id: []const u8, subject: []const u8, text: []const u8 };
pub const Receipt = struct { channel: Channel, provider_id: ?[]const u8 };
pub const FailedCode = enum { @"unreachable", timeout, unavailable, rate_limited };
pub const RefusedCode = enum { rejected, unauthorized, unconfigured };
pub const DeliveryFailed = struct {
    pub const tag = "@smthrs/notifications/DeliveryFailed";
    channel: Channel,
    code: FailedCode,
    status: ?u16 = null,
    reason: ?[]const u8 = null,
    retry_after_ms: ?u53 = null,
};
pub const DeliveryRefused = struct {
    pub const tag = "@smthrs/notifications/DeliveryRefused";
    channel: Channel,
    code: RefusedCode,
    status: ?u16 = null,
    reason: ?[]const u8 = null,
};
pub const Result = union(enum) { sent: Receipt, failed: DeliveryFailed, refused: DeliveryRefused };
pub const Error = Allocator.Error || Io.Cancelable;
pub const ConfigError = error{InvalidConfiguration};
pub const Observer = struct {
    context: ?*anyopaque,
    finished: *const fn (?*anyopaque, Io, Observation) void,
};
pub const Observation = struct {
    channel: Channel,
    status: ?u16,
    outcome: union(enum) { sent, failed: FailedCode, refused: RefusedCode },
};

pub const Email = struct { api_key: http.Redacted, from: []const u8, url: []const u8 = default_email_url };
pub const Telegram = struct { token: http.Redacted, url: []const u8 = default_telegram_url };
pub const Options = struct {
    email: ?Email = null,
    telegram: ?Telegram = null,
    timeout: Io.Duration = default_timeout,
};

pub const Channels = struct {
    transport: http.Transport,
    options: Options,
    observer: ?Observer = null,

    /// Options and secret storage remain owned by the host.
    pub fn init(transport: http.Transport, options: Options, observer: ?Observer) ConfigError!Channels {
        var checked = options;
        if (checked.email) |*provider| {
            provider.url = try http.origin(provider.url);
            const key = provider.api_key.reveal();
            if (key.len == 0 or key.len > 16 * 1024 or !http.headerValue(key) or
                provider.from.len == 0 or !std.unicode.utf8ValidateSlice(provider.from)) return error.InvalidConfiguration;
        }
        if (checked.telegram) |*provider| {
            provider.url = try http.origin(provider.url);
            const token = provider.token.reveal();
            if (token.len == 0 or token.len > 1024) return error.InvalidConfiguration;
            for (token) |byte| {
                if (!std.ascii.isAlphanumeric(byte) and byte != ':' and byte != '_' and byte != '-') return error.InvalidConfiguration;
            }
        }
        return .{ .transport = transport, .options = checked, .observer = observer };
    }

    pub fn available(channels: Channels) std.EnumSet(Channel) {
        return .init(.{ .email = channels.options.email != null, .telegram = channels.options.telegram != null });
    }

    /// Successful provider IDs live in the supplied result arena.
    pub fn send(channels: Channels, allocator: Allocator, arena: Allocator, io: Io, dest: Destination, message: Message) Error!Result {
        try io.checkCancel();
        const channel = std.meta.activeTag(dest);
        if (!validDestination(dest) or !validMessage(message))
            return channels.done(io, channel, null, .{ .refused = .{ .channel = channel, .code = .rejected, .reason = "invalid_message" } });

        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const scratch = memory.allocator();
        const timeout: Io.Timeout = .{ .duration = .{ .raw = channels.options.timeout, .clock = .awake } };
        const response = switch (dest) {
            .email => |to| channels.sendEmail(scratch, io, message, to, timeout),
            .telegram => |chat| channels.sendTelegram(scratch, io, message, chat, timeout),
        } catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            error.Timeout, error.Unreachable => return channels.done(io, channel, null, .{
                .failed = .{ .channel = channel, .code = if (err == error.Timeout) .timeout else .@"unreachable" },
            }),
        };
        const received = response orelse return channels.done(io, channel, null, .{
            .refused = .{ .channel = channel, .code = .unconfigured },
        });
        const body: Json = if (received.body) |bytes| body: {
            if (bytes.len > max_response_bytes) break :body .null;
            break :body std.json.parseFromSliceLeaky(Json, scratch, bytes, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => .null,
            };
        } else .null;
        return channels.done(io, channel, received.status, try classify(arena, channel, received, body));
    }

    fn sendEmail(channels: Channels, arena: Allocator, io: Io, message: Message, to: []const []const u8, timeout: Io.Timeout) http.Error!?http.Response {
        const provider = channels.options.email orelse return null;
        const url = try std.mem.concat(arena, u8, &.{ provider.url, "/emails" });
        const authorization = try std.mem.concat(arena, u8, &.{ "Bearer ", provider.api_key.reveal() });
        defer std.crypto.secureZero(u8, authorization);
        const body = try serialize(arena, .{ .from = provider.from, .to = to, .subject = message.subject, .text = message.text });
        return try channels.transport.send(channels.transport.context, arena, io, .{
            .url = .init(url),
            .body = body,
            .limit = max_response_bytes,
            .headers = &.{
                .{ .name = "authorization", .value = .init(authorization) },
                .{ .name = "idempotency-key", .value = .init(message.id) },
            },
        }, timeout);
    }

    fn sendTelegram(channels: Channels, arena: Allocator, io: Io, message: Message, chat: []const u8, timeout: Io.Timeout) http.Error!?http.Response {
        const provider = channels.options.telegram orelse return null;
        const url = try std.mem.concat(arena, u8, &.{ provider.url, "/bot", provider.token.reveal(), "/sendMessage" });
        defer std.crypto.secureZero(u8, url);
        const text = try std.mem.concat(arena, u8, &.{ message.subject, "\n\n", message.text });
        const body = try serialize(arena, .{ .chat_id = chat, .text = text, .link_preview_options = .{ .is_disabled = true } });
        return try channels.transport.send(channels.transport.context, arena, io, .{ .url = .init(url), .body = body, .limit = max_response_bytes }, timeout);
    }

    fn done(channels: Channels, io: Io, channel: Channel, status: ?u16, result: Result) Result {
        if (channels.observer) |observer| observer.finished(observer.context, io, .{
            .channel = channel,
            .status = status,
            .outcome = switch (result) {
                .sent => .sent,
                .failed => |failure| .{ .failed = failure.code },
                .refused => |refusal| .{ .refused = refusal.code },
            },
        });
        return result;
    }
};

fn serialize(allocator: Allocator, value: anytype) Allocator.Error![]const u8 {
    var output: Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    std.json.Stringify.value(value, .{}, &output.writer) catch return error.OutOfMemory;
    return output.toOwnedSlice();
}

pub fn isEmailAddress(address: []const u8) bool {
    const length = std.unicode.calcUtf16LeLen(address) catch return false;
    if (length > 254) return false;
    const split = std.mem.findScalar(u8, address, '@') orelse return false;
    if (split == 0) return false;
    const domain = address[split + 1 ..];
    if (domain.len < 3 or std.mem.findScalar(u8, domain[1 .. domain.len - 1], '.') == null) return false;
    var iter: std.unicode.Utf8Iterator = .{ .bytes = address, .i = 0 };
    while (iter.i < address.len) {
        const start = iter.i;
        const cp = iter.nextCodepoint() orelse break;
        if (start == split) continue;
        if (isWhitespace(cp) or (cp <= 0x7f and std.mem.findScalar(u8, "@<>(),;:\"[]\\", @intCast(cp)) != null)) return false;
    }
    return true;
}

fn isWhitespace(cp: u21) bool {
    return switch (cp) {
        9...13, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

pub fn isTelegramChatId(chat: []const u8) bool {
    if (chat.len == 0) return false;
    if (chat[0] == '@') {
        if (chat.len < 6 or chat.len > 33 or !std.ascii.isAlphabetic(chat[1])) return false;
        for (chat[2..]) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '_') return false;
        return true;
    }
    const digits = if (chat[0] == '-') chat[1..] else chat;
    if (digits.len == 0 or digits.len > 20 or digits[0] == '0') return false;
    for (digits) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

fn validDestination(dest: Destination) bool {
    switch (dest) {
        .telegram => |chat| return isTelegramChatId(chat),
        .email => |to| {
            if (to.len == 0 or to.len > max_email_recipients) return false;
            for (to) |address| if (!isEmailAddress(address)) return false;
            return true;
        },
    }
}

fn validMessage(message: Message) bool {
    if (message.id.len == 0 or message.id.len > 256) return false;
    for (message.id) |byte| if (byte < '!' or byte > '~') return false;
    const subject = std.unicode.calcUtf16LeLen(message.subject) catch return false;
    const text = std.unicode.calcUtf16LeLen(message.text) catch return false;
    return subject > 0 and subject <= 200 and text > 0 and text <= 3500;
}

fn field(value: Json, key: []const u8) Json {
    return if (value == .object) value.object.get(key) orelse .null else .null;
}

fn reason(value: Json, allowed: []const []const u8) ?[]const u8 {
    if (value != .string or value.string.len == 0) return null;
    for (allowed) |name| if (std.mem.eql(u8, value.string, name)) return name;
    return "provider_rejected";
}

fn providerId(arena: Allocator, channel: Channel, body: Json) Allocator.Error!?[]const u8 {
    switch (channel) {
        .email => {
            const id = field(body, "id");
            if (id != .string or id.string.len == 0) return null;
            const length = std.unicode.calcUtf16LeLen(id.string) catch return null;
            return if (length <= 128) try arena.dupe(u8, id.string) else null;
        },
        .telegram => {
            const ok = field(body, "ok");
            if (ok != .bool or !ok.bool) return null;
            const raw = field(field(body, "result"), "message_id");
            const n = safeInteger(raw) orelse return null;
            return try std.fmt.allocPrint(arena, "{d}", .{n});
        },
    }
}

fn safeInteger(value: Json) ?i64 {
    const n: f64 = switch (value) {
        .integer => |number| @floatFromInt(number),
        .float => |number| number,
        else => return null,
    };
    if (!std.math.isFinite(n) or @abs(n) > 9_007_199_254_740_991 or n != @trunc(n)) return null;
    return @intFromFloat(n);
}

pub fn waitMillis(value: Json) ?u53 {
    const seconds: i64 = if (value == .string) seconds: {
        const digits = trim(value.string);
        if (digits.len == 0 or digits.len > 9) return null;
        for (digits) |byte| if (!std.ascii.isDigit(byte)) return null;
        break :seconds std.fmt.parseInt(i64, digits, 10) catch return null;
    } else safeInteger(value) orelse return null;
    if (seconds < 0 or seconds > std.math.maxInt(u53) / 1000) return null;
    return @intCast(seconds * 1000);
}

fn trim(text: []const u8) []const u8 {
    const view = std.unicode.Utf8View.init(text) catch return "";
    var iter = view.iterator();
    var start: ?usize = null;
    var end: usize = 0;
    while (iter.i < text.len) {
        const at = iter.i;
        const cp = iter.nextCodepoint() orelse break;
        if (isWhitespace(cp)) continue;
        if (start == null) start = at;
        end = iter.i;
    }
    const first = start orelse return "";
    return text[first..end];
}

fn classify(arena: Allocator, channel: Channel, response: http.Response, body: Json) Allocator.Error!Result {
    const status = response.status;
    if (status >= 200 and status < 300) {
        const id = try providerId(arena, channel, body) orelse return .{
            .failed = .{ .channel = channel, .status = status, .code = .unavailable, .reason = "invalid_response" },
        };
        return .{ .sent = .{ .channel = channel, .provider_id = id } };
    }
    const detail = switch (channel) {
        .email => reason(field(body, "name"), &.{ "validation_error", "rate_limit_exceeded", "daily_quota_exceeded" }),
        .telegram => reason(field(body, "description"), &.{"Bad Request: chat not found"}),
    };
    if (status == 429) {
        const header = if (response.retry_after) |provided| waitMillis(.{ .string = provided }) else null;
        const retry = header orelse (if (channel == .telegram) waitMillis(field(field(body, "parameters"), "retry_after")) else null);
        return .{ .failed = .{ .channel = channel, .status = status, .reason = detail, .code = .rate_limited, .retry_after_ms = retry } };
    }
    if (status >= 500 or status == 408 or status == 409)
        return .{ .failed = .{ .channel = channel, .status = status, .reason = detail, .code = .unavailable } };
    return .{ .refused = .{
        .channel = channel,
        .status = status,
        .reason = detail,
        .code = if (status == 401 or status == 403) .unauthorized else .rejected,
    } };
}
