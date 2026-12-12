//! The project alert policy and local-only provider endpoint admission.
const std = @import("std");
const notifications = @import("smithers").notifications;
const policy = notifications.alert_policy;
const channels = notifications.channels;

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Object = std.json.ObjectMap;
const Error = Allocator.Error || error{ InvalidJson, InvalidConfiguration };
pub const filename = ".smithers/alerts.json";
pub const maximum_bytes = 128 * 1024;
pub const telegram_token_variable = "SMITHERS_ALERT_TELEGRAM_TOKEN";
pub const email_key_variable = "SMITHERS_ALERT_EMAIL_API_KEY";

pub const Config = struct {
    defaults: policy.Defaults = .{},
    probes: @FieldType(policy.Policy, "rules") = .{},
    telegram: ?Telegram = null,
    email: ?Email = null,

    pub const Telegram = struct { chat_id: []const u8, url: []const u8 = channels.default_telegram_url };
    pub const Email = struct { to: []const []const u8, from: []const u8, url: []const u8 = channels.default_email_url };
};

pub fn parse(arena: Allocator, text: []const u8, field: *[]const u8) Error!Config {
    const value = std.json.parseFromSliceLeaky(Json, arena, text, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidJson,
    };
    const root = try object(value, field, "configuration", &.{ "defaults", "probes", "telegram", "email" });
    var config: Config = .{};
    if (root.get("defaults")) |defaults| {
        const values = try object(defaults, field, "defaults", &.{ "severity", "owner", "runbook" });
        config.defaults = .{
            .severity = try severity(values, field),
            .owner = try optionalText(values, field, "owner"),
            .runbook = try optionalText(values, field, "runbook"),
        };
    }
    if (root.get("probes")) |probes| {
        if (probes != .object) return invalid(field, "probes");
        for (probes.object.keys(), probes.object.values()) |name, raw| {
            const event = notifications.alert_probe.eventType(arena, name) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return invalid(field, "probes"),
            };
            arena.free(event);
            const rule = try object(raw, field, "probes", &.{ "afterMs", "repeatMs", "severity", "owner", "runbook" });
            const after = natural(rule.get("afterMs")) orelse return invalid(field, "afterMs");
            const repeat = if (rule.get("repeatMs")) |duration| natural(duration) orelse return invalid(field, "repeatMs") else null;
            if (repeat == 0) return invalid(field, "repeatMs");
            try config.probes.put(arena, name, .{
                .after_ms = after,
                .repeat_ms = repeat,
                .severity = try severity(rule, field),
                .owner = try optionalText(rule, field, "owner"),
                .runbook = try optionalText(rule, field, "runbook"),
            });
        }
    }
    if (root.get("telegram")) |telegram| {
        const values = try object(telegram, field, "telegram", &.{ "chatId", "url" });
        const chat = (try optionalText(values, field, "chatId")) orelse return invalid(field, "chatId");
        if (!channels.isTelegramChatId(chat)) return invalid(field, "chatId");
        config.telegram = .{ .chat_id = chat, .url = try origin(values, field, channels.default_telegram_url) };
    }
    if (root.get("email")) |email| {
        const values = try object(email, field, "email", &.{ "to", "from", "url" });
        const recipients = values.get("to") orelse return invalid(field, "to");
        if (recipients != .array or recipients.array.items.len == 0 or recipients.array.items.len > channels.max_email_recipients)
            return invalid(field, "to");
        const addresses = try arena.alloc([]const u8, recipients.array.items.len);
        for (addresses, recipients.array.items) |*out, item| {
            if (item != .string or !channels.isEmailAddress(item.string)) return invalid(field, "to");
            out.* = item.string;
        }
        const from = (try optionalText(values, field, "from")) orelse return invalid(field, "from");
        if (from.len == 0) return invalid(field, "from");
        config.email = .{ .to = addresses, .from = from, .url = try origin(values, field, channels.default_email_url) };
    }
    return config;
}

fn object(value: Json, field: *[]const u8, label: []const u8, allowed: []const []const u8) Error!Object {
    if (value != .object) return invalid(field, label);
    for (value.object.keys()) |name| {
        for (allowed) |key| {
            if (std.mem.eql(u8, name, key)) break;
        } else return invalid(field, if (printableField(name)) name else label);
    }
    return value.object;
}

fn printableField(name: []const u8) bool {
    if (name.len == 0 or name.len > 40) return false;
    for (name) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '_' and byte != '-') return false;
    return true;
}

fn optionalText(values: Object, field: *[]const u8, key: []const u8) Error!?[]const u8 {
    const raw = values.get(key) orelse return null;
    if (raw != .string or !std.unicode.utf8ValidateSlice(raw.string)) return invalid(field, key);
    return raw.string;
}

fn severity(values: Object, field: *[]const u8) Error!?policy.Severity {
    const text = (try optionalText(values, field, "severity")) orelse return null;
    return std.meta.stringToEnum(policy.Severity, text) orelse return invalid(field, "severity");
}

fn origin(values: Object, field: *[]const u8, default: []const u8) Error![]const u8 {
    const text = (try optionalText(values, field, "url")) orelse return default;
    const url = notifications.channel_http.origin(text) catch return invalid(field, "url");
    const uri = std.Uri.parse(url) catch return invalid(field, "url");
    if (!std.mem.eql(u8, uri.scheme, "http") and !std.mem.eql(u8, uri.scheme, "https")) return invalid(field, "url");
    const host = switch (uri.host orelse return invalid(field, "url")) {
        .raw, .percent_encoded => |name| name,
    };
    if (!std.ascii.eqlIgnoreCase(host, "localhost") and !std.mem.eql(u8, host, "127.0.0.1") and !std.mem.eql(u8, host, "[::1]"))
        return invalid(field, "url");
    return url;
}

fn natural(raw: ?Json) ?u53 {
    const value = raw orelse return null;
    return switch (value) {
        .integer => |integer| std.math.cast(u53, integer),
        .float => |real| if (std.math.isFinite(real) and real == @trunc(real) and real >= 0 and real <= std.math.maxInt(u53)) @intFromFloat(real) else null,
        else => null,
    };
}

fn invalid(field: *[]const u8, key: []const u8) error{InvalidConfiguration} {
    field.* = key;
    return error.InvalidConfiguration;
}
