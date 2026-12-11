//! Anthropic Messages request, stream, and provider error boundary.
const std = @import("std");
const json = @import("../rpc/json.zig");
const request = @import("anthropic/request.zig");
const stream = @import("anthropic/stream.zig");
const route = @import("route.zig");
const failure = @import("failure.zig");
const calendar = @import("../triggers/calendar.zig");

pub const Catalog = request.Catalog;
pub const ModelPolicy = request.Policy;
pub const EffortSupport = request.Support;
pub const supportsDeferred = request.supportsDeferred;

pub const Options = struct {
    catalog: Catalog = .pinned,
    native_deferred: bool = true,

    pub fn protocol(options: *const Options) route.Protocol {
        return .{
            .context = @constCast(options),
            .id = "anthropic-messages",
            .lower = lower,
            .start = stream.start,
            .classify = classifyError,
            .classify_detail = classifyDetail,
        };
    }
};

pub const standard: Options = .{};

fn lower(context: ?*anyopaque, allocator: std.mem.Allocator, body: json.Json) route.ProtocolError!json.Json {
    const options: *const Options = @ptrCast(@alignCast(context orelse return error.InvalidRequest));
    return request.lowerWithDeferred(allocator, body, options.catalog, options.native_deferred);
}

fn classifyError(_: ?*anyopaque, allocator: std.mem.Allocator, status: u16, body: []const u8) std.mem.Allocator.Error!failure.ModelErrorCode {
    return (try classifyDetail(null, allocator, status, body, 0)).code;
}

fn classifyDetail(_: ?*anyopaque, allocator: std.mem.Allocator, status: u16, body: []const u8, now: i64) std.mem.Allocator.Error!route.RefusalDetail {
    var decoded = json.parse(allocator, body, .{ .max_frame = 64 * 1024, .max_depth = 32 }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .code = try stream.classify(allocator, status, null, "") },
    };
    defer decoded.deinit();
    const detail = request.field(decoded.value, "error") orelse .null;
    const details = request.field(detail, "details") orelse .null;
    const code = text(detail, "type") orelse text(decoded.value, "code");
    const message = text(detail, "message") orelse text(decoded.value, "message") orelse "";
    const cap = "enforced_spend_limit_reached";
    if (text(details, "error_code")) |value| {
        if (std.mem.eql(u8, value, cap)) return .{
            .code = .quota_exceeded,
            .provider_code = cap,
            .quota_scope = .account,
            .reset_at_ms = resetAt(message, now),
        };
    }
    return .{ .code = try stream.classify(allocator, status, code, message) };
}

fn text(value: json.Json, name: []const u8) ?[]const u8 {
    const member = request.field(value, name) orelse return null;
    return if (member == .string) member.string else null;
}

fn resetAt(message: []const u8, now: i64) ?u64 {
    if (namedReset(message)) |instant| {
        if (instant > now) return std.math.cast(u64, instant);
    }
    const date = calendar.dateFromDay(@divFloor(now, 86_400_000));
    const year = date.year + @intFromBool(date.month == 12);
    const month = if (date.month == 12) 1 else date.month + 1;
    const day = calendar.civilDay(year, month, 1);
    return std.math.cast(u64, std.math.mul(i64, day, 86_400_000) catch return null);
}

fn namedReset(message: []const u8) ?i64 {
    const marker = "regain access on ";
    const width = "0000-00-00 at 00:00 UTC".len;
    if (message.len < marker.len + width) return null;
    for (0..message.len - marker.len - width + 1) |position| {
        if (!std.ascii.eqlIgnoreCase(message[position..][0..marker.len], marker)) continue;
        const stamp = message[position + marker.len ..][0..width];
        if (stamp[4] != '-' or stamp[7] != '-' or stamp[16] != ':' or
            !std.ascii.eqlIgnoreCase(stamp[10..14], " at ") or !std.ascii.eqlIgnoreCase(stamp[19..23], " UTC")) continue;
        const year = decimal(stamp[0..4]) orelse continue;
        const month = decimal(stamp[5..7]) orelse continue;
        const day = decimal(stamp[8..10]) orelse continue;
        const hour = decimal(stamp[14..16]) orelse continue;
        const minute = decimal(stamp[17..19]) orelse continue;
        if (year < 1970 or month == 0 or month > 12 or day == 0 or day > 31 or hour > 23 or minute > 59) continue;
        const epoch_day = calendar.civilDay(year, @intCast(month), @intCast(day));
        const validated = calendar.dateFromDay(epoch_day);
        if (validated.year != year or validated.month != month or validated.day != day) continue;
        return epoch_day * 86_400_000 + @as(i64, hour) * 3_600_000 + @as(i64, minute) * 60_000;
    }
    return null;
}

fn decimal(text_bytes: []const u8) ?u16 {
    var value: u16 = 0;
    for (text_bytes) |digit| {
        if (!std.ascii.isDigit(digit)) return null;
        value = value * 10 + digit - '0';
    }
    return value;
}

test {
    _ = @import("anthropic/conformance.zig");
}
