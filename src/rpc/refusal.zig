//! Classifies HTTP refusals without interpreting error prose as policy.
const std = @import("std");
const json = @import("json.zig");
const codes = @import("failure_codes.zig");

pub const Fault = codes.Fault;
pub const Origin = codes.Origin;
pub const Entry = codes.Entry;
pub const plue_digest = codes.plue_digest;
pub const plue_schema_version = codes.plue_schema_version;
pub const failure_detail = "[REDACTED]";

pub const Input = struct {
    body: json.Json,
    status: ?u16,
    message: []const u8,
    retry_after_seconds: ?f64 = null,
};

pub const Refusal = struct {
    code: ?[]const u8,
    rawCode: ?[]const u8,
    fault: Fault,
    message: []const u8,
    plan_key: ?[]const u8 = null,
    limit_kind: ?[]const u8 = null,
    upgrade_plan_key: ?[]const u8 = null,
    retryAfter: ?f64,
    status: ?u16,
    origin: Origin,

    pub fn mayAutoRetry(refusal: Refusal) bool {
        if (refusal.fault != .wait) return false;
        if (refusal.retryAfter != null) return true;
        const entry = failureEntry(refusal.code) orelse return false;
        return entry.retry_after != 0;
    }

    pub fn isCapacityRefusal(refusal: Refusal) bool {
        return std.mem.eql(u8, refusal.code orelse return false, "no_capacity");
    }

    pub fn stored(refusal: Refusal) Stored {
        return .{
            .plan_key = refusal.plan_key,
            .limit_kind = refusal.limit_kind,
            .upgrade_plan_key = refusal.upgrade_plan_key,
            .status = refusal.status orelse 0,
            .message = refusal.message,
            .code = refusal.rawCode,
            .retryAfterSeconds = refusal.retryAfter,
            .fault = refusal.fault,
            .origin = refusal.origin,
        };
    }
};

pub const Stored = struct {
    plan_key: ?[]const u8 = null,
    limit_kind: ?[]const u8 = null,
    upgrade_plan_key: ?[]const u8 = null,
    status: u16,
    message: []const u8,
    code: ?[]const u8 = null,
    retryAfterSeconds: ?f64 = null,
    fault: ?Fault = null,
    origin: ?Origin = null,

    pub fn recover(stored: Stored) Refusal {
        const entry = failureEntry(stored.code);
        const status = if (stored.status == 0) null else stored.status;
        return .{
            .code = if (entry != null) stored.code else null,
            .rawCode = stored.code,
            .fault = stored.fault orelse defaultFault(entry, status),
            .message = stored.message,
            .plan_key = stored.plan_key,
            .limit_kind = stored.limit_kind,
            .upgrade_plan_key = stored.upgrade_plan_key,
            .retryAfter = positiveSeconds(stored.retryAfterSeconds),
            .status = status,
            .origin = stored.origin orelse defaultOrigin(entry, status),
        };
    }
};

pub fn failureEntry(code: ?[]const u8) ?Entry {
    return codes.entries.get(code orelse return null);
}

pub fn faultOfStatus(response_status: ?u16) Fault {
    const status = response_status orelse return .infra;
    return switch (status) {
        502, 504 => .dependency,
        500, 501 => .bug,
        else => if (status >= 500) .infra else .user,
    };
}

fn defaultFault(entry: ?Entry, status: ?u16) Fault {
    return if (entry) |known| known.fault else faultOfStatus(status);
}

fn defaultOrigin(entry: ?Entry, status: ?u16) Origin {
    if (status == null) return .client;
    return if (entry) |known| known.origin else .worker;
}

pub fn retryAfterHeader(header: ?[]const u8) ?f64 {
    const text = std.mem.trim(u8, header orelse return null, " \t\r\n");
    const value = std.fmt.parseFloat(f64, text) catch return null;
    if (!std.math.isFinite(value) or value <= 0 or @floor(value) != value) return null;
    return value;
}

fn positiveSeconds(input: ?f64) ?f64 {
    const value = input orelse return null;
    return if (std.math.isFinite(value) and value > 0) @ceil(value) else null;
}

fn number(value: json.Json) ?f64 {
    return switch (value) {
        .integer => |n| @floatFromInt(n),
        .float => |n| n,
        .number_string => |s| std.fmt.parseFloat(f64, s) catch null,
        else => null,
    };
}

fn textField(record: json.Object, name: []const u8) ?[]const u8 {
    const value = record.get(name) orelse return null;
    if (value != .string) return null;
    const text = std.mem.trim(u8, value.string, " \t\r\n");
    return if (text.len != 0) text else null;
}

fn enumField(comptime T: type, record: json.Object, name: []const u8) ?T {
    return std.meta.stringToEnum(T, textField(record, name) orelse return null);
}

pub fn classify(input: Input) Refusal {
    const record: json.Object = if (input.body == .object) input.body.object else .{};
    const raw = textField(record, "code");
    const entry = failureEntry(raw);
    const body_delay = number(record.get("retry_after") orelse .null);
    return .{
        .code = if (entry != null) raw else null,
        .rawCode = raw,
        .fault = enumField(Fault, record, "fault") orelse defaultFault(entry, input.status),
        .message = input.message,
        .plan_key = textField(record, "plan_key"),
        .limit_kind = textField(record, "limit_kind"),
        .upgrade_plan_key = textField(record, "upgrade_plan_key"),
        .retryAfter = positiveSeconds(input.retry_after_seconds) orelse positiveSeconds(body_delay),
        .status = input.status,
        .origin = enumField(Origin, record, "origin") orelse defaultOrigin(entry, input.status),
    };
}

test "failure registry resolves server attribution and only wait faults authorize automatic retry" {
    const allocator = std.testing.allocator;
    const busy = try json.parse(allocator, "{\"code\":\"no_capacity\",\"retry_after\":30}", .{});
    defer busy.deinit();
    const refusal = classify(.{ .body = busy.value, .status = 503, .message = "safe fixture" });
    try std.testing.expectEqual(Fault.infra, refusal.fault);
    try std.testing.expectEqual(Origin.plue, refusal.origin);
    try std.testing.expect(refusal.isCapacityRefusal());
    try std.testing.expect(!refusal.mayAutoRetry());
    try std.testing.expectEqual(@as(?f64, 30), refusal.retryAfter);
    const ready = (Stored{ .code = "repository_workspace_pending", .status = 409, .message = "fixture" }).recover();
    try std.testing.expect(ready.mayAutoRetry());
    try std.testing.expectEqual(@as(?f64, null), ready.retryAfter);
    try std.testing.expectEqual(Origin.local, (Stored{
        .code = "native_file_too_large",
        .status = 413,
        .message = "fixture",
    }).recover().origin);
}

test "transport defaults and compatibility rules retain wire-stated retry seconds and origins" {
    const allocator = std.testing.allocator;
    const parsed = try json.parse(allocator, "{\"fault\":\"wait\",\"retry_after\":9,\"origin\":\"local\"}", .{});
    defer parsed.deinit();
    const refusal = classify(.{
        .body = parsed.value,
        .status = null,
        .message = "fixture",
        .retry_after_seconds = 1.25,
    });
    try std.testing.expectEqual(@as(?f64, 2), refusal.retryAfter);
    try std.testing.expectEqual(Origin.local, refusal.origin);
    try std.testing.expectEqual(@as(u16, 0), refusal.stored().status);
    try std.testing.expectEqual(Origin.local, refusal.stored().recover().origin);
    try std.testing.expectEqual(@as(?f64, 30), retryAfterHeader(" 30 "));
    try std.testing.expectEqual(@as(?f64, null), retryAfterHeader("Wed, 21 Oct 2015 07:28:00 GMT"));
    const no_response = classify(.{ .body = .null, .status = null, .message = "fixture" });
    try std.testing.expectEqual(Origin.client, no_response.origin);
}
