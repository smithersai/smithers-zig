//! Budget, deadline and sandbox declarations carried by Markdown flows.
const std = @import("std");

pub const max_safe_integer: u64 = (1 << 53) - 1;
pub const BudgetOnExceeded = enum { fail, warn, @"skip-remaining", park };
pub const Budget = struct {
    tokens: ?u64 = null,
    milliseconds: ?u64 = null,
    usd: ?f64 = null,
    on_exceeded: ?BudgetOnExceeded = null,

    pub fn validate(budget: Budget) error{ InvalidBudget, BudgetRequiresCeiling }!void {
        if (budget.tokens == null and budget.milliseconds == null and budget.usd == null)
            return error.BudgetRequiresCeiling;
        if (!ceiling(budget.tokens) or !ceiling(budget.milliseconds) or !positive(budget.usd))
            return error.InvalidBudget;
    }

    pub fn jsonStringify(budget: Budget, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        if (budget.tokens) |tokens| try field(stream, "tokens", tokens);
        if (budget.milliseconds) |ms| try field(stream, "milliseconds", ms);
        if (budget.usd) |usd| try field(stream, "usd", usd);
        if (budget.on_exceeded) |policy| try field(stream, "onExceeded", policy);
        try stream.endObject();
    }
};

pub const SandboxProvider = enum {
    aws,
    cloudflare,
    command,
    container,
    daytona,
    directory,
    @"just-bash",
    kubernetes,
    microsandbox,
    vercel,
};

pub const Network = union(enum) {
    none,
    open,
    allow: []const []const u8,

    pub fn jsonStringify(network: Network, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (network) {
            .none => try stream.write("none"),
            .open => try stream.write("open"),
            .allow => |allow| try stream.write(.{ .allow = allow }),
        }
    }
};

pub const SandboxSelection = struct {
    provider: SandboxProvider,
    network: ?Network = null,
    cpus: ?f64 = null,
    memory_mib: ?u64 = null,
    timeout_secs: ?u64 = null,

    pub fn validate(sandbox: SandboxSelection) error{InvalidSandbox}!void {
        if (!positive(sandbox.cpus) or !ceiling(sandbox.memory_mib) or !ceiling(sandbox.timeout_secs))
            return error.InvalidSandbox;
        if (sandbox.network) |network| {
            if (network == .allow) for (network.allow) |host| {
                if (!std.unicode.utf8ValidateSlice(host)) return error.InvalidSandbox;
            };
        }
    }

    pub fn jsonStringify(sandbox: SandboxSelection, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try field(stream, "provider", sandbox.provider);
        if (sandbox.network) |network| try field(stream, "network", network);
        if (sandbox.cpus) |cpus| try field(stream, "cpus", cpus);
        if (sandbox.memory_mib) |mib| try field(stream, "memoryMib", mib);
        if (sandbox.timeout_secs) |secs| try field(stream, "timeoutSecs", secs);
        try stream.endObject();
    }
};

fn ceiling(value: ?u64) bool {
    const n = value orelse return true;
    return n > 0 and n <= max_safe_integer;
}

fn positive(value: ?f64) bool {
    const n = value orelse return true;
    return n > 0 and std.math.isFinite(n);
}

pub const DurationInput = union(enum) {
    milliseconds: f64,
    nanoseconds: i128,
    text: []const u8,
    hr_time: struct { seconds: f64, nanoseconds: f64 },
    parts: Parts,

    pub const Parts = struct {
        weeks: f64 = 0,
        days: f64 = 0,
        hours: f64 = 0,
        minutes: f64 = 0,
        seconds: f64 = 0,
        milliseconds: f64 = 0,
        microseconds: f64 = 0,
        nanoseconds: f64 = 0,
    };

    pub fn deadline(input: DurationInput) error{InvalidDeadline}!f64 {
        const ns: f64 = switch (input) {
            .milliseconds => |ms| ms * std.time.ns_per_ms,
            .nanoseconds => |ns| @floatFromInt(ns),
            .text => |text| try parseDuration(text),
            .hr_time => |hr| hr.seconds * std.time.ns_per_s + hr.nanoseconds,
            .parts => |parts| nsFromParts(parts),
        };
        const ms = @round(ns) / std.time.ns_per_ms;
        if (!positive(ms) or @ceil(ms) >= @as(f64, @floatFromInt(std.math.maxInt(i64)))) return error.InvalidDeadline;
        return ms;
    }
};

fn nsFromParts(parts: DurationInput.Parts) f64 {
    return parts.weeks * (7 * std.time.ns_per_day) + parts.days * std.time.ns_per_day +
        parts.hours * std.time.ns_per_hour + parts.minutes * std.time.ns_per_min +
        parts.seconds * std.time.ns_per_s + parts.milliseconds * std.time.ns_per_ms +
        parts.microseconds * std.time.ns_per_us + parts.nanoseconds;
}

fn parseDuration(text: []const u8) error{InvalidDeadline}!f64 {
    const split = std.mem.indexOfAny(u8, text, " \t\r\n\x0b\x0c") orelse return error.InvalidDeadline;
    const number = text[0..split];
    if (!signedDecimal(number)) return error.InvalidDeadline;
    const raw_unit = std.mem.trimStart(u8, text[split..], " \t\r\n\x0b\x0c");
    const unit = if (std.mem.endsWith(u8, raw_unit, "s")) raw_unit[0 .. raw_unit.len - 1] else raw_unit;
    const units = std.StaticStringMap(f64).initComptime(.{
        .{ "nano", 1 },
        .{ "micro", std.time.ns_per_us },
        .{ "milli", std.time.ns_per_ms },
        .{ "second", std.time.ns_per_s },
        .{ "minute", std.time.ns_per_min },
        .{ "hour", std.time.ns_per_hour },
        .{ "day", std.time.ns_per_day },
        .{ "week", 7 * std.time.ns_per_day },
    });
    const factor = units.get(unit) orelse return error.InvalidDeadline;
    const value = std.fmt.parseFloat(f64, number) catch return error.InvalidDeadline;
    return value * factor;
}

fn signedDecimal(text: []const u8) bool {
    const value = if (text.len != 0 and text[0] == '-') text[1..] else text;
    if (value.len == 0 or !std.ascii.isDigit(value[0]) or !std.ascii.isDigit(value[value.len - 1])) return false;
    var dot = false;
    for (value) |c| {
        if (c == '.' and !dot) {
            dot = true;
        } else if (!std.ascii.isDigit(c)) return false;
    }
    return true;
}

fn field(stream: *std.json.Stringify, name: []const u8, value: anytype) std.Io.Writer.Error!void {
    try stream.objectField(name);
    try stream.write(value);
}

test "deadline inputs retain the supported Effect units and require a positive duration" {
    try std.testing.expectEqual(@as(f64, 1_800_000), try (DurationInput{ .text = "30 minutes" }).deadline());
    try std.testing.expectEqual(@as(f64, 0.5), try (DurationInput{ .text = "500 micros" }).deadline());
    try std.testing.expectEqual(@as(f64, 1_500), try (DurationInput{ .parts = .{ .seconds = 1.5 } }).deadline());
    try std.testing.expectError(error.InvalidDeadline, (DurationInput{ .milliseconds = 0 }).deadline());
    try std.testing.expectError(error.InvalidDeadline, (DurationInput{ .text = "0.49 nanos" }).deadline());
    try std.testing.expectError(error.InvalidDeadline, (DurationInput{ .text = "5 seconds " }).deadline());
}
