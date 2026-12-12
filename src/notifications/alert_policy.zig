//! Journal-time alert conditions, stable delivery IDs and repeat scheduling.
const std = @import("std");
const order = @import("../bounded_json/object_order.zig");
const journal = @import("../journal/model.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Writer = std.Io.Writer;
pub const delivered_event_type = "flows.alerts.delivered";
pub const failed_event_type = "flows.alerts.failed";
pub const acknowledged_event_type = "flows.alerts.acknowledged";
pub const max_summary_length = 500;

pub const Severity = enum { info, warning, critical };
pub const Detector = struct { field: []const u8, value: []const u8, event_types: ?[]const []const u8 = null, summary: ?[]const u8 = null };
pub const Rule = struct {
    after_ms: u53,
    repeat_ms: ?u53 = null,
    severity: ?Severity = null,
    owner: ?[]const u8 = null,
    runbook: ?[]const u8 = null,
};
pub const Defaults = struct { severity: ?Severity = null, owner: ?[]const u8 = null, runbook: ?[]const u8 = null };
pub const Policy = struct {
    defaults: Defaults = .{},
    rules: std.StringArrayHashMapUnmanaged(Rule) = .{},
    detectors: std.StringHashMapUnmanaged(Detector) = .{},

    pub fn detector(policy: Policy, name: []const u8) ?Detector {
        return policy.detectors.get(name) orelse default_detectors.get(name);
    }
};

const control_events: []const []const u8 = &.{"control.*"};
pub const default_detectors = std.StaticStringMap(Detector).initComptime(.{
    .{ "waiting-approval", Detector{ .field = "status", .value = "waiting-approval", .event_types = control_events } },
    .{ "failed", Detector{ .field = "status", .value = "failed", .event_types = control_events } },
    .{ "stalled", Detector{ .field = "health", .value = "stalled", .event_types = control_events } },
    .{ "quota-parked", Detector{ .field = "waitingReason", .value = "quota", .event_types = control_events } },
});

pub const Opened = struct { since: u53, opening: ?journal.Seq = null, summary: ?[]const u8 = null };
pub const Open = struct {
    run_id: []const u8,
    condition: []const u8,
    since: u53,
    opening: ?journal.Seq = null,
    summary: ?[]const u8 = null,
};
pub const Alert = struct {
    run_id: []const u8,
    condition: []const u8,
    since: u53,
    opening: ?journal.Seq = null,
    fired_at: u53,
    reminder: ?u53 = null,
    severity: Severity,
    coalescing_key: []const u8,
    summary: ?[]const u8 = null,
    owner: ?[]const u8 = null,
    runbook: ?[]const u8 = null,
};

pub const Observation = struct { event_type: []const u8, at: u53, seq: ?journal.Seq = null, payload: Json };
pub const Error = Allocator.Error || error{ InvalidPolicy, InvalidText };

/// The initialized fold borrows the rules and detector names while it lives.
pub const Fold = struct {
    opened: std.StringArrayHashMapUnmanaged(Opened) = .{},
    policy: Policy,
    indices: ?[]const usize,

    pub fn init(allocator: Allocator, policy: Policy) Error!Fold {
        for (policy.rules.values()) |rule| {
            if (rule.repeat_ms == 0) return error.InvalidPolicy;
        }
        var detectors = policy.detectors.valueIterator();
        while (detectors.next()) |detector| {
            if (detector.field.len == 0 or detector.value.len == 0) return error.InvalidPolicy;
            if (detector.summary) |summary| {
                if (summary.len == 0) return error.InvalidPolicy;
            }
            if (detector.event_types) |types| {
                for (types) |label| if (label.len == 0) return error.InvalidPolicy;
            }
        }
        return .{ .policy = policy, .indices = try order.indices(allocator, policy.rules.keys()) };
    }

    pub fn deinit(fold: *Fold, allocator: Allocator) void {
        if (fold.indices) |indices| allocator.free(indices);
        for (fold.opened.values()) |opened| {
            if (opened.summary) |summary| allocator.free(summary);
        }
        fold.opened.deinit(allocator);
        fold.* = undefined;
    }

    pub fn observe(fold: *Fold, allocator: Allocator, event: Observation) Error!void {
        if (event.payload != .object or terminalEvent(event.event_type)) return;
        const keys = fold.policy.rules.keys();
        for (0..keys.len) |ordinal| {
            const name = keys[if (fold.indices) |indices| indices[ordinal] else ordinal];
            const detector = fold.policy.detector(name) orelse continue;
            if (detector.event_types) |types| {
                if (!matchesEvent(types, event.event_type)) continue;
            }
            const field = event.payload.object.get(detector.field) orelse continue;
            if (field != .string or !std.mem.eql(u8, field.string, detector.value)) {
                if (fold.opened.fetchOrderedRemove(name)) |closed| {
                    if (closed.value.summary) |summary| allocator.free(summary);
                }
                continue;
            }
            if (fold.opened.contains(name)) continue;
            const summary: ?[]const u8 = if (detector.summary) |key| summary: {
                const value = event.payload.object.get(key) orelse break :summary null;
                if (value != .string) break :summary null;
                break :summary try allocator.dupe(u8, try truncated(value.string, max_summary_length));
            } else null;
            errdefer if (summary) |text| allocator.free(text);
            try fold.opened.put(allocator, name, .{ .since = event.at, .opening = event.seq, .summary = summary });
        }
    }

    /// The returned slice borrows condition names and immutable opening summaries.
    pub fn active(fold: Fold, allocator: Allocator, run_id: []const u8) Allocator.Error![]Open {
        const values = try allocator.alloc(Open, fold.opened.count());
        for (fold.opened.keys(), fold.opened.values(), values) |name, opened, *value| value.* = .{
            .run_id = run_id,
            .condition = name,
            .since = opened.since,
            .opening = opened.opening,
            .summary = opened.summary,
        };
        return values;
    }
};

/// Replays the pure view of the journal. Its opens intentionally omit sequence
/// numbers. A durable runtime uses Fold.observe with exact sequence evidence.
pub fn conditions(arena: Allocator, policy: Policy, run_id: []const u8, entries: []const Observation) Error![]const Open {
    var fold = try Fold.init(arena, policy);
    for (entries) |entry| {
        var event = entry;
        event.seq = null;
        try fold.observe(arena, event);
    }
    return fold.active(arena, run_id);
}

/// Results borrow the input and own coalescing keys in the supplied arena.
pub fn decide(arena: Allocator, policy: Policy, open: []const Open, now: u53) Error![]const Alert {
    var alerts: std.ArrayList(Alert) = .empty;
    for (open) |condition| {
        const rule = policy.rules.get(condition.condition) orelse continue;
        if (now < condition.since or now - condition.since < rule.after_ms) continue;
        var fired = condition.since + rule.after_ms;
        var reminder: ?u53 = null;
        if (rule.repeat_ms) |repeat| {
            if (repeat == 0) return error.InvalidPolicy;
            const count = (now - fired) / repeat;
            fired += count * repeat;
            if (count != 0) reminder = count;
        }
        try alerts.append(arena, .{
            .run_id = condition.run_id,
            .condition = condition.condition,
            .since = condition.since,
            .opening = condition.opening,
            .fired_at = fired,
            .reminder = reminder,
            .severity = rule.severity orelse policy.defaults.severity orelse .warning,
            .coalescing_key = try coalescingKey(arena, condition.run_id, condition.condition),
            .summary = condition.summary,
            .owner = rule.owner orelse policy.defaults.owner,
            .runbook = rule.runbook orelse policy.defaults.runbook,
        });
    }
    return alerts.items;
}

pub fn coalescingKey(allocator: Allocator, run_id: []const u8, condition: []const u8) Error![]const u8 {
    if (!std.unicode.utf8ValidateSlice(run_id) or !std.unicode.utf8ValidateSlice(condition)) return error.InvalidText;
    var output: Writer.Allocating = .init(allocator);
    defer output.deinit();
    std.Uri.Component.percentEncode(&output.writer, run_id, uriByte) catch return error.OutOfMemory;
    output.writer.writeByte(':') catch return error.OutOfMemory;
    std.Uri.Component.percentEncode(&output.writer, condition, uriByte) catch return error.OutOfMemory;
    return output.toOwnedSlice();
}

pub fn uriByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.findScalar(u8, "-_.!~*'()", byte) != null;
}

pub fn alertId(allocator: Allocator, alert: Alert) Allocator.Error![]const u8 {
    var output: Writer.Allocating = .init(allocator);
    defer output.deinit();
    output.writer.print("alert:{s}:{d}", .{ alert.coalescing_key, alert.since }) catch return error.OutOfMemory;
    if (alert.opening) |sequence| output.writer.print(":s{d}", .{sequence}) catch return error.OutOfMemory;
    if (alert.reminder) |reminder| output.writer.print(":r{d}", .{reminder}) catch return error.OutOfMemory;
    return output.toOwnedSlice();
}

pub fn recordSourceId(allocator: Allocator, id: []const u8, outcome: []const u8) Allocator.Error![]const u8 {
    return std.fmt.allocPrint(allocator, "/notifications/alerts/{s}/{s}", .{ id, outcome });
}

pub fn truncated(text: []const u8, max: usize) error{InvalidText}![]const u8 {
    const view = std.unicode.Utf8View.init(text) catch return error.InvalidText;
    var iter = view.iterator();
    var units: usize = 0;
    while (iter.i < text.len) {
        const start = iter.i;
        const next = iter.nextCodepoint() orelse break;
        units += if (next > 0xffff) @as(usize, 2) else 1;
        if (units > max) return text[0..start];
    }
    return text;
}

fn terminalEvent(event_type: []const u8) bool {
    for ([_][]const u8{ delivered_event_type, failed_event_type, acknowledged_event_type }) |name| {
        if (std.mem.eql(u8, name, event_type)) return true;
    }
    return false;
}

fn matchesEvent(types: []const []const u8, actual: []const u8) bool {
    for (types) |name| {
        if (std.mem.endsWith(u8, name, ".*")) {
            if (std.mem.startsWith(u8, actual, name[0 .. name.len - 1])) return true;
        } else if (std.mem.eql(u8, name, actual)) return true;
    }
    return false;
}

test "alert policy preserves first opening data and only uses its declared journal event family" {
    const allocator = std.testing.allocator;
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    const arena = temporary.allocator();
    var policy: Policy = .{ .defaults = .{ .owner = "oncall" } };
    try policy.rules.put(arena, "failed", .{ .after_ms = 20, .repeat_ms = 15, .severity = .critical });
    try policy.detectors.put(arena, "failed", .{
        .field = "status",
        .value = "failed",
        .event_types = control_events,
        .summary = "summary",
    });
    var fold = try Fold.init(allocator, policy);
    defer fold.deinit(allocator);
    const fixture = try std.json.parseFromSlice(Json, arena,
        \\{"initial":{"status":"failed","summary":"initial"},"later":{"status":"failed","summary":"later"},"ok":{"status":"healthy"}}
    , .{});
    const initial = fixture.value.object.get("initial").?;
    const later = fixture.value.object.get("later").?;
    const okay = fixture.value.object.get("ok").?;
    try fold.observe(allocator, .{ .event_type = "control.run.failed", .at = 100, .seq = 1, .payload = initial });
    try fold.observe(allocator, .{ .event_type = "control.run.failed", .at = 103, .seq = 2, .payload = later });
    try fold.observe(allocator, .{ .event_type = failed_event_type, .at = 110, .seq = 3, .payload = okay });
    try fold.observe(allocator, .{ .event_type = "worker.note", .at = 110, .seq = 4, .payload = okay });
    const open = try fold.active(arena, "customer:run/1");
    try std.testing.expectEqual(@as(usize, 1), open.len);
    try std.testing.expectEqualStrings("initial", open[0].summary.?);
    try std.testing.expectEqual(@as(?journal.Seq, 1), open[0].opening);
    try std.testing.expectEqual(@as(usize, 0), (try decide(arena, policy, open, 119)).len);
    const alerts = try decide(arena, policy, open, 151);
    try std.testing.expectEqual(@as(usize, 1), alerts.len);
    try std.testing.expectEqual(@as(u53, 150), alerts[0].fired_at);
    try std.testing.expectEqual(@as(?u53, 2), alerts[0].reminder);
    try std.testing.expectEqual(.critical, alerts[0].severity);
    try std.testing.expectEqualStrings("oncall", alerts[0].owner.?);
    try std.testing.expectEqualStrings("alert:customer%3Arun%2F1:failed:100:s1:r2", try alertId(arena, alerts[0]));
    try fold.observe(allocator, .{ .event_type = "control.run.completed", .at = 154, .seq = 5, .payload = okay });
    try std.testing.expectEqual(@as(usize, 0), (try fold.active(arena, "customer:run/1")).len);
    try std.testing.expectEqualStrings("é", try truncated("é😀", 2));
}
