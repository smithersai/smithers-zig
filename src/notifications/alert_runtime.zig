//! Durable alert admission, idempotent sink delivery and acknowledgement.
const std = @import("std");
const journal = @import("../journal.zig");
const identifiers = @import("../journal/model.zig");
const run_store = @import("../run_store.zig");
const policy = @import("alert_policy.zig");
const sink_model = @import("alert_sink.zig");
const history_model = @import("alert_history.zig");
const model = @import("model.zig");
const transactions = @import("store.zig");
const wire = @import("wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = model.Error;
const Json = std.json.Value;
const Alerts = std.ArrayList(policy.Alert);
pub const service_id = "/notifications/AlertRuntime";
pub const maximum_acknowledger_length = 200;
pub const JournalBackend = history_model.Backend;
pub const WatchedCache = history_model.Cache;
const longest_outcome = longest: {
    var ending: []const u8 = "refused";
    for (std.enums.values(sink_model.FailureCode)) |code| {
        const candidate = "failed/" ++ @tagName(code) ++ "/final";
        if (candidate.len > ending.len) ending = candidate;
    }
    break :longest ending;
};

pub const Tick = struct {
    arena: std.heap.ArenaAllocator,
    delivered: []const policy.Alert,
    failed: []const policy.Alert,
    refused: []const policy.Alert,
    suppressed: []const policy.Alert,

    pub fn deinit(tick: *Tick) void {
        tick.arena.deinit();
        tick.* = undefined;
    }
};

pub const Standing = struct {
    alert_id: []const u8,
    alert: policy.Alert,
    state: enum { raised, delivered, acknowledged },
    acknowledged_by: ?[]const u8,
};

pub const StandingReport = struct {
    arena: std.heap.ArenaAllocator,
    items: []const Standing,

    pub fn deinit(report: *StandingReport) void {
        report.arena.deinit();
        report.* = undefined;
    }
};

pub const Runtime = struct {
    rules: policy.Policy,
    journal: journal.Journal,
    queue: model.NotificationQueue,
    sink: sink_model.Sink,
    clock: run_store.Clock,
    durable: ?JournalBackend = null,

    pub fn tick(runtime: Runtime, allocator: Allocator, run_id: []const u8, detail: ?*model.Diagnostic) Error!Tick {
        try runtime.enter(run_id, detail);
        var memory: std.heap.ArenaAllocator = .init(allocator);
        errdefer memory.deinit();
        const arena = memory.allocator();
        const id = try arena.dupe(u8, run_id);
        var observation = try runtime.observe(allocator, id);
        defer observation.release();
        const history = observation.read();
        const current = try runtime.now();
        const alerts = try runtime.decide(arena, history, id, current);
        var delivered: Alerts = .empty;
        var failed: Alerts = .empty;
        var refused: Alerts = .empty;
        var suppressed: Alerts = .empty;
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        for (alerts) |alert| {
            try runtime.journal.io.checkCancel();
            const temp = scratch.allocator();
            defer _ = scratch.reset(.retain_capacity);
            const page = try policy.alertId(temp, alert);
            const first = try firstId(temp, alert);
            if (history.delivered.contains(page) or history.acknowledged.contains(first)) {
                try suppressed.append(arena, alert);
                continue;
            }
            if (history.held.get(page)) |hold| {
                if (hold == .forever or current < hold.until) {
                    try failed.append(arena, alert);
                    continue;
                }
            }
            const candidate = try policy.recordSourceId(temp, page, longest_outcome);
            _ = identifiers.identifierLength(candidate) catch return wire.invalid(detail, "alertId");
            if (try runtime.admit(allocator, temp, alert, page)) {
                try runtime.record(allocator, temp, alert, page, "refused", policy.failed_event_type, .{ .code = "notification_full" });
                try refused.append(arena, alert);
            }
            const outcome = try runtime.sink.deliver(runtime.sink.context, temp, runtime.journal.io, page, alert);
            switch (outcome) {
                .delivered => {
                    try runtime.record(allocator, temp, alert, page, "delivered", policy.delivered_event_type, .{});
                    try delivered.append(arena, alert);
                },
                .failed => |failure| {
                    const permanent = failure.retryable == false;
                    const wait = if (permanent) null else failure.retry_after_ms;
                    const suffix = if (permanent) "/final" else if (wait != null) "/wait" else "";
                    const channel = try std.fmt.allocPrint(temp, "failed/{s}{s}", .{ @tagName(failure.code), suffix });
                    try runtime.record(allocator, temp, alert, page, channel, policy.failed_event_type, .{
                        .code = @tagName(failure.code),
                        .status = failure.status,
                        .permanent = permanent,
                        .retry_at_ms = if (wait) |interval| current +| interval else null,
                    });
                    try failed.append(arena, alert);
                },
            }
        }
        return .{ .arena = memory, .delivered = delivered.items, .failed = failed.items, .refused = refused.items, .suppressed = suppressed.items };
    }

    pub fn standing(runtime: Runtime, allocator: Allocator, run_id: []const u8, detail: ?*model.Diagnostic) Error!StandingReport {
        try runtime.enter(run_id, detail);
        var memory: std.heap.ArenaAllocator = .init(allocator);
        errdefer memory.deinit();
        const arena = memory.allocator();
        const id = try arena.dupe(u8, run_id);
        var observation = try runtime.observe(allocator, id);
        defer observation.release();
        const history = observation.read();
        const alerts = try runtime.decide(arena, history, id, try runtime.now());
        const items = try arena.alloc(Standing, alerts.len);
        for (alerts, items) |alert, *item| {
            const first = try firstId(arena, alert);
            const by = history.acknowledged.get(first);
            item.* = .{
                .alert_id = first,
                .alert = alert,
                .acknowledged_by = if (by) |name| try arena.dupe(u8, name) else null,
                .state = if (by != null) .acknowledged else if (history.paged.contains(first)) .delivered else .raised,
            };
        }
        return .{ .arena = memory, .items = items };
    }

    pub fn acknowledge(runtime: Runtime, allocator: Allocator, run_id: []const u8, id: []const u8, by: []const u8, detail: ?*model.Diagnostic) Error!bool {
        try runtime.enter(run_id, detail);
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const arena = memory.allocator();
        const source = try policy.recordSourceId(arena, id, "acknowledged");
        _ = identifiers.identifierLength(source) catch return wire.invalid(detail, "alertId");
        var observation = try runtime.observe(allocator, run_id);
        defer observation.release();
        const history = observation.read();
        for (history.fold.opened.keys(), history.fold.opened.values()) |name, open| {
            var candidate: policy.Alert = .{
                .run_id = run_id,
                .condition = name,
                .since = open.since,
                .fired_at = open.since,
                .severity = .warning,
                .opening = open.opening,
                .coalescing_key = policy.coalescingKey(arena, run_id, name) catch |err| return history_model.mapPolicyError(err),
            };
            const current = try policy.alertId(arena, candidate);
            candidate.opening = null;
            const legacy = try policy.alertId(arena, candidate);
            if (!std.mem.eql(u8, id, current) and !std.mem.eql(u8, id, legacy)) continue;
            if (history.acknowledged.contains(current)) return true;
            const name_limit = policy.truncated(by, maximum_acknowledger_length) catch return wire.invalid(detail, "by");
            var payload: std.json.ObjectMap = .{};
            try payload.put(arena, "runId", .{ .string = run_id });
            try payload.put(arena, "alertId", .{ .string = id });
            try payload.put(arena, "by", .{ .string = name_limit });
            try runtime.emit(allocator, run_id, source, policy.acknowledged_event_type, payload);
            return true;
        }
        return false;
    }

    fn enter(runtime: Runtime, run_id: []const u8, detail: ?*model.Diagnostic) Error!void {
        try runtime.journal.io.checkCancel();
        if (detail) |out| out.* = .{};
        _ = identifiers.identifierLength(run_id) catch return wire.invalid(detail, "runId");
        for (runtime.rules.rules.keys()) |condition| {
            if (!std.unicode.utf8ValidateSlice(condition)) return wire.invalid(detail, "condition");
        }
    }

    fn now(runtime: Runtime) Error!u53 {
        return std.math.cast(u53, runtime.clock.now_ms(runtime.clock.context, runtime.journal.io)) orelse error.InvalidEvent;
    }

    fn observe(runtime: Runtime, allocator: Allocator, run_id: []const u8) Error!history_model.Observation {
        if (runtime.durable) |backend| return backend.load(allocator, runtime.rules, run_id);
        return history_model.Observation.loadPlain(allocator, runtime.journal, runtime.rules, run_id);
    }

    fn decide(runtime: Runtime, arena: Allocator, history: history_model.History, run_id: []const u8, current: u53) Error![]policy.Alert {
        const opens = try history.fold.active(arena, run_id);
        const values = policy.decide(arena, runtime.rules, opens, current) catch |err| return history_model.mapPolicyError(err);
        const alerts = try arena.dupe(policy.Alert, values);
        for (alerts) |*alert| {
            alert.condition = try arena.dupe(u8, alert.condition);
            if (alert.summary) |summary| alert.summary = try arena.dupe(u8, summary);
            if (alert.owner) |owner| alert.owner = try arena.dupe(u8, owner);
            if (alert.runbook) |runbook| alert.runbook = try arena.dupe(u8, runbook);
        }
        return alerts;
    }

    fn admit(runtime: Runtime, allocator: Allocator, arena: Allocator, alert: policy.Alert, page: []const u8) Error!bool {
        const opening = alert.opening orelse return error.InvalidEvent;
        var payload: std.json.ObjectMap = .{};
        try payload.put(arena, "condition", .{ .string = alert.condition });
        try payload.put(arena, "severity", .{ .string = @tagName(alert.severity) });
        try payload.put(arena, "since", .{ .integer = @intCast(alert.since) });
        try payload.put(arena, "opening", .{ .integer = @intCast(opening) });
        try payload.put(arena, "firedAt", .{ .integer = @intCast(alert.fired_at) });
        if (alert.reminder) |repeat| try payload.put(arena, "reminder", .{ .integer = @intCast(repeat) });
        if (alert.summary) |summary| try payload.put(arena, "summary", .{ .string = summary });
        if (alert.owner) |owner| try payload.put(arena, "owner", .{ .string = owner });
        if (alert.runbook) |runbook| try payload.put(arena, "runbook", .{ .string = runbook });
        var receipt = runtime.queue.admit(allocator, alert.run_id, .{
            .tag = .@"system-event",
            .id = page,
            .target_lineage_id = alert.run_id,
            .delivery = .queue,
            .coalescing_key = alert.coalescing_key,
            .provenance = .{
                .source_run_id = alert.run_id,
                .source_lineage_id = alert.run_id,
                .source_turn = 0,
                .source_actor = "alerts",
            },
            .payload = .{ .object = payload },
        }, null) catch |err| switch (err) {
            error.NotificationIdReused => return false,
            else => return err,
        };
        defer receipt.deinit();
        return receipt.decision == .@"rejected-full";
    }

    const Record = struct { code: ?[]const u8 = null, status: ?u16 = null, permanent: bool = false, retry_at_ms: ?u53 = null };
    fn record(runtime: Runtime, allocator: Allocator, arena: Allocator, alert: policy.Alert, page: []const u8, source_outcome: []const u8, event_type: []const u8, outcome: Record) Error!void {
        const opening = alert.opening orelse return error.InvalidEvent;
        var payload: std.json.ObjectMap = .{};
        try payload.put(arena, "runId", .{ .string = alert.run_id });
        try payload.put(arena, "condition", .{ .string = alert.condition });
        try payload.put(arena, "since", .{ .integer = @intCast(alert.since) });
        try payload.put(arena, "severity", .{ .string = @tagName(alert.severity) });
        try payload.put(arena, "alertId", .{ .string = page });
        try payload.put(arena, "opening", .{ .integer = @intCast(opening) });
        if (alert.reminder) |reminder| try payload.put(arena, "reminder", .{ .integer = @intCast(reminder) });
        if (outcome.code) |code| try payload.put(arena, "code", .{ .string = code });
        if (outcome.status) |status| try payload.put(arena, "status", .{ .integer = status });
        if (outcome.permanent) try payload.put(arena, "retryable", .{ .bool = false });
        if (outcome.retry_at_ms) |retry| try payload.put(arena, "retryAtMs", .{ .integer = @intCast(retry) });
        const source = try policy.recordSourceId(arena, page, source_outcome);
        return runtime.emit(allocator, alert.run_id, source, event_type, payload);
    }

    fn emit(runtime: Runtime, allocator: Allocator, run_id: []const u8, source: []const u8, event_type: []const u8, payload: std.json.ObjectMap) Error!void {
        var append: Append = .{ .allocator = allocator, .input = .{
            .run_id = run_id,
            .source_id = source,
            .source_seq = 0,
            .dedupe = .identity,
            .event_type = event_type,
            .payload = .{ .object = payload },
        } };
        if (runtime.durable) |backend| return backend.store.transact(backend.store.context, .{ .context = &append, .run = Append.run });
        const receipt = try runtime.journal.emitDurableUnfenced(allocator, append.input);
        const options = try append.readback(receipt);
        var page = try runtime.journal.entries(allocator, options);
        defer page.deinit();
        return append.verify(options, page);
    }
};

const Append = struct {
    allocator: Allocator,
    input: journal.Input,

    fn run(context: *anyopaque, session: transactions.Session) Error!void {
        const record: *const Append = @ptrCast(@alignCast(context));
        const receipt = try session.emit_unfenced(session.context, record.allocator, record.input);
        const options = try record.readback(receipt);
        var page = try session.entries(session.context, record.allocator, options);
        defer page.deinit();
        try record.verify(options, page);
    }

    fn readback(record: Append, receipt: journal.DurableReceipt) Error!journal.EntriesOptions {
        if (receipt == .duplicate and receipt.duplicate.status != .committed) return error.NotificationUnavailable;
        const sequence = switch (receipt) {
            .accepted => |accepted| accepted.seq,
            .duplicate => |duplicate| duplicate.seq,
        };
        if (sequence > journal.max_sequence) return error.NotificationUnavailable;
        return .{ .run_id = record.input.run_id, .after = if (sequence == 0) null else sequence - 1, .limit = 1 };
    }

    fn verify(record: Append, options: journal.EntriesOptions, page: journal.EntriesPage) Error!void {
        if (page.entries.len != 1) return error.NotificationUnavailable;
        const row = page.entries[0];
        const sequence = if (options.after) |seq| seq + 1 else 0;
        if (row.seq != sequence or row.source_seq != 0 or
            !std.mem.eql(u8, row.run_id, record.input.run_id) or !std.mem.eql(u8, row.source_id, record.input.source_id) or
            !std.mem.eql(u8, row.event_type, record.input.event_type)) return error.NotificationUnavailable;
        const stored = std.json.parseFromSlice(Json, record.allocator, row.payload_json, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.NotificationUnavailable,
        };
        defer stored.deinit();
        if (stored.value != .object) return error.NotificationUnavailable;
        const alert_id = stored.value.object.get("alertId") orelse return error.NotificationUnavailable;
        if (alert_id != .string or !std.mem.eql(u8, alert_id.string, record.input.payload.object.get("alertId").?.string))
            return error.NotificationUnavailable;
    }
};

fn firstId(allocator: Allocator, alert: policy.Alert) Allocator.Error![]const u8 {
    var first = alert;
    first.reminder = null;
    return policy.alertId(allocator, first);
}

test "alert runtime honors receiver hold, full queues, durable suppression and acknowledgments" {
    const probe = @import("alert_probe.zig");
    const Fixture = struct {
        time: i64 = 0,
        sends: usize = 0,
        admissions: usize = 0,

        fn nowMs(context: ?*anyopaque, _: Io) i64 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            return fixture.time;
        }

        fn send(context: ?*anyopaque, _: Allocator, _: Io, id: []const u8, alert: policy.Alert) sink_model.Error!sink_model.Result {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            std.testing.expect(std.mem.startsWith(u8, id, "alert:own-run:pressure:")) catch return .{ .failed = .{ .message = "bad ID" } };
            std.testing.expectEqualStrings("initial", alert.summary.?) catch return .{ .failed = .{ .message = "bad summary" } };
            fixture.sends += 1;
            if (fixture.sends == 1) return .{ .failed = .{
                .code = .sink_rejected,
                .message = "fixture asked to wait",
                .status = 429,
                .retry_after_ms = 500,
            } };
            return .delivered;
        }

        fn admitOnce(context: ?*const anyopaque, allocator: Allocator, _: []const u8, value: model.Notification, _: ?u64, _: ?*model.Diagnostic) Error!model.AdmissionReceipt {
            const fixture: *@This() = @ptrCast(@alignCast(@constCast(context.?)));
            fixture.admissions += 1;
            const arena = try allocator.create(std.heap.ArenaAllocator);
            errdefer allocator.destroy(arena);
            arena.* = .init(allocator);
            errdefer arena.deinit();
            return .{
                .arena = arena,
                .notification_id = try arena.allocator().dupe(u8, value.id),
                .decision = .@"rejected-full",
                .seq = null,
                .duplicate = false,
            };
        }

        fn drain(_: ?*const anyopaque, _: Allocator, _: model.DrainInput, _: ?*model.Diagnostic) Error!model.DrainReceipt {
            return error.NotificationUnavailable;
        }
        fn pending(_: ?*const anyopaque, _: Allocator, _: []const u8) Error!model.PendingReceipt {
            return error.NotificationUnavailable;
        }
    };
    const allocator = std.testing.allocator;
    var storage = journal.MemoryStore.init(allocator);
    defer storage.deinit();
    const log: journal.Journal = .{ .io = std.testing.io, .store = storage.store(), .redactor = .structural, .digest = .standard };
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var rules: @FieldType(policy.Policy, "rules") = .{};
    try rules.put(scratch, "pressure", .{ .after_ms = 0, .repeat_ms = 10_000 });
    const alarms = try probe.probes(scratch, rules);
    try probe.report(log, allocator, .{ .run_id = "own-run", .probe = "pressure", .state = .failing, .summary = "initial" }, null);
    var page = try log.entries(allocator, .{ .run_id = "own-run", .limit = 2 });
    defer page.deinit();
    var fixture: Fixture = .{ .time = @intCast(page.entries[0].emitted_at_ms) };
    const runtime: Runtime = .{
        .rules = alarms,
        .journal = log,
        .queue = .{ .context = &fixture, .vtable = &.{ .admit = Fixture.admitOnce, .drain = Fixture.drain, .pending = Fixture.pending } },
        .sink = .{ .context = &fixture, .deliver = Fixture.send },
        .clock = .{ .context = &fixture, .now_ms = Fixture.nowMs },
    };
    var first = try runtime.tick(allocator, "own-run", null);
    defer first.deinit();
    try std.testing.expectEqual(@as(usize, 1), first.failed.len);
    try std.testing.expectEqual(@as(usize, 1), first.refused.len);
    fixture.time += 499;
    var waiting = try runtime.tick(allocator, "own-run", null);
    defer waiting.deinit();
    try std.testing.expectEqual(@as(usize, 1), waiting.failed.len);
    try std.testing.expectEqual(@as(usize, 1), fixture.sends);
    fixture.time += 1;
    var delivered = try runtime.tick(allocator, "own-run", null);
    defer delivered.deinit();
    try std.testing.expectEqual(@as(usize, 1), delivered.delivered.len);
    var observed = try runtime.standing(allocator, "own-run", null);
    defer observed.deinit();
    try std.testing.expectEqual(.delivered, observed.items[0].state);
    const id = observed.items[0].alert_id;
    try std.testing.expect(try runtime.acknowledge(allocator, "own-run", id, "first responder", null));
    try std.testing.expect(try runtime.acknowledge(allocator, "own-run", id, "later responder", null));
    fixture.time += 10_000;
    var repeating = try runtime.tick(allocator, "own-run", null);
    defer repeating.deinit();
    try std.testing.expectEqual(@as(usize, 1), repeating.suppressed.len);
    var acknowledged = try runtime.standing(allocator, "own-run", null);
    defer acknowledged.deinit();
    try std.testing.expectEqual(.acknowledged, acknowledged.items[0].state);
    try std.testing.expectEqualStrings("first responder", acknowledged.items[0].acknowledged_by.?);
    try std.testing.expectEqual(@as(usize, 2), fixture.sends);
    try std.testing.expectEqual(@as(usize, 2), fixture.admissions);
}
