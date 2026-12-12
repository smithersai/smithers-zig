//! Reads a bounded journal cut and qualifies every recorded delivery by source.
const std = @import("std");
const journal = @import("../journal.zig");
const identifiers = @import("../journal/model.zig");
const policy = @import("alert_policy.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = model.Error;
const Set = std.StringHashMapUnmanaged(void);
pub const Hold = union(enum) { forever, until: u53 };

pub const History = struct {
    fold: policy.Fold,
    delivered: Set = .{},
    paged: Set = .{},
    acknowledged: std.StringHashMapUnmanaged([]const u8) = .{},
    held: std.StringHashMapUnmanaged(Hold) = .{},
    cursor: ?journal.Seq = null,

    /// All retained values belong to the caller's arena.
    pub fn load(arena: Allocator, allocator: Allocator, log: journal.Journal, rules: policy.Policy, run_id: []const u8) Error!History {
        var history: History = .{ .fold = policy.Fold.init(arena, rules) catch |err| return mapPolicyError(err) };
        const head = try log.head(run_id);
        const end = head.max_seq orelse return history;
        while (true) {
            var page = try log.entries(allocator, .{ .run_id = run_id, .after = history.cursor, .limit = 512 });
            defer page.deinit();
            for (page.entries) |entry| {
                if (!std.mem.eql(u8, entry.run_id, run_id)) return error.ReadFailed;
                if (history.cursor) |prior| if (entry.seq <= prior) return error.ReadFailed;
                if (entry.seq > end) break;
                history.cursor = entry.seq;
                try history.observe(arena, allocator, run_id, entry);
            }
            if (!page.has_more or history.cursor == end) break;
            if (page.entries.len == 0) return error.ReadFailed;
        }
        const current = try log.head(run_id);
        if (current.generation != head.generation or current.after_seq != head.after_seq or
            (current.max_seq orelse return error.ReadFailed) < end or history.cursor != end)
            return error.ReadFailed;
        return history;
    }

    fn observe(history: *History, arena: Allocator, allocator: Allocator, run_id: []const u8, entry: journal.Entry) Error!void {
        if (entry.emitted_at_ms > std.math.maxInt(u53)) return error.ReadFailed;
        const parsed = std.json.parseFromSlice(Json, allocator, entry.payload_json, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ReadFailed,
        };
        defer parsed.deinit();
        if (parsed.value == .object) try history.receipt(arena, allocator, run_id, entry, parsed.value.object);
        history.fold.observe(arena, .{
            .event_type = entry.event_type,
            .at = @intCast(entry.emitted_at_ms),
            .seq = entry.seq,
            .payload = parsed.value,
        }) catch |err| return mapPolicyError(err);
    }

    fn receipt(history: *History, arena: Allocator, allocator: Allocator, run_id: []const u8, entry: journal.Entry, payload: std.json.ObjectMap) Error!void {
        const delivered = std.mem.eql(u8, entry.event_type, policy.delivered_event_type);
        const failed = std.mem.eql(u8, entry.event_type, policy.failed_event_type);
        const acknowledged = std.mem.eql(u8, entry.event_type, policy.acknowledged_event_type);
        if (!delivered and !failed and !acknowledged) return;
        const value = payload.get("alertId") orelse return;
        if (value != .string) return;
        const id = value.string;
        _ = identifiers.identifierLength(id) catch return;

        var temporary: std.heap.ArenaAllocator = .init(allocator);
        defer temporary.deinit();
        const scratch = temporary.allocator();
        if (failed) return history.hold(arena, scratch, id, entry.source_id, payload);
        const outcome = if (delivered) "delivered" else "acknowledged";
        const source = try policy.recordSourceId(scratch, id, outcome);
        if (!std.mem.eql(u8, entry.source_id, source)) return;
        const reminder = if (delivered) natural(payload.get("reminder")) else null;
        const current = try history.qualify(scratch, run_id, id, reminder);
        if (delivered) {
            try add(arena, &history.delivered, current);
            try add(arena, &history.paged, try firstIdOf(scratch, current, reminder));
        } else if (payload.get("by")) |by| {
            if (by != .string) return;
            const member = try history.acknowledged.getOrPut(arena, current);
            if (!member.found_existing) member.key_ptr.* = try arena.dupe(u8, current);
            member.value_ptr.* = try arena.dupe(u8, by.string);
        }
    }

    fn hold(history: *History, arena: Allocator, scratch: Allocator, id: []const u8, source: []const u8, payload: std.json.ObjectMap) Error!void {
        const code = payload.get("code") orelse return;
        if (code != .string or std.meta.stringToEnum(@import("alert_sink.zig").FailureCode, code.string) == null) return;
        const final = try std.fmt.allocPrint(scratch, "failed/{s}/final", .{code.string});
        const wait = try std.fmt.allocPrint(scratch, "failed/{s}/wait", .{code.string});
        const next: Hold = if (std.mem.eql(u8, source, try policy.recordSourceId(scratch, id, final)))
            .forever
        else if (std.mem.eql(u8, source, try policy.recordSourceId(scratch, id, wait)))
            .{ .until = natural(payload.get("retryAtMs")) orelse return }
        else
            return;
        if (history.held.get(id)) |prior| {
            if (prior == .forever or (next == .until and prior.until >= next.until)) return;
        }
        try history.held.put(arena, try arena.dupe(u8, id), next);
    }

    fn qualify(history: History, scratch: Allocator, run_id: []const u8, id: []const u8, reminder: ?u53) Error![]const u8 {
        for (history.fold.opened.keys(), history.fold.opened.values()) |condition, open| {
            var legacy: policy.Alert = .{
                .run_id = run_id,
                .condition = condition,
                .since = open.since,
                .fired_at = open.since,
                .reminder = reminder,
                .severity = .warning,
                .coalescing_key = policy.coalescingKey(scratch, run_id, condition) catch |err| return mapPolicyError(err),
            };
            if (!std.mem.eql(u8, id, try policy.alertId(scratch, legacy))) continue;
            legacy.opening = open.opening;
            return policy.alertId(scratch, legacy);
        }
        return id;
    }
};

fn firstIdOf(arena: Allocator, id: []const u8, reminder: ?u53) Allocator.Error![]const u8 {
    const repeat = reminder orelse return id;
    const ending = try std.fmt.allocPrint(arena, ":r{d}", .{repeat});
    return if (std.mem.endsWith(u8, id, ending)) id[0 .. id.len - ending.len] else id;
}

fn add(allocator: Allocator, set: *Set, value: []const u8) Allocator.Error!void {
    if (set.contains(value)) return;
    try set.put(allocator, try allocator.dupe(u8, value), {});
}

fn natural(raw: ?Json) ?u53 {
    const value = raw orelse return null;
    if (value != .integer) return null;
    return std.math.cast(u53, value.integer);
}

pub fn mapPolicyError(err: policy.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidPolicy, error.InvalidText => error.NotificationInvalid,
    };
}
