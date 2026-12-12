//! Reads a bounded journal cut and qualifies every recorded delivery by source.
const std = @import("std");
const journal = @import("../journal.zig");
const identifiers = @import("../journal/model.zig");
const policy = @import("alert_policy.zig");
const model = @import("model.zig");
const transactions = @import("store.zig");
const fold_cache = @import("fold_cache.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = model.Error;
const Set = std.StringHashMapUnmanaged(void);
pub const Hold = union(enum) { forever, until: u53 };

const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    stamp: transactions.History,
    state: History,

    fn init(allocator: Allocator, stamp: transactions.History, rules: policy.Policy) Error!Snapshot {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const fold = policy.Fold.init(arena.allocator(), rules) catch |err| return mapPolicyError(err);
        return .{ .arena = arena, .stamp = stamp, .state = .{ .fold = fold } };
    }

    pub fn deinit(snapshot: *Snapshot) void {
        snapshot.arena.deinit();
        snapshot.* = undefined;
    }
};

pub const Cache = struct {
    folds: fold_cache.Retention(Snapshot),
    rules: policy.Policy,

    /// Rule and detector storage is borrowed and immutable for the cache's lifetime.
    pub fn init(allocator: Allocator, io: std.Io, store: transactions.Store, rules: policy.Policy, runs: usize, retained_bytes: usize) Allocator.Error!Cache {
        return .{ .folds = try .init(allocator, io, store, runs, retained_bytes), .rules = rules };
    }

    pub fn deinit(cache: *Cache) void {
        cache.folds.deinit();
        cache.* = undefined;
    }
};

/// One journal transaction authority for both observation and receipt readback.
pub const Backend = struct {
    store: transactions.Store,
    watched: ?*Cache = null,

    pub fn load(backend: Backend, allocator: Allocator, rules: policy.Policy, run_id: []const u8) Error!Observation {
        var cache = backend.watched;
        if (cache) |watched| {
            if (!watched.folds.serves(backend.store) or !std.meta.eql(watched.rules, rules)) cache = null;
        }
        var operation: Load = .{
            .allocator = allocator,
            .rules = rules,
            .run_id = run_id,
            .cache = cache,
        };
        errdefer operation.discard();
        try backend.store.transact(backend.store.context, .{ .context = &operation, .run = Load.run });
        return operation.result orelse error.ReadFailed;
    }
};

/// One caller owns a checked-out fold. The view borrows this observation.
pub const Observation = struct {
    snapshot: Snapshot,
    publish_into: ?*Cache,
    run_id: []const u8,

    pub fn loadPlain(allocator: Allocator, log: journal.Journal, rules: policy.Policy, run_id: []const u8) Error!Observation {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const state = try History.load(arena.allocator(), allocator, log, rules, run_id);
        return .{ .snapshot = .{ .arena = arena, .stamp = .{}, .state = state }, .publish_into = null, .run_id = run_id };
    }

    pub fn read(observation: *const Observation) History {
        return observation.snapshot.state;
    }

    /// Release after copying any values returned to an independent lifetime.
    pub fn release(observation: *Observation) void {
        if (observation.publish_into) |cache| {
            cache.folds.publish(observation.run_id, observation.snapshot);
        } else observation.snapshot.deinit();
        observation.* = undefined;
    }
};

const Load = struct {
    allocator: Allocator,
    rules: policy.Policy,
    run_id: []const u8,
    cache: ?*Cache,
    result: ?Observation = null,

    fn discard(load: *Load) void {
        if (load.result) |*result| result.snapshot.deinit();
        load.result = null;
    }

    fn run(context: *anyopaque, session: transactions.Session) Error!void {
        const load: *Load = @ptrCast(@alignCast(context));
        load.discard();
        const stamp = if (session.history) |head| try head(session.context, load.run_id) else null;
        if (stamp) |current| if (current.compacted != null) return error.Compacted;
        const cache = if (stamp != null) load.cache else null;
        const allocator = if (cache) |watched| watched.folds.allocator else load.allocator;
        const saved = if (cache) |watched| watched.folds.take(load.run_id, stamp.?) else null;
        var snapshot = saved orelse try Snapshot.init(allocator, stamp orelse .{}, load.rules);
        errdefer snapshot.deinit();
        const arena = snapshot.arena.allocator();
        while (true) {
            var page = try session.entries(session.context, load.allocator, .{ .run_id = load.run_id, .after = snapshot.state.cursor, .limit = 512 });
            defer page.deinit();
            for (page.entries) |entry| {
                const next = if (snapshot.state.cursor) |prior| prior + 1 else 0;
                if (entry.seq != next or entry.seq > journal.max_sequence or !std.mem.eql(u8, entry.run_id, load.run_id))
                    return error.ReadFailed;
                snapshot.state.cursor = entry.seq;
                try snapshot.state.observe(arena, load.allocator, load.run_id, entry);
            }
            if (!page.has_more) break;
            if (page.entries.len == 0) return error.ReadFailed;
        }
        load.result = .{ .snapshot = snapshot, .publish_into = cache, .run_id = load.run_id };
    }
};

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
