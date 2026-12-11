//! Global Control Watch by bounded durable paging of visible partitions.
const std = @import("std");
const read = @import("read.zig");
const protocol = @import("protocol.zig");
const watch = @import("watch.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const inventory_size = 100;
const max_partitions = 100_000;

pub const PlanInventory = struct {
    context: *const anyopaque,
    order: enum { plan_id, row_id } = .plan_id,
    /// Return ordered IDs after the key and through the pinned high water.
    /// The first page selects the high water with the rows it observed.
    page: *const fn (*const anyopaque, Allocator, Io, PlanQuery) read.CatalogError!PlanPage,
};

pub const PlanQuery = struct { after: ?[]const u8, through: ?[]const u8, limit: usize };
pub const PlanPage = struct { ids: []const []const u8, has_more: bool, through: ?[]const u8, next: ?[]const u8 = null };

pub const Stream = struct {
    allocator: Allocator,
    service: watch.Service,
    access: protocol.Access,
    actor_id: []u8,
    actor_kind: []u8,
    follow: bool,
    active: ?watch.Stream = null,
    page_memory: std.heap.ArenaAllocator,
    keys: []const []const u8 = &.{},
    next_key: usize = 0,
    more: bool = true,
    phase: Phase,
    after_run: ?protocol.Key = null,
    after_run_id: ?[]u8 = null,
    run_ceiling: ?protocol.Key = null,
    ceiling_id: ?[]u8 = null,
    after_plan: ?[]u8 = null,
    plan_ceiling: ?[]u8 = null,
    cursors: std.StringHashMapUnmanaged(watch.Cursor) = .empty,
    visited: usize = 0,
    next_round: ?Io.Clock.Timestamp = null,
    ended: bool = false,

    const Phase = enum { plans, runs, complete };

    pub fn init(allocator: Allocator, service: watch.Service, access: protocol.Access, follow: bool) Allocator.Error!*Stream {
        const stream = try allocator.create(Stream);
        errdefer allocator.destroy(stream);
        const actor_id = try allocator.dupe(u8, access.principal.actor.id);
        errdefer allocator.free(actor_id);
        const actor_kind = try allocator.dupe(u8, access.principal.actor.kind);
        var principal = access;
        principal.principal.actor = .{ .id = actor_id, .kind = actor_kind };
        stream.* = .{
            .allocator = allocator,
            .service = service,
            .access = principal,
            .actor_id = actor_id,
            .actor_kind = actor_kind,
            .follow = follow,
            .page_memory = .init(allocator),
            .phase = if (access.sees_all_runs and service.plans != null) .plans else .runs,
        };
        return stream;
    }

    pub fn deinit(stream: *Stream) void {
        const allocator = stream.allocator;
        if (stream.active) |*active| active.deinit();
        stream.dropInventory();
        stream.page_memory.deinit();
        var keys = stream.cursors.keyIterator();
        while (keys.next()) |key| allocator.free(key.*);
        stream.cursors.deinit(allocator);
        allocator.free(stream.actor_id);
        allocator.free(stream.actor_kind);
        allocator.destroy(stream);
    }

    fn dropInventory(stream: *Stream) void {
        if (stream.after_run_id) |key| stream.allocator.free(key);
        if (stream.ceiling_id) |key| stream.allocator.free(key);
        if (stream.after_plan) |key| stream.allocator.free(key);
        if (stream.plan_ceiling) |key| stream.allocator.free(key);
        stream.after_run_id = null;
        stream.after_run = null;
        stream.run_ceiling = null;
        stream.ceiling_id = null;
        stream.after_plan = null;
        stream.plan_ceiling = null;
    }

    fn reset(stream: *Stream) void {
        stream.dropInventory();
        _ = stream.page_memory.reset(.free_all);
        stream.keys = &.{};
        stream.next_key = 0;
        stream.more = true;
        stream.phase = if (stream.access.sees_all_runs and stream.service.plans != null) .plans else .runs;
        stream.visited = 0;
        stream.next_round = null;
    }

    pub fn next(stream: *Stream, timeout: Io.Timeout) watch.HostError!watch.Step {
        const io = stream.service.source.io;
        const deadline = timeout.toDeadline(io);
        while (!stream.ended) {
            try io.checkCancel();
            if (deadline == .deadline and remaining(io, deadline.deadline) <= 0) return .timeout;
            if (stream.active) |*active| {
                switch (try active.next(deadline)) {
                    .timeout => return .timeout,
                    .done => {
                        active.deinit();
                        stream.active = null;
                    },
                    .fail => |fault| return stream.stop(fault),
                    .event => |event| {
                        if (stream.follow) {
                            if (!try stream.remember(active.run_id, event.cursor))
                                return stream.stop(.{ .Unavailable = "global watch partition limit" });
                        }
                        return .{ .event = event };
                    },
                }
                continue;
            }
            if (stream.next_key < stream.keys.len) {
                const partition = stream.keys[stream.next_key];
                stream.next_key += 1;
                const opened = try stream.service.open(stream.allocator, stream.access, .{
                    .run_id = partition,
                    .follow = false,
                    .after_cursor = stream.cursors.get(partition),
                });
                switch (opened) {
                    .stream => |active| stream.active = active,
                    .fail => |fault| switch (fault) {
                        .RunNotFound => {},
                        else => return stream.stop(fault),
                    },
                }
                continue;
            }
            stream.loadPage() catch |err| switch (err) {
                error.PersistenceFailed => return stream.stop(.{ .PersistenceError = if (stream.access.sees_all_runs) .read_failed else null }),
                else => |host| return host,
            };
            if (stream.phase != .complete) continue;
            if (!stream.follow) {
                stream.ended = true;
                return .done;
            }
            const poll_at = stream.next_round orelse at: {
                const interval = Io.Duration.fromMilliseconds(@intCast(stream.service.global_interval_ms));
                const wake = Io.Clock.Timestamp.fromNow(io, .{ .raw = interval, .clock = .awake });
                stream.next_round = wake;
                break :at wake;
            };
            if (remaining(io, poll_at) > 0) {
                const cutoff = if (deadline == .deadline and remaining(io, deadline.deadline) < remaining(io, poll_at))
                    deadline.deadline
                else
                    poll_at;
                try cutoff.wait(io);
            }
            if (remaining(io, poll_at) <= 0) stream.reset();
        }
        return .done;
    }

    fn remember(stream: *Stream, partition: []const u8, cursor: watch.Cursor) Allocator.Error!bool {
        if (stream.cursors.getPtr(partition)) |stored| {
            stored.* = cursor;
            return true;
        }
        if (stream.cursors.count() == max_partitions) return false;
        const owned = try stream.allocator.dupe(u8, partition);
        errdefer stream.allocator.free(owned);
        try stream.cursors.put(stream.allocator, owned, cursor);
        return true;
    }

    fn stop(stream: *Stream, failure: watch.Fault) watch.Step {
        stream.ended = true;
        return .{ .fail = failure };
    }

    fn loadPage(stream: *Stream) read.CatalogError!void {
        _ = stream.page_memory.reset(.free_all);
        stream.keys = &.{};
        stream.next_key = 0;
        if (!stream.more) {
            stream.phase = switch (stream.phase) {
                .plans => .runs,
                .runs, .complete => .complete,
            };
            stream.more = true;
        }
        const arena = stream.page_memory.allocator();
        switch (stream.phase) {
            .plans => try stream.loadPlans(arena),
            .runs => try stream.loadRuns(arena),
            .complete => {},
        }
    }

    fn loadPlans(stream: *Stream, arena: Allocator) read.CatalogError!void {
        const port = stream.service.plans orelse return error.PersistenceFailed;
        const page = try port.page(port.context, arena, stream.service.source.io, .{
            .after = stream.after_plan,
            .through = stream.plan_ceiling,
            .limit = inventory_size,
        });
        try stream.checkPage(page.ids.len, page.has_more);
        if (page.ids.len == 0) {
            stream.more = false;
            return;
        }
        const through = page.through orelse return error.PersistenceFailed;
        if (through.len == 0 or through.len > 4096) return error.PersistenceFailed;
        if (stream.plan_ceiling) |old| {
            if (!std.mem.eql(u8, old, through)) return error.PersistenceFailed;
        } else stream.plan_ceiling = try stream.allocator.dupe(u8, through);
        const keys = try arena.alloc([]const u8, page.ids.len);
        var prior: ?[]const u8 = stream.after_plan;
        for (page.ids, keys) |id, *partition| {
            if (id.len == 0 or id.len > 4096) return error.PersistenceFailed;
            if (port.order == .plan_id) {
                if (prior) |value| if (std.mem.order(u8, value, id) != .lt) return error.PersistenceFailed;
                if (std.mem.order(u8, id, through) == .gt) return error.PersistenceFailed;
            }
            prior = id;
            partition.* = try std.mem.concat(arena, u8, &.{ "plan:", id });
        }
        if (page.has_more) {
            const position = switch (port.order) {
                .plan_id => page.ids[page.ids.len - 1],
                .row_id => page.next orelse return error.PersistenceFailed,
            };
            if (port.order == .row_id) {
                const id = try rowId(position);
                const limit = try rowId(through);
                if (id >= limit) return error.PersistenceFailed;
                if (stream.after_plan) |old| if (id <= try rowId(old)) return error.PersistenceFailed;
            }
            const key = try stream.allocator.dupe(u8, position);
            if (stream.after_plan) |old| stream.allocator.free(old);
            stream.after_plan = key;
        }
        stream.keys = keys;
        stream.more = page.has_more;
    }

    fn loadRuns(stream: *Stream, arena: Allocator) read.CatalogError!void {
        const port = stream.service.catalog;
        const actor = stream.access.principal.actor;
        const launcher: ?protocol.Launcher = if (stream.access.sees_all_runs) null else .{ .id = actor.id, .kind = actor.kind };
        if (stream.run_ceiling == null) {
            const edge = try port.scan(port.context, arena, stream.service.source.io, .{
                .after = null,
                .order = .newest,
                .launcher = launcher,
                .since = null,
                .until = null,
                .limit = 1,
            });
            if (edge.entries.len > 1 or (edge.entries.len == 0 and edge.has_more)) return error.PersistenceFailed;
            if (edge.entries.len == 0) {
                stream.more = false;
                return;
            }
            var key = edge.entries[0].key;
            if (!key.valid()) return error.PersistenceFailed;
            const id = try stream.allocator.dupe(u8, key.runId);
            key.runId = id;
            stream.ceiling_id = id;
            stream.run_ceiling = key;
        }
        const ceiling = stream.run_ceiling orelse return error.PersistenceFailed;
        const page = try port.scan(port.context, arena, stream.service.source.io, .{
            .after = stream.after_run,
            .order = .oldest,
            .launcher = launcher,
            .since = null,
            .until = null,
            .limit = inventory_size,
        });
        try stream.checkPage(page.entries.len, page.has_more);
        const keys = try arena.alloc([]const u8, page.entries.len);
        var count: usize = 0;
        var more = page.has_more;
        var prior = stream.after_run;
        for (page.entries) |row| {
            if (!row.key.valid()) return error.PersistenceFailed;
            if (prior) |key| if (key.compare(row.key, .oldest) != .lt) return error.PersistenceFailed;
            if (ceiling.compare(row.key, .oldest) == .lt) {
                more = false;
                break;
            }
            prior = row.key;
            if (launcher) |scope| {
                if (!scope.admits(row.launched_by) or std.mem.startsWith(u8, row.key.runId, "plan:")) continue;
            }
            keys[count] = row.key.runId;
            count += 1;
        }
        if (page.entries.len != 0 and more) {
            var key = page.entries[page.entries.len - 1].key;
            const id = try stream.allocator.dupe(u8, key.runId);
            if (stream.after_run_id) |old| stream.allocator.free(old);
            key.runId = id;
            stream.after_run_id = id;
            stream.after_run = key;
        }
        stream.keys = keys[0..count];
        stream.more = more;
    }

    fn checkPage(stream: *Stream, count: usize, more: bool) read.CatalogError!void {
        if (count > inventory_size or (count == 0 and more) or count > max_partitions - stream.visited)
            return error.PersistenceFailed;
        stream.visited += count;
    }
};

fn remaining(io: Io, time: Io.Clock.Timestamp) i96 {
    return time.durationFromNow(io).raw.nanoseconds;
}

fn rowId(value: []const u8) read.CatalogError!u64 {
    if (value.len == 0 or value.len > 16) return error.PersistenceFailed;
    for (value) |digit| if (!std.ascii.isDigit(digit)) return error.PersistenceFailed;
    const position = std.fmt.parseInt(u64, value, 10) catch return error.PersistenceFailed;
    if (position > protocol.max_safe_integer) return error.PersistenceFailed;
    return position;
}
