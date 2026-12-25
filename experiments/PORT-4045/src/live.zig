//! An in-memory columnar projection of every run, refreshed by revision.
//!
//! It needs no schema change: each native row already carries a revision that
//! its writers compare and increment on every commit, and no writer deletes rows. A
//! refresh compares revisions inside one read snapshot and decodes the rows
//! that moved. Queries scan the columns. Listings pass the selected keys to
//! the original ReadService, which re-reads and re-checks each durable row.
const std = @import("std");
const smithers = @import("smithers");
const cause = @import("cause.zig");
const filter = @import("filter.zig");
const State = @import("state.zig").State;
const database = smithers.database;
const protocol = smithers.control.protocol;
const read = smithers.control.read;
const run_store = smithers.run_store;
const Allocator = std.mem.Allocator;
const Filter = filter.Filter;
const Board = filter.Board;
const none = std.math.maxInt(u32);
const range = " FROM smithers_native_state NOT INDEXED WHERE id >= 'run-store/' AND id < 'run-store0' ";
const address_prefix = "run-store/".len;

pub const Change = struct { slot: u32, before: ?filter.Status };

const Slot = struct {
    row: i64,
    revision: i64,
    /// Half of the row's SHA-256 address. It detects renumbered rows.
    address: [32]u8,
    created: u64,
    sequence: u64,
    run_id: []const u8,
    /// Index into `names`, or `none` when the row's flow cannot be read.
    flow: u32,
    cause: u32,
    actor: u32,
    source: u1,
    status: ?filter.Status,
};

pub const Projection = struct {
    allocator: Allocator,
    state: *State,
    strings: std.heap.ArenaAllocator,
    names: std.StringArrayHashMapUnmanaged(void) = .empty,
    actors: std.ArrayList(run_store.LaunchActor) = .empty,
    slots: std.MultiArrayList(Slot) = .empty,
    /// Slots whose content moved in the last refresh.
    changes: std.ArrayList(Change) = .empty,
    stale: std.ArrayList(u32) = .empty,
    version: ?i64 = null,
    decoded: u64 = 0,
    rebuilds: u64 = 0,

    pub fn init(allocator: Allocator, state: *State) Projection {
        return .{ .allocator = allocator, .state = state, .strings = .init(allocator) };
    }

    pub fn deinit(projection: *Projection) void {
        const allocator = projection.allocator;
        projection.names.deinit(allocator);
        projection.actors.deinit(allocator);
        projection.slots.deinit(allocator);
        projection.changes.deinit(allocator);
        projection.stale.deinit(allocator);
        projection.strings.deinit();
        projection.* = undefined;
    }

    fn clear(projection: *Projection) void {
        const allocator = projection.allocator;
        const state = projection.state;
        const rebuilds = projection.rebuilds;
        projection.deinit();
        projection.* = .init(allocator, state);
        projection.rebuilds = rebuilds + 1;
    }

    /// The caller holds a read transaction, so the projection and any later
    /// read in that transaction describe one database snapshot.
    pub fn refresh(projection: *Projection) database.DatabaseError!void {
        projection.changes.clearRetainingCapacity();
        const version = try projection.state.integer("PRAGMA data_version");
        if (projection.version == version) return;
        // A failure below leaves an unknown mix, so the next refresh starts over.
        errdefer projection.clear();
        var retried = false;
        while (true) {
            var pass: Pass = .{ .projection = projection };
            projection.stale.clearRetainingCapacity();
            if (projection.slots.len != 0) {
                const last = projection.slots.items(.row)[projection.slots.len - 1];
                try projection.state.writer.query("SELECT rowid, id, revision" ++ range ++ "AND rowid <= ?1 ORDER BY rowid", &.{.{ .integer = last }}, .{ .context = &pass, .row = Pass.compare });
            }
            if (pass.renumbered or pass.next != projection.slots.len) {
                if (retried) return error.Schema;
                retried = true;
                projection.clear();
                continue;
            }
            break;
        }
        var decoder: Decoder = .{ .projection = projection, .scratch = .init(projection.allocator) };
        defer decoder.scratch.deinit();
        for (projection.stale.items) |slot| {
            decoder.slot = slot;
            const row = projection.slots.items(.row)[slot];
            try projection.state.writer.query("SELECT rowid, id, revision, payload FROM smithers_native_state WHERE rowid = ?1", &.{.{ .integer = row }}, .{ .context = &decoder, .row = Decoder.collect });
        }
        decoder.slot = null;
        const last: i64 = if (projection.slots.len == 0) std.math.minInt(i64) else projection.slots.items(.row)[projection.slots.len - 1];
        try projection.state.writer.query("SELECT rowid, id, revision, payload" ++ range ++ "AND rowid > ?1 ORDER BY rowid", &.{.{ .integer = last }}, .{ .context = &decoder, .row = Decoder.collect });
        projection.version = version;
    }

    const Pass = struct {
        projection: *Projection,
        next: usize = 0,
        renumbered: bool = false,

        fn compare(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
            const pass: *Pass = @ptrCast(@alignCast(context.?));
            if (pass.renumbered) return;
            const slots = pass.projection.slots.slice();
            const address = try addressOf(fields[1]);
            if (pass.next == slots.len or slots.items(.row)[pass.next] != fields[0].value.integer or
                !std.mem.eql(u8, &slots.items(.address)[pass.next], address) or fields[2].value != .integer)
            {
                pass.renumbered = true;
                return;
            }
            if (slots.items(.revision)[pass.next] != fields[2].value.integer)
                try pass.projection.stale.append(pass.projection.allocator, @intCast(pass.next));
            pass.next += 1;
        }
    };

    const Decoder = struct {
        projection: *Projection,
        scratch: std.heap.ArenaAllocator,
        slot: ?u32 = null,

        fn collect(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
            const decoder: *Decoder = @ptrCast(@alignCast(context.?));
            const projection = decoder.projection;
            _ = decoder.scratch.reset(.retain_capacity);
            const payload = switch (fields[3].value) {
                .blob, .text => |bytes| bytes,
                else => return error.Schema,
            };
            if (fields[2].value != .integer) return error.Schema;
            var slot = try projection.decode(decoder.scratch.allocator(), fields[1].value.text, payload);
            slot.row = fields[0].value.integer;
            slot.revision = fields[2].value.integer;
            slot.address = (try addressOf(fields[1])).*;
            projection.decoded += 1;
            if (decoder.slot) |index| {
                const old = projection.slots.get(index);
                if (std.mem.eql(u8, old.run_id, slot.run_id)) slot.run_id = old.run_id else slot.run_id = try projection.strings.allocator().dupe(u8, slot.run_id);
                projection.slots.set(index, slot);
                try projection.changes.append(projection.allocator, .{ .slot = index, .before = old.status });
            } else {
                slot.run_id = try projection.strings.allocator().dupe(u8, slot.run_id);
                const index: u32 = @intCast(projection.slots.len);
                try projection.slots.append(projection.allocator, slot);
                if (projection.version != null)
                    try projection.changes.append(projection.allocator, .{ .slot = index, .before = null });
            }
        }
    };

    /// `run_id` in the result borrows the scratch arena.
    fn decode(projection: *Projection, scratch: Allocator, id: []const u8, payload: []const u8) database.DatabaseError!Slot {
        const Head = struct { runId: []const u8, createdAtMs: i64, launch: ?run_store.Launch = null };
        const row = std.json.parseFromSliceLeaky(run_store.RunRow, scratch, payload, .{}) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            // Keep the row visible as unreadable when its listing key survives.
            const head = std.json.parseFromSliceLeaky(Head, scratch, payload, .{ .ignore_unknown_fields = true }) catch |reason|
                return if (reason == error.OutOfMemory) error.OutOfMemory else error.Schema;
            return projection.place(id, head);
        };
        var slot = try projection.place(id, .{ .runId = row.runId, .createdAtMs = row.createdAtMs, .launch = row.launch });
        slot.status = switch (row.snapshot.status) {
            .pending => .accepted,
            .running => .running,
            .suspended => if (row.waiting != null and std.mem.eql(u8, row.waiting.?.reason, "approval")) .@"waiting-approval" else .parked,
            .completed => .completed,
            .failed => .failed,
            .cancelled => .cancelled,
        };
        const Body = struct { flowId: ?[]const u8 = null, flowName: ?[]const u8 = null, failure: ?std.json.Value = null };
        const body = std.json.parseFromSliceLeaky(Body, scratch, row.stateJson, .{ .ignore_unknown_fields = true }) catch |err|
            return if (err == error.OutOfMemory) error.OutOfMemory else slot;
        const flow = body.flowId orelse body.flowName orelse return slot;
        slot.flow = try projection.intern(flow);
        if (slot.status == .failed) slot.cause = try projection.intern(try cause.label(scratch, body.failure orelse .null));
        return slot;
    }

    fn place(projection: *Projection, id: []const u8, head: anytype) database.DatabaseError!Slot {
        const address = run_store.storageKey(.standard, head.runId) catch return error.Schema;
        if (head.createdAtMs < 0 or !std.mem.eql(u8, id, &address)) return error.Schema;
        const launch: ?run_store.Launch = head.launch;
        return .{
            .row = 0,
            .revision = 0,
            .address = undefined,
            .created = @intCast(head.createdAtMs),
            .sequence = if (launch) |value| value.sequence else 0,
            .run_id = head.runId,
            .flow = none,
            .cause = none,
            .actor = if (launch) |value| (if (value.actor) |actor| try projection.internActor(actor) else none) else none,
            .source = @intFromBool(launch == null),
            .status = null,
        };
    }

    fn intern(projection: *Projection, text: []const u8) Allocator.Error!u32 {
        const entry = try projection.names.getOrPut(projection.allocator, text);
        if (!entry.found_existing) entry.key_ptr.* = projection.strings.allocator().dupe(u8, text) catch |err| {
            projection.names.swapRemoveAt(entry.index);
            return err;
        };
        return @intCast(entry.index);
    }

    fn internActor(projection: *Projection, actor: run_store.LaunchActor) Allocator.Error!u32 {
        for (projection.actors.items, 0..) |known, i| {
            if (std.mem.eql(u8, known.id, actor.id) and std.mem.eql(u8, known.kind, actor.kind)) return @intCast(i);
        }
        const strings = projection.strings.allocator();
        try projection.actors.append(projection.allocator, .{ .id = try strings.dupe(u8, actor.id), .kind = try strings.dupe(u8, actor.kind) });
        return @intCast(projection.actors.items.len - 1);
    }

    pub fn name(projection: *const Projection, index: u32) ?[]const u8 {
        return if (index == none) null else projection.names.keys()[index];
    }

    /// Unreadable fields match every filter. The original reader then refuses
    /// the row, so damage is reported instead of hidden.
    const Matcher = struct {
        slots: std.MultiArrayList(Slot).Slice,
        wanted: Filter,
        flow: ?u32,

        fn window(matcher: *const Matcher, i: usize) bool {
            const created: f64 = @floatFromInt(matcher.slots.items(.created)[i]);
            if (matcher.wanted.since) |limit| if (created < limit) return false;
            if (matcher.wanted.until) |limit| if (created >= limit) return false;
            return true;
        }

        fn text(matcher: *const Matcher, i: usize) bool {
            if (matcher.wanted.status) |status| {
                if ((matcher.slots.items(.status)[i] orelse status) != status) return false;
            }
            if (matcher.wanted.flow != null) {
                const flow = matcher.slots.items(.flow)[i];
                if (flow != none and flow != matcher.flow) return false;
            }
            return true;
        }

        fn readable(matcher: *const Matcher, i: usize) bool {
            return matcher.slots.items(.status)[i] != null and matcher.slots.items(.flow)[i] != none;
        }

        fn key(matcher: *const Matcher, i: usize) protocol.Key {
            return .{
                .source = matcher.slots.items(.source)[i],
                .sequence = matcher.slots.items(.sequence)[i],
                .createdAt = matcher.slots.items(.created)[i],
                .runId = matcher.slots.items(.run_id)[i],
            };
        }
    };

    fn select(projection: *const Projection, wanted: Filter) Matcher {
        const flow: ?u32 = if (wanted.flow) |text| (if (projection.names.getIndex(text)) |i| @intCast(i) else null) else null;
        return .{ .slots = projection.slots.slice(), .wanted = wanted, .flow = flow };
    }

    pub fn count(projection: *const Projection, wanted: Filter) filter.CatalogError!u64 {
        if (wanted.impossible) return 0;
        const chosen = projection.select(wanted);
        var total: u64 = 0;
        for (0..chosen.slots.len) |i| {
            if (!chosen.window(i) or !chosen.text(i)) continue;
            if (!chosen.readable(i)) return error.PersistenceFailed;
            total += 1;
        }
        return total;
    }

    /// A page of matching keys. `has_more` follows the original catalog, which
    /// reports rows remaining in the time window even when none would match.
    pub fn page(projection: *const Projection, arena: Allocator, wanted: Filter, query: read.Query) filter.CatalogError!read.Page {
        if (wanted.impossible) return .{ .entries = &.{}, .has_more = false };
        const chosen = projection.select(wanted);
        const best = try arena.alloc(protocol.Key, query.limit + 1);
        const slots = try arena.alloc(u32, query.limit + 1);
        var held: usize = 0;
        var final: ?protocol.Key = null;
        for (0..chosen.slots.len) |i| {
            if (!chosen.window(i)) continue;
            const key = chosen.key(i);
            if (query.after) |after| if (after.compare(key, query.order) != .lt) continue;
            if (final == null or final.?.compare(key, query.order) == .lt) final = key;
            if (!chosen.text(i)) continue;
            if (held == query.limit and best[held - 1].compare(key, query.order) == .lt) continue;
            var low: usize = 0;
            var high = held;
            while (low < high) {
                const middle = (low + high) / 2;
                if (best[middle].compare(key, query.order) == .lt) low = middle + 1 else high = middle;
            }
            @memmove(best[low + 1 .. held + 1], best[low..held]);
            @memmove(slots[low + 1 .. held + 1], slots[low..held]);
            best[low] = key;
            slots[low] = @intCast(i);
            held = @min(held + 1, query.limit);
        }
        const entries = try arena.alloc(read.Entry, held);
        for (entries, best[0..held], slots[0..held]) |*entry, key, slot| {
            const actor = chosen.slots.items(.actor)[slot];
            entry.* = .{ .key = key, .launched_by = if (actor == none) null else projection.actors.items[actor] };
        }
        return .{
            .entries = entries,
            .has_more = held == query.limit and best[held - 1].compare(final.?, query.order) == .lt,
        };
    }

    pub fn board(projection: *const Projection, arena: Allocator) Allocator.Error!Board {
        const slots = projection.slots.slice();
        const width = projection.names.count();
        const flows = try arena.alloc(filter.Counts, width);
        @memset(flows, @splat(0));
        const Group = struct { runs: u64 = 0, latest: u32 = none };
        const groups = try arena.alloc(Group, width);
        @memset(groups, .{});
        // One bit per (cause, flow), so a cause can report how far it spreads.
        var spread: std.AutoHashMapUnmanaged(u64, void) = .empty;
        const chosen = projection.select(.{});
        var result: Board = .{ .runs = slots.len };
        var waits: [Board.top_waits + 1]u32 = undefined;
        var waiting: usize = 0;
        for (slots.items(.status), slots.items(.flow), slots.items(.cause), 0..) |maybe, flow, why, i| {
            const status = maybe orelse {
                result.unreadable += 1;
                continue;
            };
            if (flow == none) {
                result.unreadable += 1;
                continue;
            }
            result.statuses[@backingInt(status)] += 1;
            flows[flow][@backingInt(status)] += 1;
            if (status == .failed) {
                const group = &groups[why];
                group.runs += 1;
                if (group.latest == none or chosen.key(group.latest).compare(chosen.key(i), .oldest) == .lt) group.latest = @intCast(i);
                try spread.put(arena, @as(u64, why) << 32 | flow, {});
            } else if (status == .@"waiting-approval") {
                var at = waiting;
                while (at > 0 and chosen.key(i).compare(chosen.key(waits[at - 1]), .oldest) == .lt) : (at -= 1) waits[at] = waits[at - 1];
                waits[at] = @intCast(i);
                waiting = @min(waiting + 1, Board.top_waits);
            }
        }
        var lines: std.ArrayList(Board.FlowLine) = .empty;
        var causes: std.ArrayList(Board.CauseLine) = .empty;
        const reach = try arena.alloc(u64, width);
        @memset(reach, 0);
        var pairs = spread.keyIterator();
        while (pairs.next()) |pair| reach[@intCast(pair.* >> 32)] += 1;
        for (projection.names.keys(), flows, groups, reach) |text, counts, group, flows_hit| {
            var any: u64 = 0;
            for (counts) |n| any += n;
            if (any != 0) try lines.append(arena, .{ .flowId = text, .counts = counts });
            if (group.runs != 0) try causes.append(arena, .{ .cause = text, .runs = group.runs, .flows = flows_hit, .latestRunId = slots.items(.run_id)[group.latest] });
        }
        std.mem.sort(Board.FlowLine, lines.items, {}, Board.flowBefore);
        std.mem.sort(Board.CauseLine, causes.items, {}, Board.causeBefore);
        const oldest = try arena.alloc(Board.Wait, waiting);
        for (oldest, waits[0..waiting]) |*wait, slot| wait.* = .{
            .runId = slots.items(.run_id)[slot],
            .flowId = projection.name(slots.items(.flow)[slot]).?,
            .createdAt = slots.items(.created)[slot],
        };
        result.flows = lines.items;
        result.causes = causes.items[0..@min(causes.items.len, Board.top_causes)];
        result.waiting = oldest;
        return result;
    }
};

fn addressOf(field: database.Field) database.DatabaseError!*const [32]u8 {
    if (field.value != .text or field.value.text.len != address_prefix + 64) return error.Schema;
    return field.value.text[address_prefix..][0..32];
}
