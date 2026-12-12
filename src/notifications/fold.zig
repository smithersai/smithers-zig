//! Derives pending notifications and admission identities from journal order.
const std = @import("std");
const journal = @import("../journal.zig");
const model = @import("model.zig");
const json = @import("../rpc/json.zig");
const wire = @import("wire.zig");
const Session = @import("store.zig").Session;

const Allocator = std.mem.Allocator;
const Error = model.Error;
const Notification = model.Notification;
const eql = std.mem.eql;

pub const Committed = struct {
    seq: journal.Seq,
    version: ?u64,
    decision: model.AdmissionDecision,
    fingerprint: ?[]const u8,
    identity_fingerprint: ?[]const u8,
};

pub const Pending = struct {
    id: []const u8,
    lineage: []const u8,
    coalesce: ?[]const u8,
    delivery: model.Delivery,
    at_boundary: bool,
    outside_change: bool,
    seq: journal.Seq,
    chain_message: bool = false,

    fn matchesKey(item: Pending, lineage: []const u8, key: []const u8) bool {
        return if (item.coalesce) |existing| eql(u8, item.lineage, lineage) and eql(u8, existing, key) else false;
    }
};

pub const State = struct {
    admissions: std.StringHashMapUnmanaged(Committed) = .empty,
    promotions: std.StringHashMapUnmanaged(journal.Seq) = .empty,
    pending: std.ArrayList(Pending) = .empty,
    cursor: ?journal.Seq = null,

    pub fn load(arena: Allocator, scratch: Allocator, session: Session, run_id: []const u8) Error!State {
        var state: State = .{};
        try state.extend(arena, scratch, session, run_id);
        return state;
    }

    pub fn extend(state: *State, arena: Allocator, scratch: Allocator, session: Session, run_id: []const u8) Error!void {
        while (true) {
            var page = try session.entries(session.context, scratch, .{
                .run_id = run_id,
                .after = state.cursor,
                .event_types = &wire.types,
                .limit = 512,
            });
            defer page.deinit();
            for (page.entries) |row| {
                if (!eql(u8, row.run_id, run_id)) return error.ReadFailed;
                if (state.cursor) |last| if (row.seq <= last) return error.ReadFailed;
                state.cursor = row.seq;
                var body: std.heap.ArenaAllocator = .init(scratch);
                defer body.deinit();
                const event = (try wire.fromEntry(body.allocator(), row)) orelse continue;
                switch (event) {
                    .admitted => |admitted| try state.recordAdmission(arena, admitted, row.seq),
                    .promoted => |promoted| try state.recordPromotion(arena, promoted, row.seq),
                }
            }
            if (!page.has_more) return;
            if (page.entries.len == 0) return error.ReadFailed;
        }
    }

    fn recordAdmission(state: *State, arena: Allocator, event: wire.Admitted, seq: journal.Seq) Error!void {
        const notification = event.notification;
        const seen = try state.admissions.getOrPut(arena, notification.id);
        if (!seen.found_existing) seen.key_ptr.* = try arena.dupe(u8, notification.id);
        seen.value_ptr.* = .{
            .seq = seq,
            .version = event.version,
            .decision = event.decision,
            .fingerprint = if (event.fingerprint) |hash| try arena.dupe(u8, hash) else null,
            .identity_fingerprint = if (event.identity_fingerprint) |hash| try arena.dupe(u8, hash) else null,
        };
        var replace: ?usize = null;
        if (event.version != null) replace = state.pendingIndex(notification.id);
        if (replace == null) {
            switch (event.decision) {
                .@"rejected-full" => return,
                .coalesced => replace = state.coalesceIndex(notification),
                .admitted => {},
            }
        }
        const outside_change = wire.outsideChange(notification);
        const item: Pending = .{
            .id = seen.key_ptr.*,
            .lineage = try arena.dupe(u8, notification.target_lineage_id),
            .coalesce = if (notification.coalescing_key) |key| try arena.dupe(u8, key) else null,
            .delivery = notification.delivery,
            .at_boundary = notification.delivery == .steer or (notification.tag == .@"system-event" and outside_change),
            .outside_change = outside_change,
            .seq = if (replace) |index| state.pending.items[index].seq else seq,
            .chain_message = chainMessage(notification) != null,
        };
        if (replace) |index| {
            state.pending.items[index] = item;
        } else try state.pending.append(arena, item);
    }

    fn recordPromotion(state: *State, arena: Allocator, event: wire.Promoted, seq: journal.Seq) Error!void {
        // Legacy promotions lack the lineage in their source identifier.
        // Derive the lookup key from the payload just as replay does upstream.
        const key: ?[]const u8 = wire.drainSource(arena, event.target_lineage_id, event.boundary, null) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => null,
        };
        if (key) |source| try state.promotions.put(arena, source, seq);
        var retained: usize = 0;
        for (state.pending.items) |item| {
            if (hasId(event.ids, item.id)) continue;
            state.pending.items[retained] = item;
            retained += 1;
        }
        state.pending.items.len = retained;
    }

    pub fn pendingIndex(state: State, id: []const u8) ?usize {
        for (state.pending.items, 0..) |item, i| if (eql(u8, item.id, id)) return i;
        return null;
    }

    pub fn coalesceIndex(state: State, notification: Notification) ?usize {
        const key = notification.coalescing_key orelse return null;
        for (state.pending.items, 0..) |item, i| if (item.matchesKey(notification.target_lineage_id, key)) return i;
        return null;
    }

    pub fn select(state: State, arena: Allocator, input: model.DrainInput) Allocator.Error![]const Pending {
        var selected: std.ArrayList(Pending) = .empty;
        const cutoff = input.cutoff_seq orelse state.cursor orelse 0;
        const park = wire.parkBoundary(input.boundary);
        for (state.pending.items) |item| {
            if (!eql(u8, item.lineage, input.target_lineage_id) or (park and item.outside_change)) continue;
            if (!item.at_boundary) continue;
            if (input.selection == .chain_messages) {
                if (!item.chain_message) continue;
                const admission = state.admissions.get(item.id) orelse continue;
                if (admission.seq > cutoff) continue;
            }
            if (input.ids) |ids| {
                if (!hasId(ids, item.id)) continue;
            } else if (item.seq > cutoff) continue;
            try selected.append(arena, item);
        }
        if (selected.items.len == 0 and input.ids == null and input.would_idle) {
            for (state.pending.items) |item| {
                if (item.delivery != .queue or !eql(u8, item.lineage, input.target_lineage_id) or (park and item.outside_change)) continue;
                try selected.append(arena, item);
                break;
            }
        }
        return selected.items;
    }
};

/// The Chain author accepts textual human steering at its author boundary.
/// Turn-specific controls and system messages remain pending for their host.
pub fn chainMessage(notice: Notification) ?[]const u8 {
    if (notice.tag != .@"human-steer" or notice.delivery != .steer) return null;
    const value = json.object(notice.payload) catch return null;
    const kind = (json.optional(value, "kind") catch return null) orelse "Message";
    if (!eql(u8, kind, "Message")) return null;
    return json.field(value, "body") catch null;
}

fn hasId(ids: []const []const u8, id: []const u8) bool {
    for (ids) |candidate| if (eql(u8, candidate, id)) return true;
    return false;
}
