//! Folds engine records into the workspace pointer of every frame.
const std = @import("std");
const journal = @import("../journal.zig");
const travel = @import("../time_travel.zig");
const wire = @import("wire.zig");
const history_store = @import("history_store.zig");
const pages = @import("journal_pages.zig");

const Error = travel.TimeTravelError;
const Operation = travel.Operation;
const Snapshot = history_store.Snapshot;

pub const snapshot_identified = "flows.engine.snapshot-identified";
pub const plan_recorded = "flows.engine.plan-recorded";
pub const subgraph_appended = "flows.engine.subgraph-appended";
const plan_types = [_][]const u8{ plan_recorded, subgraph_appended };

pub const default_page_size = 200;

pub const Lineage = struct {
    change_id: ?[]const u8 = null,
    operation_id: ?[]const u8 = null,
    plan_digest: ?[]const u8 = null,
};

/// The newest pointer of each lineage. Its strings live in the arena of the
/// operations that fold into it.
pub const State = struct {
    lineages: std.StringArrayHashMapUnmanaged(Lineage) = .empty,
    anchors: usize = 0,

    /// Applies one record and returns the anchor it creates. A record of
    /// another type changes nothing.
    pub fn step(state: *State, op: *Operation, entry: journal.Entry) Error!?Snapshot {
        const plan = isPlan(entry.event_type);
        if (!plan and !std.mem.eql(u8, entry.event_type, snapshot_identified)) return null;
        const kind = if (plan) "plan" else "snapshot";
        const lineage_id = try pages.lineageOf(op.arena, entry) orelse
            return op.refuse(error.Invalid, "{s} event {s} has corrupt lineage metadata", .{ kind, entry.event_id });
        const record = Record.decode(op, entry) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Malformed => return op.refuse(error.Invalid, "{s} event {s} is corrupt", .{ kind, entry.event_id }),
        };
        var lineage = state.lineages.get(lineage_id) orelse Lineage{};
        if (plan) {
            if (record.digest) |digest| lineage.plan_digest = digest;
            try state.lineages.put(op.arena, lineage_id, lineage);
            return null;
        }
        // A carried record repeats its own lineage's previous pointer. A new
        // pointer replaces the operation too, even when it recorded none.
        if (record.snapshot_id) |change_id| {
            lineage.change_id = change_id;
            lineage.operation_id = record.operation_id;
        }
        const change_id = lineage.change_id orelse return null;
        try state.lineages.put(op.arena, lineage_id, lineage);
        state.anchors += 1;
        return .{
            .run_id = try op.arena.dupe(u8, entry.run_id),
            .frame = .{ .lineage_id = lineage_id, .seq = entry.seq },
            .change_id = change_id,
            .operation_id = lineage.operation_id,
            .plan_digest = lineage.plan_digest,
        };
    }
};

const Record = struct {
    digest: ?[]const u8 = null,
    snapshot_id: ?[]const u8 = null,
    operation_id: ?[]const u8 = null,

    fn decode(op: *Operation, entry: journal.Entry) wire.DecodeError!Record {
        const fields: wire.Reader = try .init(try wire.parse(op.arena, entry.payload_json));
        if (fields.raw("version")) |version| if (wire.safeInteger(version) != 1) return error.Malformed;
        if (isPlan(entry.event_type)) return .{ .digest = try fields.identifier("digest") };
        _ = try fields.boolean("carried");
        return .{ .snapshot_id = try fields.identifier("snapshotId"), .operation_id = try fields.identifier("operationId") };
    }
};

fn isPlan(event_type: []const u8) bool {
    for (plan_types) |name| if (std.mem.eql(u8, name, event_type)) return true;
    return false;
}

pub const Options = struct {
    page_size: usize = default_page_size,
    up_to: ?journal.Seq = null,
    max_entries: ?usize = null,
};

/// Anchors every record past the run's newest anchor. A bounded projection
/// stops at `up_to` and counts only the records it reads on the way there.
pub fn project(op: *Operation, history: pages.History, store: history_store.HistoryStore, run_id: journal.RunId, options: Options) Error!State {
    const failure = try op.text("could not read {s} for anchoring", .{run_id});
    var fold: Fold = .{ .store = store, .run_id = run_id, .options = options };
    const latest = try store.latestSnapshots(op, run_id);
    for (latest) |anchor| {
        if (!std.mem.eql(u8, anchor.run_id, run_id)) continue;
        fold.mark = @max(fold.mark orelse anchor.frame.seq, anchor.frame.seq);
        try fold.state.lineages.put(op.arena, anchor.frame.lineage_id, .{
            .change_id = anchor.change_id,
            .operation_id = anchor.operation_id,
            .plan_digest = anchor.plan_digest,
        });
    }
    // An anchor stores the plan digest known at its own record. A plan after
    // that record, still below the mark, is only in the journal.
    if (fold.mark != null) try pages.forEachPage(op, history, .{
        .run_id = run_id,
        .page_size = options.page_size,
        .event_types = &plan_types,
        .label = "snapshot",
        .failure = failure,
    }, &fold, Fold.resumePlans);
    if (options.up_to) |bound| if (fold.mark) |mark| if (mark >= bound) return fold.state;
    try pages.forEachPage(op, history, .{
        .run_id = run_id,
        .after = fold.mark,
        .page_size = options.page_size,
        .label = "snapshot",
        .failure = failure,
    }, &fold, Fold.anchor);
    return fold.state;
}

const Fold = struct {
    store: history_store.HistoryStore,
    run_id: journal.RunId,
    options: Options,
    state: State = .{},
    mark: ?journal.Seq = null,
    read: usize = 0,

    fn resumePlans(fold: *Fold, op: *Operation, entries: []const journal.Entry) Error!pages.Flow {
        const mark = fold.mark.?;
        for (entries) |entry| {
            if (entry.seq > mark) return .stop;
            if (isPlan(entry.event_type)) _ = try fold.state.step(op, entry);
        }
        return if (entries.len != 0 and entries[entries.len - 1].seq >= mark) .stop else .more;
    }

    fn anchor(fold: *Fold, op: *Operation, entries: []const journal.Entry) Error!pages.Flow {
        var anchors: std.ArrayList(Snapshot) = .empty;
        var flow: pages.Flow = .more;
        for (entries) |entry| {
            if (fold.options.up_to) |bound| if (entry.seq > bound) {
                flow = .stop;
                break;
            };
            fold.read += 1;
            if (fold.options.max_entries) |limit| if (fold.read > limit) return op.exceeded("anchor refresh", fold.run_id, limit);
            if (try fold.state.step(op, entry)) |snapshot| try anchors.append(op.arena, snapshot);
        }
        if (anchors.items.len != 0) try fold.store.recordSnapshots(op, anchors.items);
        return flow;
    }
};
