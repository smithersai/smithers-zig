//! An in-memory history store for tests and compositions without a database.
const std = @import("std");
const canonical = @import("../canonical.zig");
const journal = @import("../journal.zig");
const run_store = @import("../run_store_upstream.zig");
const travel = @import("../time_travel.zig");
const history_store = @import("history_store.zig");
const lease = @import("lease.zig");
const rewind_store = @import("rewind_store.zig");
const run_port = @import("runs.zig");
const wire = @import("wire.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = travel.TimeTravelError;
const Operation = travel.Operation;
const Position = travel.Position;

const run_decision = "flows.engine.run-decision";
const attempt_started = "flows.engine.attempt-started";
const deferred_completed = "flows.engine.deferred-completed";

pub const Record = struct {
    run_id: journal.RunId,
    seq: journal.Seq,
    event_id: []const u8,
    /// A record without a lineage is addressable from every one.
    lineage_id: ?[]const u8 = null,
    event_type: []const u8,
    payload: Json = .null,

    /// A child cannot be carried past a record that reached it from outside.
    fn inbound(record: Record) bool {
        if (std.mem.eql(u8, record.event_type, deferred_completed)) return true;
        if (!std.mem.eql(u8, record.event_type, run_decision) or record.payload != .object) return false;
        const decision = record.payload.object.get("decision") orelse return false;
        return decision == .string and std.mem.eql(u8, decision.string, "cancel-requested");
    }

    fn before(_: void, left: Record, right: Record) bool {
        return left.seq < right.seq;
    }
};

pub const Archived = struct { record: Record, generation: u64 };
pub const RunState = struct { run_id: journal.RunId, status: run_store.RunStatus };
pub const Generation = struct { run_id: journal.RunId, value: u64 };

/// A reservation keeps its ordinal after a sweep reclaims or forgets it.
pub const Reservation = struct {
    child_run_id: journal.RunId,
    parent_run_id: journal.RunId,
    parent_seq: journal.Seq,
    reserved_at_ms: u64,
    reclaimed_at_ms: ?u64 = null,
    forgotten: bool = false,

    fn before(_: void, left: Reservation, right: Reservation) bool {
        if (left.reserved_at_ms != right.reserved_at_ms) return left.reserved_at_ms < right.reserved_at_ms;
        return std.mem.lessThan(u8, left.child_run_id, right.child_run_id);
    }
};

pub const State = struct {
    records: []const Record = &.{},
    archived: []const Archived = &.{},
    edges: []const travel.LineageEdge = &.{},
    audits: []const rewind_store.Audit = &.{},
    receipts: []const rewind_store.Receipt = &.{},
    snapshots: []const history_store.Snapshot = &.{},
    /// Runs a fork must not branch from or below.
    live_runs: []const journal.RunId = &.{},
    /// Consulted for attached children, and for the rewound run when the store
    /// has no run port.
    run_owners: []const history_store.ChildOwner = &.{},
    run_statuses: []const RunState = &.{},
    generations: []const Generation = &.{},
    reservations: []const Reservation = &.{},
};

pub const Options = struct {
    state: State = .{},
    /// Checks the rewound run's recorded owner before an archive commits.
    runs: ?run_port.Runs = null,
    clock: lease.Clock = .{},
    /// Names the step at which a call fails, to exercise recovery.
    fail_at: ?[]const u8 = null,
};

/// Each write copies the state and publishes it only when the write finishes,
/// so a failed call changes nothing. Free it with `deinit`.
pub const MemoryStore = struct {
    allocator: Allocator,
    arena: std.heap.ArenaAllocator,
    state: State,
    runs: ?run_port.Runs,
    clock: lease.Clock,
    fail_at: ?[]const u8,
    gate: std.Io.Mutex = .init,

    pub fn init(allocator: Allocator, options: Options) wire.DecodeError!MemoryStore {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const state = try wire.clone(State, arena.allocator(), options.state);
        return .{ .allocator = allocator, .arena = arena, .state = state, .runs = options.runs, .clock = options.clock, .fail_at = options.fail_at };
    }

    pub fn deinit(store: *MemoryStore) void {
        store.arena.deinit();
        store.* = undefined;
    }

    pub const vtable: history_store.HistoryStore.VTable = .{
        .snapshot_at = Service.snapshotAt,
        .record_snapshots = Service.recordSnapshots,
        .latest_snapshots = Service.latestSnapshots,
        .state_at = Service.stateAt,
        .attempts_at = Service.attemptsAt,
        .descendants = Service.descendants,
        .write_audit = Service.writeAudit,
        .update_audit = Service.updateAudit,
        .pending_audits = Service.pendingAudits,
        .archive_and_truncate = Service.archiveAndTruncate,
        .archived_at = Service.archivedAt,
        .next_fork_id = Service.nextForkId,
        .renew_fork_intent = Service.renewForkIntent,
        .abandon_fork_intents = Service.abandonForkIntents,
        .forget_fork_intent = Service.forgetForkIntent,
        .create_fork = Service.createFork,
    };

    pub fn service(store: *MemoryStore) history_store.HistoryStore {
        return .{ .context = store, .vtable = &vtable };
    }

    /// Adds a record the way the run's engine would.
    pub fn append(store: *MemoryStore, op: *Operation, record: Record) Error!void {
        var tx: Transaction = undefined;
        try tx.begin(store, op);
        defer tx.end();
        for (tx.state.records) |existing| if (existing.seq == record.seq and eql(existing.run_id, record.run_id))
            return op.refuse(error.Invalid, "run {s} already has a record at seq {d}", .{ record.run_id, record.seq });
        try tx.add("records", record);
        tx.commit();
    }
};

/// Holds the store's gate and works on a private copy of its state.
const Transaction = struct {
    store: *MemoryStore,
    op: *Operation,
    arena: std.heap.ArenaAllocator,
    state: State,
    now_ms: u64,

    /// Fills `tx` in place, because its arena must not move once in use.
    fn begin(tx: *Transaction, store: *MemoryStore, op: *Operation) Error!void {
        const now_ms: u64 = @intCast(@max(store.clock.now(op.io), 0));
        try store.gate.lock(op.io);
        errdefer store.gate.unlock(op.io);
        tx.* = .{ .store = store, .op = op, .arena = .init(store.allocator), .state = .{}, .now_ms = now_ms };
        errdefer tx.arena.deinit();
        tx.state = try tx.own(State, store.state);
    }

    /// The arena holds the discarded copy, or the state the commit replaced.
    fn end(tx: *Transaction) void {
        tx.arena.deinit();
        tx.store.gate.unlock(tx.op.io);
    }

    fn commit(tx: *Transaction) void {
        std.mem.swap(std.heap.ArenaAllocator, &tx.store.arena, &tx.arena);
        tx.store.state = tx.state;
    }

    fn own(tx: *Transaction, comptime T: type, value: T) Error!T {
        return wire.clone(T, tx.arena.allocator(), value) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Malformed => tx.op.refuse(error.Invalid, "could not copy a value into the memory store", .{}),
        };
    }

    fn add(tx: *Transaction, comptime name: []const u8, item: std.meta.Elem(@FieldType(State, name))) Error!void {
        return tx.addAll(name, &.{item});
    }

    fn addAll(tx: *Transaction, comptime name: []const u8, added: @FieldType(State, name)) Error!void {
        const Items = @FieldType(State, name);
        const owned = try tx.own(Items, added);
        @field(tx.state, name) = try std.mem.concat(tx.arena.allocator(), std.meta.Elem(Items), &.{ @field(tx.state, name), owned });
    }

    /// Keeps the items that `keep` accepts.
    fn retain(tx: *Transaction, comptime name: []const u8, context: anytype, comptime keep: anytype) Error!void {
        const Item = std.meta.Elem(@FieldType(State, name));
        var kept: std.ArrayList(Item) = .empty;
        for (@field(tx.state, name)) |item| if (keep(context, item)) try kept.append(tx.arena.allocator(), item);
        @field(tx.state, name) = kept.items;
    }

    fn step(tx: *Transaction, name: []const u8) Error!void {
        const chosen = tx.store.fail_at orelse return;
        if (eql(chosen, name)) return tx.op.refuse(error.Unknown, "injected failure at {s}", .{name});
    }

    fn mintForkId(tx: *Transaction, parent: Position) Error![]const u8 {
        var ordinal: usize = 1;
        for (tx.state.edges) |edge| ordinal += @intFromBool(edge.kind == .fork and edge.parent_seq == parent.frame.seq and eql(edge.parent_run_id, parent.run_id));
        for (tx.state.reservations) |item| ordinal += @intFromBool(item.parent_seq == parent.frame.seq and eql(item.parent_run_id, parent.run_id));
        return std.fmt.allocPrint(tx.op.arena, "{s}:fork:{d}:{d}", .{ parent.run_id, parent.frame.seq, ordinal });
    }

    fn reservations(tx: *Transaction) Error![]Reservation {
        const items = try tx.arena.allocator().dupe(Reservation, tx.state.reservations);
        tx.state.reservations = items;
        return items;
    }

    /// A child ID names a new run, so nothing may already use it.
    fn taken(tx: *Transaction, id: []const u8) bool {
        const state = tx.state;
        for (state.records) |record| if (eql(record.run_id, id)) return true;
        for (state.edges) |edge| if (eql(edge.parent_run_id, id) or eql(edge.child_run_id, id)) return true;
        for (state.run_owners) |entry| if (eql(entry.run_id, id)) return true;
        for (state.run_statuses) |entry| if (eql(entry.run_id, id)) return true;
        return holds(state.live_runs, id);
    }

    fn advance(tx: *Transaction, run_id: []const u8) Error!void {
        const items = try tx.arena.allocator().dupe(Generation, tx.state.generations);
        tx.state.generations = items;
        for (items) |*item| if (eql(item.run_id, run_id)) {
            item.value += 1;
            return;
        };
        try tx.add("generations", .{ .run_id = run_id, .value = 1 });
    }
};

fn eql(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

fn holds(ids: []const []const u8, id: []const u8) bool {
    for (ids) |candidate| if (eql(candidate, id)) return true;
    return false;
}

pub fn generationOf(state: State, run_id: []const u8) u64 {
    for (state.generations) |item| if (eql(item.run_id, run_id)) return item.value;
    return 0;
}

/// Matches everything an archive of `position` removes.
const Doomed = struct {
    position: Position,
    descendants: travel.Descendants,

    fn covers(doomed: Doomed, run_id: []const u8, seq: journal.Seq) bool {
        if (eql(run_id, doomed.position.run_id)) return seq > doomed.position.frame.seq;
        return doomed.descendants.owns(run_id);
    }

    fn keepRecord(doomed: Doomed, record: Record) bool {
        return !doomed.covers(record.run_id, record.seq);
    }

    fn keepSnapshot(doomed: Doomed, snapshot: history_store.Snapshot) bool {
        return !doomed.covers(snapshot.run_id, snapshot.frame.seq);
    }

    fn keepEdge(doomed: Doomed, edge: travel.LineageEdge) bool {
        return !doomed.descendants.owns(edge.child_run_id);
    }
};

const Service = struct {
    fn from(context: *anyopaque) *MemoryStore {
        return @ptrCast(@alignCast(context));
    }

    /// Copies a value out, so that a later write cannot change it.
    fn give(comptime T: type, op: *Operation, value: T) Error!T {
        return wire.clone(T, op.arena, value) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Malformed => op.refuse(error.Invalid, "could not copy a value out of the memory store", .{}),
        };
    }

    fn snapshotAt(context: *anyopaque, op: *Operation, position: Position) Error!?history_store.Snapshot {
        const store = from(context);
        try store.gate.lock(op.io);
        defer store.gate.unlock(op.io);
        var nearest: ?history_store.Snapshot = null;
        for (store.state.snapshots) |snapshot| {
            if (!eql(snapshot.run_id, position.run_id) or !eql(snapshot.frame.lineage_id, position.frame.lineage_id)) continue;
            if (snapshot.frame.seq > position.frame.seq) continue;
            if (nearest == null or snapshot.frame.seq > nearest.?.frame.seq) nearest = snapshot;
        }
        return give(?history_store.Snapshot, op, nearest);
    }

    fn recordSnapshots(context: *anyopaque, op: *Operation, batch: []const history_store.Snapshot) Error!void {
        var tx: Transaction = undefined;
        try tx.begin(from(context), op);
        defer tx.end();
        try tx.step("recordSnapshots");
        var latest: std.ArrayList(history_store.Snapshot) = .empty;
        for (batch, 1..) |snapshot, after| if (unanchored(batch[after..], snapshot)) try latest.append(op.arena, snapshot);
        try tx.retain("snapshots", batch, unanchored);
        try tx.addAll("snapshots", latest.items);
        tx.commit();
    }

    fn unanchored(batch: []const history_store.Snapshot, existing: history_store.Snapshot) bool {
        for (batch) |recorded| {
            if (existing.frame.seq == recorded.frame.seq and eql(existing.run_id, recorded.run_id) and
                eql(existing.frame.lineage_id, recorded.frame.lineage_id)) return false;
        }
        return true;
    }

    fn latestSnapshots(context: *anyopaque, op: *Operation, run_id: []const u8) Error![]const history_store.Snapshot {
        const store = from(context);
        try store.gate.lock(op.io);
        defer store.gate.unlock(op.io);
        var latest: std.StringArrayHashMapUnmanaged(history_store.Snapshot) = .empty;
        for (store.state.snapshots) |snapshot| {
            if (!eql(snapshot.run_id, run_id)) continue;
            const found = try latest.getOrPut(op.arena, snapshot.frame.lineage_id);
            if (!found.found_existing or snapshot.frame.seq > found.value_ptr.frame.seq) found.value_ptr.* = snapshot;
        }
        std.mem.sort(history_store.Snapshot, latest.values(), {}, struct {
            fn before(_: void, left: history_store.Snapshot, right: history_store.Snapshot) bool {
                return left.frame.seq < right.frame.seq;
            }
        }.before);
        return give([]const history_store.Snapshot, op, latest.values());
    }

    /// A fork or child carries records its parent wrote on another lineage.
    fn framed(store: *MemoryStore, op: *Operation, position: Position, event_type: []const u8) Error![]const Record {
        var inherited = false;
        for (store.state.edges) |edge| inherited = inherited or (edge.kind != .continuation and eql(edge.child_run_id, position.run_id));
        var records: std.ArrayList(Record) = .empty;
        for (store.state.records) |record| {
            if (!eql(record.run_id, position.run_id) or record.seq > position.frame.seq or !eql(record.event_type, event_type)) continue;
            const own = if (record.lineage_id) |lineage| eql(lineage, position.frame.lineage_id) else true;
            if (own or inherited) try records.append(op.arena, record);
        }
        std.mem.sort(Record, records.items, {}, Record.before);
        return records.items;
    }

    fn stateAt(context: *anyopaque, op: *Operation, position: Position) Error!?[]const u8 {
        const store = from(context);
        try store.gate.lock(op.io);
        defer store.gate.unlock(op.io);
        var state: ?Json = null;
        for (try framed(store, op, position, run_decision)) |record| {
            if (record.payload == .object) state = record.payload.object.get("state") orelse state;
        }
        const text = canonical.serializeWith(op.arena, state orelse return null, .{
            .lone_surrogates = .escape,
            .non_finite = .stringify_null,
            .object_order = .javascript_insertion,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return op.refuse(error.Unknown, "could not encode the state of {s}", .{position.run_id}),
        };
        return switch (text) {
            .ok => |bytes| bytes,
            .refused => op.refuse(error.Unknown, "could not encode the state of {s}", .{position.run_id}),
        };
    }

    fn attemptsAt(context: *anyopaque, op: *Operation, position: Position) Error![]const history_store.AttemptRef {
        const store = from(context);
        try store.gate.lock(op.io);
        defer store.gate.unlock(op.io);
        var attempts: std.ArrayList(history_store.AttemptRef) = .empty;
        records: for (try framed(store, op, position, attempt_started)) |record| {
            const attempt = decodeAttempt(record.payload) catch
                return op.refuse(error.Invalid, "attempt-started at seq {d} is malformed", .{record.seq});
            for (attempts.items) |known| if (known.attempt == attempt.attempt and eql(known.step_key_digest, attempt.step_key_digest)) continue :records;
            try attempts.append(op.arena, attempt);
        }
        return give([]const history_store.AttemptRef, op, attempts.items);
    }

    fn decodeAttempt(payload: Json) error{Malformed}!history_store.AttemptRef {
        const fields: wire.Reader = try .init(payload);
        return .{
            .step_key_digest = try wire.required(try fields.identifier("stepKeyDigest")),
            .attempt = try wire.required(try fields.integer("attempt")),
        };
    }

    fn descendants(context: *anyopaque, op: *Operation, position: Position) Error!travel.Descendants {
        const store = from(context);
        try store.gate.lock(op.io);
        defer store.gate.unlock(op.io);
        return give(travel.Descendants, op, try travel.descendants(op.arena, store.state.edges, position));
    }

    fn writeAudit(context: *anyopaque, op: *Operation, audit: rewind_store.Audit) Error!void {
        var tx: Transaction = undefined;
        try tx.begin(from(context), op);
        defer tx.end();
        try tx.step("writeAudit");
        try tx.add("audits", audit);
        try tx.step("writeAudit:commit");
        tx.commit();
    }

    fn updateAudit(context: *anyopaque, op: *Operation, id: []const u8, patch: rewind_store.AuditPatch) Error!void {
        var tx: Transaction = undefined;
        try tx.begin(from(context), op);
        defer tx.end();
        try tx.step("updateAudit");
        const audits = try tx.arena.allocator().dupe(rewind_store.Audit, tx.state.audits);
        tx.state.audits = audits;
        for (audits) |*audit| {
            if (!eql(audit.id, id)) continue;
            if (patch.status) |status| audit.status = status;
            if (patch.rate_limit) |value| audit.rate_limit = try tx.own(Json, value);
            if (patch.detail) |value| audit.detail = try tx.own(Json, value);
            try tx.step("updateAudit:commit");
            return tx.commit();
        }
        return op.refuse(error.NotFound, "audit {s} was not found", .{id});
    }

    fn pendingAudits(context: *anyopaque, op: *Operation) Error![]const rewind_store.Audit {
        const store = from(context);
        try store.gate.lock(op.io);
        defer store.gate.unlock(op.io);
        var pending: std.ArrayList(rewind_store.Audit) = .empty;
        for (store.state.audits) |audit| if (audit.status == .in_progress) try pending.append(op.arena, audit);
        return give([]const rewind_store.Audit, op, pending.items);
    }

    fn recordedOwner(store: *MemoryStore, op: *Operation, run_id: []const u8) Error!?journal.OwnerId {
        if (store.runs) |runs| {
            const row = try runs.find(op, run_id, try op.text("read run {s}", .{run_id})) orelse return null;
            return row.snapshot.owner;
        }
        try store.gate.lock(op.io);
        defer store.gate.unlock(op.io);
        return give(?journal.OwnerId, op, ownerIn(store.state.run_owners, run_id));
    }

    fn ownerIn(owners: []const history_store.ChildOwner, run_id: []const u8) ?journal.OwnerId {
        for (owners) |entry| if (eql(entry.run_id, run_id)) return entry.owner;
        return null;
    }

    fn sameOwner(left: ?journal.OwnerId, right: ?journal.OwnerId) bool {
        return left != null and right != null and left.?.eql(right.?);
    }

    fn archiveAndTruncate(context: *anyopaque, op: *Operation, commit: history_store.ArchiveCommit) Error!history_store.ArchiveResult {
        const store = from(context);
        const position = commit.position;
        const owner = try recordedOwner(store, op, position.run_id);
        var tx: Transaction = undefined;
        try tx.begin(store, op);
        defer tx.end();
        try tx.step("archiveAndTruncate:start");
        if (!sameOwner(owner, commit.owner)) return op.refuse(
            error.FenceLost,
            "run {s} is no longer owned by {s}:{d}:{s}",
            .{ position.run_id, commit.owner.host_id, commit.owner.pid, commit.owner.nonce },
        );
        const doomed: Doomed = .{ .position = position, .descendants = try travel.descendants(tx.arena.allocator(), tx.state.edges, position) };
        for (doomed.descendants.attached) |edge| {
            const child = edge.child_run_id;
            const status = for (tx.state.run_statuses) |entry| {
                if (eql(entry.run_id, child)) break entry.status;
            } else continue;
            if (status == .completed or status == .failed or status == .cancelled) continue;
            if (!sameOwner(ownerIn(tx.state.run_owners, child), ownerIn(commit.child_owners, child)))
                return op.refuse(error.FenceLost, "attached child {s} is not owned by this rewind", .{child});
        }
        try tx.step("archiveAndTruncate:before-archive");
        const orphaned = try give([]const travel.LineageEdge, op, doomed.descendants.detached);
        var archived: std.ArrayList(Archived) = .empty;
        for (tx.state.records) |record| {
            if (!doomed.keepRecord(record)) try archived.append(op.arena, .{ .record = record, .generation = generationOf(tx.state, record.run_id) });
        }
        try tx.addAll("archived", archived.items);
        try tx.step("archiveAndTruncate:before-truncate");
        try tx.retain("records", doomed, Doomed.keepRecord);
        try tx.retain("snapshots", doomed, Doomed.keepSnapshot);
        try tx.advance(position.run_id);
        for (doomed.descendants.attached) |edge| try tx.advance(edge.child_run_id);
        try tx.retain("edges", doomed, Doomed.keepEdge);
        try tx.addAll("receipts", commit.receipts);
        try tx.step("archiveAndTruncate:commit");
        tx.commit();
        return .{ .archived = archived.items.len, .orphaned = orphaned };
    }

    fn archivedAt(context: *anyopaque, op: *Operation, run_id: []const u8, seq: journal.Seq, generation: ?u64) Error!bool {
        const store = from(context);
        try store.gate.lock(op.io);
        defer store.gate.unlock(op.io);
        for (store.state.archived) |item| {
            if (item.record.seq != seq or !eql(item.record.run_id, run_id)) continue;
            if (generation == null or generation.? == item.generation) return true;
        }
        return false;
    }

    fn nextForkId(context: *anyopaque, op: *Operation, parent: Position) Error![]const u8 {
        var tx: Transaction = undefined;
        try tx.begin(from(context), op);
        defer tx.end();
        try tx.step("nextForkId");
        const child = try tx.mintForkId(parent);
        try tx.add("reservations", .{
            .child_run_id = child,
            .parent_run_id = parent.run_id,
            .parent_seq = parent.frame.seq,
            .reserved_at_ms = tx.now_ms,
        });
        try tx.step("nextForkId:commit");
        tx.commit();
        return child;
    }

    fn renewForkIntent(context: *anyopaque, op: *Operation, child_run_id: []const u8) Error!void {
        var tx: Transaction = undefined;
        try tx.begin(from(context), op);
        defer tx.end();
        try tx.step("renewForkIntent");
        for (try tx.reservations()) |*item| {
            if (!eql(item.child_run_id, child_run_id)) continue;
            if (item.reclaimed_at_ms != null)
                return op.refuse(error.FenceLost, "fork reservation {s} was reclaimed before its lane was provisioned", .{child_run_id});
            item.reserved_at_ms = tx.now_ms;
        }
        try tx.step("renewForkIntent:commit");
        tx.commit();
    }

    fn abandonForkIntents(context: *anyopaque, op: *Operation, stale_before_ms: u64) Error![]const travel.ForkIntent {
        var tx: Transaction = undefined;
        try tx.begin(from(context), op);
        defer tx.end();
        try tx.step("abandonForkIntents");
        const items = try tx.reservations();
        for (items) |*item| {
            if (item.forgotten or (item.reclaimed_at_ms == null and item.reserved_at_ms >= stale_before_ms)) continue;
            // Each sweep takes a later stamp, so an older one cannot forget it.
            item.reclaimed_at_ms = if (item.reclaimed_at_ms) |stamp| @max(tx.now_ms, stamp + 1) else tx.now_ms;
        }
        const ordered = try op.arena.dupe(Reservation, items);
        std.mem.sort(Reservation, ordered, {}, Reservation.before);
        var abandoned: std.ArrayList(travel.ForkIntent) = .empty;
        for (ordered) |item| {
            const stamp = item.reclaimed_at_ms orelse continue;
            if (!item.forgotten) try abandoned.append(op.arena, .{
                .child_run_id = item.child_run_id,
                .parent_run_id = item.parent_run_id,
                .parent_seq = item.parent_seq,
                .reserved_at_ms = item.reserved_at_ms,
                .reclaimed_at_ms = stamp,
            });
        }
        const result = try give([]const travel.ForkIntent, op, abandoned.items);
        try tx.step("abandonForkIntents:commit");
        tx.commit();
        return result;
    }

    fn forgetForkIntent(context: *anyopaque, op: *Operation, child_run_id: []const u8, stamp: u64) Error!void {
        var tx: Transaction = undefined;
        try tx.begin(from(context), op);
        defer tx.end();
        try tx.step("forgetForkIntent");
        for (try tx.reservations()) |*item| if (item.reclaimed_at_ms == stamp and eql(item.child_run_id, child_run_id)) {
            item.forgotten = true;
        };
        try tx.step("forgetForkIntent:commit");
        tx.commit();
    }

    fn createFork(context: *anyopaque, op: *Operation, commit: history_store.ForkCommit) Error!history_store.ForkRecord {
        const parent = commit.parent;
        const child = commit.child_run_id;
        var tx: Transaction = undefined;
        try tx.begin(from(context), op);
        defer tx.end();
        for (try tx.reservations()) |*item| {
            const stamp = item.reclaimed_at_ms orelse continue;
            if (!eql(item.child_run_id, child)) continue;
            // Publishing a later stamp lets the next sweep forget the lane that
            // this refused fork had already provisioned.
            item.reclaimed_at_ms = @max(tx.now_ms, stamp + 1);
            item.forgotten = false;
            tx.commit();
            return op.refuse(error.FenceLost, "fork reservation {s} was reclaimed before the fork committed", .{child});
        }
        try tx.step("createFork:start");
        // This store keeps no attempt rows, so there is no result to replace.
        if (commit.override) |override|
            return op.refuse(error.NotFound, "step {s} has no recorded result in the memory store", .{override.step_key_digest});
        try refuseLive(&tx, parent.run_id);
        if (!addressed(tx.state, parent)) return history_store.forkFrameMessage(op, parent);
        const children: []const history_store.CarriedChild = if (commit.rebinding) |rebinding| rebinding.children else &.{};
        if (tx.taken(child)) return history_store.forkChildTaken(op, child);
        for (children, 0..) |carried, index| {
            var repeated = eql(carried.to, child);
            for (children[0..index]) |earlier| repeated = repeated or eql(earlier.to, carried.to);
            if (repeated or tx.taken(carried.to)) return history_store.forkChildTaken(op, carried.to);
        }
        try tx.retain("reservations", child, struct {
            fn keep(id: []const u8, item: Reservation) bool {
                return !eql(item.child_run_id, id);
            }
        }.keep);
        try tx.step("createFork:copy");
        var copies: std.ArrayList(Record) = .empty;
        for (tx.state.records) |record| {
            if (eql(record.run_id, parent.run_id) and record.seq <= parent.frame.seq) try copies.append(op.arena, try copied(op, record, child));
        }
        var marker: wire.Builder = .{ .arena = op.arena };
        try marker.text("parentRunId", parent.run_id);
        try marker.number("forkJournalOffset", parent.frame.seq);
        try marker.text("childRunId", child);
        try copies.append(op.arena, .{
            .run_id = child,
            .seq = parent.frame.seq + 1,
            .event_id = try std.fmt.allocPrint(op.arena, "fork:{s}:created", .{child}),
            .lineage_id = parent.frame.lineage_id,
            .event_type = travel.fork_created_event_type,
            .payload = marker.build(),
        });
        try tx.addAll("records", copies.items);
        for (children) |carried| try carry(&tx, parent, child, carried);
        var anchors: std.ArrayList(history_store.Snapshot) = .empty;
        for (tx.state.snapshots) |snapshot| {
            if (!eql(snapshot.run_id, parent.run_id) or snapshot.frame.seq > parent.frame.seq) continue;
            var anchor = snapshot;
            anchor.run_id = child;
            try anchors.append(op.arena, anchor);
        }
        try tx.addAll("snapshots", anchors.items);
        const edge: travel.LineageEdge = .{
            .parent_run_id = parent.run_id,
            .parent_seq = parent.frame.seq,
            .child_run_id = child,
            .kind = .fork,
            .attached = false,
        };
        try tx.add("edges", edge);
        const record = try give(history_store.ForkRecord, op, .{ .run_id = child, .edge = edge });
        try tx.step("createFork:commit");
        tx.commit();
        return record;
    }

    /// Visits every parent of every ancestor. A cycle ends at a visited run.
    fn refuseLive(tx: *Transaction, parent_run_id: []const u8) Error!void {
        var queue: std.ArrayList([]const u8) = .empty;
        try queue.append(tx.op.arena, parent_run_id);
        var next: usize = 0;
        while (next < queue.items.len) : (next += 1) {
            const run_id = queue.items[next];
            if (holds(tx.state.live_runs, run_id)) return tx.op.refuse(
                error.LiveParent,
                "{s} {s} is live",
                .{ if (next == 0) "parent" else "ancestor run", run_id },
            );
            for (tx.state.edges) |edge| {
                if (eql(edge.child_run_id, run_id) and !holds(queue.items, edge.parent_run_id)) try queue.append(tx.op.arena, edge.parent_run_id);
            }
        }
    }

    fn addressed(state: State, position: Position) bool {
        if (position.frame.seq == 0) return true;
        for (state.records) |record| {
            if (record.seq != position.frame.seq or !eql(record.run_id, position.run_id)) continue;
            if (record.lineage_id == null or eql(record.lineage_id.?, position.frame.lineage_id)) return true;
        }
        return false;
    }

    fn copied(op: *Operation, source: Record, run_id: []const u8) Error!Record {
        var record = source;
        record.run_id = run_id;
        record.event_id = try std.fmt.allocPrint(op.arena, "fork:{s}:{s}", .{ run_id, source.event_id });
        return record;
    }

    /// Copies a spawned child under its new ID, up to the first record that
    /// reached it from outside. A child spawned after the frame stays behind.
    fn carry(tx: *Transaction, parent: Position, child: []const u8, carried: history_store.CarriedChild) Error!void {
        const spawned = for (tx.state.edges) |edge| {
            if (edge.kind == .child and eql(edge.parent_run_id, parent.run_id) and eql(edge.child_run_id, carried.from)) break edge;
        } else return tx.op.refuse(error.Invalid, "run {s} is not a child {s} spawned", .{ carried.from, parent.run_id });
        if (spawned.parent_seq > parent.frame.seq) return;
        var own: std.ArrayList(Record) = .empty;
        for (tx.state.records) |record| if (eql(record.run_id, carried.from)) try own.append(tx.op.arena, record);
        std.mem.sort(Record, own.items, {}, Record.before);
        const kept = for (own.items, 0..) |record, index| {
            if (record.inbound()) break own.items[0..index];
        } else own.items;
        for (kept) |*record| record.* = try copied(tx.op, record.*, carried.to);
        try tx.addAll("records", kept);
        var edge = spawned;
        edge.parent_run_id = child;
        edge.child_run_id = carried.to;
        try tx.add("edges", edge);
    }
};
