//! The crash-safe protocol that moves a run back to one of its frames.
const std = @import("std");
const journal = @import("../journal.zig");
const ownership = @import("../ownership.zig");
const travel = @import("../time_travel.zig");
const audits = @import("rewind_audit.zig");
const boundary = @import("effect_boundary.zig");
const compensation = @import("compensation.zig");
const handlers = @import("compensation_handlers.zig");
const history_store = @import("history_store.zig");
const lease_port = @import("lease.zig");
const pages = @import("journal_pages.zig");
const run_port = @import("runs.zig");
const services_port = @import("services.zig");
const wire = @import("wire.zig");

const Json = std.json.Value;
const Error = travel.TimeTravelError;
const Operation = travel.Operation;
const Position = travel.Position;
const Services = services_port.Services;

pub const Step = enum {
    claim_run,
    rate_limit,
    write_audit,
    load_suffix,
    assess_boundary,
    compensate_effects,
    restore_workspace,
    archive_and_truncate,

    pub fn name(step: Step) []const u8 {
        return switch (step) {
            .claim_run => "claim-run",
            .rate_limit => "rate-limit",
            .write_audit => "write-audit",
            .load_suffix => "load-suffix",
            .assess_boundary => "assess-boundary",
            .compensate_effects => "compensate-effects",
            .restore_workspace => "restore-workspace",
            .archive_and_truncate => "archive-and-truncate",
        };
    }
};
pub const Hook = services_port.Hook(Step);

/// What a rewind does with a live child that the frame does not contain.
pub const ChildPolicy = enum { block, cancel };

pub const RateLimit = struct {
    context: ?*anyopaque,
    decide_fn: *const fn (?*anyopaque, *Operation, Position, i64) Error!Decision,

    pub const Decision = struct {
        allowed: bool,
        /// Recorded on the audit in place of the plain verdict.
        detail: ?Json = null,
    };
};

pub const Tail = struct { seq: journal.Seq, lineage_id: ?[]const u8 };

/// The history a validation saw. The rewind checks it again under its claim.
pub const Observed = struct { tail: ?Tail, generation: ?u64 };

pub const Options = struct {
    position: Position,
    owner: ownership.OwnerId,
    audit_id: ?[]const u8 = null,
    expected: ?Observed = null,
    page_size: usize = travel.default_page_size,
    max_entries: usize = travel.default_max_history_entries,
    detached_children: ChildPolicy = .block,
    whole_repository: bool = false,
    rate_limit: ?RateLimit = null,
    compensation_timeout_ms: u64 = compensation.default_timeout_ms,
    hook: ?Hook = null,
};

pub const Result = struct {
    audit_id: []const u8,
    frame: travel.Frame,
    archive: history_store.ArchiveResult,
    assessments: []const compensation.Assessment,
    warnings: []const audits.ChildWarning,
    cancelled_children: []const journal.RunId,
};

/// Checks that the frame exists before anything durable happens, so a refusal
/// here leaves no claim and no audit behind.
pub fn validate(op: *Operation, history: travel.RunHistory, position: Position, page_size: usize, max_entries: usize) Error!Observed {
    const frame = position.frame;
    try validatePageSize(op, "rewind", page_size);
    // A rewrite that lands between this read and the scan leaves a generation
    // that no longer matches, and the claimed rewind refuses it.
    const generation = try history.generationOf(op, position.run_id);
    var scan: Scan = .{ .frame = frame };
    pages.forEachPage(op, history, .{
        .run_id = position.run_id,
        .page_size = page_size,
        .label = "journal validation",
        .failure = "journal read",
    }, &scan, Scan.visit) catch |err| return if (err == error.Unknown)
        op.refuse(error.Unknown, "could not validate frame {s}@{d} for {s}", .{ frame.lineage_id, frame.seq, position.run_id })
    else
        err;
    if (scan.tail == null and frame.seq == 0) return .{ .tail = null, .generation = generation };
    if (scan.tail == null or frame.seq > scan.tail.?.seq) return op.refuse(
        error.NotFound,
        "frame {s}@{d} is beyond the journal tail of {s}",
        .{ frame.lineage_id, frame.seq, position.run_id },
    );
    if (scan.tail.?.lineage_id) |lineage| if (!std.mem.eql(u8, lineage, frame.lineage_id))
        return op.refuse(error.NotFound, "run {s} is on lineage {s}, not {s}", .{ position.run_id, lineage, frame.lineage_id });
    if (frame.seq > 0 and !scan.at_frame) return unaddressed(op, position);
    if (scan.suffix > max_entries) return op.exceeded("rewind", position.run_id, max_entries);
    return .{ .tail = scan.tail, .generation = generation };
}

pub fn validatePageSize(op: *Operation, comptime verb: []const u8, page_size: usize) Error!void {
    if (page_size == 0) return op.refuse(error.Invalid, verb ++ " pageSize must be a positive integer, not 0", .{});
    if (page_size > journal.max_entries_limit)
        return op.refuse(error.Invalid, verb ++ " pageSize must be at most {d}, not {d}", .{ journal.max_entries_limit, page_size });
}

const Scan = struct {
    frame: travel.Frame,
    tail: ?Tail = null,
    at_frame: bool = false,
    suffix: usize = 0,

    fn visit(scan: *Scan, op: *Operation, entries: []const journal.Entry) Error!pages.Flow {
        var last: ?journal.Entry = null;
        for (entries) |entry| {
            if (last == null or entry.seq > last.?.seq) last = entry;
            scan.suffix += @intFromBool(entry.seq > scan.frame.seq);
            if (entry.seq != scan.frame.seq) continue;
            const lineage = try pages.lineageOf(op.arena, entry);
            if (lineage == null or std.mem.eql(u8, lineage.?, scan.frame.lineage_id)) scan.at_frame = true;
        }
        const newest = last orelse return .more;
        if (scan.tail == null or newest.seq > scan.tail.?.seq)
            scan.tail = .{ .seq = newest.seq, .lineage_id = try pages.lineageOf(op.arena, newest) };
        return .more;
    }
};

fn unaddressed(op: *Operation, position: Position) Error {
    return op.refuse(
        error.NotFound,
        "no record of lineage {s} exists at seq {d} in {s}",
        .{ position.frame.lineage_id, position.frame.seq, position.run_id },
    );
}

/// Claims the run, compensates what the frame does not contain, archives the
/// suffix, and gives the run back suspended at the frame. A failure before the
/// archive commits undoes every earlier step. After it commits, a failure
/// finishes forward or leaves the audit open for startup recovery.
pub fn rewind(op: *Operation, services: Services, options: Options) Error!Result {
    const now_ms = services.now(op);
    const position = options.position;
    const audit_id = options.audit_id orelse try op.text("{s}:rewind:{s}:{d}:{d}", .{
        position.run_id, options.owner.nonce, now_ms, position.frame.seq,
    });
    // An interrupt that landed as the activation returned would leave the run
    // owned by a rewind that is gone, so the caller cancels only the guarded
    // protocol, and settlement always follows it.
    const caller = op.io.swapCancelProtection(.blocked);
    defer _ = op.io.swapCancelProtection(caller);
    const claimed = try claimRun(op, services, options, now_ms);
    var lease = services.leaseOn(op, position.run_id, options.owner);
    var protocol: Protocol = .{
        .op = op,
        .services = services,
        .options = options,
        .now_ms = now_ms,
        .audit_id = audit_id,
        .claimed = claimed,
        .lease = &lease,
        .compensator = .{ .op = op, .registry = services.registry, .workspace = services.workspace, .timeout_ms = options.compensation_timeout_ms },
    };
    lease.start(op) catch |err| return protocol.settle(err);
    defer lease.stop();
    _ = op.io.swapCancelProtection(caller);
    const outcome = lease.guard(op, Protocol.run, .{&protocol});
    _ = op.io.swapCancelProtection(.blocked);
    return outcome catch |err| protocol.settle(err);
}

fn claimRun(op: *Operation, services: Services, options: Options, now_ms: i64) Error!run_port.Row {
    const run_id = options.position.run_id;
    const row = try services.runs.get(op, run_id, "read run");
    const resting = row.snapshot.status == .pending or row.snapshot.status == .suspended;
    if (!resting or run_port.live(row)) return op.refuse(error.Busy, "run {s} is not available for rewind", .{run_id});
    const contention = try run_port.claimAndActivate(services.runs, op, .{
        .run_id = run_id,
        .expected = row.snapshot,
        .claimant = options.owner,
        .now_ms = now_ms,
        .operations = .{ .claim = "claim run", .activate = "activate rewind claim" },
    }) orelse return row;
    return switch (contention) {
        .missing => op.refuse(error.NotFound, "run {s} was not found", .{run_id}),
        .refused => op.refuse(error.Busy, "run {s} lost the rewind claim", .{run_id}),
        .lost => op.refuse(error.Busy, "run {s} lost the rewind activation", .{run_id}),
    };
}

const ChildPlan = struct { edge: travel.LineageEdge, row: run_port.Row };
const ClaimedChild = struct { plan: ChildPlan, owner: ownership.OwnerId };

/// A failed step that could not undo itself. Running its cleanup again would
/// repeat rollbacks that no handler promises are idempotent.
const Cleanup = struct { message: []const u8, standing: compensation.Result };

const Protocol = struct {
    op: *Operation,
    services: Services,
    options: Options,
    now_ms: i64,
    audit_id: []const u8,
    /// The row as it was before the claim.
    claimed: run_port.Row,
    lease: *lease_port.Lease,
    compensator: compensation.Compensator,

    /// Null until the audit row exists.
    detail: ?audits.Detail = null,
    /// The detail once every compensation is undone. It is encoded before the
    /// first reversal, because a rollback that could not be recorded would run
    /// again at the next recovery.
    undone: ?Json = null,
    applied: compensation.Result = .{},
    cleanup: ?Cleanup = null,
    archive_attempted: bool = false,
    archive_committed: bool = false,
    suspended: bool = false,
    planned: []const ChildPlan = &.{},
    children: std.ArrayList(ClaimedChild) = .empty,
    cancelled: std.ArrayList(journal.RunId) = .empty,

    fn run(protocol: *Protocol) Error!Result {
        const plan = try protocol.preflight();
        try protocol.compensate(plan);
        const archive = try protocol.commit();
        try protocol.finish();
        return .{
            .audit_id = protocol.audit_id,
            .frame = protocol.options.position.frame,
            .archive = archive,
            .assessments = plan.assessments,
            .warnings = protocol.detail.?.warnings,
            .cancelled_children = protocol.cancelled.items,
        };
    }

    fn before(protocol: *Protocol, step: Step) Error!void {
        return Hook.run(protocol.options.hook, protocol.op, "rewind", step);
    }

    fn persist(protocol: *Protocol) Error!void {
        const op = protocol.op;
        const detail = try protocol.detail.?.toJson(op.arena);
        return protocol.services.store.updateAudit(op, protocol.audit_id, .{ .detail = detail });
    }

    fn encodeUndone(protocol: *Protocol) Error!void {
        var stripped = protocol.detail.?;
        stripped.compensation = null;
        protocol.undone = try stripped.toJson(protocol.op.arena);
    }

    fn preflight(protocol: *Protocol) Error!compensation.Plan {
        const op = protocol.op;
        const services = protocol.services;
        const options = protocol.options;
        const position = options.position;
        const generation = try protocol.recheck();

        const decision: RateLimit.Decision = if (options.rate_limit) |limit|
            try limit.decide_fn(limit.context, op, position, protocol.now_ms)
        else
            .{ .allowed = true };
        const detail: audits.Detail = .{
            .original_status = if (protocol.claimed.snapshot.status == .pending) .pending else .suspended,
            .generation = generation,
        };
        try services.store.writeAudit(op, .{
            .id = protocol.audit_id,
            .run_id = position.run_id,
            .frame = position.frame,
            .status = .in_progress,
            .rate_limit = decision.detail orelse try protocol.verdict(decision.allowed),
            .detail = try detail.toJson(op.arena),
        });
        protocol.detail = detail;
        try protocol.before(.claim_run);
        try protocol.before(.rate_limit);
        if (!decision.allowed) return op.refuse(error.RateLimited, "rewind rate limit exceeded for {s}", .{position.run_id});
        try protocol.before(.write_audit);

        const snapshot = try services.store.snapshotAt(op, position);
        const descendants = try services.store.descendants(op, position);
        const suffix = try pages.readSuffix(op, services.history, "rewind", .{
            .position = position,
            .page_size = options.page_size,
            .max_entries = options.max_entries,
            .failure = try op.text("could not read suffix for {s}", .{position.run_id}),
        });
        const effects = try boundary.fromEntries(op, suffix.boundary);
        try protocol.before(.load_suffix);

        const warnings = try protocol.assessChildren(descendants);
        const plan = try protocol.assess(effects, suffix.boundary, descendants, snapshot);
        const blocked = try plan.blocking(op.arena);
        if (blocked.len != 0) {
            const err = op.refuse(error.Irreversible, "rewind is blocked by {d} effect(s)", .{blocked.len});
            op.refusal.blocked = blocked;
            return err;
        }
        if (options.whole_repository and plan.target_operation_id == null)
            return op.refuse(error.Irreversible, "rewind --whole-repo needs a jj operation recorded at or before the frame", .{});
        const next = &protocol.detail.?;
        next.phase = .preflight_complete;
        next.suffix_count = suffix.count;
        next.suffix_tail_seq = suffix.tail_seq;
        next.target_change_id = plan.target_change_id;
        next.target_operation_id = plan.target_operation_id;
        next.warnings = warnings;
        try protocol.persist();
        try protocol.encodeUndone();
        try protocol.before(.assess_boundary);
        return plan;
    }

    /// Binds the earlier validation to the claim. Another executor could have
    /// claimed the idle run, appended, and let go in between, and a peer rewind
    /// can even rebuild the same tail.
    fn recheck(protocol: *Protocol) Error!?u64 {
        const op = protocol.op;
        const history = protocol.services.history;
        const position = protocol.options.position;
        const expected = protocol.options.expected orelse return history.generationOf(op, position.run_id);
        if (!try protocol.tailUnmoved(expected.tail)) return op.refuse(error.Busy, "journal tail moved for {s}", .{position.run_id});
        if (!try history.addresses(op, position)) return unaddressed(op, position);
        const generation = try history.generationOf(op, position.run_id);
        if (generation != expected.generation) return op.refuse(error.Busy, "journal history was rewritten for {s}", .{position.run_id});
        return generation;
    }

    fn tailUnmoved(protocol: *Protocol, expected: ?Tail) Error!bool {
        const op = protocol.op;
        const run_id = protocol.options.position.run_id;
        const after = if (expected) |tail| if (tail.seq == 0) null else tail.seq - 1 else null;
        const failure = try op.text("could not read journal for {s}", .{run_id});
        var page = try protocol.services.history.page(op, .{ .run_id = run_id, .after = after, .limit = 2 }, failure);
        defer page.deinit();
        const tail = expected orelse return page.entries.len == 0 and !page.has_more;
        if (page.entries.len != 1 or page.has_more or page.entries[0].seq != tail.seq) return false;
        const lineage = try pages.lineageOf(op.arena, page.entries[0]) orelse return tail.lineage_id == null;
        return tail.lineage_id != null and std.mem.eql(u8, lineage, tail.lineage_id.?);
    }

    fn verdict(protocol: *Protocol, allowed: bool) Error!Json {
        var fields: wire.Builder = .{ .arena = protocol.op.arena };
        try fields.put("allowed", .{ .bool = allowed });
        try fields.put("checkedAtMs", .{ .integer = protocol.now_ms });
        return fields.build();
    }

    /// Plans the cancellation of live children and explains the rest. Only a
    /// missing row counts as missing evidence. Any other read failure leaves a
    /// child's liveness unknown, which must stop the rewind.
    fn assessChildren(protocol: *Protocol, descendants: travel.Descendants) Error![]const audits.ChildWarning {
        const op = protocol.op;
        var warnings: std.ArrayList(audits.ChildWarning) = .empty;
        var planned: std.ArrayList(ChildPlan) = .empty;
        var resolved: std.StringHashMapUnmanaged(void) = .empty;
        for ([_]bool{ true, false }) |attached| {
            const kind = if (attached) "attached" else "detached";
            for (if (attached) descendants.attached else descendants.detached) |edge| {
                const child = edge.child_run_id;
                if ((try resolved.getOrPut(op.arena, child)).found_existing) continue;
                const row = try protocol.services.runs.find(op, child, try op.text("read {s} child {s}", .{ kind, child })) orelse {
                    try warnings.append(op.arena, .{ .child_run_id = child, .parent_seq = edge.parent_seq, .reason = if (attached)
                        "Attached child evidence is missing; the orphaned lineage edge remains disclosed."
                    else
                        "Detached child evidence is missing; the orphaned lineage edge remains disclosed." });
                    continue;
                };
                if (run_port.terminal(row)) {
                    try warnings.append(op.arena, .{ .child_run_id = child, .parent_seq = edge.parent_seq, .reason = if (attached)
                        try op.text("Terminal attached child {s} had its journal archived with parent run.", .{child})
                    else
                        try op.text("Terminal detached child {s} survives as an orphaned lineage edge.", .{child}) });
                    continue;
                }
                if (protocol.options.detached_children == .block)
                    return op.refuse(error.LiveChild, "live {s} child {s} blocks rewind", .{ kind, child });
                try planned.append(op.arena, .{ .edge = edge, .row = row });
            }
        }
        std.mem.sort(ChildPlan, planned.items, {}, struct {
            fn newestFirst(_: void, left: ChildPlan, right: ChildPlan) bool {
                return left.edge.parent_seq > right.edge.parent_seq;
            }
        }.newestFirst);
        protocol.planned = planned.items;
        return warnings.items;
    }

    /// The child policy already decided about spawned children, so their
    /// boundary records are disclosed instead of compensated. A fork's copied
    /// spawns still belong to the run it was cut from.
    fn assess(protocol: *Protocol, effects: []const boundary.EffectRecord, entries: []const journal.Entry, descendants: travel.Descendants, snapshot: ?history_store.Snapshot) Error!compensation.Plan {
        const op = protocol.op;
        const run_id = protocol.options.position.run_id;
        const prefix = try op.text("fork:{s}:", .{run_id});
        var copied: std.ArrayList(journal.Entry) = .empty;
        for (entries) |entry| if (std.mem.startsWith(u8, entry.event_id, prefix)) try copied.append(op.arena, entry);
        const inherited = try boundary.fromEntries(op, copied.items);

        var spawns: std.ArrayList(compensation.Assessment) = .empty;
        var rest: std.ArrayList(boundary.EffectRecord) = .empty;
        for (effects) |effect| {
            if (!spawned(effect, run_id, inherited, descendants)) {
                try rest.append(op.arena, effect);
                continue;
            }
            try spawns.append(op.arena, .{
                .effect = effect,
                .classification = .warning,
                .reason = "The child policy has assessed this spawn; inherited spawns remain owned by the original run.",
                .residue = effect.residue orelse "The child keeps its own journal.",
            });
        }
        var plan = try compensation.assess(op, protocol.services.cache, protocol.services.registry, rest.items, .{
            .change_id = if (snapshot) |pointer| pointer.change_id else null,
            .whole_repository = protocol.options.whole_repository,
            .operation_id = if (snapshot) |pointer| pointer.operation_id else null,
        });
        const assessments = try std.mem.concat(op.arena, compensation.Assessment, &.{ plan.assessments, spawns.items });
        std.mem.sort(compensation.Assessment, assessments, {}, struct {
            fn before(_: void, left: compensation.Assessment, right: compensation.Assessment) bool {
                return left.effect.seq < right.effect.seq;
            }
        }.before);
        plan.assessments = assessments;
        plan.effects = effects;
        return plan;
    }

    fn compensate(protocol: *Protocol, plan: compensation.Plan) Error!void {
        const op = protocol.op;
        const run_compensation = &protocol.compensator;
        const receipts = run_compensation.compensate(plan, .{ .context = protocol, .record_fn = recordReceipts }) catch |err| return protocol.keepCleanup(err);
        protocol.applied = .{ .receipts = receipts };
        protocol.detail.?.compensation = protocol.applied;
        try protocol.persist();
        try protocol.before(.compensate_effects);

        // Both pointers reach the audit before the workspace can change.
        protocol.applied = run_compensation.prepare(plan, receipts) catch |err| {
            protocol.applied = .{};
            return protocol.keepCleanup(err);
        };
        protocol.detail.?.compensation = protocol.applied;
        try protocol.persist();
        run_compensation.restore(protocol.applied) catch |err| {
            protocol.applied = .{};
            return protocol.keepCleanup(err);
        };
        try protocol.before(.restore_workspace);
        const pending = try op.arena.alloc(journal.RunId, protocol.planned.len);
        for (pending, protocol.planned) |*id, child| id.* = child.edge.child_run_id;
        protocol.detail.?.phase = .compensated;
        protocol.detail.?.pending_children = pending;
        try protocol.encodeUndone();
        try protocol.persist();
    }

    fn keepCleanup(protocol: *Protocol, err: Error) Error {
        if (protocol.compensator.standing) |standing| protocol.cleanup = .{ .message = protocol.op.describe(err), .standing = standing };
        return err;
    }

    fn recordReceipts(context: *anyopaque, op: *Operation, receipts: []const handlers.RollbackReceipt) Error!void {
        const protocol: *Protocol = @ptrCast(@alignCast(context));
        var next = protocol.detail.?;
        next.compensation = .{ .receipts = receipts };
        try protocol.services.store.updateAudit(op, protocol.audit_id, .{ .detail = try next.toJson(op.arena) });
        protocol.detail = next;
    }

    /// Claims are reversible and cancellations are not, so every planned child
    /// is held before the archive commits and only cancelled after it.
    fn commit(protocol: *Protocol) Error!history_store.ArchiveResult {
        const op = protocol.op;
        try protocol.children.ensureUnusedCapacity(op.arena, protocol.planned.len);
        for (protocol.planned) |plan| try protocol.claimChild(plan);
        try protocol.before(.archive_and_truncate);
        const owners = try op.arena.alloc(history_store.ChildOwner, protocol.children.items.len);
        for (owners, protocol.children.items) |*owner, child| owner.* = .{ .run_id = child.plan.edge.child_run_id, .owner = child.owner };
        const receipts = try protocol.applied.storeReceipts(op.arena, protocol.audit_id);
        protocol.archive_attempted = true;
        const archive = archive: {
            // The commit and this flag must agree, or a cancellation could roll
            // back effects whose history is already gone.
            const caller = op.io.swapCancelProtection(.blocked);
            defer _ = op.io.swapCancelProtection(caller);
            const result = try protocol.services.store.archiveAndTruncate(op, .{
                .position = protocol.options.position,
                .receipts = receipts,
                .owner = protocol.options.owner,
                .child_owners = owners,
            });
            protocol.archive_committed = true;
            break :archive result;
        };
        protocol.detail.?.phase = .archive_committed;
        try protocol.persist();
        return archive;
    }

    fn claimChild(protocol: *Protocol, plan: ChildPlan) Error!void {
        const op = protocol.op;
        const services = protocol.services;
        const child = plan.edge.child_run_id;
        const now_ms = services.now(op);
        var owner = protocol.options.owner;
        owner.nonce = try op.text("{s}:rewind-child:{s}", .{ owner.nonce, child });
        const evidence = if (plan.row.snapshot.status == .running)
            try services.evidence(op, plan.row, owner, now_ms) orelse return op.refuse(error.LiveChild, "child {s} is still live", .{child})
        else
            null;
        const caller = op.io.swapCancelProtection(.blocked);
        defer _ = op.io.swapCancelProtection(caller);
        const contention = try run_port.claimAndActivate(services.runs, op, .{
            .run_id = child,
            .expected = plan.row.snapshot,
            .claimant = owner,
            .now_ms = now_ms,
            .evidence = evidence,
            .operations = .{ .claim = try op.text("claim child {s}", .{child}), .activate = try op.text("activate child {s}", .{child}) },
        }) orelse
            return protocol.children.appendAssumeCapacity(.{ .plan = plan, .owner = owner });
        return if (contention == .lost)
            op.refuse(error.LiveChild, "child {s} lost its cancellation claim", .{child})
        else
            op.refuse(error.LiveChild, "could not claim child {s} for cancellation", .{child});
    }

    /// Runs after the archive commits. Each step records its progress, so a
    /// second pass skips what the first one finished.
    fn finish(protocol: *Protocol) Error!void {
        const op = protocol.op;
        const services = protocol.services;
        const position = protocol.options.position;
        try protocol.cancelled.ensureTotalCapacity(op.arena, protocol.children.items.len);
        for (protocol.children.items[protocol.cancelled.items.len..]) |child| {
            const child_id = child.plan.edge.child_run_id;
            const outcome = try services.runs.transition(op, child_id, .{ .owner = child.owner, .to = .cancelled }, try op.text("cancel child {s}", .{child_id}));
            if (outcome != .transitioned) return op.refuse(error.LiveChild, "child {s} lost its cancellation fence", .{child_id});
            protocol.cancelled.appendAssumeCapacity(child_id);
            const detail = &protocol.detail.?;
            detail.cancelled_children = protocol.cancelled.items;
            detail.pending_children = detail.pending_children.?[1..];
            try protocol.persist();
        }
        if (!protocol.suspended) {
            // The state on the row belongs to the future the archive removed.
            const state = try services.store.stateAt(op, position) orelse protocol.claimed.state_json;
            protocol.lease.releasing();
            const outcome = try services.runs.transition(op, position.run_id, .{ .owner = protocol.options.owner, .to = .suspended, .state_json = state }, "suspend rewound run");
            if (outcome != .transitioned) return op.refuse(error.Busy, "run {s} lost ownership before suspension", .{position.run_id});
            protocol.suspended = true;
        }
        const detail = &protocol.detail.?;
        detail.phase = .completed;
        detail.pending_children = &.{};
        try services.store.updateAudit(op, protocol.audit_id, .{ .status = .completed, .detail = try detail.toJson(op.arena) });
    }

    /// Undoes an uncommitted rewind, or finishes a committed one while this
    /// call still holds the run. The caller always sees the first failure.
    fn settle(protocol: *Protocol, failure: Error) Error {
        const op = protocol.op;
        const refusal = op.refusal;
        const message = op.describe(failure);
        const doubtful = protocol.archive_attempted or failure == error.Canceled;
        if (!protocol.archive_committed and doubtful) if (protocol.detail) |detail| if (detail.suffix_tail_seq) |tail| {
            // The commit can land and then fail to report. Nothing else can
            // append while this rewind holds the run, so an empty suffix whose
            // tail is archived proves it. Without that evidence the audit stays
            // open, because a rollback could reverse committed work.
            protocol.archive_committed = protocol.committed(tail, detail.generation) catch {
                op.refusal = refusal;
                return failure;
            };
        };
        if (protocol.archive_committed) {
            protocol.settleCommitted(message);
        } else protocol.settleUncommitted(failure, message) catch |err| {
            if (failure == error.Canceled) op.io.recancel();
            return err;
        };
        op.refusal = refusal;
        return failure;
    }

    fn committed(protocol: *Protocol, tail: journal.Seq, generation: ?u64) Error!bool {
        const op = protocol.op;
        const position = protocol.options.position;
        if (try protocol.services.history.extendsPast(op, position.run_id, position.frame.seq, "could not read the committed suffix")) return false;
        return protocol.services.store.archivedAt(op, position.run_id, tail, generation);
    }

    fn settleCommitted(protocol: *Protocol, message: []const u8) void {
        const detail = &protocol.detail.?;
        detail.phase = .archive_committed;
        detail.failure = message;
        protocol.persist() catch |err| std.log.warn("time travel could not persist a committed rewind audit: {t}", .{err});
        protocol.lease.guard(protocol.op, finishCommitted, .{protocol}) catch |err|
            std.log.warn("a committed rewind stays pending until startup recovery: {t}", .{err});
    }

    fn finishCommitted(protocol: *Protocol) Error!void {
        const op = protocol.op;
        if (!protocol.suspended) {
            const row = try protocol.services.runs.get(op, protocol.options.position.run_id, "read committed rewind owner");
            const owner = row.snapshot.owner;
            if (owner == null or !owner.?.eql(protocol.options.owner)) return op.refuse(error.FenceLost, "committed rewind no longer owns its run", .{});
        }
        return protocol.finish();
    }

    fn settleUncommitted(protocol: *Protocol, failure: Error, message: []const u8) Error!void {
        const op = protocol.op;
        const store = protocol.services.store;
        const left: ?Cleanup = protocol.cleanup orelse failed: {
            protocol.compensator.rollback(protocol.applied) catch |err|
                break :failed .{ .message = op.describe(err), .standing = protocol.compensator.standing orelse protocol.applied };
            break :failed null;
        };
        if (protocol.detail) |*detail| if (left != null or detail.compensation != null) {
            // This lands before the run can be given back. Otherwise a later
            // recovery would repeat rollbacks that already happened.
            detail.compensation = if (left) |cleanup| cleanup.standing else null;
            if (left == null) try store.updateAudit(op, protocol.audit_id, .{ .detail = protocol.undone.? }) else try protocol.persist();
        };
        if (try protocol.giveBack()) |problem| {
            // Activation consumed the claim, so nothing retries this. The caller
            // must hear that the run was not restored.
            const code = if (failure == error.Canceled) error.Unknown else failure;
            return op.refuse(code, "{s}; {s}", .{ message, problem });
        }
        const detail = if (protocol.detail) |*present| present else return;
        const recorded = if (left) |cleanup| failure_text: {
            const reason = try op.text("{s}: {s}", .{ travel.TimeTravelErrorCode.tag, cleanup.message });
            detail.rollback_failure = reason;
            break :failure_text try op.text("{s}; rollback failed: {s}", .{ message, reason });
        } else message;
        detail.phase = if (left == null) .rolled_back else .terminal_failure;
        detail.cancelled_children = protocol.cancelled.items;
        detail.failure = recorded;
        store.updateAudit(op, protocol.audit_id, .{ .status = .failed, .detail = try detail.toJson(op.arena) }) catch |err|
            std.log.warn("time travel could not persist a failed rewind audit: {t}", .{err});
        if (left != null) return op.refuse(error.CompensationFailed, "{s}", .{recorded});
    }

    /// Returns every reason a claimed row could not be restored.
    fn giveBack(protocol: *Protocol) Error!?[]const u8 {
        const op = protocol.op;
        const runs = protocol.services.runs;
        var problems: std.ArrayList(u8) = .empty;
        for (protocol.children.items) |child| {
            const id = child.plan.edge.child_run_id;
            // No transition returns a child to `pending` or to a dead owner, so
            // `suspended` is the one resting state that frees every child.
            // Restoring matters more than naming the child in a refusal.
            const operation = op.text("restore child {s}", .{id}) catch "restore child";
            const outcome = runs.transition(op, id, run_port.restoration(child.owner, .suspended, child.plan.row.state_json), operation) catch |err| {
                try report(op, &problems, "{s}", .{op.describe(err)});
                continue;
            };
            if (outcome != .transitioned) try report(op, &problems, "restore child {s} returned {s}", .{ id, run_port.transitionName(outcome) });
        }
        const row = protocol.claimed;
        const id = protocol.options.position.run_id;
        if (runs.transition(op, id, run_port.restoration(protocol.options.owner, row.snapshot.status, row.state_json), "restore run state")) |outcome| {
            if (outcome != .transitioned) try report(op, &problems, "restore run state returned {s}", .{run_port.transitionName(outcome)});
        } else |err| try report(op, &problems, "{s}", .{op.describe(err)});
        return if (problems.items.len == 0) null else problems.items;
    }
};

fn report(op: *Operation, problems: *std.ArrayList(u8), comptime format: []const u8, args: anytype) Error!void {
    if (problems.items.len != 0) try problems.appendSlice(op.arena, "; ");
    return problems.print(op.arena, format, args);
}

fn spawned(effect: boundary.EffectRecord, run_id: []const u8, inherited: []const boundary.EffectRecord, descendants: travel.Descendants) bool {
    if (effect.status != .succeeded or !std.mem.eql(u8, effect.kind, boundary.child_spawn_kind) or !describesSpawn(effect.output)) return false;
    if (!std.mem.eql(u8, effect.run_id, run_id)) for (inherited) |copy| if (std.mem.eql(u8, copy.id, effect.id)) return true;
    for ([_][]const travel.LineageEdge{ descendants.attached, descendants.detached }) |edges| for (edges) |edge| {
        if (edge.kind == .child and edge.parent_seq == effect.seq and std.mem.eql(u8, edge.parent_run_id, effect.run_id)) return true;
    };
    return false;
}

fn describesSpawn(output: ?Json) bool {
    const fields = wire.Reader.init(output) catch return false;
    const child = fields.identifier("childRunId") catch return false;
    const flow = fields.identifier("flowName") catch return false;
    const attached = fields.boolean("attached") catch return false;
    return child != null and flow != null and attached != null;
}
