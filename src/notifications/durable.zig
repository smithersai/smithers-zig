//! Conditional admission and boundary delivery over an injected journal transaction.
const std = @import("std");
const journal = @import("../journal.zig");
const crypto = @import("../crypto.zig");
const model = @import("model.zig");
const wire = @import("wire.zig");
const fold = @import("fold.zig");
const store = @import("store.zig");
const fold_cache = @import("fold_cache.zig");

const Allocator = std.mem.Allocator;
const Error = model.Error;
const Session = store.Session;
const eql = std.mem.eql;

pub const DurableQueue = struct {
    backend: store.Store,
    digest: crypto.Digest,
    capacity: usize = model.default_capacity,
    cache: ?*fold_cache.Cache = null,

    pub fn service(queue: *const DurableQueue) model.NotificationQueue {
        return .{ .context = queue, .vtable = &vtable };
    }

    const vtable: model.NotificationQueue.VTable = .{ .admit = admit, .drain = drain, .pending = pending };

    fn admit(context: ?*const anyopaque, allocator: Allocator, run_id: []const u8, value: model.Notification, version: ?u64, detail: ?*model.Diagnostic) Error!model.AdmissionReceipt {
        const queue: *const DurableQueue = @ptrCast(@alignCast(context orelse return error.NotificationUnavailable));
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const scratch = memory.allocator();
        const notification = try wire.validate(scratch, run_id, value, version, detail);
        const hash = try wire.fingerprint(scratch, queue.digest, notification);
        const identity = try identityOf(scratch, value);
        const identity_hash = try wire.fingerprint(scratch, queue.digest, identity);
        const source = try wire.admissionSource(scratch, value.id);
        const result = try queue.perform(allocator, run_id, .{ .admit = .{
            .value = value,
            .notification = notification,
            .identity = identity,
            .hash = &hash,
            .identity_hash = &identity_hash,
            .version = version,
            .source = source,
        } }, detail);
        return result.admission;
    }

    fn drain(context: ?*const anyopaque, allocator: Allocator, input: model.DrainInput, detail: ?*model.Diagnostic) Error!model.DrainReceipt {
        const queue: *const DurableQueue = @ptrCast(@alignCast(context orelse return error.NotificationUnavailable));
        if (!wire.validId(input.run_id)) return wire.invalid(detail, "runId");
        if (input.cutoff_seq) |seq| if (seq > journal.max_sequence + 1) return wire.invalid(detail, "cutoffSeq");
        if (input.selection == .chain_messages and (input.would_idle or input.ids != null or
            (input.cutoff_seq != null and input.cutoff_seq.? > journal.max_sequence)))
            return wire.invalid(detail, "chain selection");
        if (input.selection == .chain_messages and !queue.backend.commits_outermost) return error.NotificationUnavailable;
        const source = try wire.drainSource(allocator, input.target_lineage_id, input.boundary, detail);
        defer allocator.free(source);
        const result = try queue.perform(allocator, input.run_id, .{ .drain = .{ .input = input, .source = source } }, detail);
        return result.drain;
    }

    fn pending(context: ?*const anyopaque, allocator: Allocator, run_id: []const u8) Error!model.PendingReceipt {
        const queue: *const DurableQueue = @ptrCast(@alignCast(context orelse return error.NotificationUnavailable));
        if (!wire.validId(run_id)) return error.NotificationInvalid;
        const result = try queue.perform(allocator, run_id, .pending, null);
        return result.pending;
    }

    fn perform(queue: DurableQueue, allocator: Allocator, run_id: []const u8, request: Request, detail: ?*model.Diagnostic) Error!Receipt {
        const cache = if (queue.cache) |candidate| if (candidate.serves(queue.backend)) candidate else null else null;
        var operation: Operation = .{ .allocator = allocator, .run_id = run_id, .request = request, .capacity = queue.capacity, .detail = detail, .cache = cache };
        errdefer operation.discard();
        try queue.backend.transact(queue.backend.context, .{ .context = &operation, .run = Operation.run });
        const receipt = operation.result orelse return error.NotificationUnavailable;
        if (operation.snapshot) |snapshot| cache.?.publish(run_id, snapshot);
        return receipt;
    }
};

const Admit = struct {
    value: model.Notification,
    notification: model.Json,
    identity: model.Json,
    hash: []const u8,
    identity_hash: []const u8,
    version: ?u64,
    source: []const u8,
};
const Drain = struct { input: model.DrainInput, source: []const u8 };
const Request = union(enum) { admit: Admit, drain: Drain, pending };
const Receipt = union(enum) { admission: model.AdmissionReceipt, drain: model.DrainReceipt, pending: model.PendingReceipt };

const Operation = struct {
    allocator: Allocator,
    run_id: []const u8,
    request: Request,
    capacity: usize,
    detail: ?*model.Diagnostic,
    result: ?Receipt = null,
    cache: ?*fold_cache.Cache,
    snapshot: ?fold_cache.Snapshot = null,

    fn discard(operation: *Operation) void {
        if (operation.result) |*result| switch (result.*) {
            inline else => |*receipt| receipt.deinit(),
        };
        operation.result = null;
        if (operation.snapshot) |*snapshot| snapshot.deinit();
        operation.snapshot = null;
    }

    fn run(context: *anyopaque, session: Session) Error!void {
        const operation: *Operation = @ptrCast(@alignCast(context));
        operation.discard();
        if (operation.detail) |detail| detail.* = .{};
        var scratch: std.heap.ArenaAllocator = .init(operation.allocator);
        defer scratch.deinit();
        const state = try operation.load(scratch.allocator(), session);
        // JSON arrays hold a managed allocator whose address must survive returning a receipt.
        const receipt = try operation.allocator.create(std.heap.ArenaAllocator);
        receipt.* = .init(operation.allocator);
        errdefer model.freeArena(receipt);
        const view: View = .{ .result = receipt.allocator(), .scratch = scratch.allocator(), .session = session, .run_id = operation.run_id, .state = state };
        switch (operation.request) {
            .admit => |input| {
                const value = try admitIn(view, input, operation.capacity, operation.detail);
                operation.result = .{ .admission = .{
                    .arena = receipt,
                    .notification_id = value.id,
                    .decision = value.decision,
                    .seq = value.seq,
                    .duplicate = value.duplicate,
                    .consumed = value.consumed != null,
                    .consumed_notification = value.consumed,
                } };
            },
            .drain => |input| {
                const boundary = try view.result.dupe(u8, input.input.boundary);
                const value = try drainIn(view, input);
                operation.result = .{ .drain = .{
                    .arena = receipt,
                    .boundary = boundary,
                    .notifications = value.values,
                    .duplicate = value.duplicate,
                    .chain_cutoff_seq = value.chain_cutoff_seq,
                } };
            },
            .pending => {
                const values = try view.resolvePending(state.pending.items);
                operation.result = .{ .pending = .{ .arena = receipt, .notifications = values } };
            },
        }
    }

    fn load(operation: *Operation, scratch: Allocator, session: Session) Error!fold.State {
        const cache = operation.cache orelse return fold.State.load(scratch, operation.allocator, session, operation.run_id);
        const head = session.history orelse return fold.State.load(scratch, operation.allocator, session, operation.run_id);
        const history = try head(session.context, operation.run_id);
        operation.snapshot = cache.take(operation.run_id, history) orelse fold_cache.Snapshot.init(cache.allocator, history);
        const snapshot = &operation.snapshot.?;
        try snapshot.state.extend(snapshot.arena.allocator(), operation.allocator, session, operation.run_id);
        return snapshot.state;
    }
};

const View = struct {
    result: Allocator,
    scratch: Allocator,
    session: Session,
    run_id: []const u8,
    state: fold.State,

    fn eventAt(view: View, allocator: Allocator, seq: journal.Seq) Error!?wire.Event {
        var page = try view.session.entries(view.session.context, view.scratch, .{
            .run_id = view.run_id,
            .after = if (seq == 0) null else seq - 1,
            .limit = 1,
        });
        defer page.deinit();
        if (page.entries.len == 0 or page.entries[0].seq != seq) return null;
        return wire.fromEntry(allocator, page.entries[0]);
    }

    fn admissionAt(view: View, allocator: Allocator, seq: journal.Seq, id: []const u8) Error!?wire.Admitted {
        const event = (try view.eventAt(allocator, seq)) orelse return null;
        if (event != .admitted or !eql(u8, event.admitted.notification.id, id)) return null;
        return event.admitted;
    }

    fn resolve(view: View, id: []const u8) Error!model.Notification {
        const record = view.state.admissions.get(id) orelse return error.NotificationUnavailable;
        const admitted = (try view.admissionAt(view.result, record.seq, id)) orelse return error.NotificationUnavailable;
        return admitted.notification;
    }

    fn resolvePending(view: View, items: []const fold.Pending) Error![]const model.Notification {
        const values = try view.result.alloc(model.Notification, items.len);
        for (values, items) |*value, item| value.* = try view.resolve(item.id);
        return values;
    }

    fn emit(view: View, source: []const u8, version: u64, event_type: []const u8, payload: model.Json) Error!journal.DurableReceipt {
        return view.session.emit_unfenced(view.session.context, view.scratch, .{
            .run_id = view.run_id,
            .source_id = source,
            .source_seq = version,
            .dedupe = .identity,
            .event_type = event_type,
            .payload = payload,
        });
    }
};

const Admission = struct {
    id: []const u8,
    decision: model.AdmissionDecision,
    seq: ?journal.Seq = null,
    duplicate: bool = false,
    consumed: ?model.Notification = null,
};

fn admitIn(view: View, input: Admit, capacity: usize, detail: ?*model.Diagnostic) Error!Admission {
    const id = try view.result.dupe(u8, input.value.id);
    var replacing = false;
    if (view.state.admissions.get(id)) |prior| {
        const previous_version = prior.version orelse 0;
        var duplicate: Admission = .{ .id = id, .decision = prior.decision, .seq = prior.seq, .duplicate = true };
        replacing = input.version != null and input.version.? > previous_version;
        if (replacing) {
            if (!try matchesAdmission(view, input, prior, true)) return error.NotificationIdReused;
            if (view.state.pendingIndex(id) == null) {
                const original = (try view.admissionAt(view.result, prior.seq, id)) orelse return error.NotificationUnavailable;
                duplicate.consumed = original.notification;
                return duplicate;
            }
        } else {
            if (input.version) |version| if (version < previous_version) return duplicate;
            if (!try matchesAdmission(view, input, prior, false)) return error.NotificationIdReused;
            return duplicate;
        }
    }
    const decision: model.AdmissionDecision = if (replacing or view.state.coalesceIndex(input.value) != null)
        .coalesced
    else if (view.state.pending.items.len < capacity)
        .admitted
    else
        return .{ .id = id, .decision = .@"rejected-full" };
    const data = try wire.encodeAdmitted(view.scratch, input.notification, decision, input.hash, input.identity_hash, input.version);
    const written = try view.emit(input.source, input.version orelse 0, wire.admitted_type, data);
    switch (written) {
        .accepted => |accepted| {
            const admitted = try validateWrittenAdmission(view, accepted.seq, input.value, detail);
            return .{ .id = id, .decision = admitted.decision, .seq = accepted.seq };
        },
        .duplicate => |prior| {
            if (prior.status != .committed) return error.NotificationUnavailable;
            const admitted = (try view.admissionAt(view.scratch, prior.seq, id)) orelse return error.NotificationIdReused;
            if (admitted.fingerprint) |hash| if (!eql(u8, hash, input.hash)) return error.NotificationIdReused;
            return .{ .id = id, .decision = admitted.decision, .seq = prior.seq, .duplicate = true };
        },
    }
}

fn validateWrittenAdmission(view: View, seq: journal.Seq, input: model.Notification, detail: ?*model.Diagnostic) Error!wire.Admitted {
    var page = try view.session.entries(view.session.context, view.scratch, .{ .run_id = view.run_id, .after = if (seq == 0) null else seq - 1, .limit = 1 });
    defer page.deinit();
    if (page.entries.len == 0 or page.entries[0].seq != seq) return error.NotificationUnavailable;
    const entry = page.entries[0];
    const value = std.json.parseFromSliceLeaky(model.Json, view.scratch, entry.payload_json, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.NotificationInvalid,
    };
    const stored = wire.decodeAdmitted(view.scratch, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidPayload => return error.NotificationInvalid,
    };
    if (!eql(u8, stored.notification.id, input.id)) return wire.invalid(detail, "id");
    if (!eql(u8, stored.notification.target_lineage_id, input.target_lineage_id)) return wire.invalid(detail, "targetLineageId");
    if (!equalOptional(stored.notification.coalescing_key, input.coalescing_key)) return wire.invalid(detail, "coalescingKey");
    return stored;
}

fn equalOptional(left: ?[]const u8, right: ?[]const u8) bool {
    const text = left orelse return right == null;
    return eql(u8, text, right orelse return false);
}

fn matchesAdmission(view: View, input: Admit, prior: fold.Committed, identity: bool) Error!bool {
    const hash = if (identity) prior.identity_fingerprint else prior.fingerprint;
    if (hash) |stored| return eql(u8, stored, if (identity) input.identity_hash else input.hash);
    const original = (try view.admissionAt(view.scratch, prior.seq, input.value.id)) orelse return error.NotificationUnavailable;
    const value = if (identity) try identityOf(view.scratch, original.notification) else try wire.encodeNotification(view.scratch, original.notification);
    return wire.equalContent(view.scratch, value, if (identity) input.identity else input.notification);
}

fn identityOf(allocator: Allocator, value: model.Notification) Allocator.Error!model.Json {
    var copy = value;
    copy.payload = .null;
    return wire.encodeNotification(allocator, copy);
}

const Delivery = struct {
    values: []const model.Notification,
    duplicate: bool,
    chain_cutoff_seq: ?journal.Seq,
};

fn drainIn(view: View, drain: Drain) Error!Delivery {
    if (view.state.promotions.get(drain.source)) |seq| return replayDrain(view, drain, seq);
    var input = drain.input;
    const cutoff = if (input.selection == .chain_messages)
        input.cutoff_seq orelse view.state.cursor orelse 0
    else
        null;
    if (cutoff) |seq| {
        if (seq > (view.state.cursor orelse 0)) return error.NotificationUnavailable;
        input.cutoff_seq = seq;
    }
    const selected = try view.state.select(view.scratch, input);
    const notices = try view.resolvePending(selected);
    try validateChainMessages(input, notices);
    const data = try wire.encodePromoted(view.scratch, input.boundary, input.target_lineage_id, notices, cutoff);
    const emitted = try view.emit(drain.source, 0, wire.promoted_type, data);
    switch (emitted) {
        .accepted => |accepted| {
            const event = try promotionAt(view, drain, accepted.seq);
            if (event.ids.len != notices.len or event.chain_cutoff_seq != cutoff) return error.NotificationUnavailable;
            for (event.ids, notices) |id, notice| if (!eql(u8, id, notice.id)) return error.NotificationUnavailable;
            return .{ .values = notices, .duplicate = false, .chain_cutoff_seq = cutoff };
        },
        .duplicate => |prior| {
            if (prior.status != .committed) return error.NotificationUnavailable;
            return replayDrain(view, drain, prior.seq);
        },
    }
}

fn replayDrain(view: View, drain: Drain, seq: journal.Seq) Error!Delivery {
    const event = try promotionAt(view, drain, seq);
    const values = try view.result.alloc(model.Notification, event.ids.len);
    for (values, event.ids) |*value, id| {
        value.* = try view.resolve(id);
        if (event.chain_cutoff_seq) |cutoff| {
            const admission = view.state.admissions.get(id) orelse return error.NotificationUnavailable;
            if (admission.seq > cutoff or fold.chainMessage(value.*) == null or
                !eql(u8, value.target_lineage_id, drain.input.target_lineage_id)) return error.NotificationUnavailable;
        }
    }
    try validateChainMessages(drain.input, values);
    return .{ .values = values, .duplicate = true, .chain_cutoff_seq = event.chain_cutoff_seq };
}

fn validateChainMessages(input: model.DrainInput, notices: []const model.Notification) Error!void {
    if (input.selection != .chain_messages) return;
    if (notices.len > input.chain_limits.messages) return error.NotificationFull;
    var bytes = input.chain_limits.bytes;
    for (notices) |notice| {
        const text = fold.chainMessage(notice) orelse return error.NotificationUnavailable;
        bytes = std.math.sub(usize, bytes, text.len +| input.chain_limits.message_overhead) catch return error.NotificationFull;
    }
}

fn promotionAt(view: View, drain: Drain, seq: journal.Seq) Error!wire.Promoted {
    const event = (try view.eventAt(view.scratch, seq)) orelse return error.NotificationUnavailable;
    if (event != .promoted or !eql(u8, event.promoted.boundary, drain.input.boundary) or
        !eql(u8, event.promoted.target_lineage_id, drain.input.target_lineage_id)) return error.NotificationUnavailable;
    if ((drain.input.selection == .chain_messages) != (event.promoted.chain_cutoff_seq != null))
        return error.NotificationUnavailable;
    if (drain.input.selection == .chain_messages) {
        if (drain.input.cutoff_seq) |requested| if (requested != event.promoted.chain_cutoff_seq.?) return error.NotificationUnavailable;
    }
    return event.promoted;
}
