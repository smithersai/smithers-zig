//! Worker turn transport and persist-first lifecycle receipts.
const std = @import("std");
const model = @import("model.zig");
const session_mod = @import("session.zig");
const steering_mod = @import("steering.zig");
const Allocator = std.mem.Allocator;
const Error = model.Error;
const Json = model.Json;
const eql = std.mem.eql;

pub const Status = enum { queued, requested, input, running, waiting, parked, done, failed, cancelled };
pub const Transition = enum { admit, launch, input, fill, block, unblock, park, wake, sleep, retry, reattach, done, fail, cancel };

pub fn settled(status: Status) bool {
    return status == .done or status == .failed or status == .cancelled;
}

pub fn step(status: Status, transition: Transition, full: bool) ?Status {
    return switch (transition) {
        .admit => if (status == .queued) .requested else null,
        .launch => switch (status) {
            .requested => .running,
            .parked => .parked,
            else => null,
        },
        .input => if (status == .requested) .input else null,
        .fill => if (status == .input) .requested else null,
        .block => if (status == .running or status == .waiting) .waiting else null,
        .unblock => if (status == .running or status == .waiting) .running else null,
        .park => switch (status) {
            .queued, .requested, .running, .waiting, .parked => .parked,
            else => null,
        },
        .wake => switch (status) {
            .parked => if (full) .queued else .running,
            .queued => .running,
            else => null,
        },
        .sleep => if (status == .failed) .parked else null,
        .retry => if (status == .failed or status == .cancelled) (if (full) .queued else .requested) else null,
        .reattach => if (status == .failed or status == .cancelled) .running else null,
        .done => .done,
        .fail => .failed,
        .cancel => .cancelled,
    };
}

pub const Task = struct {
    id: []const u8,
    title: []const u8,
    prompt: []const u8,
    seat: []const u8,
    history: []const Json = &.{},
    continuation_id: []const u8,
};

pub const CancelIntent = struct {
    context: ?*anyopaque = null,
    requested: *const fn (?*anyopaque) bool,
};

pub const Options = struct {
    task: Task,
    pointer: session_mod.Header,
    resume_revision: ?u64 = null,
    steering: ?*steering_mod.Queue = null,
    cancel_intent: ?CancelIntent = null,
};

pub const Receipt = struct {
    revision: u64,
    status: Status,
    wake_at: ?i64 = null,
};

pub const Worker = struct {
    host: model.Host,
    session: session_mod.Session,
    clock: model.Clock,

    /// The host is borrowed. Its owner disposes it after all workers finish.
    pub fn run(worker: Worker, allocator: Allocator, io: std.Io, options: Options) Error!Receipt {
        const task = options.task;
        if (!model.validIdentifier(task.id) or !model.validText(task.title) or !model.validText(task.prompt) or
            !model.validIdentifier(task.seat) or !model.validIdentifier(task.continuation_id))
            return error.InvalidWorker;
        try io.checkCancel();
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const arena = memory.allocator();
        const at = worker.clock.millis(io);
        var turn: Turning = .{
            .worker = worker,
            .options = options,
            .allocator = allocator,
        };
        defer if (turn.active_seat) |seat| allocator.free(seat);

        if (options.resume_revision) |expected| {
            var saved = (try worker.session.load(allocator, io, options.pointer.id, null)) orelse return error.SessionMissing;
            defer saved.deinit();
            if (saved.revision != expected) return error.SessionConflict;
            const previous = try recover(saved.records, task.id, at);
            if (previous == .parked) return .{ .revision = expected, .status = .parked, .wake_at = previous.parked };
            if (previous != .runnable) return error.InvalidWorker;
            const prior = previous.runnable;
            const prompt = model.get(prior, "prompt") orelse return error.SessionCorrupt;
            if (prompt != .string or !eql(u8, prompt.string, task.prompt) or
                !eql(u8, model.tag(prior, "seat") orelse "", task.seat)) return error.InvalidWorker;
            const recorded_history = model.get(prior, "history") orelse .null;
            if (recorded_history == .array) {
                const record = try std.json.Stringify.valueAlloc(arena, recorded_history, .{});
                const offered = try std.json.Stringify.valueAlloc(arena, task.history, .{});
                if (!eql(u8, record, offered)) return error.InvalidWorker;
            }
            turn.continued_from = saved.records.len;
            if (model.tag(prior, "activeSeat")) |seat| turn.active_seat = try allocator.dupe(u8, seat);
            if (model.millis(prior, "parks")) |parks| {
                turn.parks = std.math.cast(u32, parks) orelse return error.SessionCorrupt;
            }
        }
        const admitted = try turn.tab(arena);
        turn.status = step(turn.status, .launch, false) orelse return error.InvalidWorker;
        const running = try turn.tab(arena);
        const prompt = try model.json(arena, .{ .type = "user", .at = at, .text = task.prompt });
        turn.revision = try worker.session.append(
            allocator,
            io,
            options.pointer.id,
            if (options.resume_revision) |revision| .{ .revision = revision } else .create,
            options.pointer,
            &.{ admitted, prompt, running },
        );
        const result = worker.host.execute(arena, io, .{
            .prompt = task.prompt,
            .seat = task.seat,
            .role = .worker,
            .source = task.id,
            .history = task.history,
            .steering = if (options.steering) |queue| queue.source() else null,
        }, .{ .context = &turn, .publish = Turning.event });

        // The host has joined its producer. Give terminal receipt publication
        // a chance to finish even when a process interruption stopped the turn.
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const outcome = result catch |err| switch (err) {
            error.Canceled => try model.json(arena, .{ ._tag = "cancelled" }),
            error.SessionConflict, error.SessionCommitUncertain, error.SessionWriteFailed, error.SessionCorrupt => return err,
            error.OutOfMemory, error.RecordLimit => return err,
            else => try model.message(arena, "failed", @errorName(err)),
        };
        const ended = try model.outcome(outcome);
        if (ended == .cancelled and turn.status == .parked and !cancelRequested(options.cancel_intent)) {
            return .{ .revision = turn.revision, .status = .parked, .wake_at = turn.wake_at };
        }
        return turn.finish(arena, io, outcome, ended);
    }
};

fn cancelRequested(intent: ?CancelIntent) bool {
    const signal = intent orelse return false;
    return signal.requested(signal.context);
}

const Turning = struct {
    worker: Worker,
    options: Options,
    allocator: Allocator,
    revision: u64 = 0,
    status: Status = .requested,
    active_seat: ?[]const u8 = null,
    parks: u32 = 0,
    wake_at: ?i64 = null,
    continued_from: ?usize = null,
    answer: ?[]const u8 = null,
    message: ?[]const u8 = null,
    failure: ?Json = null,

    fn tab(turn: Turning, arena: Allocator) Error!Json {
        const task = turn.options.task;
        return model.json(arena, .{ .type = "tab", .tab = .{
            .id = task.id,
            .file = turn.options.pointer.id,
            .title = task.title,
            .prompt = task.prompt,
            .status = @tagName(turn.status),
            .seat = task.seat,
            .activeSeat = turn.active_seat,
            .continuationId = task.continuation_id,
            .continuedFrom = turn.continued_from,
            .history = task.history,
            .parks = turn.parks,
            .wakeAt = turn.wake_at,
            .answer = turn.answer,
            .message = turn.message,
            .failure = turn.failure,
        } });
    }

    fn event(context: ?*anyopaque, io: std.Io, value: Json) Error!void {
        const turn: *Turning = @ptrCast(@alignCast(context orelse return error.InvalidWorker));
        const kind = model.tag(value, "_tag") orelse return error.InvalidEvent;
        if (eql(u8, kind, "model-delta") or eql(u8, kind, "aborted")) return;
        var memory: std.heap.ArenaAllocator = .init(turn.allocator);
        defer memory.deinit();
        const arena = memory.allocator();
        const observed = try model.json(arena, .{ .type = "event", .at = turn.worker.clock.millis(io), .event = value });
        var updated = false;
        if (eql(u8, kind, "model-selected")) {
            try turn.select(model.tag(value, "seat") orelse return error.InvalidEvent);
            updated = true;
        } else if (eql(u8, kind, "seat-failed-over")) {
            try turn.select(model.tag(value, "to") orelse return error.InvalidEvent);
            updated = true;
        } else if (eql(u8, kind, "model-parked")) {
            turn.status = step(turn.status, .park, false) orelse return error.InvalidWorker;
            turn.wake_at = model.millis(value, "wakeAt") orelse return error.InvalidEvent;
            turn.parks +|= 1;
            try turn.select(model.tag(value, "seat") orelse return error.InvalidEvent);
            updated = true;
        } else if (eql(u8, kind, "model-unparked")) {
            turn.status = step(turn.status, .wake, false) orelse return error.InvalidWorker;
            turn.wake_at = null;
            try turn.select(model.tag(value, "seat") orelse return error.InvalidEvent);
            updated = true;
        } else if (eql(u8, kind, "model-settled") and turn.parks > 0) {
            turn.parks = 0;
            updated = true;
        }
        if (updated) {
            try turn.commit(io, &.{ observed, try turn.tab(arena) });
        } else {
            try turn.commit(io, &.{observed});
        }
    }

    fn select(turn: *Turning, seat: []const u8) Error!void {
        const next = try turn.allocator.dupe(u8, seat);
        if (turn.active_seat) |old| turn.allocator.free(old);
        turn.active_seat = next;
    }

    fn commit(turn: *Turning, io: std.Io, records: []const Json) Error!void {
        turn.revision = try turn.worker.session.append(
            turn.allocator,
            io,
            turn.options.pointer.id,
            .{ .revision = turn.revision },
            null,
            records,
        );
    }

    fn finish(turn: *Turning, arena: Allocator, io: std.Io, outcome: Json, ended: model.Outcome) Error!Receipt {
        const at = turn.worker.clock.millis(io);
        const undelivered = if (turn.options.steering) |queue| try queue.take(arena, io) else &.{};
        const status, const status_event = switch (ended) {
            .done => .{ Status.done, Transition.done },
            .failed => .{ Status.failed, Transition.fail },
            .cancelled => .{ Status.cancelled, Transition.cancel },
        };
        const answer = model.get(outcome, "answer") orelse .null;
        const message = model.get(outcome, "message") orelse .null;
        turn.answer = if (answer == .string) answer.string else null;
        turn.message = if (message == .string) message.string else null;
        turn.failure = model.get(outcome, "failure");
        const payload = try model.json(arena, .{
            ._tag = @tagName(status),
            .answer = turn.answer,
            .message = turn.message,
            .headline = model.tag(outcome, "headline"),
            .failure = turn.failure,
            .unchecked = model.get(outcome, "unchecked"),
        });
        const receipt = try model.json(arena, .{ .type = "outcome", .at = at, .prompt = turn.options.task.prompt, .outcome = payload });
        turn.status = step(turn.status, status_event, false) orelse return error.InvalidWorker;
        const terminal = try turn.tab(arena);
        if (undelivered.len > 0) {
            const pending = try std.mem.join(arena, " / ", undelivered);
            const note = try std.mem.concat(arena, u8, &.{ "Not delivered: ", pending });
            try turn.commit(io, &.{ try model.json(arena, .{ .type = "note", .at = at, .text = note }), receipt, terminal });
        } else {
            try turn.commit(io, &.{ receipt, terminal });
        }
        return .{ .revision = turn.revision, .status = turn.status };
    }
};

pub const Recovery = union(enum) { missing, inert, settled: Status, parked: i64, runnable: Json };

/// Resolve a fenced worker record after a process restart. A typed outcome
/// written later than the current continuation still beats older live status.
pub fn recover(records: []const Json, id: []const u8, at: i64) Error!Recovery {
    var index: ?usize = null;
    var tab_record: Json = .null;
    for (records, 0..) |record, row| {
        if (!eql(u8, model.tag(record, "type") orelse "", "tab")) continue;
        const tab = model.get(record, "tab") orelse continue;
        if (eql(u8, model.tag(tab, "id") orelse "", id)) {
            index = row;
            tab_record = record;
        }
    }
    const latest = index orelse return .missing;
    const tab = model.get(tab_record, "tab") orelse return error.SessionCorrupt;
    const state = std.meta.stringToEnum(Status, model.tag(tab, "status") orelse "") orelse return error.SessionCorrupt;
    if (settled(state)) return .{ .settled = state };
    if (!session_mod.workerMayResume(tab_record)) return .inert;
    for (records[latest + 1 ..]) |record| {
        if (!eql(u8, model.tag(record, "type") orelse "", "outcome")) continue;
        const outcome = model.get(record, "outcome") orelse continue;
        const ended = try model.outcome(outcome);
        return .{ .settled = switch (ended) {
            .done => .done,
            .failed => .failed,
            .cancelled => .cancelled,
        } };
    }
    if (state == .parked) {
        if (model.millis(tab, "wakeAt")) |when| if (when > at) return .{ .parked = when };
    }
    return .{ .runnable = tab };
}
