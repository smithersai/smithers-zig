//! Durable deferred and clock operations over the pinned EngineStore schema.
const std = @import("std");
const db = @import("../database.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const model = @import("waits_model.zig");
const sql = @import("waits_sql.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const DbError = db.DatabaseError;
const Value = db.Value;
const Refusal = error{ InvalidWait, DecodeFailed, WaitLimitExceeded, FenceLost, EngineStateFault, DigestFailed } || journal.JournalError;
pub const Error = DbError || Refusal;

pub const DeferredAddress = model.DeferredAddress;
pub const DeferredRow = model.DeferredRow;
pub const DeferredInput = model.DeferredInput;
pub const DeferredDigest = model.DeferredDigest;
pub const Completion = model.Completion;
pub const CompleteDeferredOutcome = model.CompleteDeferredOutcome;
pub const ClockAddress = model.ClockAddress;
pub const ClockRow = model.ClockRow;
pub const ScheduleClockOutcome = model.ScheduleClockOutcome;
pub const CompleteClockOutcome = model.CompleteClockOutcome;
pub const Scope = model.Scope;
pub const FireOutcome = model.FireOutcome;
pub const Owned = model.Owned;
pub const Sweep = model.Sweep;
pub const OwnedExit = model.OwnedExit;
pub const Exit = model.Exit;
pub const CauseReason = model.CauseReason;
pub const Journal = @import("waits_journal.zig").Journal;
pub const testing = @import("waits_conformance.zig");

pub const Limits = struct {
    max_rows: usize = 4096,
    max_address_bytes: usize = 16 * 1024,
    max_payload_bytes: usize = 2 * 1024 * 1024,

    fn validate(limits: Limits) error{InvalidWait}!void {
        if (limits.max_rows == 0 or limits.max_rows >= std.math.maxInt(i32) or
            limits.max_address_bytes == 0 or limits.max_address_bytes > std.math.maxInt(i32) or
            limits.max_payload_bytes == 0 or limits.max_payload_bytes > std.math.maxInt(i32)) return error.InvalidWait;
    }
};

pub const Fact = union(enum) {
    deferred_completed: model.Completion,
    deferred_consumed: Consume,
    clock_scheduled: ClockRow,
    clock_completed: ClockRow,
};

pub const EventSink = struct {
    context: ?*anyopaque,
    record: *const fn (?*anyopaque, *Tx, Fact) Error!void,
};

pub const Consume = struct { address: DeferredAddress, at_ms: i64 };
pub const Schedule = struct { row: ClockRow, owner: runs.OwnerId };
pub const CompleteClock = struct { address: ClockAddress, at_ms: i64 };
pub const CompleteRunClocks = struct { execution_id: []const u8, at_ms: i64 };
pub const ScheduleAfter = struct { address: ClockAddress, deferred_name: []const u8, delay_ms: i64, owner: runs.OwnerId };

pub const Command = union(enum) {
    complete_deferred: DeferredInput,
    consume_deferred: Consume,
    schedule_clock: Schedule,
    schedule_after: ScheduleAfter,
    complete_clock: CompleteClock,
    complete_run_clocks: CompleteRunClocks,
    fire_due_clock: ClockAddress,
};

pub const Outcome = union(enum) {
    complete_deferred: CompleteDeferredOutcome,
    consume_deferred: bool,
    schedule_clock: ScheduleClockOutcome,
    complete_clock: CompleteClockOutcome,
    complete_run_clocks: []const ClockRow,
    fire_due_clock: FireOutcome,
};

pub const Store = struct {
    writer: *db.DurableWriter,
    digest: crypto.Digest,
    clock: runs.Clock,
    events: ?EventSink = null,
    limits: Limits = .{},
    scope: ?*Tx = null,

    /// The returned store borrows the transaction. Mutations settle with its caller.
    pub fn inTransaction(store: Store, tx: *Tx) Error!Store {
        if (tx.writer != store.writer or tx.poisoned or (store.scope != null and store.scope.? != tx)) return error.InvalidTransaction;
        var scoped = store;
        scoped.scope = tx;
        return scoped;
    }

    pub fn deferred(store: Store, allocator: Allocator, address: DeferredAddress) Error!Owned(?DeferredRow) {
        try store.validate();
        try validateDeferred(store.limits, address);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const result = try readDeferred(store, arena.allocator(), address);
        return .{ .arena = arena, .value = result };
    }

    pub fn clockRow(store: Store, allocator: Allocator, address: ClockAddress) Error!Owned(?ClockRow) {
        try store.validate();
        try validateClock(store.limits, address);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const result = try readClock(store, arena.allocator(), address);
        return .{ .arena = arena, .value = result };
    }

    /// Sweeps due deadlines including legacy terminal rows whose clocks never closed.
    pub fn dueClocks(store: Store, allocator: Allocator, now_ms: i64) Error!Owned(Sweep(ClockRow)) {
        try store.validate();
        try validateTime(now_ms);
        return sweep(ClockRow, store, allocator, store.rules().due, &.{ integer(now_ms), store.limit() });
    }

    /// Registration excludes terminal executions and includes future deadlines.
    pub fn pendingClocks(store: Store, allocator: Allocator, filter: Scope) Error!Owned(Sweep(ClockRow)) {
        try store.validate();
        const args = try scopeArguments(store, filter);
        return sweep(ClockRow, store, allocator, store.rules().pending[args.variant], args.values[0..args.len]);
    }

    /// Registration needs only addresses; stored exit and metadata never reach this read.
    pub fn completedDeferreds(store: Store, allocator: Allocator, filter: Scope) Error!Owned(Sweep(DeferredAddress)) {
        try store.validate();
        const args = try scopeArguments(store, filter);
        return sweep(DeferredAddress, store, allocator, store.rules().ready[args.variant], args.values[0..args.len]);
    }

    pub fn hasDueWake(store: Store, execution: []const u8, now_ms: i64) Error!bool {
        try store.validate();
        try validateText(store.limits, execution);
        try validateTime(now_ms);
        return present(store, store.rules().has_due, &.{ text(execution), integer(now_ms) });
    }

    pub fn apply(store: Store, allocator: Allocator, command: Command) Error!Owned(Outcome) {
        try store.validate();
        const admitted = try store.admit(command);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        var change: Change = .{ .store = store, .command = admitted, .arena = &arena };
        const body: db.Body = .{ .context = &change, .run = Change.apply };
        const result = if (store.scope) |tx| tx.savepoint(body) else store.writer.write(body);
        result catch |err| {
            if (err == error.InvalidStatement) if (change.refusal) |cause| return cause;
            return err;
        };
        return .{ .arena = arena, .value = change.result orelse return error.InvalidTransaction };
    }

    fn admit(store: Store, command: Command) Error!Command {
        switch (command) {
            .complete_deferred => |row| {
                try validateDeferred(store.limits, row.address);
                try validateTime(row.completed_at_ms);
                if (!try validPayload(store.writer.allocator, store.limits, row.exit_json, row.metadata_json)) return error.InvalidWait;
            },
            .consume_deferred => |value| {
                try validateDeferred(store.limits, value.address);
                try validateTime(value.at_ms);
            },
            .schedule_clock => |input| {
                try validateClock(store.limits, input.row.address);
                try validateText(store.limits, input.row.deferred_name);
                try validateOwner(store.limits, input.owner);
                try validateTime(input.row.due_at_ms);
                if (input.row.completed_at_ms) |at| try validateTime(at);
            },
            .schedule_after => |input| {
                try validateTime(input.delay_ms);
                const observed = try store.now();
                const at = std.math.add(i64, observed, input.delay_ms) catch return error.InvalidWait;
                return store.admit(.{ .schedule_clock = .{
                    .owner = input.owner,
                    .row = .{ .address = input.address, .deferred_name = input.deferred_name, .due_at_ms = at },
                } });
            },
            .complete_clock => |value| {
                try validateClock(store.limits, value.address);
                try validateTime(value.at_ms);
            },
            .complete_run_clocks => |value| {
                try validateText(store.limits, value.execution_id);
                try validateTime(value.at_ms);
            },
            .fire_due_clock => |address| try validateClock(store.limits, address),
        }
        return command;
    }

    fn now(store: Store) Error!i64 {
        const value = store.clock.now_ms(store.clock.context, store.writer.io) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |cause| return cause,
            else => return error.InvalidWait,
        };
        try validateTime(value);
        return value;
    }

    fn validate(store: Store) Error!void {
        try store.limits.validate();
        if (store.scope) |tx| {
            if (tx.writer != store.writer or tx.poisoned) return error.InvalidTransaction;
        }
        try store.writer.io.checkCancel();
    }

    fn rules(store: Store) sql.Queries {
        return sql.Queries.get(store.writer.client.dialect);
    }

    fn limit(store: Store) Value {
        return integer(@intCast(store.limits.max_rows + 1));
    }
};

const Change = struct {
    store: Store,
    command: Command,
    arena: *std.heap.ArenaAllocator,
    result: ?Outcome = null,
    refusal: ?Refusal = null,

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const change: *Change = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        change.refusal = null;
        _ = change.arena.reset(.free_all);
        change.result = change.write(tx) catch |err| switch (err) {
            error.OutOfMemory,
            error.Canceled,
            error.Busy,
            error.Constraint,
            error.DatabaseIo,
            error.Schema,
            error.UnsupportedBackend,
            error.UnknownDatabaseFailure,
            error.RollbackFailed,
            error.PublicationFailed,
            error.InvalidStatement,
            error.InvalidTransaction,
            => |cause| return cause,
            else => |cause| {
                change.refusal = cause;
                return error.InvalidStatement;
            },
        };
    }

    fn write(change: *Change, tx: *Tx) Error!Outcome {
        const store = try change.store.inTransaction(tx);
        const allocator = change.arena.allocator();
        switch (change.command) {
            .complete_deferred => |value| return .{ .complete_deferred = try completeDeferred(store, tx, allocator, value) },
            .consume_deferred => |value| {
                const consumed = try present(store, store.rules().consume, &(deferredArgs(value.address) ++ [_]Value{integer(value.at_ms)}));
                if (consumed) try publish(store, tx, .{ .deferred_consumed = value });
                return .{ .consume_deferred = consumed };
            },
            .schedule_clock => |input| {
                const row = input.row;
                const added = try present(store, store.rules().schedule, &(clockArgs(row.address) ++ [_]Value{
                    text(row.deferred_name),   integer(row.due_at_ms),             timeOrNull(row.completed_at_ms),
                    text(input.owner.host_id), integer(@intCast(input.owner.pid)), text(input.owner.nonce),
                }));
                const saved = try readClock(store, allocator, row.address) orelse return if (added) error.EngineStateFault else error.FenceLost;
                try publish(store, tx, .{ .clock_scheduled = saved });
                return .{ .schedule_clock = if (added) .{ .scheduled = saved } else .{ .existing = saved } };
            },
            .complete_clock => |value| return .{ .complete_clock = try completeClock(store, tx, allocator, value) },
            .complete_run_clocks => |value| {
                var result: Collector(ClockRow) = .{ .allocator = allocator, .limits = store.limits };
                try collect(ClockRow, store, store.rules().complete_run_clocks, &.{ text(value.execution_id), integer(value.at_ms) }, &result);
                std.mem.sortUnstable(ClockRow, result.rows.items, {}, clockNameLess);
                for (result.rows.items) |row| try publish(store, tx, .{ .clock_completed = row });
                return .{ .complete_run_clocks = result.rows.items };
            },
            .fire_due_clock => |address| return .{ .fire_due_clock = try fire(store, tx, allocator, address) },
            .schedule_after => return error.InvalidTransaction,
        }
    }
};

fn completeDeferred(store: Store, tx: *Tx, allocator: Allocator, requested: DeferredInput) Error!CompleteDeferredOutcome {
    if (!try present(store, store.rules().run_exists, &.{text(requested.address.execution_id)})) return .not_found;
    const added = try present(store, store.rules().insert_deferred, &(deferredArgs(requested.address) ++ [_]Value{
        text(requested.exit_json), if (requested.metadata_json) |meta| text(meta) else .null, integer(requested.completed_at_ms),
    }));
    const row = try readDeferred(store, allocator, requested.address) orelse return error.EngineStateFault;
    const completion: model.Completion = .{ .row = row, .digest = .{
        .exit = try store.digest.digest(row.exit_json),
        .metadata = if (row.metadata_json) |meta| try store.digest.digest(meta) else null,
    } };
    // Re-announce a winning row through the stable journal producer identity.
    try publish(store, tx, .{ .deferred_completed = completion });
    return if (added) .{ .completed = completion } else .{ .existing = completion };
}

fn completeClock(store: Store, tx: *Tx, allocator: Allocator, value: CompleteClock) Error!CompleteClockOutcome {
    const changed = try present(store, store.rules().complete_clock, &(clockArgs(value.address) ++ [_]Value{integer(value.at_ms)}));
    const row = try readClock(store, allocator, value.address) orelse return if (changed) error.EngineStateFault else .not_found;
    if (!changed) return .{ .already_completed = row };
    try publish(store, tx, .{ .clock_completed = row });
    return .{ .completed = row };
}

fn fire(store: Store, tx: *Tx, allocator: Allocator, address: ClockAddress) Error!FireOutcome {
    const row = try readClock(store, allocator, address) orelse return .not_found;
    const now_ms = try store.now();
    if (row.due_at_ms > now_ms) return .not_due;
    const metadata = try std.json.Stringify.valueAlloc(allocator, .{
        .clockName = row.address.clock_name,
        .dueAtMs = row.due_at_ms,
        .completedAtMs = now_ms,
    }, .{});
    const completion = try completeDeferred(store, tx, allocator, .{
        .address = .{ .flow_name = row.address.flow_name, .execution_id = row.address.execution_id, .deferred_name = row.deferred_name },
        .exit_json = "{\"_id\":\"Exit\",\"_tag\":\"Success\"}",
        .metadata_json = metadata,
        .completed_at_ms = now_ms,
    });
    if (completion == .not_found) return .not_found;
    return .{ .fired = .{
        .ready = completion,
        .clock = try completeClock(store, tx, allocator, .{ .address = address, .at_ms = now_ms }),
    } };
}

fn publish(store: Store, tx: *Tx, fact: Fact) Error!void {
    if (store.events) |sink| try sink.record(sink.context, tx, fact);
}

fn readDeferred(store: Store, allocator: Allocator, address: DeferredAddress) Error!?DeferredRow {
    return point(DeferredRow, store, allocator, store.rules().deferred, &(deferredArgs(address) ++ [_]Value{integer(@intCast(store.limits.max_payload_bytes))}));
}

fn readClock(store: Store, allocator: Allocator, address: ClockAddress) Error!?ClockRow {
    return point(ClockRow, store, allocator, store.rules().clock, &clockArgs(address));
}

fn point(comptime T: type, store: Store, allocator: Allocator, query: []const u8, args: []const Value) Error!?T {
    var capture: Collector(T) = .{ .allocator = allocator, .limits = store.limits, .single = true };
    try collect(T, store, query, args, &capture);
    return capture.first;
}

fn sweep(comptime T: type, store: Store, allocator: Allocator, query: []const u8, args: []const Value) Error!Owned(Sweep(T)) {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    var capture: Collector(T) = .{ .allocator = arena.allocator(), .limits = store.limits, .skip_bad = true };
    try collect(T, store, query, args, &capture);
    return .{ .arena = arena, .value = .{ .rows = capture.rows.items, .skipped = capture.skipped } };
}

fn collect(comptime T: type, store: Store, query: []const u8, args: []const Value, capture: *Collector(T)) Error!void {
    read(store, query, args, .{ .context = capture, .row = Collector(T).capture }) catch |err| {
        if (err == error.InvalidStatement) if (capture.refusal) |cause| return cause;
        return err;
    };
}

fn Collector(comptime T: type) type {
    return struct {
        const Self = @This();
        allocator: Allocator,
        limits: Limits,
        single: bool = false,
        skip_bad: bool = false,
        count: usize = 0,
        skipped: usize = 0,
        first: ?T = null,
        rows: std.ArrayList(T) = .empty,
        refusal: ?error{ DecodeFailed, WaitLimitExceeded } = null,

        fn capture(context: ?*anyopaque, fields: []const db.Field) DbError!void {
            const list: *Self = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            if (list.single and list.count != 0) {
                list.refusal = error.DecodeFailed;
                return error.InvalidStatement;
            }
            if (list.count == list.limits.max_rows) {
                list.refusal = error.WaitLimitExceeded;
                return error.InvalidStatement;
            }
            list.count += 1;
            const row = decode(T, list.allocator, list.limits, fields) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.DecodeFailed => {
                    if (!list.skip_bad) {
                        list.refusal = error.DecodeFailed;
                        return error.InvalidStatement;
                    }
                    list.skipped += 1;
                    return;
                },
            };
            if (list.single) {
                list.first = row;
                return;
            }
            try list.rows.append(list.allocator, row);
        }
    };
}

const DecodeError = Allocator.Error || error{DecodeFailed};

fn decode(comptime T: type, allocator: Allocator, limits: Limits, fields: []const db.Field) DecodeError!T {
    const len = comptime if (T == DeferredRow) 7 else if (T == ClockRow) 6 else 3;
    if (fields.len != len) return error.DecodeFailed;
    const flow = try fieldAddress(limits, fields[0].value);
    const execution = try fieldAddress(limits, fields[1].value);
    const name = try fieldAddress(limits, fields[2].value);
    if (T == ClockRow) {
        const deferred_name = try fieldAddress(limits, fields[3].value);
        const due = try fieldTime(fields[4].value);
        const completed = try fieldOptionalTime(fields[5].value);
        return .{
            .address = .{ .flow_name = try allocator.dupe(u8, flow), .execution_id = try allocator.dupe(u8, execution), .clock_name = try allocator.dupe(u8, name) },
            .deferred_name = try allocator.dupe(u8, deferred_name),
            .due_at_ms = due,
            .completed_at_ms = completed,
        };
    }
    const address: DeferredAddress = .{
        .flow_name = try allocator.dupe(u8, flow),
        .execution_id = try allocator.dupe(u8, execution),
        .deferred_name = try allocator.dupe(u8, name),
    };
    if (T == DeferredAddress) return address;
    if (fields[3].value != .text or (fields[4].value != .null and fields[4].value != .text)) return error.DecodeFailed;
    const exit = fields[3].value.text;
    const metadata = if (fields[4].value == .text) fields[4].value.text else null;
    if (!try validPayload(allocator, limits, exit, metadata)) return error.DecodeFailed;
    return .{
        .address = address,
        .exit_json = try allocator.dupe(u8, exit),
        .metadata_json = if (metadata) |raw| try allocator.dupe(u8, raw) else null,
        .completed_at_ms = try fieldTime(fields[5].value),
        .consumed_at_ms = try fieldOptionalTime(fields[6].value),
    };
}

fn validPayload(allocator: Allocator, limits: Limits, raw: []const u8, metadata: ?[]const u8) Allocator.Error!bool {
    if (raw.len +| (if (metadata) |value| value.len else 0) > limits.max_payload_bytes) return false;
    if (!try validJson(allocator, raw)) return false;
    return if (metadata) |value| validJson(allocator, value) else true;
}

fn validJson(allocator: Allocator, raw: []const u8) Allocator.Error!bool {
    const parsed = canonical.parseLegacyDocument(allocator, raw, .{ .max_bytes = raw.len }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    parsed.deinit();
    return true;
}

fn fieldAddress(limits: Limits, value: Value) error{DecodeFailed}![]const u8 {
    if (value != .text or !isText(limits, value.text)) return error.DecodeFailed;
    return value.text;
}

fn fieldTime(value: Value) error{DecodeFailed}!i64 {
    if (value != .integer or !validTime(value.integer)) return error.DecodeFailed;
    return value.integer;
}

fn fieldOptionalTime(value: Value) error{DecodeFailed}!?i64 {
    return if (value == .null) null else try fieldTime(value);
}

fn isText(limits: Limits, input: []const u8) bool {
    return input.len != 0 and input.len <= limits.max_address_bytes and std.unicode.utf8ValidateSlice(input) and
        std.mem.indexOfScalar(u8, input, 0) == null;
}

fn validateText(limits: Limits, input: []const u8) error{InvalidWait}!void {
    if (!isText(limits, input)) return error.InvalidWait;
}

fn validTime(value: i64) bool {
    return value >= 0 and value <= journal.max_sequence + 1;
}

fn validateTime(value: i64) error{InvalidWait}!void {
    if (!validTime(value)) return error.InvalidWait;
}

fn validateOwner(limits: Limits, owner: runs.OwnerId) error{InvalidWait}!void {
    try validateText(limits, owner.host_id);
    try validateText(limits, owner.nonce);
    if (owner.pid > journal.max_sequence + 1) return error.InvalidWait;
}

fn validateDeferred(limits: Limits, address: DeferredAddress) error{InvalidWait}!void {
    try validateText(limits, address.flow_name);
    try validateText(limits, address.execution_id);
    try validateText(limits, address.deferred_name);
}

fn validateClock(limits: Limits, address: ClockAddress) error{InvalidWait}!void {
    try validateText(limits, address.flow_name);
    try validateText(limits, address.execution_id);
    try validateText(limits, address.clock_name);
}

fn read(store: Store, query: []const u8, args: []const Value, sink: db.RowSink) DbError!void {
    if (store.scope) |tx| {
        _ = try tx.execute(query, args, sink);
        return;
    }
    return store.writer.query(query, args, sink);
}

fn present(store: Store, query: []const u8, args: []const Value) Error!bool {
    var found = false;
    try read(store, query, args, .{ .context = &found, .row = presentRow });
    return found;
}

fn presentRow(context: ?*anyopaque, fields: []const db.Field) DbError!void {
    const flag: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (flag.* or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
    flag.* = true;
}

const ScopeArguments = struct { values: [3]Value = undefined, len: usize = 0, variant: u2 = 0 };

fn scopeArguments(store: Store, filter: Scope) error{InvalidWait}!ScopeArguments {
    var args: ScopeArguments = .{};
    if (filter.flow_name) |flow| {
        try validateText(store.limits, flow);
        args.values[args.len] = text(flow);
        args.len += 1;
        args.variant |= 1;
    }
    if (filter.execution_id) |execution| {
        try validateText(store.limits, execution);
        args.values[args.len] = text(execution);
        args.len += 1;
        args.variant |= 2;
    }
    args.values[args.len] = store.limit();
    args.len += 1;
    return args;
}

fn clockArgs(address: ClockAddress) [3]Value {
    return .{ text(address.flow_name), text(address.execution_id), text(address.clock_name) };
}

fn deferredArgs(address: DeferredAddress) [3]Value {
    return .{ text(address.flow_name), text(address.execution_id), text(address.deferred_name) };
}

fn integer(value: i64) Value {
    return .{ .integer = value };
}

fn text(value: []const u8) Value {
    return .{ .text = value };
}

fn timeOrNull(value: ?i64) Value {
    return if (value) |at| integer(at) else .null;
}

fn clockNameLess(_: void, left: ClockRow, right: ClockRow) bool {
    const flow = utf16Order(left.address.flow_name, right.address.flow_name);
    if (flow != .eq) return flow == .lt;
    return utf16Order(left.address.clock_name, right.address.clock_name) == .lt;
}

// A supplementary scalar's high surrogate sorts before the BMP private-use
// region, unlike its UTF-8 bytes. A shifted scalar gives the same code-unit order.
fn utf16Order(left: []const u8, right: []const u8) std.math.Order {
    var a = std.unicode.Utf8View.initUnchecked(left).iterator();
    var b = std.unicode.Utf8View.initUnchecked(right).iterator();
    while (a.nextCodepoint()) |lhs| {
        const rhs = b.nextCodepoint() orelse return .gt;
        const order = std.math.order(codeUnitRank(lhs), codeUnitRank(rhs));
        if (order != .eq) return order;
    }
    return if (b.nextCodepoint() != null) .lt else .eq;
}

fn codeUnitRank(value: u21) u32 {
    if (value < 0x10000) return if (value < 0xe000) value else @as(u32, value) + 0x100000;
    return @as(u32, value) - 0x10000 + 0xd800;
}
