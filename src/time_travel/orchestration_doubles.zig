//! Deterministic ports for the orchestration tests, driven by JSON scenarios.
const std = @import("std");
const cache = @import("../step_cache.zig");
const jj = @import("../jj.zig");
const journal = @import("../journal.zig");
const run_store = @import("../run_store_upstream.zig");
const travel = @import("../time_travel.zig");
const compensation_handlers = @import("compensation_handlers.zig");
const history_store = @import("history_store.zig");
const memory = @import("memory_store.zig");
const rewind_store = @import("rewind_store.zig");
const run_port = @import("runs.zig");
const services_port = @import("services.zig");
const wire = @import("wire.zig");
const workspaces = @import("workspace.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = travel.TimeTravelError;
const Operation = travel.Operation;

pub const stale_after_ms = 30_000;

/// Maps a JSON object onto `T`, whose snake case fields it names in camel case.
/// An absent optional field reads as null.
pub fn decode(comptime T: type, arena: Allocator, value: Json) !T {
    if (T == Json or T == ?Json) return value;
    if (T == []const u8) return if (value == .string) value.string else error.UnexpectedValue;
    switch (@typeInfo(T)) {
        .bool => return if (value == .bool) value.bool else error.UnexpectedValue,
        .int => return if (value == .integer) std.math.cast(T, value.integer) orelse error.UnexpectedValue else error.UnexpectedValue,
        .optional => |optional| return if (value == .null) null else try decode(optional.child, arena, value),
        .@"enum" => return if (value == .string) std.meta.stringToEnum(T, value.string) orelse error.UnexpectedValue else error.UnexpectedValue,
        .pointer => |pointer| {
            if (value != .array) return error.UnexpectedValue;
            const items = try arena.alloc(pointer.child, value.array.items.len);
            for (items, value.array.items) |*item, source| item.* = try decode(pointer.child, arena, source);
            return items;
        },
        .@"struct" => |info| {
            if (value != .object) return error.UnexpectedValue;
            var result: T = undefined;
            inline for (info.field_names, info.field_types, info.field_attrs) |name, Field, attributes| {
                if (value.object.get(comptime camel(name))) |member| {
                    @field(result, name) = try decode(Field, arena, member);
                } else if (attributes.defaultValue(Field)) |default| {
                    @field(result, name) = default;
                } else if (@typeInfo(Field) == .optional) {
                    @field(result, name) = null;
                } else return error.MissingField;
            }
            return result;
        },
        else => @compileError("no JSON mapping for " ++ @typeName(T)),
    }
}

/// The inverse of `decode`. A null optional field is left out.
pub fn encode(arena: Allocator, value: anytype) Allocator.Error!Json {
    const T = @TypeOf(value);
    if (T == Json) return value;
    if (T == []const u8) return .{ .string = value };
    switch (@typeInfo(T)) {
        .bool => return .{ .bool = value },
        .int => return .{ .integer = @intCast(value) },
        .optional => return if (value) |some| encode(arena, some) else .null,
        .@"enum" => return .{ .string = @tagName(value) },
        .pointer => {
            var items: std.json.Array = .init(arena);
            for (value) |item| try items.append(try encode(arena, item));
            return .{ .array = items };
        },
        .@"struct" => |info| {
            var fields: wire.Builder = .{ .arena = arena };
            inline for (info.field_names) |name| {
                const member = try encode(arena, @field(value, name));
                if (member != .null or present(@field(value, name))) try fields.put(comptime camel(name), member);
            }
            return fields.build();
        },
        else => @compileError("no JSON mapping for " ++ @typeName(T)),
    }
}

/// A JSON null is a value, unlike an absent optional.
fn present(value: anytype) bool {
    return if (@TypeOf(value) == ?Json) value != null else @TypeOf(value) == Json;
}

fn camel(comptime name: []const u8) []const u8 {
    comptime {
        var result: []const u8 = "";
        var upper = false;
        for (name) |byte| {
            if (byte != '_') result = result ++ .{if (upper) std.ascii.toUpper(byte) else byte};
            upper = byte == '_';
        }
        return result;
    }
}

pub const RunInput = struct {
    run_id: []const u8,
    status: run_store.RunStatus,
    owner: ?run_store.OwnerId = null,
    claim: ?run_store.OwnerId = null,
    heartbeat_at_ms: ?i64 = null,
    claimed_at_ms: ?i64 = null,
    parent_run_id: ?[]const u8 = null,
    state_json: []const u8,
};

const HandlerInput = struct {
    kind: []const u8,
    tier: travel.effect_boundary.EffectTier,
    requires_idempotency_key: bool = false,
    compensation: ?[]const u8 = null,
    assess: ?compensation_handlers.Verdict = null,
    data: ?Json = null,
    revert_fails: []const []const u8 = &.{},
    rollback_fails: []const []const u8 = &.{},
};
const JjInput = struct { fail: []const []const u8 = &.{}, no_operation: bool = false, no_op_restore: bool = false };
const TransitionFault = struct { run_id: []const u8, to: run_store.RunStatus, outcome: enum { @"error", fence_lost } };

pub const Input = struct {
    now: i64,
    owner: run_store.OwnerId,
    runs: []const RunInput = &.{},
    records: []const memory.Record = &.{},
    edges: []const travel.LineageEdge = &.{},
    snapshots: []const history_store.Snapshot = &.{},
    audits: []const rewind_store.Audit = &.{},
    handlers: []const HandlerInput = &.{},
    cache: []const []const u8 = &.{},
    /// Absent when the journal reports no generation.
    generations: ?Json = null,
    compacted_through: ?u64 = null,
    fail_at: ?[]const u8 = null,
    fail_step: ?[]const u8 = null,
    /// Counts audit updates from one.
    fail_update: ?usize = null,
    lose_archive_reply: bool = false,
    transition_faults: []const TransitionFault = &.{},
    jj: JjInput = .{},
    options: Json = .null,
};

/// One JSON value to a line. The first is the input that every orchestration
/// scenario varies: a suspended run with a pointer at its frame and three
/// crossed effects of two tiers after it.
///
/// The inputs are original. MemoryTimeTravelStore, EffectBoundary,
/// SnapshotProjector, LineageTree, Rewind, Recovery, Fork, and TimeTravel of the
/// pinned @smthrs/time-travel produced each `expected` under bun at upstream SHA
/// 22e35152356d4d1a9f46e8e93a26be620af7a1a6. A scenario lists what differs from
/// the first line, and null removes a member. Its result lists what changed.
pub const oracle = @embedFile("orchestration_oracle.jsonl");

pub fn baseInput(arena: Allocator) !Input {
    var lines = std.mem.tokenizeScalar(u8, oracle, '\n');
    return decode(Input, arena, try std.json.parseFromSliceLeaky(Json, arena, lines.next().?, .{}));
}

/// Dies at one write, before it lands or before its reply does. Every later
/// port call fails until a restart. Lease renewals do not count as writes.
pub const Host = struct {
    dead: bool = false,
    writes: usize = 0,
    dies_at: usize = 0,
    replies_lost: bool = false,

    pub fn read(host: *const Host) error{HostDied}!void {
        if (host.dead) return error.HostDied;
    }

    pub fn begin(host: *Host) error{HostDied}!void {
        try host.read();
        host.writes += 1;
        if (host.replies_lost or host.writes != host.dies_at) return;
        host.dead = true;
        return error.HostDied;
    }

    pub fn finish(host: *Host) error{HostDied}!void {
        if (!host.replies_lost or host.writes != host.dies_at) return;
        host.dead = true;
        return error.HostDied;
    }
};

/// Every port over one run history. Its strings live in the supplied arena.
pub const World = struct {
    arena: Allocator,
    input: Input,
    store: memory.MemoryStore = undefined,
    rows: []run_store.Row = &.{},
    handlers: []const compensation_handlers.Handler = &.{},
    trace: std.ArrayList([]const u8) = .empty,
    updates: usize = 0,
    rewrites: u64 = 0,
    host: Host = .{},
    /// Guards the rows, because a lease renews its run from another task.
    gate: std.Io.Mutex = .init,
    trace_gate: std.Io.Mutex = .init,
    /// Called for each trace line, so that a test can act at that point.
    observer: ?struct { context: *anyopaque, see_fn: *const fn (*anyopaque, std.Io, []const u8) std.Io.Cancelable!void } = null,

    /// The world must stay in place because its ports point at it.
    pub fn init(world: *World, arena: Allocator, input: Input) !void {
        world.* = .{ .arena = arena, .input = input };
        world.rows = try arena.alloc(run_store.Row, input.runs.len);
        for (world.rows, input.runs) |*row, run| row.* = .{
            .run_id = run.run_id,
            .snapshot = .{ .status = run.status, .owner = run.owner, .heartbeatAtMs = run.heartbeat_at_ms },
            .claim = if (run.claim) |owner| .{ .owner = owner, .granted_at_ms = run.claimed_at_ms.? } else null,
            .created_at_ms = 0,
            .started_at_ms = 0,
            .finished_at_ms = null,
            .parent_run_id = run.parent_run_id,
            .cancel_requested_at_ms = null,
            .lineage_id = null,
            .round_ordinal = null,
            .state_json = run.state_json,
            .position = std.mem.zeroes(run_store.Position),
        };
        const handlers = try arena.alloc(compensation_handlers.Handler, input.handlers.len);
        for (handlers, input.handlers) |*handler, *described| {
            const contributed = try arena.create(Contributed);
            contributed.* = .{ .world = world, .input = described };
            handler.* = .{
                .kind = described.kind,
                .tier = described.tier,
                .requires_idempotency_key = described.requires_idempotency_key,
                .compensation = described.compensation,
                .context = contributed,
                .residue_fn = Contributed.residue,
                .assess_fn = if (described.assess != null) Contributed.assess else null,
                .revert_fn = Contributed.revert,
                .rollback_fn = Contributed.rollback,
            };
        }
        world.handlers = handlers;
        world.store = try .init(arena, .{
            .state = .{
                .records = input.records,
                .edges = input.edges,
                .snapshots = input.snapshots,
                .audits = input.audits,
            },
            .runs = world.runs(),
            .clock = world.clock(),
            .fail_at = input.fail_at,
        });
    }

    pub fn services(world: *World, op: *Operation) Error!services_port.Services {
        return .{
            .runs = world.runs(),
            .history = world.history(),
            .store = .{ .context = &world.store, .vtable = &audited },
            .cache = .{ .context = world, .get_fn = cached },
            .registry = try .init(op, world.handlers),
            .workspace = .{ .context = world, .vtable = if (world.input.jj.no_op_restore) &partial_jj else &full_jj },
            .clock = world.clock(),
        };
    }

    pub fn log(world: *World, io: std.Io, comptime format: []const u8, args: anytype) (Allocator.Error || std.Io.Cancelable)![]const u8 {
        const line = line: {
            try world.trace_gate.lock(io);
            defer world.trace_gate.unlock(io);
            const line = try std.fmt.allocPrint(world.arena, format, args);
            try world.trace.append(world.arena, line);
            break :line line;
        };
        if (world.observer) |observer| try observer.see_fn(observer.context, io, line);
        return line;
    }

    fn from(context: anytype) *World {
        return @constCast(@as(*const World, @ptrCast(@alignCast(context))));
    }

    pub fn clock(world: *World) travel.Clock {
        return .{ .context = world, .now_fn = struct {
            fn now(context: ?*anyopaque, _: std.Io) i64 {
                return from(context.?).input.now;
            }
        }.now };
    }

    pub fn hook(world: *World, comptime Step: type) services_port.Hook(Step) {
        return .{ .context = world, .before_fn = struct {
            fn before(context: ?*anyopaque, io: std.Io, step: Step) anyerror!void {
                const self = from(context.?);
                _ = try self.log(io, "step:{s}", .{step.name()});
                if (self.input.fail_step) |name| if (std.mem.eql(u8, name, step.name())) return error.Stop;
            }
        }.before };
    }

    pub fn runs(world: *World) run_port.Runs {
        return .{ .context = world, .get_fn = getRun, .apply_fn = applyRun };
    }

    pub fn find(world: *World, id: []const u8) ?*run_store.Row {
        for (world.rows) |*row| if (std.mem.eql(u8, row.run_id, id)) return row;
        return null;
    }

    fn getRun(context: *const anyopaque, io: std.Io, allocator: Allocator, id: []const u8) run_store.RunStoreError!run_store.Read {
        const world = from(context);
        world.host.read() catch return error.PersistenceFailed;
        try world.gate.lock(io);
        defer world.gate.unlock(io);
        const row = world.find(id) orelse return error.NotFoundRow;
        return .{ .arena = .init(allocator), .row = row.* };
    }

    /// Follows the pinned run store's compare-and-swap rules.
    fn applyRun(context: *const anyopaque, io: std.Io, id: []const u8, command: run_store.Command) run_store.RunStoreError!run_store.Outcome {
        const world = from(context);
        const renewal = command == .heartbeat or command == .reconfirm;
        (if (renewal) world.host.read() else world.host.begin()) catch return error.PersistenceFailed;
        if (command == .transition_owned) for (world.input.transition_faults) |fault| {
            if (fault.to != command.transition_owned.to or !std.mem.eql(u8, fault.run_id, id)) continue;
            _ = try world.log(io, "transition-fault:{s}:{t}", .{ id, fault.to });
            return if (fault.outcome == .@"error") error.PersistenceFailed else .{ .transition_owned = .fence_lost };
        };
        try world.gate.lock(io);
        defer world.gate.unlock(io);
        const row = world.find(id);
        const outcome: run_store.Outcome = switch (command) {
            .claim => |request| .{ .claim = claim(row, request) },
            .steal => |request| .{ .steal = steal(row, request) },
            .activate => |request| .{ .activate = activate(row, request) },
            .abandon => |token| if (holds(row, token)) abandoned: {
                row.?.claim = null;
                break :abandoned .{ .abandon = .abandoned };
            } else .{ .abandon = .claim_lost },
            .recover_claim => |request| .{ .recover_claim = recoverClaim(row, request) },
            .heartbeat => |request| .{ .heartbeat = renew(row, request) },
            .reconfirm => |request| .{ .reconfirm = renew(row, request) },
            .transition_owned => |request| .{ .transition_owned = try transition(row, request) },
            else => return error.InvalidRun,
        };
        if (renewal) return outcome;
        // A row outlives the service whose owner and state it holds.
        if (row) |held| held.* = wire.clone(run_store.Row, world.arena, held.*) catch return error.OutOfMemory;
        world.host.finish() catch return error.PersistenceFailed;
        return outcome;
    }

    fn matches(row: *const run_store.Row, expected: run_store.Snapshot) bool {
        const found = row.snapshot;
        const same_owner = if (found.owner) |owner| if (expected.owner) |other| owner.eql(other) else false else expected.owner == null;
        return found.status == expected.status and same_owner and found.heartbeatAtMs == expected.heartbeatAtMs;
    }

    fn holds(row: ?*run_store.Row, token: run_store.ClaimToken) bool {
        const held = (row orelse return false).claim orelse return false;
        return held.owner.eql(token.claimant) and held.granted_at_ms == token.claimed_at_ms;
    }

    fn fresh(row: *const run_store.Row, now_ms: i64) bool {
        const heartbeat = row.snapshot.heartbeatAtMs orelse return false;
        return row.snapshot.status == .running and heartbeat >= now_ms - stale_after_ms;
    }

    fn claim(found: ?*run_store.Row, request: run_store.ClaimRequest) @FieldType(run_store.Outcome, "claim") {
        const row = found orelse return .not_found;
        if (row.claim != null) return .already_claimed;
        const resting = row.snapshot.status == .pending or row.snapshot.status == .suspended;
        if (!resting or !matches(row, request.expected)) return if (fresh(row, request.now_ms)) .heartbeat_fresh else .snapshot_changed;
        row.claim = .{ .owner = request.claimant, .granted_at_ms = request.now_ms };
        return .{ .claimed = request.now_ms };
    }

    fn steal(found: ?*run_store.Row, request: run_store.StealRequest) @FieldType(run_store.Outcome, "steal") {
        const expected = request.claim.expected;
        const owner = expected.owner orelse return .liveness_unconfirmed;
        const now_ms = request.claim.now_ms;
        if (expected.status != .running or !request.evidence.matches(owner, request.claim.claimant, now_ms)) return .liveness_unconfirmed;
        const row = found orelse return .not_found;
        if (row.claim != null) return .already_claimed;
        if (fresh(row, now_ms)) return .heartbeat_fresh;
        if (!matches(row, expected) or row.snapshot.heartbeatAtMs == null) return .snapshot_changed;
        row.claim = .{ .owner = request.claim.claimant, .granted_at_ms = now_ms };
        return .{ .claimed = now_ms };
    }

    fn activate(found: ?*run_store.Row, request: run_store.ActivateRequest) @FieldType(run_store.Outcome, "activate") {
        if (!holds(found, request.claim)) return .claim_lost;
        const row = found.?;
        row.claim = null;
        if (!matches(row, request.expected)) return .snapshot_changed;
        row.snapshot = .{ .status = .running, .owner = request.claim.claimant, .heartbeatAtMs = request.claim.claimed_at_ms };
        return .activated;
    }

    fn recoverClaim(found: ?*run_store.Row, request: run_store.RecoverRequest) @FieldType(run_store.Outcome, "recover_claim") {
        if (!request.evidence.matches(request.claim.claimant, request.observer, request.now_ms)) return .liveness_unconfirmed;
        const row = found orelse return .not_found;
        if (!holds(row, request.claim)) return .claim_changed;
        if (request.claim.claimed_at_ms >= request.now_ms - stale_after_ms) return .claim_fresh;
        row.claim = null;
        return .recovered;
    }

    fn renew(found: ?*run_store.Row, renewal: run_store.Renewal) @FieldType(run_store.Outcome, "heartbeat") {
        const row = found orelse return .not_found;
        if (!owned(row, renewal.owner)) return .fence_lost;
        row.snapshot.heartbeatAtMs = @max(row.snapshot.heartbeatAtMs orelse renewal.now_ms, renewal.now_ms);
        return .updated;
    }

    fn owned(row: *const run_store.Row, owner: run_store.OwnerId) bool {
        return row.snapshot.status == .running and row.snapshot.owner != null and row.snapshot.owner.?.eql(owner);
    }

    fn transition(found: ?*run_store.Row, request: run_store.TransitionRequest) run_store.RunStoreError!@FieldType(run_store.Outcome, "transition_owned") {
        if (request.to == .pending and (!request.guard.restore_pending or request.state_json == null)) return error.InvalidRun;
        const row = found orelse return .not_found;
        if (!owned(row, request.owner)) return .fence_lost;
        if (request.to == .pending and !std.mem.eql(u8, row.state_json, request.state_json.?)) return .guard_failed;
        if (request.state_json) |state| row.state_json = state;
        row.snapshot = .{ .status = request.to, .owner = null, .heartbeatAtMs = null };
        return .transitioned;
    }

    pub fn history(world: *World) travel.RunHistory {
        return .{
            .reader = .{ .context = world, .entries_fn = entries },
            .generation = if (world.input.generations == null) null else .{ .context = world, .read_fn = generation },
        };
    }

    fn generation(context: *const anyopaque, _: std.Io, run_id: journal.RunId) journal.JournalError!u64 {
        const world = from(context);
        world.host.read() catch return error.ReadFailed;
        const initial = world.input.generations.?.object.get(run_id) orelse return world.rewrites;
        return @as(u64, @intCast(initial.integer)) + world.rewrites;
    }

    fn entries(context: *const anyopaque, _: std.Io, allocator: Allocator, options: journal.EntriesOptions, detail: *journal.ErrorDetail) journal.JournalError!journal.EntriesPage {
        const world = from(context);
        world.host.read() catch return error.ReadFailed;
        try options.validate();
        if (world.input.compacted_through) |floor| if (if (options.after) |after| after + 1 < floor else floor != 0) {
            detail.checkpoint_seq = floor;
            return error.Compacted;
        };
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        var found: std.ArrayList(journal.Entry) = .empty;
        for (world.store.state.records) |record| {
            if (!std.mem.eql(u8, record.run_id, options.run_id)) continue;
            const entry = try entryOf(arena.allocator(), record);
            if (options.matches(entry)) try found.append(arena.allocator(), entry);
        }
        std.mem.sort(journal.Entry, found.items, {}, struct {
            fn before(_: void, left: journal.Entry, right: journal.Entry) bool {
                return left.seq < right.seq;
            }
        }.before);
        const limit = @min(options.limit, found.items.len);
        return .{ .arena = arena, .entries = found.items[0..limit], .has_more = limit < found.items.len };
    }

    fn cached(context: *const anyopaque, allocator: Allocator, _: std.Io, key: []const u8, _: cache.GetOptions) cache.CacheStoreError!?cache.OwnedEntry {
        if (!contains(from(context).input.cache, key)) return null;
        return .{ .arena = .init(allocator), .value = undefined };
    }

    const audited = blk: {
        var table = memory.MemoryStore.vtable;
        table.update_audit = updateAudit;
        table.archive_and_truncate = archive;
        const inner = table;
        for (std.meta.fieldNames(@TypeOf(table))) |name| @field(table, name) = Mortal(@field(inner, name), isRead(name)).call;
        break :blk table;
    };

    fn isRead(comptime name: []const u8) bool {
        for ([_][]const u8{ "snapshot_at", "latest_snapshots", "state_at", "attempts_at", "descendants", "pending_audits", "archived_at" }) |read| {
            if (std.mem.eql(u8, name, read)) return true;
        }
        return false;
    }

    /// Passes one store call through while the host lives.
    fn Mortal(comptime function: anytype, comptime read: bool) type {
        const info = @typeInfo(@typeInfo(@TypeOf(function)).pointer.child).@"fn";
        const Result = info.return_type.?;
        const types = info.param_types;
        const Through = struct {
            fn run(context: *anyopaque, op: *Operation, rest: anytype) Result {
                const host = &aroundStore(context).host;
                (if (read) host.read() else host.begin()) catch return died(op);
                const result = try @call(.auto, function, .{ context, op } ++ rest);
                if (!read) host.finish() catch return died(op);
                return result;
            }
        };
        return switch (types.len) {
            2 => struct {
                fn call(context: *anyopaque, op: *Operation) Result {
                    return Through.run(context, op, .{});
                }
            },
            3 => struct {
                fn call(context: *anyopaque, op: *Operation, a: types[2].?) Result {
                    return Through.run(context, op, .{a});
                }
            },
            4 => struct {
                fn call(context: *anyopaque, op: *Operation, a: types[2].?, b: types[3].?) Result {
                    return Through.run(context, op, .{ a, b });
                }
            },
            else => struct {
                fn call(context: *anyopaque, op: *Operation, a: types[2].?, b: types[3].?, c: types[4].?) Result {
                    return Through.run(context, op, .{ a, b, c });
                }
            },
        };
    }

    fn died(op: *Operation) Error {
        return op.refuse(error.Unknown, "the host died", .{});
    }

    fn aroundStore(context: *anyopaque) *World {
        const store: *memory.MemoryStore = @ptrCast(@alignCast(context));
        return @alignCast(@fieldParentPtr("store", store));
    }

    fn updateAudit(context: *anyopaque, op: *Operation, id: []const u8, patch: rewind_store.AuditPatch) Error!void {
        const world = aroundStore(context);
        world.updates += 1;
        if (world.observer) |observer| {
            const line = try std.fmt.allocPrint(world.arena, "audit:{d}", .{world.updates});
            try observer.see_fn(observer.context, op.io, line);
        }
        if (world.input.fail_update == world.updates) return op.refuse(error.Unknown, "injected failure of audit update {d}", .{world.updates});
        return world.store.service().updateAudit(op, id, patch);
    }

    fn archive(context: *anyopaque, op: *Operation, commit: history_store.ArchiveCommit) Error!history_store.ArchiveResult {
        const world = aroundStore(context);
        const result = try world.store.service().archiveAndTruncate(op, commit);
        world.rewrites += 1;
        _ = try world.log(op.io, "archived", .{});
        if (world.input.lose_archive_reply) return op.refuse(error.Unknown, "the connection closed after the commit", .{});
        return result;
    }

    const full_jj: workspaces.Workspace.VTable = .{ .snapshot = pointer, .restore = restore, .restore_operation = restoreOperation, .add = add, .forget = forget };
    const partial_jj: workspaces.Workspace.VTable = .{ .snapshot = pointer, .restore = restore, .add = add, .forget = forget };

    fn repository(context: *anyopaque, io: std.Io, comptime format: []const u8, args: anytype) jj.JjError!void {
        const world = from(context);
        world.host.begin() catch return error.Unknown;
        const line = try world.log(io, format, args);
        if (contains(world.input.jj.fail, line)) return error.Unknown;
        world.host.finish() catch return error.Unknown;
    }

    fn pointer(context: *anyopaque, io: std.Io, _: Allocator) jj.JjError!workspaces.Pointer {
        try repository(context, io, "snapshot", .{});
        return .{ .commit_id = "current", .operation_id = if (from(context).input.jj.no_operation) null else "op-current" };
    }

    fn restore(context: *anyopaque, io: std.Io, revision: []const u8) jj.JjError!void {
        return repository(context, io, "restore:{s}", .{revision});
    }

    fn restoreOperation(context: *anyopaque, io: std.Io, id: []const u8) jj.JjError!void {
        return repository(context, io, "opRestore:{s}", .{id});
    }

    fn add(context: *anyopaque, io: std.Io, lane: workspaces.Workspace.Lane) jj.JjError!void {
        return repository(context, io, "add:{s}:{s}:{s}", .{ lane.name, lane.path, lane.revision orelse "-" });
    }

    fn forget(context: *anyopaque, io: std.Io, name: []const u8) jj.JjError!void {
        return repository(context, io, "forget:{s}", .{name});
    }
};

const Contributed = struct {
    world: *World,
    input: *const HandlerInput,

    const EffectRecord = travel.effect_boundary.EffectRecord;
    const HandlerError = compensation_handlers.HandlerError;

    fn from(context: ?*anyopaque) *Contributed {
        return @ptrCast(@alignCast(context.?));
    }

    fn residue(_: ?*anyopaque, arena: Allocator, effect: EffectRecord) Allocator.Error![]const u8 {
        return std.fmt.allocPrint(arena, "residue of {s}", .{effect.id});
    }

    fn assess(context: ?*anyopaque, _: *Operation, _: EffectRecord) Error!compensation_handlers.Verdict {
        return from(context).input.assess.?;
    }

    fn revert(context: ?*anyopaque, io: std.Io, arena: Allocator, effect: EffectRecord) HandlerError!Json {
        const self = from(context);
        const host = &self.world.host;
        host.begin() catch return error.HandlerFailed;
        // A handler that fails has reversed nothing, so it builds its answer first.
        var fields: wire.Builder = .{ .arena = arena };
        try fields.text("undone", effect.id);
        _ = try self.world.log(io, "revert:{s}", .{effect.id});
        if (contains(self.input.revert_fails, effect.id)) return error.HandlerFailed;
        host.finish() catch return error.HandlerFailed;
        return self.input.data orelse fields.build();
    }

    fn rollback(context: ?*anyopaque, io: std.Io, _: Allocator, effect: EffectRecord, _: Json) HandlerError!void {
        const self = from(context);
        const host = &self.world.host;
        host.begin() catch return error.HandlerFailed;
        _ = try self.world.log(io, "rollback:{s}", .{effect.id});
        if (contains(self.input.rollback_fails, effect.id)) return error.HandlerFailed;
        host.finish() catch return error.HandlerFailed;
    }
};

pub fn entryOf(arena: Allocator, record: memory.Record) Allocator.Error!journal.Entry {
    var meta: wire.Builder = .{ .arena = arena };
    try meta.text("lineageId", record.lineage_id);
    return .{
        .run_id = record.run_id,
        .seq = record.seq,
        .event_id = record.event_id,
        .source_id = "engine",
        .source_seq = record.seq,
        .emitted_at_ms = 0,
        .event_type = record.event_type,
        .payload_json = try std.json.Stringify.valueAlloc(arena, record.payload, .{}),
        .meta_json = try std.json.Stringify.valueAlloc(arena, meta.build(), .{}),
    };
}

fn contains(items: []const []const u8, needle: []const u8) bool {
    for (items) |item| if (std.mem.eql(u8, item, needle)) return true;
    return false;
}
