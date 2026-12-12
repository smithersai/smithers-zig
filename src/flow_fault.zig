//! Typed failure classification and the shared Flow response ladder.
const std = @import("std");
const action = @import("action_declaration.zig");
const engine = @import("engine.zig");
const plan = @import("plan/model.zig");
const object_order = @import("bounded_json/object_order.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const Class = enum { user, wait, infra, dependency, bug, factory, policy };
pub const Response = enum { retry, backup, park, replan, very_hard, help, close, stop };
pub const FaultRegistrationConflict = error{FaultRegistrationConflict};
pub const InvalidFaultRows = error{InvalidFaultRows};
pub const Error = Allocator.Error || Io.Cancelable || FaultRegistrationConflict || InvalidFaultRows;

pub const Fault = struct {
    class: Class,
    tag: []const u8,
};

pub const RetryTransientOptions = struct {
    name: []const u8,
    idempotency_key: action.Key.IdempotencyKey,
    tier: plan.Tier = .sealed,
    implementation_version: ?[]const u8 = null,
    success: action.Codec,
    failure: action.Codec,
};

/// Bind an effect with no authored input as a durable keyed action. Supply
/// the declaration through Catalog.transientRetries when composing its runtime.
pub fn retryTransient(allocator: Allocator, handler: action.Handler, options: RetryTransientOptions) action.Error!*action.Binding {
    return action.Binding.init(allocator, .{
        .name = options.name,
        .idempotency_key = options.idempotency_key,
        .tier = options.tier,
        .implementation_version = options.implementation_version,
        .payload = .{ .identity = .null, .context = null, .apply = noPayload },
        .success = options.success,
        .failure = options.failure,
    }, handler, options.implementation_version);
}

fn noPayload(_: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!Json {
    if (value != .null) return error.ActionDispatchFailed;
    return .null;
}

pub const State = struct {
    attempt: i64,
    seatsLeft: i64,
    parksLeft: i64,
    replans: i64,
    veryHard: bool,
};

pub fn respond(fault: Fault, state: State) Response {
    return switch (fault.class) {
        .wait => if (state.seatsLeft > 0) .backup else if (state.parksLeft > 0) .park else .stop,
        .dependency => if (state.seatsLeft > 0) .backup else if (state.attempt < 3) .retry else .stop,
        .infra => if (state.attempt < 3) .retry else .park,
        .factory => if (state.replans < 2) .replan else if (!state.veryHard) .very_hard else .help,
        .user => if (std.mem.eql(u8, fault.tag, "coding/Error/declined")) .close else .help,
        .policy, .bug => .stop,
    };
}

pub const Code = struct { name: []const u8, class: Class };
pub const Table = union(enum) { whole: Class, codes: []const Code };
pub const Registration = struct { tag: []const u8, table: Table, field: []const u8 = "code" };

/// A native error chain can share records or contain cycles. Data fields use
/// the same names as decoded error objects. A linked cause takes precedence
/// over a cause embedded in the record.
pub const Cause = struct { fields: Json, cause: ?*const Cause = null };

const Row = struct { arena: std.heap.ArenaAllocator, registration: Registration };
const Match = struct { class: Class, tag: []const u8, code: ?[]const u8 = null };
pub const Source = union(enum) {
    json: Json,
    linked: *const Cause,
};

const max_depth = 16;

pub const Walk = struct {
    source: ?Source,
    seen: [max_depth]Identity = undefined,
    depth: usize = 0,

    const Identity = union(enum) {
        json: []const []const u8,
        linked: *const Cause,

        fn same(left: Identity, right: Identity) bool {
            return switch (left) {
                .json => |keys| right == .json and keys.ptr == right.json.ptr and keys.len == right.json.len,
                .linked => |cause| right == .linked and cause == right.linked,
            };
        }
    };

    pub fn init(source: Source) Walk {
        return .{ .source = source };
    }

    pub fn next(walk: *Walk) ?std.json.ObjectMap {
        if (walk.depth == max_depth) return null;
        const source = walk.source orelse return null;
        const value = switch (source) {
            .json => |value| value,
            .linked => |cause| cause.fields,
        };
        if (value != .object) return null;
        const identity: Identity = switch (source) {
            .json => .{ .json = value.object.keys() },
            .linked => |cause| .{ .linked = cause },
        };
        for (walk.seen[0..walk.depth]) |previous| if (identity.same(previous)) return null;
        walk.seen[walk.depth] = identity;
        walk.depth += 1;
        walk.source = if (source == .linked and source.linked.cause != null)
            .{ .linked = source.linked.cause.? }
        else if (value.object.get("cause")) |cause|
            .{ .json = cause }
        else
            null;
        return value.object;
    }
};

/// The composition root owns the registry, loads its owners' rows and injects
/// it into consumers. Callers join users before destroying it.
pub const Registry = struct {
    allocator: Allocator,
    io: Io,
    mutex: Io.Mutex = .init,
    rows: std.StringArrayHashMapUnmanaged(*Row) = .empty,

    pub fn init(allocator: Allocator, io: Io) Registry {
        return .{ .allocator = allocator, .io = io };
    }

    pub fn initFlow(allocator: Allocator, io: Io) Error!Registry {
        var registry = init(allocator, io);
        errdefer registry.deinit();
        for (flow_rows) |row| try registry.register(row);
        return registry;
    }

    pub fn deinit(registry: *Registry) void {
        for (registry.rows.values()) |row| registry.destroyRow(row);
        registry.rows.deinit(registry.allocator);
        registry.* = undefined;
    }

    pub fn register(registry: *Registry, registration: Registration) Error!void {
        try registry.mutex.lock(registry.io);
        defer registry.mutex.unlock(registry.io);
        const existing = registry.rows.get(registration.tag);
        if (existing) |previous| {
            if (!equal(previous.registration.field, registration.field) or
                std.meta.activeTag(previous.registration.table) != std.meta.activeTag(registration.table))
                return error.FaultRegistrationConflict;
            if (sameTable(previous.registration.table, registration.table)) return;
            if (registration.table == .whole) return error.FaultRegistrationConflict;
        }

        const row = try registry.allocator.create(Row);
        row.arena = .init(registry.allocator);
        errdefer registry.destroyRow(row);
        const arena = row.arena.allocator();
        const table: Table = switch (registration.table) {
            .whole => registration.table,
            .codes => |source| .{ .codes = try copyCodes(arena, source) },
        };
        if (existing) |previous| {
            if (!sameTable(previous.registration.table, table)) return error.FaultRegistrationConflict;
            registry.destroyRow(row);
            return;
        }
        row.registration = .{
            .tag = try arena.dupe(u8, registration.tag),
            .table = table,
            .field = try arena.dupe(u8, registration.field),
        };
        try registry.rows.put(registry.allocator, row.registration.tag, row);
    }

    /// Returns a snapshot in owner registration order. The caller's arena owns
    /// the list and its strings, and may outlive the registry.
    pub fn registered(registry: *Registry, arena: Allocator) (Allocator.Error || Io.Cancelable)![]const []const u8 {
        try registry.mutex.lock(registry.io);
        defer registry.mutex.unlock(registry.io);
        const tags = try arena.alloc([]const u8, registry.rows.count());
        for (registry.rows.keys(), tags) |tag, *owned| owned.* = try arena.dupe(u8, tag);
        return tags;
    }

    /// The caller's arena owns the result tag.
    pub fn of(registry: *Registry, arena: Allocator, value: Json) (Allocator.Error || Io.Cancelable)!Fault {
        return registry.classify(arena, .{ .json = value });
    }

    /// The caller's arena owns the result tag.
    pub fn ofCause(registry: *Registry, arena: Allocator, start: *const Cause) (Allocator.Error || Io.Cancelable)!Fault {
        return registry.classify(arena, .{ .linked = start });
    }

    pub fn classOf(registry: *Registry, source: Source) Io.Cancelable!Class {
        try registry.mutex.lock(registry.io);
        defer registry.mutex.unlock(registry.io);
        return registry.innermost(source).class;
    }

    fn classify(registry: *Registry, arena: Allocator, source: Source) (Allocator.Error || Io.Cancelable)!Fault {
        try registry.mutex.lock(registry.io);
        defer registry.mutex.unlock(registry.io);
        const found = registry.innermost(source);
        const tag = if (found.code) |code| try std.mem.concat(arena, u8, &.{ found.tag, "/", code }) else try arena.dupe(u8, found.tag);
        return .{ .class = found.class, .tag = tag };
    }

    fn innermost(registry: *Registry, source: Source) Match {
        var walk: Walk = .init(source);
        var found: Match = .{ .class = .bug, .tag = "unregistered" };
        while (walk.next()) |record| if (registry.match(record)) |matched| {
            found = matched;
        };
        return found;
    }

    fn match(registry: *Registry, record: std.json.ObjectMap) ?Match {
        const tag = stringField(record, "_tag") orelse stringField(record, "name") orelse return null;
        const row = (registry.rows.get(tag) orelse return null).registration;
        const code = stringField(record, row.field);
        return .{ .class = getClass(row.table, code), .tag = row.tag, .code = code };
    }

    fn destroyRow(registry: *Registry, row: *Row) void {
        row.arena.deinit();
        registry.allocator.destroy(row);
    }
};

fn copyCodes(arena: Allocator, source: []const Code) (Allocator.Error || InvalidFaultRows)![]const Code {
    var names: std.StringHashMapUnmanaged(void) = .empty;
    defer names.deinit(arena);
    const codes = try arena.alloc(Code, source.len);
    for (source, codes) |code, *owned| {
        const entry = try names.getOrPut(arena, code.name);
        if (entry.found_existing) return error.InvalidFaultRows;
        owned.* = .{ .name = try arena.dupe(u8, code.name), .class = code.class };
    }
    std.mem.sort(Code, codes, {}, codeOrder);
    return codes;
}

fn codeOrder(_: void, left: Code, right: Code) bool {
    return object_order.propertyIndex(left.name) < object_order.propertyIndex(right.name);
}

fn sameTable(left: Table, right: Table) bool {
    if (std.meta.activeTag(left) != std.meta.activeTag(right)) return false;
    if (left == .whole) return left.whole == right.whole;
    if (left.codes.len != right.codes.len) return false;
    for (left.codes, right.codes) |a, b| {
        if (a.class != b.class or !equal(a.name, b.name)) return false;
    }
    return true;
}

fn getClass(table: Table, code: ?[]const u8) Class {
    if (table == .whole) return table.whole;
    const name = code orelse return .bug;
    for (table.codes) |entry| if (equal(entry.name, name)) return entry.class;
    return .bug;
}

fn stringField(record: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    const value = record.get(name) orelse return null;
    return if (value == .string) value.string else null;
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

const flow_rows = [_]Registration{
    .{ .tag = "@smthrs/flow/FlowRuntime/RetryFromRefused", .table = .{ .whole = .user } },
    .{ .tag = "@smthrs/engine/ExecutionIdentityConflict", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/InfraInterrupt", .table = .{ .whole = .infra } },
    .{ .tag = "@smthrs/flow/StoreUnavailable", .table = .{ .whole = .infra } },
    .{ .tag = "@smthrs/flow/InfraInterruptRetriesExhausted", .table = .{ .whole = .infra } },
    .{ .tag = "@smthrs/flow/CancelRequestFailed", .table = .{ .codes = &.{
        .{ .name = "cancel_request_failed", .class = .infra },
        .{ .name = "unsafe_interrupt_unsupported", .class = .bug },
    } } },
    .{ .tag = "@smthrs/flow/HumanTaskFailed", .table = .{ .codes = &.{
        .{ .name = "rejected", .class = .user },
        .{ .name = "timeout", .class = .factory },
        .{ .name = "request_invalid", .class = .bug },
    } } },
    .{ .tag = "@smthrs/flow/HumanTask/DecodeIdentityError", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/HumanAnswerInvalid", .table = .{ .codes = &.{
        .{ .name = "answer_invalid", .class = .user },
        .{ .name = "answer_not_open", .class = .user },
    } } },
    .{ .tag = "@smthrs/flow/PollExhausted", .table = .{ .whole = .dependency } },
    .{ .tag = "@smthrs/flow/RetryAttemptsExhausted", .table = .{ .whole = .dependency } },
    .{ .tag = "@smthrs/flow/RetryPolicyExpired", .table = .{ .whole = .dependency } },
    .{ .tag = "@smthrs/flow/AttemptTimedOut", .table = .{ .whole = .dependency } },
    .{ .tag = "@smthrs/flow/MaxRoundsExceeded", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/IrreversibleRetryRequiresIdempotencyKey", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/WaitForRequestInvalid", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/SleepRequestInvalid", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/DurableDeferred/TokenInvalid", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/ExecutionIdRequired", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/EffectKeyUnavailable", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/FlowCycleDetected", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/Action/DuplicateImplementation", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/ConcurrentKeylessDispatch", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/FlowExecutionNotFound", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/ImplementationVersionMismatch", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/UncanonicalIdempotencyKey", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/flow/InterpreterError", .table = .{ .whole = .bug } },
    .{ .tag = "JournalDecodeError", .table = .{ .whole = .bug } },
    .{ .tag = "@smthrs/kernel/Unreachable", .table = .{ .whole = .infra } },
    .{ .tag = "@smthrs/sandbox/RemoteChildProcessSpawner/ProviderError", .table = .{ .codes = &.{
        .{ .name = "unavailable", .class = .infra },
        .{ .name = "timeout", .class = .infra },
        .{ .name = "spawn_error", .class = .bug },
        .{ .name = "not_found", .class = .bug },
        .{ .name = "aborted", .class = .bug },
        .{ .name = "unknown", .class = .bug },
    } } },
    .{ .tag = "@smthrs/flow/DeadlineExceeded", .table = .{ .whole = .policy } },
    .{ .tag = "@smthrs/flow/DurableQueue/CompletionUnavailable", .table = .{ .whole = .infra } },
    .{ .tag = "@smthrs/flow/ExternalJobLost", .table = .{ .whole = .infra } },
    .{ .tag = "@smthrs/flow/ExternalJobTimedOut", .table = .{ .whole = .dependency } },
    .{ .tag = "@smthrs/flow/ExternalJobAgain", .table = .{ .whole = .dependency } },
};

test {
    _ = @import("flow_fault_conformance.zig");
}
