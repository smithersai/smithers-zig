//! Per-object intent, watchdog, retry and retention transitions over a durable CAS.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const storage = @import("../engine_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const start_grace_ms = 5_000;
pub const settled_retention_ms = 86_400_000;
pub const default_drive_budget_ms = 600_000;
pub const intent_conflict_tag = "@smthrs/platform-cloudflare/IntentConflict";
const max_retries = 16;
const max_stamp = (1 << 53) - 1;

pub const Intent = struct {
    flow: []const u8,
    executionId: []const u8,
    requestedAtMs: ?i64 = null,
    payload: Json,
    origin: ?struct { door: []const u8, actor: []const u8 } = null,
};
pub const Error = storage.StoreError || error{ IntentConflict, InvalidIntent, InvalidClock, AdmissionFailed, Busy };
pub const DriveError = Allocator.Error || Io.Cancelable || error{ BuildFailed, DriveFailed, UnknownFlow, InvalidIntent, Undriven, RouteFailed, ReportFailed };
pub const Failure = enum { build_failed, drive_failed, unknown_flow, invalid_intent, undriven, route_failed, report_failed };
pub const Outcome = union(enum) {
    Idle,
    Settled: struct { forgetAtMs: i64 },
    Parked: struct { wakeAtMs: ?i64 },
    Yielded,
    Continued: struct { executionId: []const u8 },
    Retrying: struct { attempt: u32, retryAtMs: i64, failure: Failure },
    Forgotten,
};

pub const Result = struct {
    outcome: Outcome,
    owned_execution_id: ?[]const u8 = null,

    pub fn deinit(result: *Result, allocator: Allocator) void {
        if (result.owned_execution_id) |id| allocator.free(id);
        result.* = undefined;
    }
};

pub const Clock = struct {
    context: ?*anyopaque,
    now_ms: *const fn (?*anyopaque, Io) i64,
};

pub const Admission = struct {
    context: ?*anyopaque,
    /// The engine admission is idempotent and only runs after the durable intent and alarm exist.
    accept: *const fn (?*anyopaque, Io, Intent) (Allocator.Error || Io.Cancelable || error{AdmissionFailed})!void,
};

pub const DriveRequest = struct { intent: Intent, attempt: u32, budget_ms: u32, cancellation_requested: bool };
pub const Drive = struct {
    next: union(enum) { settled, yielded, parked: ?i64 },
    starts: []const Intent = &.{},
    wakes: []const []const u8 = &.{},
    continue_here: ?Intent = null,
};
pub const Runtime = struct {
    context: ?*anyopaque,
    /// The host observes the drive budget and makes engine admission and replay durable.
    drive: *const fn (?*anyopaque, Allocator, Io, DriveRequest) DriveError!Drive,
};
pub const Router = struct {
    context: ?*anyopaque,
    start: *const fn (?*anyopaque, Io, Intent) DriveError!void,
    wake: *const fn (?*anyopaque, Io, []const u8) DriveError!void,
};
pub const Settlement = struct {
    context: ?*anyopaque,
    report: *const fn (?*anyopaque, Io, []const u8) DriveError!void,
};

pub const Record = struct {
    version: u8 = 1,
    intent: ?Intent = null,
    identity: ?[64]u8 = null,
    alarm_at: ?i64 = null,
    failures: u32 = 0,
    settled_at: ?i64 = null,
    reported_at: ?i64 = null,
    cancelled_at: ?i64 = null,
    wake_epoch: u64 = 0,
    drive_fence: u64 = 0,
};

pub const Status = struct { alarm_at: ?i64, has_intent: bool, cancellations: bool };
pub const Start = enum { accepted, duplicate, cancelled };

pub const IntentAddress = struct {
    flow: []const u8,
    execution_id: []const u8,
    identity: [64]u8,
    memory: []u8,

    pub fn deinit(address: *IntentAddress, allocator: Allocator) void {
        allocator.free(address.memory);
        address.* = undefined;
    }
};

const Snapshot = struct {
    revision: ?u64 = null,
    document: ?std.json.Parsed(Record) = null,

    fn value(snapshot: Snapshot) Record {
        return if (snapshot.document) |document| document.value else .{};
    }

    fn deinit(snapshot: *Snapshot) void {
        if (snapshot.document) |*document| document.deinit();
    }
};

/// `alarm_at` and the intent share a durable commit. A host schedules the
/// persisted alarm and may redeliver it after interruption or isolate restart.
pub const ExecutionObject = struct {
    allocator: Allocator,
    io: Io,
    store: storage.Store,
    digest: crypto.Digest,
    key: []const u8,
    clock: Clock,
    runtime: Runtime,
    router: Router,
    admission: ?Admission = null,
    settlement: ?Settlement = null,
    drive_budget_ms: u32 = default_drive_budget_ms,
    retention_ms: i64 = settled_retention_ms,
    drives: Io.Mutex = .init,

    pub fn inspect(object: *const ExecutionObject) Error!Status {
        var snapshot = try object.load();
        defer snapshot.deinit();
        const row = snapshot.value();
        return .{ .alarm_at = row.alarm_at, .has_intent = row.intent != null, .cancellations = row.cancelled_at != null };
    }

    /// Captures only the address and identity of the current durable intent.
    pub fn observeIntent(object: *const ExecutionObject, allocator: Allocator) Error!?IntentAddress {
        var snapshot = try object.load();
        defer snapshot.deinit();
        const row = snapshot.value();
        const intent = row.intent orelse return null;
        const memory = try std.mem.concat(allocator, u8, &.{ intent.flow, intent.executionId });
        return .{
            .flow = memory[0..intent.flow.len],
            .execution_id = memory[intent.flow.len..],
            .identity = row.identity.?,
            .memory = memory,
        };
    }

    pub fn start(object: *const ExecutionObject, intent: Intent) Error!Start {
        const identity = try object.identify(intent);
        for (0..max_retries) |_| {
            var prior = try object.load();
            defer prior.deinit();
            var row = prior.value();
            if (row.identity) |saved| if (!std.mem.eql(u8, &saved, &identity)) return error.IntentConflict;
            if (row.cancelled_at != null) return .cancelled;
            const now = try object.timestamp();
            const accepted = row.intent == null;
            if (accepted) {
                row.intent = intent;
                row.identity = identity;
                row.alarm_at = addStamp(now, start_grace_ms);
            } else {
                row.alarm_at = now;
            }
            row.wake_epoch = try nextRevision(row.wake_epoch);
            if (!try object.commit(prior.revision, row)) continue;
            if (object.admission) |admission| {
                try admission.accept(admission.context, object.io, intent);
            }
            _ = try object.wake();
            return if (accepted) .accepted else .duplicate;
        }
        return error.Busy;
    }

    pub fn wake(object: *const ExecutionObject) Error!bool {
        return object.signal(false, null);
    }

    pub fn cancel(object: *const ExecutionObject) Error!void {
        _ = try object.signal(true, null);
    }

    /// Wake only the intent whose input was durably recorded.
    pub fn wakeObserved(object: *const ExecutionObject, identity: [64]u8) Error!bool {
        return object.signal(false, identity);
    }

    fn signal(object: *const ExecutionObject, cancel_requested: bool, identity: ?[64]u8) Error!bool {
        for (0..max_retries) |_| {
            var prior = try object.load();
            defer prior.deinit();
            var row = prior.value();
            if (!cancel_requested and row.intent == null) return false;
            if (identity) |expected| {
                const stored = row.identity orelse return false;
                if (!std.mem.eql(u8, &stored, &expected)) return false;
            }
            const now = try object.timestamp();
            if (cancel_requested and row.cancelled_at == null) row.cancelled_at = now;
            if (row.intent != null) row.alarm_at = now;
            row.wake_epoch = try nextRevision(row.wake_epoch);
            if (try object.commit(prior.revision, row)) return row.alarm_at != null;
        }
        return error.Busy;
    }

    pub fn alarm(object: *ExecutionObject) Error!Result {
        try object.drives.lock(object.io);
        defer object.drives.unlock(object.io);
        if (object.drive_budget_ms == 0 or object.retention_ms <= 0) return error.InvalidClock;
        for (0..max_retries) |_| {
            var prior = try object.load();
            defer prior.deinit();
            var row = prior.value();
            const intent = row.intent orelse return .{ .outcome = .Idle };
            const now = try object.timestamp();
            const reporting = row.settled_at != null and row.reported_at == null and object.settlement != null;
            if (row.settled_at != null and !reporting) {
                const forget = addStamp(row.reported_at orelse row.settled_at.?, object.retention_ms);
                if (now >= forget) {
                    row = .{ .cancelled_at = row.cancelled_at, .wake_epoch = row.wake_epoch, .drive_fence = row.drive_fence };
                    if (try object.commit(prior.revision, row)) return .{ .outcome = .Forgotten };
                    continue;
                }
                row.alarm_at = forget;
                if (try object.commit(prior.revision, row)) return .{ .outcome = .{ .Settled = .{ .forgetAtMs = forget } } };
                continue;
            }
            row.failures +|= 1;
            row.alarm_at = addStamp(now, backoff(row.failures));
            row.drive_fence = try nextRevision(row.drive_fence);
            if (!try object.commit(prior.revision, row)) continue;
            if (reporting) return object.report(row, intent);
            return object.drive(row, intent);
        }
        return error.Busy;
    }

    fn drive(object: *ExecutionObject, old: Record, intent: Intent) Error!Result {
        var arena: std.heap.ArenaAllocator = .init(object.allocator);
        defer arena.deinit();
        const result = object.runtime.drive(object.runtime.context, arena.allocator(), object.io, .{
            .intent = intent,
            .attempt = old.failures,
            .budget_ms = object.drive_budget_ms,
            .cancellation_requested = old.cancelled_at != null,
        }) catch |err| return object.failed(old, err);
        if (result.starts.len +| result.wakes.len > 4096) return object.failed(old, error.RouteFailed);
        for (result.starts) |other| {
            try object.checkDrive(old.drive_fence);
            _ = object.identify(other) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => return object.failed(old, error.RouteFailed),
            };
            if (std.mem.eql(u8, other.executionId, intent.executionId)) return object.failed(old, error.RouteFailed);
            object.router.start(object.router.context, object.io, other) catch |err| return object.failed(old, err);
        }
        for (result.wakes) |id| {
            try object.checkDrive(old.drive_fence);
            if (!validText(id) or std.mem.eql(u8, id, intent.executionId)) return object.failed(old, error.RouteFailed);
            object.router.wake(object.router.context, object.io, id) catch |err| return object.failed(old, err);
        }
        if (result.continue_here) |successor| {
            if (result.next != .settled or std.mem.eql(u8, successor.executionId, intent.executionId)) return object.failed(old, error.RouteFailed);
            const digest = object.identify(successor) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => return object.failed(old, error.RouteFailed),
            };
            const owned = try object.allocator.dupe(u8, successor.executionId);
            errdefer object.allocator.free(owned);
            try object.finish(old, .{ .continued = .{ .intent = successor, .digest = digest } });
            return .{ .outcome = .{ .Continued = .{ .executionId = owned } }, .owned_execution_id = owned };
        }
        switch (result.next) {
            .settled => {
                try object.finish(old, .settled);
                return object.afterDrive();
            },
            .yielded => {
                try object.finish(old, .yielded);
                return .{ .outcome = .Yielded };
            },
            .parked => |wake_at| {
                if (!validStamp(wake_at)) return object.failed(old, error.DriveFailed);
                try object.finish(old, .{ .parked = wake_at });
                return .{ .outcome = .{ .Parked = .{ .wakeAtMs = (try object.inspect()).alarm_at } } };
            },
        }
    }

    fn afterDrive(object: *ExecutionObject) Error!Result {
        for (0..max_retries) |_| {
            var prior = try object.load();
            defer prior.deinit();
            var row = prior.value();
            const settled = row.settled_at orelse return error.Busy;
            if (object.settlement == null) return .{ .outcome = .{ .Settled = .{ .forgetAtMs = addStamp(settled, object.retention_ms) } } };
            row.failures +|= 1;
            row.alarm_at = addStamp(try object.timestamp(), backoff(row.failures));
            row.drive_fence = try nextRevision(row.drive_fence);
            if (!try object.commit(prior.revision, row)) continue;
            return object.report(row, row.intent orelse return error.InvalidIntent);
        }
        return error.Busy;
    }

    fn report(object: *ExecutionObject, old: Record, intent: Intent) Error!Result {
        const settlement = object.settlement orelse return error.InvalidIntent;
        settlement.report(settlement.context, object.io, intent.executionId) catch |err| return object.failed(old, err);
        const reported = try object.timestamp();
        try object.finish(old, .{ .reported = reported });
        return .{ .outcome = .{ .Settled = .{ .forgetAtMs = addStamp(reported, object.retention_ms) } } };
    }

    fn failed(object: *ExecutionObject, old: Record, err: DriveError) Error!Result {
        const reason: Failure = switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            error.BuildFailed => .build_failed,
            error.DriveFailed => .drive_failed,
            error.UnknownFlow => .unknown_flow,
            error.InvalidIntent => .invalid_intent,
            error.Undriven => .undriven,
            error.RouteFailed => .route_failed,
            error.ReportFailed => .report_failed,
        };
        if (reason == .invalid_intent and old.settled_at == null) {
            try object.finish(old, .settled);
            return object.afterDrive();
        }
        const retry = addStamp(try object.timestamp(), backoff(old.failures));
        try object.finish(old, .{ .retrying = retry });
        const next = (try object.inspect()).alarm_at orelse retry;
        return .{ .outcome = .{ .Retrying = .{ .attempt = old.failures, .retryAtMs = next, .failure = reason } } };
    }

    fn checkDrive(object: *const ExecutionObject, token: u64) Error!void {
        var fresh = try object.load();
        defer fresh.deinit();
        const row = fresh.value();
        if (row.drive_fence != token or row.intent == null) return error.RevisionConflict;
    }

    const Finish = union(enum) { settled, yielded, parked: ?i64, continued: struct { intent: Intent, digest: [64]u8 }, reported: i64, retrying: i64 };

    fn finish(object: *const ExecutionObject, old: Record, result: Finish) Error!void {
        for (0..max_retries) |_| {
            var fresh = try object.load();
            defer fresh.deinit();
            var row = fresh.value();
            if (row.drive_fence != old.drive_fence or row.intent == null) return error.RevisionConflict;
            const now = try object.timestamp();
            if (result != .retrying) row.failures = 0;
            row.alarm_at = switch (result) {
                .settled => blk: {
                    row.settled_at = now;
                    break :blk addStamp(now, object.retention_ms);
                },
                .yielded => now,
                .parked => |wake_at| if (row.wake_epoch != old.wake_epoch) now else wake_at,
                .retrying => |wake_at| if (row.wake_epoch != old.wake_epoch) now else wake_at,
                .reported => |at| blk: {
                    row.reported_at = at;
                    break :blk addStamp(at, object.retention_ms);
                },
                .continued => |next| blk: {
                    row.intent = next.intent;
                    row.identity = next.digest;
                    row.settled_at = null;
                    row.reported_at = null;
                    break :blk now;
                },
            };
            if (try object.commit(fresh.revision, row)) return;
        }
        return error.Busy;
    }

    fn identify(object: *const ExecutionObject, intent: Intent) Error![64]u8 {
        try validateIntentMetadata(intent);
        const payload = canonical.serialize(object.allocator, intent.payload) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidIntent,
        };
        defer object.allocator.free(payload);
        if (payload.len > 2 * 1024 * 1024) return error.InvalidIntent;
        const material = try std.json.Stringify.valueAlloc(object.allocator, .{ intent.flow, intent.executionId, payload }, .{});
        defer object.allocator.free(material);
        return object.digest.digest(material) catch error.InvalidIntent;
    }

    fn load(object: *const ExecutionObject) Error!Snapshot {
        if (!validText(object.key)) return error.InvalidIntent;
        const id = try object.address();
        var saved = (try object.store.load(object.allocator, object.io, &id)) orelse return .{};
        defer saved.deinit(object.allocator);
        if (saved.bytes.len > 4 * 1024 * 1024) return error.InvalidIntent;
        const document = std.json.parseFromSlice(Record, object.allocator, saved.bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidIntent,
        };
        errdefer document.deinit();
        const row = document.value;
        if (row.version != 1 or (row.intent == null) != (row.identity == null) or
            !validStamp(row.alarm_at) or !validStamp(row.settled_at) or !validStamp(row.reported_at) or
            !validStamp(row.cancelled_at) or (row.reported_at != null and row.settled_at == null)) return error.InvalidIntent;
        if (row.intent) |intent| {
            const identity = try object.identify(intent);
            if (!std.mem.eql(u8, &identity, &row.identity.?)) return error.InvalidIntent;
        }
        return .{ .revision = saved.revision, .document = document };
    }

    fn commit(object: *const ExecutionObject, revision: ?u64, row: Record) Error!bool {
        const id = try object.address();
        const bytes = try std.json.Stringify.valueAlloc(object.allocator, row, .{ .emit_null_optional_fields = false });
        defer object.allocator.free(bytes);
        _ = object.store.commit(object.allocator, object.io, &id, revision, bytes) catch |err| switch (err) {
            error.RevisionConflict => return false,
            else => |host| return host,
        };
        return true;
    }

    fn address(object: *const ExecutionObject) Error!["execution-object:".len + 64]u8 {
        return "execution-object:".* ++ (object.digest.digest(object.key) catch return error.InvalidIntent);
    }

    fn timestamp(object: *const ExecutionObject) Error!i64 {
        const stamp = object.clock.now_ms(object.clock.context, object.io);
        if (!validStamp(stamp)) return error.InvalidClock;
        return stamp;
    }
};

fn nextRevision(value: u64) Error!u64 {
    return std.math.add(u64, value, 1) catch error.RevisionOverflow;
}

fn addStamp(value: i64, delay: i64) i64 {
    return @min(value +| delay, max_stamp);
}

fn backoff(attempt: u32) i64 {
    return switch (attempt) {
        0, 1 => 1000,
        2 => 2000,
        3 => 4000,
        else => 5000,
    };
}

pub fn validateIntentMetadata(intent: Intent) error{InvalidIntent}!void {
    if (!validText(intent.flow) or !validText(intent.executionId) or !validStamp(intent.requestedAtMs)) return error.InvalidIntent;
    if (intent.origin) |origin| if (!validText(origin.door) or !validText(origin.actor)) return error.InvalidIntent;
}

fn validStamp(value: ?i64) bool {
    const stamp = value orelse return true;
    return stamp >= 0 and stamp <= max_stamp;
}

fn validText(value: []const u8) bool {
    return value.len > 0 and value.len <= 4096 and std.unicode.utf8ValidateSlice(value) and std.mem.findScalar(u8, value, 0) == null;
}
