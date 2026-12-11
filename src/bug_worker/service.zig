//! Atomic intake, idempotent demo receipts, and private metadata diagnostics.
const std = @import("std");
const crypto = @import("../crypto.zig");
const redaction = @import("../journal/redaction.zig");
const schema = @import("schema.zig");
const policy = @import("policy.zig");
const Allocator = std.mem.Allocator;
const Kind = policy.Kind;
const Id = policy.Id;
const Hash = [32]u8;

pub const Error = Allocator.Error || std.Io.Cancelable;
pub const StoreError = Error || error{ StorageUnavailable, RateLimiterUnavailable, IdCollision, IntakeUnavailable };
pub const Admission = enum { admitted, global_limit, client_limit };

pub const Clock = struct {
    context: ?*anyopaque,
    now_ms: *const fn (?*anyopaque, std.Io) u64,
};

pub const Entropy = struct {
    context: ?*anyopaque,
    fill: *const fn (?*anyopaque, std.Io, *[16]u8) std.Io.RandomSecureError!void,

    pub const secure: Entropy = .{ .context = null, .fill = system };

    fn system(_: ?*anyopaque, io: std.Io, bytes: *[16]u8) std.Io.RandomSecureError!void {
        return io.randomSecure(bytes);
    }
};

pub const Meta = struct {
    kind: Kind,
    id: Id,
    received_at: u64,
    expires_at: ?u64 = null,

    fn current(meta: Meta, at: u64) bool {
        return if (meta.expires_at) |expiration| expiration > at else true;
    }
};

pub const Record = struct { meta: Meta, body: []const u8 };
pub const DemoReceipt = struct { meta: Meta, fingerprint: Hash, replays: u32 = 0 };
pub const Charge = struct { kind: Kind, client: Hash, hour: u64, client_limit: u32, global_limit: u32 };

pub const Transaction = struct {
    context: ?*anyopaque,
    lookup_receipt: *const fn (?*anyopaque, Hash) StoreError!?DemoReceipt,
    /// Charge both budgets only on admission. Implementations keep each
    /// bucket's hour monotone even when a delayed request carries an old hour.
    charge: *const fn (?*anyopaque, Charge) StoreError!Admission,
    /// Copy the record body. A duplicate ID must fail the transaction.
    insert: *const fn (?*anyopaque, Record) StoreError!void,
    save_receipt: *const fn (?*anyopaque, Hash, DemoReceipt) StoreError!void,
};

pub const Work = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, Transaction) StoreError!void,
};

pub const Store = struct {
    context: ?*anyopaque,
    /// Serialize overlapping receipt and quota updates. A callback failure
    /// rolls back the transaction. A lost commit acknowledgement may instead
    /// leave the full transaction committed. Work and its values are call-scoped.
    transact: *const fn (?*anyopaque, std.Io, Work) StoreError!void,
    read_meta: *const fn (?*anyopaque, std.Io, Kind, Id) StoreError!?Meta,
    /// Return at most output.len live rows sorted by increasing ID and
    /// strictly after the supplied cursor. Never include report contents.
    list_meta: *const fn (?*anyopaque, std.Io, Kind, u64, ?Id, []Meta) StoreError!usize,
};

pub const Failure = enum { storage_unavailable, rate_limiter_unavailable, global_limit, intake_unavailable };
pub const Route = enum { @"POST /api/bugs", @"POST /api/demo-requests", @"GET /api/bugs/:id", @"GET /api/demo-requests/:id", @"GET /api/bugs", @"GET /api/demo-requests" };
pub const Event = enum {
    @"bug_report.accepted",
    @"bug_report.failed",
    @"bug_report.global_limit",
    @"demo_request.accepted",
    @"demo_request.replayed",
    @"demo_request.failed",
    @"demo_request.global_limit",
};
pub const Log = struct {
    event: Event,
    route: Route,
    code: ?Failure = null,
    id: ?Id = null,

    pub fn jsonStringify(log: Log, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        try writer.objectField("event");
        try writer.write(log.event);
        try writer.objectField("route");
        try writer.write(log.route);
        if (log.code) |code| {
            try writer.objectField("code");
            try writer.write(code);
        }
        if (log.id) |id| {
            try writer.objectField("id");
            try writer.write(&id);
        }
        try writer.endObject();
    }
};
pub const Diagnostics = struct { context: ?*anyopaque, emit: *const fn (?*anyopaque, Log) void };

pub const Submission = struct {
    body: schema.Body,
    trusted_peer: ?[]const u8 = null,
    operator_header: ?[]const u8 = null,
};

pub const Intake = union(enum) {
    accepted: Meta,
    replayed: Meta,
    refused: schema.Refusal,
    conflict,
    client_limit,
    global_limit,
    unavailable,

    pub fn status(intake: Intake) u16 {
        return switch (intake) {
            .accepted, .replayed => 201,
            .refused => |refusal| refusal.status(),
            .conflict => 409,
            .client_limit, .global_limit => 429,
            .unavailable => 503,
        };
    }
};

pub const ReadResult = union(enum) { found: Meta, not_found, unauthorized, unavailable };
pub const Page = struct {
    rows: [policy.list_limit + 1]Meta = undefined,
    len: usize = 0,
    next: ?Id = null,

    pub fn items(page: *const Page) []const Meta {
        return page.rows[0..page.len];
    }

    pub fn jsonStringify(page: *const Page, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        try writer.objectField("ids");
        try writer.beginArray();
        for (page.items()) |meta| try writer.write(&meta.id);
        try writer.endArray();
        if (page.next) |next| {
            try writer.objectField("cursor");
            try writer.write(&next);
        }
        try writer.endObject();
    }
};
pub const ListResult = union(enum) { found: Page, invalid_cursor, unauthorized, unavailable };

pub const Worker = struct {
    allocator: Allocator,
    io: std.Io,
    store: Store,
    clock: Clock,
    entropy: Entropy,
    digest: crypto.Digest,
    redactor: redaction.Redactor,
    operator: policy.Operator,
    diagnostics: ?Diagnostics = null,

    pub fn submitBug(worker: Worker, request: Submission) Error!Intake {
        try worker.io.checkCancel();
        var scratch: std.heap.ArenaAllocator = .init(worker.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const raw = switch (try request.body.read(arena, schema.bug_bytes)) {
            .ok => |bytes| bytes,
            .refused => |refusal| return .{ .refused = refusal },
        };
        const value = switch (try schema.parseBug(arena, raw)) {
            .ok => |report| report,
            .refused => |refusal| return .{ .refused = refusal },
        };
        const report = schema.scrubBug(arena, value, worker.redactor) catch |failure| switch (failure) {
            error.OutOfMemory, error.Canceled => |err| return err,
            error.UnsafeReport => return .{ .refused = .{ .code = .invalid_bug_report, .fields = .initOne(.body) } },
        };
        const body = try std.json.Stringify.valueAlloc(arena, report, .{});
        if (body.len > schema.bug_bytes) return .{ .refused = .{ .code = .payload_too_large } };
        const bypass = worker.operator.authorized(request.operator_header) catch return worker.unavailable(.bug, postRoute(.bug), .intake_unavailable);
        return worker.submit(.bug, request.trusted_peer, body, .{ .bug = .{ .bypass = bypass } });
    }

    pub fn submitDemo(worker: Worker, request: Submission) Error!Intake {
        try worker.io.checkCancel();
        var scratch: std.heap.ArenaAllocator = .init(worker.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const raw = switch (try request.body.read(arena, schema.demo_bytes)) {
            .ok => |bytes| bytes,
            .refused => |refusal| return .{ .refused = refusal },
        };
        const submission = switch (try schema.parseDemo(arena, raw)) {
            .ok => |demo| demo,
            .refused => |refusal| return .{ .refused = refusal },
        };
        const form = submission.form;
        const bytes = try std.json.Stringify.valueAlloc(arena, [_][]const u8{ form.firstName, form.lastName, form.workEmail, form.message }, .{});
        const key = worker.digest.hash(submission.submission_id) catch return worker.unavailable(.demo, postRoute(.demo), .intake_unavailable);
        const fingerprint = worker.digest.hash(bytes) catch return worker.unavailable(.demo, postRoute(.demo), .intake_unavailable);
        const body = try std.json.Stringify.valueAlloc(arena, form, .{});
        return worker.submit(.demo, request.trusted_peer, body, .{ .demo = .{ .key = key, .fingerprint = fingerprint } });
    }

    fn submit(worker: Worker, kind: Kind, peer: ?[]const u8, body: []const u8, mode: Mode) Error!Intake {
        const route = postRoute(kind);
        const now = worker.clock.now_ms(worker.clock.context, worker.io);
        if (now > policy.max_timestamp) return worker.unavailable(kind, route, .intake_unavailable);
        const client = policy.clientKey(worker.digest, peer) catch return worker.unavailable(kind, route, .intake_unavailable);
        var task: IntakeTask = .{ .worker = worker, .kind = kind, .mode = mode, .body = body, .now = now, .client = client };
        for (0..4) |_| {
            task.outcome = null;
            worker.store.transact(worker.store.context, worker.io, .{ .context = &task, .run = IntakeTask.apply }) catch |failure| switch (failure) {
                error.OutOfMemory, error.Canceled => |err| return err,
                error.IdCollision => continue,
                error.StorageUnavailable => return worker.unavailable(kind, route, .storage_unavailable),
                error.RateLimiterUnavailable => return worker.unavailable(kind, route, .rate_limiter_unavailable),
                error.IntakeUnavailable => return worker.unavailable(kind, route, .intake_unavailable),
            };
            const outcome = task.outcome orelse return worker.unavailable(kind, route, .storage_unavailable);
            switch (outcome) {
                .accepted => |meta| worker.record(.{ .event = if (kind == .bug) .@"bug_report.accepted" else .@"demo_request.accepted", .route = route, .id = meta.id }),
                .replayed => |meta| worker.record(.{ .event = .@"demo_request.replayed", .route = route, .id = meta.id }),
                .global_limit => worker.record(.{ .event = if (kind == .bug) .@"bug_report.global_limit" else .@"demo_request.global_limit", .route = route, .code = .global_limit }),
                else => {},
            }
            return outcome;
        }
        return worker.unavailable(kind, route, .storage_unavailable);
    }

    pub fn read(worker: Worker, kind: Kind, header: ?[]const u8, key: []const u8) Error!ReadResult {
        const route: Route = if (kind == .bug) .@"GET /api/bugs/:id" else .@"GET /api/demo-requests/:id";
        try worker.io.checkCancel();
        if (!(worker.operator.authorized(header) catch {
            _ = worker.unavailable(kind, route, .intake_unavailable);
            return .unavailable;
        })) return .unauthorized;
        const id = policy.parseId(key) orelse return .not_found;
        const item = worker.store.read_meta(worker.store.context, worker.io, kind, id) catch |failure| switch (failure) {
            error.OutOfMemory, error.Canceled => |err| return err,
            else => {
                _ = worker.unavailable(kind, route, .storage_unavailable);
                return .unavailable;
            },
        };
        const now = worker.clock.now_ms(worker.clock.context, worker.io);
        if (item) |meta| {
            if (meta.kind != kind or !std.mem.eql(u8, &meta.id, &id) or !validMeta(meta)) {
                _ = worker.unavailable(kind, route, .storage_unavailable);
                return .unavailable;
            }
            if (meta.current(now)) return .{ .found = meta };
        }
        return .not_found;
    }

    pub fn list(worker: Worker, kind: Kind, header: ?[]const u8, after: ?[]const u8) Error!ListResult {
        const route: Route = if (kind == .bug) .@"GET /api/bugs" else .@"GET /api/demo-requests";
        try worker.io.checkCancel();
        if (!(worker.operator.authorized(header) catch {
            _ = worker.unavailable(kind, route, .intake_unavailable);
            return .unavailable;
        })) return .unauthorized;
        const cursor: ?Id = if (after) |previous| policy.parseId(previous) orelse return .invalid_cursor else null;
        const now = worker.clock.now_ms(worker.clock.context, worker.io);
        var page: Page = .{};
        const count = worker.store.list_meta(worker.store.context, worker.io, kind, now, cursor, &page.rows) catch |failure| switch (failure) {
            error.OutOfMemory, error.Canceled => |err| return err,
            else => {
                _ = worker.unavailable(kind, route, .storage_unavailable);
                return .unavailable;
            },
        };
        if (count > page.rows.len or !validPage(kind, now, cursor, page.rows[0..count])) {
            _ = worker.unavailable(kind, route, .storage_unavailable);
            return .unavailable;
        }
        page.len = @min(count, policy.list_limit);
        if (count > policy.list_limit) page.next = page.rows[page.len - 1].id;
        return .{ .found = page };
    }

    fn record(worker: Worker, log: Log) void {
        if (worker.diagnostics) |sink| sink.emit(sink.context, log);
    }

    fn unavailable(worker: Worker, kind: Kind, route: Route, code: Failure) Intake {
        worker.record(.{ .event = if (kind == .bug) .@"bug_report.failed" else .@"demo_request.failed", .route = route, .code = code });
        return .unavailable;
    }
};

const Mode = union(enum) {
    bug: struct { bypass: bool },
    demo: struct { key: Hash, fingerprint: Hash },
};

const IntakeTask = struct {
    worker: Worker,
    kind: Kind,
    mode: Mode,
    body: []const u8,
    now: u64,
    client: Hash,
    outcome: ?Intake = null,

    fn apply(context: ?*anyopaque, transaction: Transaction) StoreError!void {
        const task: *IntakeTask = @ptrCast(@alignCast(context.?));
        task.outcome = try task.intake(transaction);
    }

    fn intake(task: *IntakeTask, transaction: Transaction) StoreError!Intake {
        if (task.mode == .demo) {
            const demo = task.mode.demo;
            if (try transaction.lookup_receipt(transaction.context, demo.key)) |receipt| {
                if (!validMeta(receipt.meta) or receipt.meta.kind != .demo or receipt.replays > policy.replay_limit) return error.StorageUnavailable;
                if (receipt.meta.current(task.now)) {
                    if (!std.crypto.timing_safe.eql(Hash, receipt.fingerprint, demo.fingerprint)) return .conflict;
                    if (receipt.replays == policy.replay_limit) return .client_limit;
                    var replay = receipt;
                    replay.replays += 1;
                    try transaction.save_receipt(transaction.context, demo.key, replay);
                    return .{ .replayed = replay.meta };
                }
            }
        }
        if (task.mode != .bug or !task.mode.bug.bypass) {
            const admission = try transaction.charge(transaction.context, .{
                .kind = task.kind,
                .hour = task.now / policy.hour_ms,
                .client = task.client,
                .client_limit = policy.client_limit,
                .global_limit = if (task.kind == .bug) policy.bug_global_limit else policy.demo_global_limit,
            });
            if (admission == .global_limit) return .global_limit;
            if (admission == .client_limit) return .client_limit;
        }
        var random: [16]u8 = undefined;
        task.worker.entropy.fill(task.worker.entropy.context, task.worker.io, &random) catch |failure| switch (failure) {
            error.Canceled => return error.Canceled,
            error.EntropyUnavailable => return error.IntakeUnavailable,
        };
        const meta: Meta = .{
            .kind = task.kind,
            .id = policy.makeId(task.now, random) catch return error.IntakeUnavailable,
            .received_at = task.now,
            .expires_at = if (task.kind == .demo) task.now + policy.demo_ttl_ms else null,
        };
        try transaction.insert(transaction.context, .{ .meta = meta, .body = task.body });
        if (task.mode == .demo) {
            try transaction.save_receipt(transaction.context, task.mode.demo.key, .{ .meta = meta, .fingerprint = task.mode.demo.fingerprint });
        }
        return .{ .accepted = meta };
    }
};

fn postRoute(kind: Kind) Route {
    return if (kind == .bug) .@"POST /api/bugs" else .@"POST /api/demo-requests";
}

fn validMeta(meta: Meta) bool {
    if (meta.received_at > policy.max_timestamp or policy.parseId(&meta.id) == null) return false;
    return switch (meta.kind) {
        .bug => meta.expires_at == null,
        .demo => meta.expires_at == meta.received_at + policy.demo_ttl_ms,
    };
}

fn validPage(kind: Kind, now: u64, cursor: ?Id, rows: []const Meta) bool {
    var after = cursor;
    for (rows) |meta| {
        if (meta.kind != kind or !validMeta(meta) or !meta.current(now)) return false;
        if (after) |previous| {
            if (std.mem.order(u8, &previous, &meta.id) != .lt) return false;
        }
        after = meta.id;
    }
    return true;
}
