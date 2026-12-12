//! Scoped after-commit projection and repair of authoritative memory vectors.
const std = @import("std");
const semantic = @import("semantic.zig");
const search = @import("search.zig");
const vectors = @import("vectors.zig");
const namespace = @import("namespace.zig");
const model = @import("model.zig");
const facts = @import("facts.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = model.Error;
const page_size = 256;
pub const failures_metric = "smithers_memory_projection_failures";

pub const Failure = union(enum) {
    projection: Error,
    timeout,
    after_commit_read: Error,
};

/// May be called concurrently for independent records. Failures contain only
/// typed causes, so the host can report them without emitting stored text.
pub const Observer = struct {
    context: ?*anyopaque,
    report: *const fn (?*anyopaque, Failure) void,
};

pub const ReconcileResult = struct {
    examined: usize = 0,
    repaired: usize = 0,
    failed: usize = 0,
};

pub const Projector = struct {
    allocator: Allocator,
    io: Io,
    service: semantic.Service,
    observer: Observer,
    timeout_ms: i64,
    mutex: Io.Mutex = .init,
    entries: std.StringHashMapUnmanaged(*Entry) = .empty,
    closed: bool = false,

    const Entry = struct {
        key: []u8,
        refs: usize = 1,
        permit: Io.Mutex = .init,
    };

    /// The allocator and injected services must safely support concurrent
    /// use. An embedding provider must honor cancellation at its I/O boundary.
    pub fn init(allocator: Allocator, io: Io, service: semantic.Service, observer: Observer, timeout_ms: i64) Error!Projector {
        if (!model.validTime(timeout_ms)) return error.InvalidArgument;
        return .{ .allocator = allocator, .io = io, .service = service, .observer = observer, .timeout_ms = timeout_ms };
    }

    /// Close after the owning caller has joined projections and repairs.
    pub fn deinit(projector: *Projector) error{ProjectionBusy}!void {
        projector.mutex.lockUncancelable(projector.io);
        defer projector.mutex.unlock(projector.io);
        if (projector.entries.count() != 0) return error.ProjectionBusy;
        if (projector.closed) return;
        projector.closed = true;
        projector.entries.deinit(projector.allocator);
        projector.entries = .empty;
    }

    pub fn activeKeys(projector: *Projector) usize {
        projector.mutex.lockUncancelable(projector.io);
        defer projector.mutex.unlock(projector.io);
        return projector.entries.count();
    }

    /// Returns false after reporting a failed projection. Lock wait time is
    /// excluded from the single deadline shared by both attempts.
    pub fn project(projector: *Projector, row: semantic.ProjectionInput) Io.Cancelable!bool {
        return projector.finish(projector.run(row, 2));
    }

    /// Repairs missing and stale vectors for accepted authoritative rows.
    /// A bank holds only its digest index while each page owns its rows.
    pub fn reconcile(projector: *Projector, allocator: Allocator, banks: []const []const u8) Error!ReconcileResult {
        const name = try projector.service.resolveModel();
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const selected = try namespace.resolveBanks(memory.allocator(), banks);
        var result: ReconcileResult = .{};
        for (selected) |bank| {
            try projector.io.checkCancel();
            var digests: Digests = .{ .arena = .init(allocator), .bank = bank.bank, .model = name };
            defer digests.arena.deinit();
            try projector.service.vectors.scan(projector.service.vectors.context, allocator, projector.io, &.{bank.bank}, name, .{
                .context = &digests,
                .receive = Digests.receive,
            });
            for ([_]search.Kind{ .fact, .note }) |kind|
                try projector.repairKind(allocator, bank, kind, &digests, &result);
        }
        return result;
    }

    fn repairKind(projector: *Projector, allocator: Allocator, bank: namespace.Resolved, kind: search.Kind, digests: *const Digests, result: *ReconcileResult) Error!void {
        var prior: ?search.OwnedRows = null;
        defer if (prior) |*page| page.deinit();
        var cursor: ?search.Cursor = null;
        while (true) {
            try projector.io.checkCancel();
            var page = try projector.service.rows.read(projector.service.rows.context, allocator, projector.io, .{
                .namespace = .{ .namespace = bank.namespace },
                .status = .{ .one = .accepted },
                .kinds = &.{kind},
                .limit = page_size,
                .after = cursor,
            });
            errdefer page.deinit();
            if (page.value.len > page_size) return error.Store;
            for (page.value) |row| {
                if (!row.namespace.eql(bank.namespace) or row.kind != kind or
                    (row.status != null and row.status.? != .accepted)) return error.Store;
                try model.requireId(row.id);
                if (cursor) |previous| {
                    if (row.updated_at_ms > previous.updated_at_ms or
                        (row.updated_at_ms == previous.updated_at_ms and std.mem.eql(u8, row.key, previous.key))) return error.Store;
                }
                result.examined += 1;
                const digest = try projector.service.contentDigest(row.text);
                if (digests.get(kind, row.id)) |retained| {
                    if (std.mem.eql(u8, retained, &digest)) continue;
                }
                const repaired = try projector.finish(projector.run(.{
                    .bank = bank.bank,
                    .record_kind = row.kind,
                    .record_id = row.id,
                    .text = row.text,
                    .updated_at_ms = row.updated_at_ms,
                }, 1));
                if (repaired) result.repaired += 1 else result.failed += 1;
            }
            if (page.value.len < page_size) {
                page.deinit();
                return;
            }
            if (prior) |*owned| owned.deinit();
            prior = page;
            const last = page.value[page.value.len - 1];
            cursor = .{ .key = last.key, .updated_at_ms = last.updated_at_ms };
        }
    }

    fn finish(projector: *Projector, result: Error!?Failure) Io.Cancelable!bool {
        const failure = result catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => Failure{ .projection = err },
        };
        if (failure) |cause| projector.observer.report(projector.observer.context, cause);
        return failure == null;
    }

    fn run(projector: *Projector, row: semantic.ProjectionInput, attempts: usize) Error!?Failure {
        const name = try projector.service.resolveModel();
        const scope = try namespace.resolveIdentity(.{ .bank = row.bank });
        try model.requireId(row.record_id);
        const key = try std.fmt.allocPrint(projector.allocator, "{s}\x00{s}\x00{s}\x00{s}\x00{s}", .{
            name, @tagName(scope.kind), scope.id, @tagName(row.record_kind), row.record_id,
        });
        defer projector.allocator.free(key);
        const entry = try projector.retain(key);
        defer projector.release(entry);
        try entry.permit.lock(projector.io);
        defer entry.permit.unlock(projector.io);
        if (projector.timeout_ms == 0) return .timeout;
        const Outcome = union(enum) { task: Error!void, deadline: Io.Cancelable!void };
        var slots: [2]Outcome = undefined;
        var select: Io.Select(Outcome) = .init(projector.io, &slots);
        defer select.cancelDiscard();
        select.concurrent(.deadline, wait, .{ projector.io, projector.timeout_ms }) catch return error.Store;
        select.concurrent(.task, attempt, .{ projector, row, attempts }) catch return error.Store;
        switch (try select.await()) {
            .task => |result| try result,
            .deadline => |result| {
                try result;
                return .timeout;
            },
        }
        return null;
    }

    fn wait(io: Io, timeout_ms: i64) Io.Cancelable!void {
        return io.sleep(.fromMilliseconds(timeout_ms), .awake);
    }

    fn attempt(projector: *Projector, row: semantic.ProjectionInput, attempts: usize) Error!void {
        for (0..attempts) |index| {
            try projector.io.checkCancel();
            projector.service.projectOnce(projector.allocator, projector.io, row) catch |err| {
                if (err == error.Canceled or index + 1 == attempts) return err;
                continue;
            };
            return;
        }
    }

    fn retain(projector: *Projector, key: []const u8) Error!*Entry {
        try projector.mutex.lock(projector.io);
        defer projector.mutex.unlock(projector.io);
        if (projector.closed) return error.Store;
        if (projector.entries.get(key)) |entry| {
            entry.refs += 1;
            return entry;
        }
        const owned = try projector.allocator.dupe(u8, key);
        errdefer projector.allocator.free(owned);
        const entry = try projector.allocator.create(Entry);
        errdefer projector.allocator.destroy(entry);
        entry.* = .{ .key = owned };
        try projector.entries.put(projector.allocator, owned, entry);
        return entry;
    }

    fn release(projector: *Projector, entry: *Entry) void {
        projector.mutex.lockUncancelable(projector.io);
        defer projector.mutex.unlock(projector.io);
        entry.refs -= 1;
        if (entry.refs != 0) return;
        _ = projector.entries.remove(entry.key);
        projector.allocator.free(entry.key);
        projector.allocator.destroy(entry);
    }
};

const Digests = struct {
    arena: std.heap.ArenaAllocator,
    bank: []const u8,
    model: []const u8,
    facts: std.StringHashMapUnmanaged([]const u8) = .empty,
    notes: std.StringHashMapUnmanaged([]const u8) = .empty,

    fn receive(context: ?*anyopaque, io: Io, page: []const vectors.Vector) Error!void {
        const digests: *Digests = @ptrCast(@alignCast(context orelse return error.Store));
        try io.checkCancel();
        if (page.len > vectors.page_size) return error.Store;
        const allocator = digests.arena.allocator();
        for (page) |vector| {
            if (!std.mem.eql(u8, vector.bank, digests.bank) or !std.mem.eql(u8, vector.model, digests.model)) continue;
            try model.requireId(vector.record_id);
            const index = switch (vector.record_kind) {
                .fact => &digests.facts,
                .note => &digests.notes,
            };
            const entry = try index.getOrPut(allocator, vector.record_id);
            if (entry.found_existing) return error.Store;
            entry.key_ptr.* = try allocator.dupe(u8, vector.record_id);
            entry.value_ptr.* = try allocator.dupe(u8, vector.content_digest);
        }
    }

    fn get(digests: *const Digests, kind: search.Kind, id: []const u8) ?[]const u8 {
        return switch (kind) {
            .fact => digests.facts.get(id),
            .note => digests.notes.get(id),
        };
    }
};

/// After-commit decoration of the memory mutation entry points. The ordinary
/// store retains its native read, delete, expiry, and lifecycle methods.
pub const Store = struct {
    base: search.Store,
    projector: *Projector,

    pub fn putFact(store: Store, allocator: Allocator, input: facts.PutFactInput) Error!void {
        try store.base.facts.putFact(allocator, input);
        store.projectFact(allocator, input) catch |err| store.reportAfterCommit(err);
    }

    fn projectFact(store: Store, allocator: Allocator, input: facts.PutFactInput) Error!void {
        var fact = (try store.base.facts.getFact(allocator, .{ .namespace = input.namespace, .key = input.key })) orelse return;
        defer fact.deinit();
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const scratch = memory.allocator();
        _ = try store.projector.project(.{
            .bank = try namespace.bankForNamespace(scratch, fact.value.namespace),
            .record_kind = .fact,
            .record_id = fact.value.key,
            .text = try facts.searchableText(scratch, fact.value.value),
            .updated_at_ms = fact.value.updated_at_ms,
        });
    }

    pub fn putNote(store: Store, allocator: Allocator, input: model.PutNoteInput) Error!model.OwnedNote {
        const note = try store.base.notes.putNote(allocator, input);
        store.projectNote(allocator, note.value) catch |err| store.reportAfterCommit(err);
        return note;
    }

    fn projectNote(store: Store, allocator: Allocator, note: model.Note) Error!void {
        const bank = try namespace.bankForNamespace(allocator, note.namespace);
        defer allocator.free(bank);
        _ = try store.projector.project(.{
            .bank = bank,
            .record_kind = .note,
            .record_id = note.id,
            .text = note.text,
            .updated_at_ms = note.created_at_ms,
        });
    }

    fn reportAfterCommit(store: Store, err: Error) void {
        // The authoritative write already committed. Report the secondary
        // failure separately so a caller has no reason to retry the mutation.
        store.projector.observer.report(store.projector.observer.context, .{ .after_commit_read = err });
    }
};

test "projection retries within the record permit and drops idle keys" {
    const Fixture = struct {
        calls: usize = 0,
        writes: usize = 0,
        failure: ?Failure = null,

        fn embed(context: ?*anyopaque, _: Allocator, io: Io, inputs: []const []const u8) Error![]const []const f64 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.calls += 1;
            if (fixture.calls == 1 or std.mem.eql(u8, inputs[0], "unavailable")) return error.EmbeddingUnavailable;
            if (std.mem.eql(u8, inputs[0], "delayed")) try io.sleep(.fromSeconds(20), .awake);
            return &.{&.{1}};
        }

        fn upsert(context: ?*const anyopaque, _: Allocator, _: Io, _: vectors.Upsert) Error!void {
            const fixture: *@This() = @ptrCast(@alignCast(@constCast(context.?)));
            fixture.writes += 1;
        }

        fn scan(_: ?*const anyopaque, _: Allocator, _: Io, _: []const []const u8, _: []const u8, _: vectors.Sink) Error!void {
            return error.Store;
        }

        fn read(_: ?*const anyopaque, _: Allocator, _: Io, _: search.Input) Error!search.OwnedRows {
            return error.Store;
        }

        fn now(_: ?*const anyopaque, _: Io) Io.Cancelable!i64 {
            return 1;
        }

        fn observe(context: ?*anyopaque, failure: Failure) void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.failure = failure;
        }
    };
    var fixture: Fixture = .{};
    var projector = try Projector.init(std.testing.allocator, std.testing.io, .{
        .embedding = .{ .context = &fixture, .provide = Fixture.embed },
        .vectors = .{ .context = &fixture, .scan = Fixture.scan, .upsert = Fixture.upsert },
        .rows = .{ .context = null, .read = Fixture.read },
        .clock = .{ .context = null, .now_ms = Fixture.now },
        .digest = .standard,
    }, .{ .context = &fixture, .report = Fixture.observe }, semantic.default_projection_timeout_ms);
    defer projector.deinit() catch |err| std.log.err("projection teardown: {t}", .{err});
    var row: semantic.ProjectionInput = .{
        .bank = "repair",
        .record_kind = .fact,
        .record_id = "record",
        .text = "available",
        .updated_at_ms = 1,
    };
    try std.testing.expect(try projector.project(row));
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);
    try std.testing.expectEqual(@as(usize, 1), fixture.writes);
    try std.testing.expectEqual(null, fixture.failure);
    try std.testing.expectEqual(@as(usize, 0), projector.activeKeys());
    row.text = "unavailable";
    try std.testing.expect(!try projector.project(row));
    try std.testing.expectEqual(@as(usize, 4), fixture.calls);
    try std.testing.expectEqual(error.EmbeddingUnavailable, fixture.failure.?.projection);
    try std.testing.expectEqual(@as(usize, 0), projector.activeKeys());
    projector.timeout_ms = 40;
    row.text = "delayed";
    try std.testing.expect(!try projector.project(row));
    try std.testing.expectEqual(.timeout, std.meta.activeTag(fixture.failure.?));
    try std.testing.expectEqual(@as(usize, 0), projector.activeKeys());
}

test "record aliases serialize while another record can project independently" {
    const Fixture = struct {
        first: Io.Event = .unset,
        finish: Io.Event = .unset,
        following: Io.Event = .unset,
        independent: Io.Event = .unset,
        ended: Io.Event = .unset,
        failure: std.atomic.Value(usize) = .init(0),

        fn embed(context: ?*anyopaque, _: Allocator, io: Io, inputs: []const []const u8) Error![]const []const f64 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (std.mem.eql(u8, inputs[0], "first")) {
                fixture.first.set(io);
                try fixture.finish.wait(io);
                fixture.ended.set(io);
            }
            if (std.mem.eql(u8, inputs[0], "following")) {
                if (!fixture.ended.isSet()) return error.Store;
                fixture.following.set(io);
            }
            if (std.mem.eql(u8, inputs[0], "independent")) fixture.independent.set(io);
            return &.{&.{1}};
        }

        fn upsert(_: ?*const anyopaque, _: Allocator, _: Io, _: vectors.Upsert) Error!void {}

        fn scan(_: ?*const anyopaque, _: Allocator, _: Io, _: []const []const u8, _: []const u8, _: vectors.Sink) Error!void {
            return error.Store;
        }

        fn read(_: ?*const anyopaque, _: Allocator, _: Io, _: search.Input) Error!search.OwnedRows {
            return error.Store;
        }

        fn now(_: ?*const anyopaque, _: Io) Io.Cancelable!i64 {
            return 1;
        }

        fn observe(context: ?*anyopaque, _: Failure) void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            _ = fixture.failure.fetchAdd(1, .monotonic);
        }
    };
    var fixture: Fixture = .{};
    const io = std.testing.io;
    const deadline: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } };
    var projector = try Projector.init(std.heap.smp_allocator, io, .{
        .embedding = .{ .context = &fixture, .provide = Fixture.embed },
        .vectors = .{ .context = null, .scan = Fixture.scan, .upsert = Fixture.upsert },
        .rows = .{ .context = null, .read = Fixture.read },
        .clock = .{ .context = null, .now_ms = Fixture.now },
        .digest = .standard,
    }, .{ .context = &fixture, .report = Fixture.observe }, semantic.default_projection_timeout_ms);
    defer projector.deinit() catch |err| std.log.err("projection teardown: {t}", .{err});
    var first = try io.concurrent(Projector.project, .{ &projector, semantic.ProjectionInput{
        .bank = "repair",
        .record_kind = .fact,
        .record_id = "record",
        .text = "first",
        .updated_at_ms = 1,
    } });
    defer _ = first.cancel(io) catch |err| switch (err) {
        error.Canceled => false,
    };
    try fixture.first.waitTimeout(io, deadline);
    try std.testing.expectError(error.ProjectionBusy, projector.deinit());
    var following = try io.concurrent(Projector.project, .{ &projector, semantic.ProjectionInput{
        .bank = "flow-repair",
        .record_kind = .fact,
        .record_id = "record",
        .text = "following",
        .updated_at_ms = 1,
    } });
    defer _ = following.cancel(io) catch |err| switch (err) {
        error.Canceled => false,
    };
    var independent = try io.concurrent(Projector.project, .{ &projector, semantic.ProjectionInput{
        .bank = "repair",
        .record_kind = .note,
        .record_id = "record",
        .text = "independent",
        .updated_at_ms = 1,
    } });
    defer _ = independent.cancel(io) catch |err| switch (err) {
        error.Canceled => false,
    };
    try fixture.independent.waitTimeout(io, deadline);
    try std.testing.expect(!fixture.following.isSet());
    fixture.finish.set(io);
    try std.testing.expect(try first.await(io));
    try std.testing.expect(try following.await(io));
    try std.testing.expect(try independent.await(io));
    try std.testing.expect(fixture.following.isSet());
    try std.testing.expectEqual(@as(usize, 0), fixture.failure.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), projector.activeKeys());
}
