//! Cross-connection SQLite conformance for native alert receipts.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const model = @import("model.zig");
const policy = @import("alert_policy.zig");
const probe = @import("alert_probe.zig");
const alerts = @import("alert_runtime.zig");
const sink_model = @import("alert_sink.zig");
const transactions = @import("store.zig");
const queue_model = @import("durable.zig");
const sqlite_model = @import("sqlite.zig");
const archive = @import("../time_travel/archive_store.zig");
const runs = @import("../run_store.zig");
const attempts = @import("../attempt_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const run = "alert-owner";

pub fn verify(allocator: Allocator, io: Io, first: *db.DurableWriter, second: *db.DurableWriter, queue: model.NotificationQueue) !void {
    const Fixture = struct {
        count: usize = 0,
        at: i64 = 0,

        fn clock(context: ?*anyopaque, _: Io) i64 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            return fixture.at;
        }

        fn deliver(context: ?*anyopaque, _: Allocator, _: Io, _: []const u8, _: policy.Alert) sink_model.Error!sink_model.Result {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.count += 1;
            return .delivered;
        }

        fn owner(_: ?*anyopaque, _: *db.Transaction, _: journal.RunId, _: journal.OwnerId) db.DatabaseError!bool {
            return false;
        }
    };
    const consensus: @FieldType(journal.SqliteStore, "consensus") = .{ .context = null, .guard = Fixture.owner };
    var writer: journal.SqliteStore = .{ .writer = first, .consensus = consensus };
    defer writer.deinit() catch |err| std.log.err("close alert conformance journal: {t}", .{err});
    var reader: journal.SqliteStore = .{ .writer = second, .consensus = consensus };
    defer reader.deinit() catch |err| std.log.err("close peer alert conformance journal: {t}", .{err});
    const log: journal.Journal = .{ .io = io, .store = writer.service(), .redactor = .structural, .digest = .standard };
    const peer: journal.Journal = .{ .io = io, .store = reader.service(), .redactor = .structural, .digest = .standard };
    try probe.report(log, allocator, .{ .run_id = run, .probe = "disk.*", .state = .failing, .summary = "fixture is behind" }, null);
    var opening = try peer.entries(allocator, .{ .run_id = run, .limit = 1 });
    defer opening.deinit();
    try std.testing.expectEqual(@as(usize, 1), opening.entries.len);
    var fixture: Fixture = .{ .at = @intCast(opening.entries[0].emitted_at_ms) };
    var owner: std.heap.ArenaAllocator = .init(allocator);
    defer owner.deinit();
    const arena = owner.allocator();
    var rules: @FieldType(policy.Policy, "rules") = .{};
    try rules.put(arena, "disk.*", .{ .after_ms = 0 });
    const runtime: alerts.Runtime = .{
        .rules = try probe.probes(arena, rules),
        .journal = log,
        .queue = queue,
        .clock = .{ .context = &fixture, .now_ms = Fixture.clock },
        .sink = .{ .context = &fixture, .deliver = Fixture.deliver },
    };
    var waiting = try runtime.standing(allocator, run, null);
    defer waiting.deinit();
    try std.testing.expectEqual(@as(usize, 1), waiting.items.len);
    const id = waiting.items[0].alert_id;
    var noise: std.json.ObjectMap = .{};
    try noise.put(arena, "alertId", .{ .string = id });
    _ = try peer.emitDurableUnfenced(allocator, .{
        .run_id = run,
        .source_id = "other-producer",
        .source_seq = 0,
        .event_type = policy.delivered_event_type,
        .payload = .{ .object = noise },
    });
    var delivered = try runtime.tick(allocator, run, null);
    defer delivered.deinit();
    try std.testing.expectEqual(@as(usize, 1), delivered.delivered.len);
    try std.testing.expectEqual(@as(usize, 1), fixture.count);
    var pending = try queue.pending(allocator, run);
    defer pending.deinit();
    try std.testing.expectEqual(@as(usize, 1), pending.notifications.len);
    try std.testing.expectEqualStrings(id, pending.notifications[0].id);
    var restarted = runtime;
    restarted.journal = peer;
    var replay = try restarted.tick(allocator, run, null);
    defer replay.deinit();
    try std.testing.expectEqual(@as(usize, 1), replay.suppressed.len);
    try std.testing.expectEqual(@as(usize, 1), fixture.count);
    try std.testing.expect(try restarted.acknowledge(allocator, run, id, "operator", null));
    var done = try runtime.standing(allocator, run, null);
    defer done.deinit();
    try std.testing.expectEqual(.acknowledged, done.items[0].state);
    try std.testing.expectEqualStrings("operator", done.items[0].acknowledged_by.?);
    try verifyWatched(allocator, io, first, second, log);
}

const watched_run = "alert-watched";
const rolled_back_run = "alert-provisional";
const fixture_owner: journal.OwnerId = .{ .host_id = "alert-fixture", .pid = 6, .nonce = "watched" };

fn verifyWatched(allocator: Allocator, io: Io, first: *db.DurableWriter, second: *db.DurableWriter, log: journal.Journal) !void {
    var host: Watched = .{};
    const clock: runs.Clock = .{ .context = &host, .now_ms = Watched.now };
    const sqlite: sqlite_model.SqliteJournalStore = .{ .writer = first, .clock = clock, .redactor = .structural, .generation_fencing = true };
    try sqlite.initialize();
    const peer: sqlite_model.SqliteJournalStore = .{ .writer = second, .clock = clock, .redactor = .structural, .generation_fencing = true };
    var measured: Reader = .{ .store = sqlite.backend() };
    const backend: transactions.Store = .{ .context = &measured, .transact = Reader.transact, .commits_outermost = true };
    const external = peer.backend();
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    var rules: @FieldType(policy.Policy, "rules") = .{};
    try rules.put(arena.allocator(), "lag", .{ .after_ms = 0 });
    const compiled = try probe.probes(arena.allocator(), rules);
    var cache = try alerts.WatchedCache.init(allocator, io, backend, compiled, 4, 64 * 1024);
    defer cache.deinit();
    const queue: queue_model.DurableQueue = .{ .backend = backend, .digest = .standard };
    const runtime: alerts.Runtime = .{
        .rules = compiled,
        .journal = log,
        .queue = queue.service(),
        .clock = clock,
        .sink = .{ .context = &host, .deliver = Watched.deliver },
        .durable = .{ .store = backend, .watched = &cache },
    };

    try signal(allocator, external, watched_run, "opening", .failing, "first opening");
    var initial = try runtime.tick(allocator, watched_run, null);
    defer initial.deinit();
    try std.testing.expectEqual(@as(usize, 1), initial.failed.len);
    try std.testing.expectEqual(@as(usize, 1), host.sends);
    try expectCursor(&cache, watched_run, .{}, 0);

    host.at = 599;
    var held = try runtime.tick(allocator, watched_run, null);
    defer held.deinit();
    try std.testing.expectEqual(@as(usize, 1), held.failed.len);
    try std.testing.expectEqual(@as(?journal.Seq, 0), measured.after);
    try expectCursor(&cache, watched_run, .{}, 2);
    var restarted = runtime;
    restarted.durable = .{ .store = external, .watched = &cache };
    var cold_hold = try restarted.tick(allocator, watched_run, null);
    defer cold_hold.deinit();
    try std.testing.expectEqual(@as(usize, 1), cold_hold.failed.len);
    try std.testing.expectEqual(@as(usize, 1), host.sends);

    host.at += 1;
    var sent = try runtime.tick(allocator, watched_run, null);
    defer sent.deinit();
    try std.testing.expectEqual(@as(usize, 1), sent.delivered.len);
    var opened = try runtime.standing(allocator, watched_run, null);
    defer opened.deinit();
    try std.testing.expectEqual(@as(usize, 1), opened.items.len);
    try expectCursor(&cache, watched_run, .{}, 3);

    var redacted_sql = sqlite;
    redacted_sql.redactor = .{ .context = null, .apply_fn = Watched.rewriteId };
    var rewritten = runtime;
    rewritten.durable = .{ .store = redacted_sql.backend(), .watched = &cache };
    const article = opened.items[0].alert_id;
    try std.testing.expectError(error.NotificationUnavailable, rewritten.acknowledge(allocator, watched_run, article, "redacted writer", null));
    try std.testing.expect(try runtime.acknowledge(allocator, watched_run, article, "fixture responder", null));
    var acknowledged = try restarted.standing(allocator, watched_run, null);
    defer acknowledged.deinit();
    try std.testing.expectEqual(.acknowledged, acknowledged.items[0].state);
    try std.testing.expectEqualStrings("fixture responder", acknowledged.items[0].acknowledged_by.?);

    try signal(allocator, external, watched_run, "closing", .ok, "closed");
    try signal(allocator, external, watched_run, "abandoned-tail", .failing, "abandoned opening");
    var old = try runtime.standing(allocator, watched_run, null);
    defer old.deinit();
    try std.testing.expectEqual(@as(?journal.Seq, 3), measured.after);
    try std.testing.expectEqual(@as(usize, 1), old.items.len);
    try std.testing.expectEqualStrings("abandoned opening", old.items[0].alert.summary.?);
    try expectCursor(&cache, watched_run, .{}, 6);

    const rewind: archive.SqlJournalArchive = .{ .writer = second, .clock = clock, .fence = .{ .context = null, .check_fn = Watched.rewindFence } };
    var evidence = try rewind.observe(allocator, watched_run);
    defer evidence.deinit();
    var truncation: Rewind = .{ .store = rewind, .observed = evidence.value };
    try second.write(.{ .context = &truncation, .run = Rewind.run });
    try signal(allocator, external, watched_run, "replacement-tail", .failing, "replacement opening");
    var current = try runtime.standing(allocator, watched_run, null);
    defer current.deinit();
    try std.testing.expectEqual(@as(?journal.Seq, null), measured.after);
    try std.testing.expectEqual(@as(usize, 1), current.items.len);
    try std.testing.expectEqualStrings(old.items[0].alert_id, current.items[0].alert_id);
    try std.testing.expectEqualStrings("replacement opening", current.items[0].alert.summary.?);
    try std.testing.expectEqualStrings("abandoned opening", old.items[0].alert.summary.?);
    try expectCursor(&cache, watched_run, .{ .generation = 1 }, 6);

    try signal(allocator, external, rolled_back_run, "seed", .ok, "quiet");
    var quiet = try runtime.standing(allocator, rolled_back_run, null);
    defer quiet.deinit();
    try std.testing.expectEqual(@as(usize, 0), quiet.items.len);
    try expectCursor(&cache, rolled_back_run, .{}, 0);
    var rollback: Rollback = .{ .sqlite = &sqlite, .runtime = runtime };
    try std.testing.expectError(error.Constraint, first.write(.{ .context = &rollback, .run = Rollback.run }));
    try std.testing.expect(rollback.saw_provisional);
    try expectCursor(&cache, rolled_back_run, .{}, 0);
    var after_rollback = try runtime.standing(allocator, rolled_back_run, null);
    defer after_rollback.deinit();
    try std.testing.expectEqual(@as(usize, 0), after_rollback.items.len);

    var archive_journal: journal.SqliteStore = .{ .writer = second, .consensus = .{ .context = null, .guard = Watched.compactionFence } };
    defer archive_journal.deinit() catch |err| std.log.err("close compacted alert fixture: {t}", .{err});
    var compacting = log;
    compacting.store = archive_journal.service();
    var checkpoint = try compacting.checkpoint(allocator, .{ .run_id = watched_run, .seq = 5, .state_json = "{}" }, fixture_owner, null);
    defer checkpoint.deinit();
    _ = try compacting.compact(.{ .run_id = watched_run, .up_to = 5 }, fixture_owner, null);
    try std.testing.expectError(error.Compacted, runtime.standing(allocator, watched_run, null));
    try std.testing.expectError(error.Compacted, restarted.standing(allocator, watched_run, null));
}

const Reader = struct {
    store: transactions.Store,
    after: ?journal.Seq = null,

    fn transact(context: *const anyopaque, body: transactions.Store.Body) model.Error!void {
        const reader: *Reader = @ptrCast(@alignCast(@constCast(context)));
        var binding: Binding = .{ .reader = reader, .body = body };
        return reader.store.transact(reader.store.context, .{ .context = &binding, .run = Binding.run });
    }

    const Binding = struct {
        reader: *Reader,
        body: transactions.Store.Body,
        session: transactions.Session = undefined,

        fn run(context: *anyopaque, session: transactions.Session) model.Error!void {
            const binding: *Binding = @ptrCast(@alignCast(context));
            binding.session = session;
            return binding.body.run(binding.body.context, .{
                .context = binding,
                .entries = entries,
                .emit_unfenced = emit,
                .history = if (session.history != null) stamp else null,
            });
        }

        fn entries(context: *anyopaque, allocator: Allocator, options: journal.EntriesOptions) model.Error!journal.EntriesPage {
            const binding: *Binding = @ptrCast(@alignCast(context));
            binding.reader.after = options.after;
            return binding.session.entries(binding.session.context, allocator, options);
        }

        fn emit(context: *anyopaque, allocator: Allocator, input: journal.Input) model.Error!journal.DurableReceipt {
            const binding: *Binding = @ptrCast(@alignCast(context));
            return binding.session.emit_unfenced(binding.session.context, allocator, input);
        }

        fn stamp(context: *anyopaque, run_id: []const u8) model.Error!transactions.History {
            const binding: *Binding = @ptrCast(@alignCast(context));
            return binding.session.history.?(binding.session.context, run_id);
        }
    };
};

const Watched = struct {
    at: i64 = 100,
    sends: usize = 0,

    fn now(context: ?*anyopaque, _: Io) i64 {
        const host: *Watched = @ptrCast(@alignCast(context.?));
        return host.at;
    }

    fn deliver(context: ?*anyopaque, _: Allocator, _: Io, _: []const u8, _: policy.Alert) sink_model.Error!sink_model.Result {
        const host: *Watched = @ptrCast(@alignCast(context.?));
        host.sends += 1;
        if (host.sends == 1) return .{ .failed = .{ .code = .sink_rejected, .message = "wait", .retry_after_ms = 500 } };
        return .delivered;
    }

    fn rewriteId(_: ?*anyopaque, allocator: Allocator, value: std.json.Value, budget: usize) journal.JournalError!std.json.Value {
        var filtered = try journal.Redactor.structural.apply(allocator, value, budget);
        if (filtered == .object and filtered.object.contains("by"))
            try filtered.object.put(allocator, "alertId", .{ .string = "placeholder" });
        return filtered;
    }

    fn rewindFence(_: ?*const anyopaque, _: *db.Transaction, run_id: []const u8, requested: runs.OwnerId) db.DatabaseError!attempts.FenceStatus {
        return if (std.mem.eql(u8, run_id, watched_run) and requested.eql(fixture_owner)) .owned else .lost;
    }

    fn compactionFence(_: ?*anyopaque, _: *db.Transaction, run_id: []const u8, requested: journal.OwnerId) db.DatabaseError!bool {
        return std.mem.eql(u8, run_id, watched_run) and requested.eql(fixture_owner);
    }
};

const Rewind = struct {
    store: archive.SqlJournalArchive,
    observed: archive.History,

    fn run(context: ?*anyopaque, transaction: *db.Transaction) db.DatabaseError!void {
        const request: *const Rewind = @ptrCast(@alignCast(context.?));
        const receipt = request.store.archiveSuffixIn(transaction, .{
            .position = .{ .run_id = watched_run, .frame = .{ .lineage_id = watched_run, .seq = 5 } },
            .observed = request.observed,
            .owner = fixture_owner,
        }, null) catch return error.InvalidStatement;
        if (receipt.archived != 1 or receipt.generation != 1) return error.InvalidStatement;
    }
};

const Rollback = struct {
    sqlite: *const sqlite_model.SqliteJournalStore,
    runtime: alerts.Runtime,
    saw_provisional: bool = false,

    fn run(context: ?*anyopaque, transaction: *db.Transaction) db.DatabaseError!void {
        const request: *Rollback = @ptrCast(@alignCast(context.?));
        const bound: sqlite_model.SqliteJournalStore.InTransaction = .{ .journal_store = request.sqlite, .transaction = transaction };
        const backend = bound.backend();
        const allocator = transaction.writer.allocator;
        signal(allocator, backend, rolled_back_run, "temporary", .failing, "never durable") catch return error.InvalidStatement;
        var nested = request.runtime;
        nested.durable.?.store = backend;
        var report = nested.standing(allocator, rolled_back_run, null) catch return error.InvalidStatement;
        defer report.deinit();
        if (report.items.len != 1) return error.InvalidStatement;
        request.saw_provisional = std.mem.eql(u8, "never durable", report.items[0].alert.summary orelse "");
        return error.Constraint;
    }
};

fn signal(allocator: Allocator, backend: transactions.Store, run_id: []const u8, source: []const u8, state: probe.ProbeState, summary: []const u8) model.Error!void {
    const Signal = struct {
        allocator: Allocator,
        input: journal.Input,

        fn append(context: *anyopaque, session: transactions.Session) model.Error!void {
            const request: *const @This() = @ptrCast(@alignCast(context));
            _ = try session.emit_unfenced(session.context, request.allocator, request.input);
        }
    };
    var payload: std.json.ObjectMap = .{};
    defer payload.deinit(allocator);
    try payload.put(allocator, "state", .{ .string = @tagName(state) });
    try payload.put(allocator, "summary", .{ .string = summary });
    var request: Signal = .{ .allocator = allocator, .input = .{
        .run_id = run_id,
        .source_id = source,
        .source_seq = 0,
        .dedupe = .identity,
        .event_type = "flows.alerts.probe.lag",
        .payload = .{ .object = payload },
    } };
    return backend.transact(backend.context, .{ .context = &request, .run = Signal.append });
}

fn expectCursor(cache: *alerts.WatchedCache, run_id: []const u8, stamp: transactions.History, expected: journal.Seq) !void {
    const snapshot = cache.folds.take(run_id, stamp) orelse return error.TestUnexpectedResult;
    defer cache.folds.publish(run_id, snapshot);
    try std.testing.expectEqual(@as(?journal.Seq, expected), snapshot.state.cursor);
}
