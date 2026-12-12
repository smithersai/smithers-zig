//! ScoreStore against the same migrations on physical SQLite and PostgreSQL.
const std = @import("std");
const db = @import("../database.zig");
const sql_dialect = @import("../database_dialect.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const model = @import("score_store.zig");
const migrations = @import("score_migrations.zig");
const scoring = @import("scoring.zig");
const common = @import("common.zig");
const testing = std.testing;

const Allocator = std.mem.Allocator;
const Io = std.Io;
const observer: db.WriteObserver = .{ .context = null, .event = observe };

pub fn runSqlite(allocator: Allocator, io: Io, path: []const u8) !void {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    var absolute: [std.fs.max_path_bytes]u8 = undefined;
    const len = try temporary.dir.realPath(io, &absolute);
    const location = try std.fmt.allocPrintSentinel(allocator, "{s}/scores.sqlite", .{absolute[0..len]}, 0);
    defer allocator.free(location);
    var library = try sqlite.Library.open(path);
    defer library.close();
    var left = try sqlite.Connection.open(&library, io, location, .{});
    defer left.close() catch |err| std.log.err("Closing the SQLite score fixture failed {t}", .{err});
    var right = try sqlite.Connection.open(&library, io, location, .{});
    defer right.close() catch |err| std.log.err("Closing the peer SQLite score fixture failed {t}", .{err});
    var writer: db.DurableWriter = .{ .allocator = allocator, .io = io, .client = left.service(), .observer = observer };
    var peer: db.DurableWriter = .{ .allocator = allocator, .io = io, .client = right.service(), .observer = observer };
    try verify(&writer, &peer);
}

pub fn runPostgres(allocator: Allocator, io: Io, path: []const u8, directory: []const u8, port: u16) !void {
    var library = try postgres.Library.open(path);
    defer library.close();
    var options: postgres.Options = .{
        .socket_dir = directory,
        .port = port,
        .database_name = "postgres",
        .user = "fixture_admin",
        .schema = "public",
    };
    var setup = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer setup.close();
    _ = try setup.service().execute(allocator, io, "CREATE SCHEMA score_store_fixture", &.{}, null);
    options.schema = "score_store_fixture";
    var left = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer left.close();
    var right = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer right.close();
    var writer: db.DurableWriter = .{ .allocator = allocator, .io = io, .client = left.service(), .observer = observer };
    var peer: db.DurableWriter = .{ .allocator = allocator, .io = io, .client = right.service(), .observer = observer };
    try verify(&writer, &peer);
}

fn verify(writer: *db.DurableWriter, peer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const io = writer.io;
    try writer.write(.{ .context = null, .run = seedLegacy });
    const backing: model.SqlScoreStore = .{ .writer = writer, .redactor = .structural };
    const reopened: model.SqlScoreStore = .{ .writer = peer, .redactor = .structural };
    try backing.initialize();
    try reopened.initialize();
    const store = backing.service();
    const other = reopened.service();
    var legacy = try other.observations(allocator, io, .{
        .target_step_key = "Stored target step key predates the non-empty-key requirement",
    }, .{}, null);
    defer legacy.deinit();
    try testing.expectEqual(@as(usize, 1), legacy.items.len);
    try testing.expectEqual(@as(i64, 0), legacy.items[0].at);
    try testing.expectEqualStrings("Stored scorer key predates the non-empty-key requirement", legacy.items[0].scorer_key);
    try testing.expectEqual(.inconclusive, legacy.items[0].value.inconclusive.code);
    try testing.expectEqualStrings("Stored inconclusive observation predates the recorded-reason requirement", legacy.items[0].value.inconclusive.reason);

    const raw = try std.json.parseFromSlice(std.json.Value, allocator, "{\"z\":4,\"password\":\"synthetic-fixture\",\"a\":2}", .{});
    defer raw.deinit();
    var first: model.Observation = .{
        .target_step_key = "step",
        .scorer_key = "scorer",
        .at = 20,
        .value = .{ .score = .{ .score = 0.5, .reason = "Bearer test-fixture-12345", .meta = raw.value } },
    };
    try testing.expect(try store.recordOnce(io, "persisted", first));
    try testing.expect(!(try other.recordOnce(io, "persisted", first)));
    try store.record(io, first);
    try other.record(io, .{
        .target_step_key = "step",
        .scorer_key = "other",
        .at = 20,
        .value = .{ .inconclusive = .{ .reason = "plain description", .code = .invalid_score } },
    });
    const target: model.Selection = .{ .target_step_key = "step" };
    const aggregate = (try other.aggregate(io, target)).?;
    try testing.expectEqual(@as(u64, 2), aggregate.count);
    try testing.expectEqual(@as(u64, 1), aggregate.inconclusive);
    try testing.expectEqual(@as(?f64, 0.5), aggregate.mean);
    try testing.expectEqual(@as(?f64, 0.5), aggregate.min);
    const only_failure = (try other.aggregate(io, .{ .target_step_key = "step", .scorer_key = "other" })).?;
    try testing.expectEqual(@as(u64, 0), only_failure.count);
    try testing.expectEqual(@as(?f64, null), only_failure.mean);
    try testing.expectEqual(@as(u64, 1), only_failure.inconclusive);
    try testing.expectEqual(@as(?model.Aggregate, null), try other.aggregate(io, .{ .target_step_key = "missing" }));

    var rows = try other.observations(allocator, io, target, .{ .limit = 2, .offset = 1, .before = 21 }, null);
    defer rows.deinit();
    try testing.expectEqual(@as(usize, 2), rows.items.len);
    const score = rows.items[0].value.score;
    try testing.expectEqualStrings("[REDACTED]", score.reason.?);
    const keys = score.meta.?.object.keys();
    try testing.expectEqual(@as(usize, 3), keys.len);
    try testing.expectEqualStrings("a", keys[0]);
    try testing.expectEqualStrings("password", keys[1]);
    try testing.expectEqualStrings("z", keys[2]);
    try testing.expectEqualStrings("[REDACTED]", score.meta.?.object.get("password").?.string);
    try testing.expectEqual(.invalid_score, rows.items[1].value.inconclusive.code);
    var exclusive = try other.observations(allocator, io, target, .{ .before = 20 }, null);
    defer exclusive.deinit();
    try testing.expectEqual(@as(usize, 0), exclusive.items.len);

    try writer.write(.{ .context = null, .run = rejectInsert });
    try testing.expectError(error.Constraint, store.recordOnce(io, "rollback", changedTarget(first, "reject")));
    try testing.expect(try other.recordOnce(io, "rollback", first));
    try testing.expect(!(try store.recordOnce(io, "rollback", first)));
    try testing.expectError(error.InvalidRequest, store.recordOnce(io, "\u{feff}  ", first));
    try testing.expectError(error.InvalidRequest, store.observations(allocator, io, target, .{ .limit = 0 }, null));

    const Expanding = struct {
        const bytes: [model.max_metadata_bytes]u8 = @splat('x');
        fn redact(_: ?*anyopaque, _: Allocator, _: std.json.Value, _: usize) @import("../journal.zig").JournalError!std.json.Value {
            return .{ .string = &bytes };
        }
    };
    const expanding: model.SqlScoreStore = .{ .writer = writer, .redactor = .{ .context = null, .apply_fn = Expanding.redact } };
    try testing.expectError(error.InvalidObservation, expanding.service().recordOnce(io, "oversize", first));
    try testing.expect(try other.recordOnce(io, "oversize", first));

    // The filter is exclusive for both tables. A pruned identity can run again.
    try testing.expectEqual(model.Pruned{ .observations = 1, .jobs = 1 }, try other.prune(io, 20));
    try testing.expect(!(try store.recordOnce(io, "persisted", first)));
    try testing.expectEqual(model.Pruned{ .observations = 5, .jobs = 3 }, try other.prune(io, 21));
    first.at = 30;
    try testing.expect(try store.recordOnce(io, "persisted", first));

    const jobs: []const scoring.Job = &.{.{
        .identity = "flow-owned-evaluation",
        .observation = .{ .target_step_key = "evaluated", .scorer_key = "judge" },
        .at = 40,
        .evaluate = .{ .context = null, .score = evaluate },
    }};
    var scored = try scoring.runBatchCorrelated(allocator, io, .{ .store = store, .redactor = .structural }, jobs, .{});
    defer scored.deinit();
    try testing.expectEqual(.persisted, scored.items[0].recorded);
    var replay = try scoring.runBatchCorrelated(allocator, io, .{ .store = other, .redactor = .structural }, jobs, .{});
    defer replay.deinit();
    try testing.expectEqual(.duplicate, replay.items[0].recorded);
    var projected = try scoring.runBatch(allocator, io, .{ .store = other, .redactor = .structural }, jobs, .{});
    defer projected.deinit();
    try testing.expectEqual(@as(f64, 0.25), projected.items[0].value.score.score);
    const recorded = (try other.aggregate(io, .{ .target_step_key = "evaluated" })).?;
    try testing.expectEqual(@as(u64, 1), recorded.count);
}

fn evaluate(_: ?*anyopaque, _: Allocator, _: Io) common.EvalError!common.Outcome {
    return .{ .scored = .{ .score = 0.25, .reason = "partial" } };
}

fn changedTarget(observation: model.Observation, target: []const u8) model.Observation {
    var copy = observation;
    copy.target_step_key = target;
    return copy;
}

fn seedLegacy(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    try migrations.through(tx, .score_jobs);
    _ = try tx.execute("INSERT INTO flows_scores (id, kind, target_step_key, scorer_key, at_ms) VALUES (1, 'inconclusive', '', '', -3)", &.{}, null);
    _ = try tx.execute("INSERT INTO flows_score_jobs (identity, created_at_ms) VALUES ('old-job', 0)", &.{}, null);
}

fn rejectInsert(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    try sql_dialect.trigger(tx, .{
        .name = "score_fixture_reject",
        .table = "flows_scores",
        .timing = .before,
        .event = .insert,
        .condition = .both("NEW.target_step_key = 'reject'"),
        .action = .{ .reject = "score fixture refuses this row" },
    });
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
