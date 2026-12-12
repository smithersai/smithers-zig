//! Caller-scoped scoring batches with replay-stable job identities.
const std = @import("std");
const canonical = @import("../canonical.zig");
const journal = @import("../journal.zig");
const common = @import("common.zig");
const store = @import("score_store.zig");
const scrub = @import("score_observation.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = common.EvalError || Io.ConcurrentError;
pub const Job = struct {
    identity: []const u8,
    observation: struct { target_step_key: []const u8, scorer_key: []const u8 },
    at: i64,
    evaluate: Evaluation,
};

pub const Evaluation = struct {
    context: ?*anyopaque,
    score: *const fn (?*anyopaque, Allocator, Io) common.EvalError!common.Outcome,
};

pub const Options = struct {
    concurrency: usize = 1,
};

pub const Services = struct {
    store: store.Store,
    redactor: journal.Redactor,
    observer: ?Observer = null,
};

pub const Observer = struct {
    context: ?*anyopaque,
    failed: *const fn (?*anyopaque, Io, usize, common.Code) void,
};

pub const Recorded = enum { persisted, duplicate, failed };
pub const Outcome = struct { identity: []const u8, observation: store.Observation, recorded: Recorded };

pub const Batch = struct {
    allocator: Allocator,
    arenas: []std.heap.ArenaAllocator,
    items: []const Outcome,

    pub fn deinit(batch: *Batch) void {
        for (batch.arenas) |*arena| arena.deinit();
        batch.allocator.free(batch.arenas);
        batch.allocator.free(batch.items);
        batch.* = undefined;
    }
};

pub const Observations = struct {
    batch: Batch,
    items: []const store.Observation,

    pub fn deinit(observations: *Observations) void {
        observations.batch.allocator.free(observations.items);
        observations.batch.deinit();
        observations.* = undefined;
    }
};

/// Length prefixes use ECMAScript UTF-16 code units. The caller owns the bytes.
pub fn jobIdentity(allocator: Allocator, parts: []const []const u8) (Allocator.Error || error{InvalidRequest})![]u8 {
    var buffer: Io.Writer.Allocating = .init(allocator);
    defer buffer.deinit();
    buffer.writer.writeAll("v1") catch return error.OutOfMemory;
    for (parts) |part| {
        const units = std.unicode.calcWtf16LeLen(part) catch return error.InvalidRequest;
        buffer.writer.print(":{d}:{s}", .{ units, part }) catch return error.OutOfMemory;
    }
    return buffer.toOwnedSlice();
}

/// Jobs borrow their input until this call returns. With multiple workers the
/// backing allocator and injected services must support concurrent calls.
pub fn runBatchCorrelated(allocator: Allocator, io: Io, services: Services, jobs: []const Job, options: Options) Error!Batch {
    try io.checkCancel();
    const items = try allocator.alloc(Outcome, jobs.len);
    errdefer allocator.free(items);
    const arenas = try allocator.alloc(std.heap.ArenaAllocator, jobs.len);
    errdefer allocator.free(arenas);
    for (arenas) |*slot| slot.* = .init(allocator);
    errdefer for (arenas) |*slot| slot.deinit();
    const width = @min(jobs.len, @max(options.concurrency, 1));
    if (width <= 1) {
        for (jobs, arenas, items, 0..) |job, *arena, *item, index| {
            item.* = try runJob(services, arena, io, job, index);
        }
        return .{ .allocator = allocator, .arenas = arenas, .items = items };
    }

    const Completion = union(enum) { job: common.EvalError!void };
    const events = try allocator.alloc(Completion, width);
    defer allocator.free(events);
    var running: Io.Select(Completion) = .init(io, events);
    defer running.cancelDiscard();
    for (0..width) |index| {
        try running.concurrent(.job, execute, .{ services, &arenas[index], io, jobs[index], index, &items[index] });
    }
    for (0..jobs.len) |completed| {
        try (try running.await()).job;
        if (completed < jobs.len - width) {
            const index = completed + width;
            try running.concurrent(.job, execute, .{ services, &arenas[index], io, jobs[index], index, &items[index] });
        }
    }
    return .{ .allocator = allocator, .arenas = arenas, .items = items };
}

pub fn runBatch(allocator: Allocator, io: Io, services: Services, jobs: []const Job, options: Options) Error!Observations {
    var batch = try runBatchCorrelated(allocator, io, services, jobs, options);
    errdefer batch.deinit();
    const items = try allocator.alloc(store.Observation, batch.items.len);
    for (items, batch.items) |*out, outcome| out.* = outcome.observation;
    return .{ .batch = batch, .items = items };
}

fn execute(services: Services, allocation: *std.heap.ArenaAllocator, io: Io, job: Job, index: usize, result: *Outcome) common.EvalError!void {
    result.* = try runJob(services, allocation, io, job, index);
}

fn runJob(services: Services, allocation: *std.heap.ArenaAllocator, io: Io, job: Job, index: usize) common.EvalError!Outcome {
    try io.checkCancel();
    const arena = allocation.allocator();
    const identity = try arena.dupe(u8, job.identity);
    var observation: store.Observation = .{
        .target_step_key = try arena.dupe(u8, job.observation.target_step_key),
        .scorer_key = try arena.dupe(u8, job.observation.scorer_key),
        .at = job.at,
        .value = undefined,
    };
    var scratch: std.heap.ArenaAllocator = .init(allocation.child_allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    const raw = try job.evaluate.score(job.evaluate.context, temporary, io);
    try io.checkCancel();
    switch (raw) {
        .failed => |failure| observation.value = try inconclusive(arena, temporary, services.redactor, failure),
        .scored => |scored| observation.value = try normalize(arena, temporary, services.redactor, scored),
    }
    try io.checkCancel();
    const recorded: Recorded = blk: {
        const persisted = services.store.recordOnce(io, identity, observation) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |cause| return cause,
            error.InvalidObservation, error.InvalidRequest, error.Constraint, error.Store => {
                if (services.observer) |observer| {
                    if (store.errorCode(err)) |code| observer.failed(observer.context, io, index, code);
                }
                break :blk .failed;
            },
        };
        break :blk if (persisted) .persisted else .duplicate;
    };
    return .{ .identity = identity, .observation = observation, .recorded = recorded };
}

const Value = @FieldType(store.Observation, "value");
fn normalize(arena: Allocator, scratch: Allocator, redactor: journal.Redactor, result: common.Result) common.EvalError!Value {
    if (!common.validScore(result.score) or (result.reason != null and !store.validText(result.reason.?))) {
        return inconclusive(arena, scratch, redactor, .{
            .code = .invalid_score,
            .message = try invalidScoreMessage(scratch, result.score),
        });
    }
    const reason = if (result.reason) |raw| try ownedReason(arena, scratch, redactor, raw) else null;
    const metadata = if (result.meta) |raw| blk: {
        const bytes = scrub.encodeMeta(redactor, scratch, raw) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |cause| return cause,
            else => return inconclusive(arena, scratch, redactor, .{
                .code = .invalid_observation,
                .message = "Score observation metadata could not be encoded within its JSON bound",
            }),
        };
        const parsed = canonical.parseLegacyDocument(arena, bytes, .{ .max_bytes = bytes.len }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return inconclusive(arena, scratch, redactor, .{
                .code = .invalid_observation,
                .message = "Score observation metadata is not valid JSON",
            }),
        };
        break :blk parsed.value;
    } else null;
    return .{ .score = .{ .score = result.score, .reason = reason, .meta = metadata } };
}

fn invalidScoreMessage(allocator: Allocator, score: f64) Allocator.Error![]const u8 {
    var number: [64]u8 = undefined;
    var writer: Io.Writer = .fixed(&number);
    const received = if (std.math.isFinite(score)) blk: {
        canonical.writeNumber(&writer, score) catch return error.OutOfMemory;
        break :blk writer.buffered();
    } else if (std.math.isNan(score)) "NaN" else if (score < 0) "-Infinity" else "Infinity";
    return std.fmt.allocPrint(allocator, "A scorer result must carry a finite score in [0, 1], received {s}", .{received});
}

fn inconclusive(arena: Allocator, scratch: Allocator, redactor: journal.Redactor, failure: common.ScorerError) common.EvalError!Value {
    const reason = try std.fmt.allocPrint(scratch, "Scorer execution was inconclusive: {s}: {s}", .{ common.ScorerError.tag, failure.message });
    return .{ .inconclusive = .{ .code = failure.code, .reason = try ownedReason(arena, scratch, redactor, reason) } };
}

fn ownedReason(arena: Allocator, scratch: Allocator, redactor: journal.Redactor, input: []const u8) common.EvalError![]const u8 {
    const reason = try scrub.redactReason(redactor, scratch, input);
    return arena.dupe(u8, reason);
}

test "scoring job identities frame ECMAScript UTF-16 units and embedded delimiters" {
    const allocator = std.testing.allocator;
    const identity = try jobIdentity(allocator, &.{ "a:b", "🎸", "", "x\x00y", "\xed\xa0\x80" });
    defer allocator.free(identity);
    try std.testing.expectEqualStrings("v1:3:a:b:2:🎸:0::3:x\x00y:1:\xed\xa0\x80", identity);
    const empty = try jobIdentity(allocator, &.{});
    defer allocator.free(empty);
    try std.testing.expectEqualStrings("v1", empty);
}

test "scoring batches retain input order and expose persistence status and redacted results" {
    const Fixture = struct {
        started: Io.Event = .unset,
        warned: std.atomic.Value(usize) = .init(0),

        fn first(context: ?*anyopaque, arena: Allocator, io: Io) common.EvalError!common.Outcome {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
            try fixture.started.wait(io);
            const meta = std.json.parseFromSliceLeaky(std.json.Value, arena, "{\"password\":\"synthetic\"}", .{}) catch return error.OutOfMemory;
            return .{ .scored = .{ .score = 1, .reason = "Bearer fixture-sample-1234", .meta = meta } };
        }

        fn second(context: ?*anyopaque, _: Allocator, io: Io) common.EvalError!common.Outcome {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
            fixture.started.set(io);
            return .{ .failed = .{ .code = .store, .message = "unreachable judge" } };
        }

        fn invalid(_: ?*anyopaque, _: Allocator, _: Io) common.EvalError!common.Outcome {
            return .{ .scored = .{ .score = 2 } };
        }

        fn record(_: ?*const anyopaque, _: Io, identity: ?[]const u8, observation: store.Observation) store.Error!bool {
            const key = identity orelse return error.InvalidRequest;
            if (std.mem.eql(u8, key, "one") and observation.value == .score) return true;
            if (std.mem.eql(u8, key, "two") and observation.value == .inconclusive) return false;
            return error.Store;
        }

        fn warnedAt(context: ?*anyopaque, _: Io, index: usize, code: common.Code) void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return));
            if (index == 2 and code == .store) _ = fixture.warned.fetchAdd(1, .monotonic);
        }
    };
    var fixture: Fixture = .{};
    const noop = store.Store.noop;
    const services: Services = .{
        .store = .{ .context = null, .vtable = &.{
            .record = Fixture.record,
            .observations = noop.vtable.observations,
            .aggregate = noop.vtable.aggregate,
            .prune = noop.vtable.prune,
        } },
        .redactor = .structural,
        .observer = .{ .context = &fixture, .failed = Fixture.warnedAt },
    };
    const observation: @FieldType(Job, "observation") = .{ .target_step_key = "step", .scorer_key = "judge" };
    const jobs: []const Job = &.{
        .{ .identity = "one", .observation = observation, .at = 1, .evaluate = .{ .context = &fixture, .score = Fixture.first } },
        .{ .identity = "two", .observation = observation, .at = 2, .evaluate = .{ .context = &fixture, .score = Fixture.second } },
        .{ .identity = "three", .observation = observation, .at = 3, .evaluate = .{ .context = null, .score = Fixture.invalid } },
    };
    var batch = try runBatchCorrelated(std.testing.allocator, std.testing.io, services, jobs, .{ .concurrency = 2 });
    defer batch.deinit();
    try std.testing.expectEqual(@as(usize, 3), batch.items.len);
    for (batch.items, jobs) |outcome, job| try std.testing.expectEqualStrings(job.identity, outcome.identity);
    try std.testing.expectEqual(.persisted, batch.items[0].recorded);
    try std.testing.expectEqualStrings("[REDACTED]", batch.items[0].observation.value.score.reason.?);
    try std.testing.expectEqualStrings("[REDACTED]", batch.items[0].observation.value.score.meta.?.object.get("password").?.string);
    try std.testing.expectEqual(.duplicate, batch.items[1].recorded);
    try std.testing.expectEqual(.store, batch.items[1].observation.value.inconclusive.code);
    try std.testing.expectEqualStrings("Scorer execution was inconclusive: flows/scorers/ScorerError: unreachable judge", batch.items[1].observation.value.inconclusive.reason);
    try std.testing.expectEqual(.failed, batch.items[2].recorded);
    try std.testing.expectEqual(.invalid_score, batch.items[2].observation.value.inconclusive.code);
    try std.testing.expect(std.mem.endsWith(u8, batch.items[2].observation.value.inconclusive.reason, ", received 2"));
    try std.testing.expectEqual(@as(usize, 1), fixture.warned.load(.monotonic));
}

test "scoring interruption cancels and joins in-flight jobs before returning" {
    const Fixture = struct {
        active: Io.Event = .unset,
        joined: std.atomic.Value(bool) = .init(false),
        unexpected: std.atomic.Value(bool) = .init(false),

        fn block(context: ?*anyopaque, _: Allocator, io: Io) common.EvalError!common.Outcome {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
            defer fixture.joined.store(true, .release);
            fixture.active.set(io);
            try io.sleep(.fromSeconds(30), .awake);
            return .{ .scored = .{ .score = 1 } };
        }

        fn interrupt(context: ?*anyopaque, _: Allocator, io: Io) common.EvalError!common.Outcome {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
            try fixture.active.wait(io);
            return error.Canceled;
        }

        fn unused(context: ?*anyopaque, _: Allocator, _: Io) common.EvalError!common.Outcome {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
            fixture.unexpected.store(true, .release);
            return .{ .scored = .{ .score = 1 } };
        }
    };
    var fixture: Fixture = .{};
    const observation: @FieldType(Job, "observation") = .{ .target_step_key = "step", .scorer_key = "judge" };
    const jobs: []const Job = &.{
        .{ .identity = "block", .observation = observation, .at = 1, .evaluate = .{ .context = &fixture, .score = Fixture.block } },
        .{ .identity = "interrupt", .observation = observation, .at = 2, .evaluate = .{ .context = &fixture, .score = Fixture.interrupt } },
        .{ .identity = "unused", .observation = observation, .at = 3, .evaluate = .{ .context = &fixture, .score = Fixture.unused } },
    };
    const services: Services = .{ .store = .noop, .redactor = .structural };
    try std.testing.expectError(error.Canceled, runBatchCorrelated(std.testing.allocator, std.testing.io, services, jobs, .{ .concurrency = 2 }));
    try std.testing.expect(fixture.joined.load(.acquire));
    try std.testing.expect(!fixture.unexpected.load(.acquire));
}
