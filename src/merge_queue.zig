//! Exact-revision merge planning and durable repository reconciliation.
const std = @import("std");
const model = @import("merge_queue/model.zig");
const transitions = @import("merge_queue/step.zig");
const persistence = @import("merge_queue/durable.zig");
const reconciliation = @import("merge_queue/commands.zig");
const crypto = @import("crypto.zig");
const storage = @import("engine_store.zig");

pub const Error = model.Error;
pub const unavailable_tag = model.unavailable_tag;
pub const target_diverged_tag = model.target_diverged_tag;
pub const Id = model.Id;
pub const Config = model.Config;
pub const State = model.State;
pub const Event = model.Event;
pub const Change = model.Change;
pub const Run = model.Run;
pub const Part = model.Part;
pub const Tree = model.Tree;
pub const Parts = model.Parts;
pub const Status = model.Status;
pub const Verdict = model.Verdict;
pub const Result = model.Result;
pub const Landing = model.Landing;
pub const Reason = model.Reason;
pub const ReasonKind = model.ReasonKind;
pub const Sample = model.Sample;
pub const sameTree = model.sameTree;

pub const step = transitions.step;
pub const run = transitions.applyAll;
pub const live = transitions.live;
pub const ready = transitions.ready;
pub const green = transitions.green;
pub const policy = @import("merge_queue/policy.zig");
pub const compact = @import("merge_queue/compact.zig");
pub const wire = @import("merge_queue/wire.zig");
pub const repository = @import("merge_queue/target.zig");
pub const Target = repository.Target;
pub const Queue = persistence.Queue(storage);
pub const Position = persistence.Position;
pub const Job = reconciliation.Job;
pub const Commands = reconciliation.Commands;
pub const commands = reconciliation.commands;
pub const predict = @import("merge_queue/predict.zig");

const config: Config = .{
    .required = &.{ 1, 2 },
    .max_attempts = 1,
    .max_batch = 6,
    .max_runs = 1,
    .window = 2,
    .default_duration = 1,
};

test {
    std.testing.refAllDecls(@This());
}

test "the priority-stable candidate order drives a deterministic failing-prefix split" {
    var storage_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer storage_arena.deinit();
    const arena = storage_arena.allocator();
    var state = try run(arena, config, .empty, &.{
        .{ .enqueue = .{ .id = 1, .priority = 0 } },
        .{ .enqueue = .{ .id = 3, .priority = 1 } },
        .{ .enqueue = .{ .id = 5, .priority = 0 } },
        .{ .enqueue = .{ .id = 4, .priority = 2 } },
        .{ .enqueue = .{ .id = 2, .priority = 2 } },
        .{ .enqueue = .{ .id = 6, .priority = 1 } },
    });
    const start = (try policy.plan(arena, config, state)).?;
    try std.testing.expectEqual(@as(usize, 6), start.start);
    state = try step(arena, config, state, start);
    const ordered = [_]Part{
        .{ .id = 4, .rev = 0 }, .{ .id = 2, .rev = 0 }, .{ .id = 3, .rev = 0 },
        .{ .id = 6, .rev = 0 }, .{ .id = 1, .rev = 0 }, .{ .id = 5, .rev = 0 },
    };
    try std.testing.expect(sameTree(&ordered, state.runs[0].batch));
    state = try step(arena, config, state, .{ .result = .{ .run = 0, .check = 1, .verdict = .fail, .duration = 17 } });
    const split = (try policy.plan(arena, config, state)).?;
    try std.testing.expectEqual(@as(usize, 3), split.start);
    state = try step(arena, config, state, split);
    try std.testing.expect(sameTree(ordered[0..3], state.runs[1].batch));
}

test "stale fix attempts and duplicate check results cannot change exact revision evidence" {
    var storage_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer storage_arena.deinit();
    const arena = storage_arena.allocator();
    var state = try run(arena, config, .empty, &.{
        .{ .enqueue = .{ .id = 7, .priority = 2 } },
        .{ .probe = 7 },
        .{ .result = .{ .run = 0, .check = 1, .verdict = .fail, .duration = 7 } },
        .{ .result = .{ .run = 0, .check = 1, .verdict = .pass, .duration = 99 } },
        .{ .blame = 0 },
        .{ .fixed = .{ .id = 7, .attempt = 0 } },
    });
    try std.testing.expectEqual(@as(Id, 0), state.changes[0].status.fixing);
    try std.testing.expectEqual(@as(u64, 1), state.changes[0].attempts);
    try std.testing.expectEqual(Verdict.fail, state.runs[0].results[0].verdict);
    try std.testing.expectEqual(@as(u64, 7), state.history[0].duration);
    const declined = try run(arena, config, state, &.{
        .{ .result = .{ .run = 0, .check = 2, .verdict = .fail, .duration = 8 } },
        .{ .gave_up = .{ .id = 7, .attempt = 1, .detail = "needs a rewrite" } },
    });
    try std.testing.expectEqualSlices(Id, &.{ 1, 2 }, declined.changes[0].status.unmergeable.failures);
    state = try run(arena, config, state, &.{
        .{ .fixed = .{ .id = 7, .attempt = 1 } },
        .{ .probe = 7 },
        .{ .result = .{ .run = 1, .check = 1, .verdict = .fail, .duration = 8 } },
        .{ .blame = 1 },
    });
    try std.testing.expectEqual(@as(Id, 1), state.changes[0].rev);
    const reason = state.changes[0].status.unmergeable;
    try std.testing.expectEqual(ReasonKind.attemptsExhausted, reason.kind);
    try std.testing.expectEqualSlices(Id, &.{1}, reason.failures);
    const encoded = try wire.encode(std.testing.allocator, state);
    defer std.testing.allocator.free(encoded);
    try std.testing.expect(std.mem.indexOf(u8, encoded, "\"nextRun\":2") != null);
    try std.testing.expect(std.mem.indexOf(u8, encoded, "\"_tag\":\"unmergeable\"") != null);
    var imported = try wire.decode(std.testing.allocator, encoded);
    defer imported.deinit();
    try std.testing.expectEqual(reason.kind, imported.state.changes[0].status.unmergeable.kind);
    try std.testing.expectEqualSlices(Id, reason.failures, imported.state.changes[0].status.unmergeable.failures);
}

test "a fixed change queues again behind the changes that arrived after it" {
    var storage_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer storage_arena.deinit();
    const arena = storage_arena.allocator();
    const state = try run(arena, config, .empty, &.{
        .{ .enqueue = .{ .id = 1, .priority = 0 } },
        .{ .enqueue = .{ .id = 2, .priority = 0 } },
        .{ .probe = 1 },
        .{ .result = .{ .run = 0, .check = 1, .verdict = .fail, .duration = 1 } },
        .{ .blame = 0 },
        .{ .fixed = .{ .id = 1, .attempt = 1 } },
        .{ .start = 2 },
    });
    const ordered = [_]Part{ .{ .id = 2, .rev = 0 }, .{ .id = 1, .rev = 1 } };
    try std.testing.expect(sameTree(&ordered, state.runs[1].batch));
}

test "an odd failing prefix splits high and narrows above a passing prefix" {
    var storage_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer storage_arena.deinit();
    const arena = storage_arena.allocator();
    var state: State = .empty;
    for (1..6) |id| state = try step(arena, config, state, .{ .enqueue = .{ .id = id, .priority = 0 } });
    state = try policy.settle(arena, config, state, policy.settle_fuel);
    // Five changes fail, the first three pass, and the next run tests the fourth.
    for ([_]usize{ 5, 3, 4 }, [_]Verdict{ .fail, .pass, .fail }, 0..) |count, verdict, id| {
        const latest = state.runs[state.runs.len - 1];
        try std.testing.expectEqual(id, latest.id);
        try std.testing.expectEqual(count, latest.batch.len);
        for (config.required) |check| {
            state = try step(arena, config, state, .{ .result = .{ .run = id, .check = check, .verdict = verdict, .duration = 1 } });
        }
        state = try policy.settle(arena, config, state, policy.settle_fuel);
    }
    try std.testing.expectEqual(@as(?Id, 1), state.pushing);
}

test "target acknowledgment loss is replay-safe and only the exact green tree lands" {
    const Fixture = struct {
        target: [2]Part = undefined,
        len: usize = 0,
        calls: usize = 0,

        fn settle(_: ?*anyopaque, _: std.Io, _: model.Natural) Error!void {}

        fn tip(context: ?*anyopaque, arena: std.mem.Allocator, _: std.Io) Error!Tree {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            return arena.dupe(Part, self.target[0..self.len]);
        }

        fn advance(context: ?*anyopaque, _: std.Io, from: Tree, to: Tree) Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.calls += 1;
            if (!sameTree(self.target[0..self.len], from)) return;
            if (to.len > self.target.len) return error.Unavailable;
            @memcpy(self.target[0..to.len], to);
            self.len = to.len;
            return error.Unavailable;
        }
    };
    var fixture: Fixture = .{};
    const target: Target = .{
        .context = &fixture,
        .settle = Fixture.settle,
        .tip = Fixture.tip,
        .advance = Fixture.advance,
    };
    var storage_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer storage_arena.deinit();
    const arena = storage_arena.allocator();
    const io = std.testing.io;
    var state = try run(arena, config, .empty, &.{
        .{ .enqueue = .{ .id = 3, .priority = 1 } },
        .{ .probe = 3 },
        .{ .result = .{ .run = 0, .check = 1, .verdict = .pass, .duration = 5 } },
        .{ .push = 0 },
        .{ .land = 0 },
    });
    try std.testing.expectEqual(@as(usize, 0), state.main.len);
    try std.testing.expectEqual(@as(?Id, null), state.pushing);
    state = try repository.reconcile(arena, io, target, config, state, 0);
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    state = try run(arena, config, state, &.{
        .{ .result = .{ .run = 0, .check = 2, .verdict = .pass, .duration = 2 } },
        .{ .push = 0 },
        .{ .withdraw = 3 },
    });
    try std.testing.expectEqual(@as(?Id, 0), state.pushing);
    try std.testing.expect(state.changes[0].status == .queued);
    const no_checks: Config = .{
        .required = &.{},
        .max_attempts = 0,
        .max_batch = 0,
        .max_runs = 0,
        .window = 0,
        .default_duration = 0,
    };
    try std.testing.expectError(error.InvalidState, repository.desiredAdvance(arena, no_checks, state));
    try std.testing.expectError(error.Unavailable, repository.reconcile(arena, io, target, config, state, 0));
    const landed = try repository.reconcile(arena, io, target, config, state, 0);
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
    try std.testing.expect(landed.changes[0].status == .merged);
    try std.testing.expect(!landed.landed[0].foreign);
    const prior = [_]Part{.{ .id = 3, .rev = 1 }};
    try std.testing.expectError(error.TargetDiverged, repository.observeTip(arena, config, landed, &prior));
}

test "the durable queue resumes a reserved push from file-backed compare-and-swap state" {
    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();
    const file: storage.FileStore = .{ .directory = dir.dir, .digest = crypto.Digest.standard };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const queue: Queue = .{
        .allocator = allocator,
        .io = io,
        .store = file.service(),
        .id = "repo:main",
        .config = config,
    };
    const staged = try queue.apply(null, &.{.{ .enqueue = .{ .id = 4, .priority = 1 } }}, 20);
    const reserved = try queue.apply(staged, &.{
        .{ .result = .{ .run = 0, .check = 1, .verdict = .pass, .duration = 2 } },
        .{ .result = .{ .run = 0, .check = 2, .verdict = .pass, .duration = 3 } },
    }, 20);
    try std.testing.expectError(error.RevisionConflict, queue.apply(staged, &.{.{ .withdraw = 4 }}, 20));
    var loaded = (try queue.load()).?;
    defer loaded.deinit();
    try std.testing.expectEqual(reserved, loaded.revision);
    try std.testing.expectEqual(@as(?Id, 0), loaded.snapshot.state.pushing);
    try std.testing.expectEqual(@as(usize, 0), loaded.snapshot.state.main.len);
    try std.testing.expect(loaded.snapshot.state.changes[0].status == .queued);
}

test "compaction preserves exact CI work and unfinished fix evidence" {
    var storage_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer storage_arena.deinit();
    const arena = storage_arena.allocator();
    const state = try run(arena, config, .empty, &.{
        .{ .foreign = 6 },
        .{ .enqueue = .{ .id = 7, .priority = 2 } },
        .{ .probe = 7 },
        .{ .result = .{ .run = 0, .check = 1, .verdict = .fail, .duration = 11 } },
        .{ .blame = 0 },
    });
    const count = compact.settled(state);
    try std.testing.expectEqual(@as(usize, 1), count);
    try std.testing.expect(!compact.fresh(state, .{ .foreign = 6 }));
    const trimmed = try compact.cut(arena, try compact.pruned(arena, state), count);
    const plan = try commands(arena, config, trimmed, count);
    try std.testing.expectEqual(@as(usize, 1), plan.jobs.len);
    try std.testing.expectEqualSlices(Id, &.{2}, plan.jobs[0].checks);
    try std.testing.expectEqual(@as(Id, 1), plan.jobs[0].eta);
    try std.testing.expectEqual(@as(Id, 1), plan.jobs[0].from);
    try std.testing.expectEqual(@as(usize, 1), plan.jobs[0].tree.len);
    try std.testing.expectEqual(@as(usize, 1), plan.briefs.len);
    try std.testing.expectEqualSlices(Id, &.{1}, plan.briefs[0].failures);
}
