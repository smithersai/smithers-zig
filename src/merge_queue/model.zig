//! Value types shared by the queue kernel and its service ports.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Id = u64;
pub const Natural = u64;
pub const max_safe = 9_007_199_254_740_991;
pub const Error = Allocator.Error || std.Io.Cancelable || error{
    CounterOverflow,
    InvalidState,
    InvalidConfig,
    TargetDiverged,
    Unavailable,
    RevisionConflict,
    CommitUncertain,
};
pub const unavailable_tag = "@smthrs/merge-queue/Unavailable";
pub const target_diverged_tag = "@smthrs/merge-queue/TargetDiverged";

pub const Part = struct { id: Id, rev: Natural };
pub const Tree = []const Part;
pub const Verdict = enum { pass, fail };
pub const Result = struct { check: Id, verdict: Verdict };
pub const ReasonKind = enum { attemptsExhausted, agentVerdict };
pub const Reason = struct { kind: ReasonKind, detail: []const u8, failures: []const Id, attempts: Natural };
pub const Status = union(enum) {
    queued,
    fixing: Id,
    merged,
    unmergeable: Reason,
    withdrawn,

    pub fn terminal(status: Status) bool {
        return switch (status) {
            .queued, .fixing => false,
            else => true,
        };
    }

    pub fn jsonStringify(status: Status, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        const tag = @tagName(status);
        switch (status) {
            .fixing => |run| try writer.write(.{ ._tag = tag, .run = run }),
            .unmergeable => |reason| try writer.write(.{ ._tag = tag, .reason = reason }),
            else => try writer.write(.{ ._tag = tag }),
        }
    }

    pub fn jsonParse(allocator: Allocator, source: anytype, options: std.json.ParseOptions) !Status {
        const Encoded = struct {
            _tag: std.meta.Tag(Status),
            run: ?Id = null,
            reason: ?Reason = null,
        };
        const value = try std.json.innerParse(Encoded, allocator, source, options);
        if ((value.run != null) != (value._tag == .fixing) or
            (value.reason != null) != (value._tag == .unmergeable)) return error.UnexpectedToken;
        return switch (value._tag) {
            .queued => .queued,
            .fixing => .{ .fixing = value.run.? },
            .merged => .merged,
            .unmergeable => .{ .unmergeable = value.reason.? },
            .withdrawn => .withdrawn,
        };
    }
};

pub const Change = struct {
    id: Id,
    priority: Natural,
    seq: Natural,
    rev: Natural,
    attempts: Natural,
    status: Status,

    pub fn part(change: Change) Part {
        return .{ .id = change.id, .rev = change.rev };
    }
};

pub const Run = struct {
    id: Id,
    base: Tree,
    batch: Tree,
    results: []const Result = &.{},

    pub fn parts(run: Run) Parts {
        return .{ .base = run.base, .batch = run.batch };
    }
};

pub const Landing = struct { run: Id, base: Tree, batch: Tree, results: []const Result, foreign: bool };
pub const Sample = struct { check: Id, duration: Natural };

pub const Config = struct {
    required: []const Id,
    max_attempts: Natural,
    max_batch: usize,
    max_runs: usize,
    window: usize,
    default_duration: Natural,
};

pub const State = struct {
    main: Tree = &.{},
    changes: []const Change = &.{},
    runs: []const Run = &.{},
    next_run: Id = 0,
    next_seq: Natural = 0,
    landed: []const Landing = &.{},
    history: []const Sample = &.{},
    pushing: ?Id = null,

    pub const empty: State = .{};
};

pub const Event = union(enum) {
    enqueue: struct { id: Id, priority: Natural },
    withdraw: Id,
    result: struct { run: Id, check: Id, verdict: Verdict, duration: Natural },
    fixed: struct { id: Id, attempt: Natural },
    gave_up: struct { id: Id, attempt: Natural, detail: []const u8 },
    foreign: Id,
    start: usize,
    push: Id,
    probe: Id,
    land: Id,
    blame: Id,
    cancel: Id,
};

/// A tree backed by a base and batch. Checks and comparisons need no joined allocation.
pub const Parts = struct {
    base: Tree = &.{},
    batch: Tree,

    pub fn len(tree: Parts) usize {
        return tree.base.len + tree.batch.len;
    }

    pub fn at(tree: Parts, index: usize) Part {
        return if (index < tree.base.len) tree.base[index] else tree.batch[index - tree.base.len];
    }

    pub fn suffix(tree: Parts, offset: usize) Parts {
        if (offset < tree.base.len) return .{ .base = tree.base[offset..], .batch = tree.batch };
        return .{ .batch = tree.batch[offset - tree.base.len ..] };
    }

    pub fn startsWith(tree: Parts, prefix: Parts) bool {
        if (prefix.len() > tree.len()) return false;
        for (0..prefix.len()) |index| if (!samePart(tree.at(index), prefix.at(index))) return false;
        return true;
    }

    pub fn same(tree: Parts, other: Parts) bool {
        return tree.len() == other.len() and tree.startsWith(other);
    }

    pub fn copy(tree: Parts, arena: Allocator) Allocator.Error!Tree {
        return std.mem.concat(arena, Part, &.{ tree.base, tree.batch });
    }
};

pub fn samePart(left: Part, right: Part) bool {
    return left.id == right.id and left.rev == right.rev;
}

pub fn sameTree(left: Tree, right: Tree) bool {
    return (Parts{ .batch = left }).same(.{ .batch = right });
}

pub fn increment(value: Natural) Error!Natural {
    if (value >= max_safe) return error.CounterOverflow;
    return value + 1;
}
