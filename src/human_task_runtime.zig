//! Replays answered HumanTask attempts, records rejections, and parks at the first unresolved attempt.
const std = @import("std");
const task = @import("human_task.zig");
const canonical = @import("canonical.zig");
const deferred = @import("durable_deferred.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const Error = task.Task.PrepareError || deferred.DeferredError || Port.Error || error{
    InvalidAttempt,
    InvalidRejectionHistory,
    InvalidRecordedAnswer,
    InvalidRaceResult,
};

pub const Invocation = struct {
    flow: []const u8,
    execution: []const u8,
    task: task.Task,
};

pub const Deadline = struct {
    duration_ms: f64,
    clock_name: []const u8,
    clock_deferred: []const u8,
    race_deferred: []const u8,
};

pub const Waiting = struct {
    reason: []const u8 = "approval",
    token: []const u8,
    request: []const u8,
};

pub const Attempt = struct {
    address: deferred.Address,
    waiting: Waiting,
    number: u16,
    deadline: ?Deadline,
};

pub const Rejection = struct {
    address: deferred.Address,
    step: []const u8,
    task: []const u8,
    attempt: u16,
    reason: []const u8,
};

pub const Settlement = union(enum) { waiting, answered: Json, timeout };

pub const Port = struct {
    context: ?*anyopaque,
    /// Replays a settled attempt or publishes its exact waiting annotation. A
    /// nonzero deadline arms one shared clock and resolves through a persisted
    /// winner per attempt. Zero races an immediately ready clock branch.
    await_attempt: *const fn (?*anyopaque, Allocator, Io, Attempt) Port.Error!Settlement,
    /// Records one sealed step under the supplied identity and checks a replay
    /// against the original rejection. Inputs are borrowed through this call.
    record_rejection: *const fn (?*anyopaque, Allocator, Io, Rejection) Port.Error!void,

    pub const Error = Allocator.Error || Io.Cancelable || error{
        StoreUnavailable,
        CommitUncertain,
        InvalidRunState,
        FenceLost,
        RejectionConflict,
    };
};

pub const Outcome = union(enum) {
    waiting: Waiting,
    answered: Json,
    failed: task.HumanTaskFailed,
};

pub const Result = struct {
    arena: *std.heap.ArenaAllocator,
    outcome: Outcome,

    pub fn deinit(result: *Result) void {
        const allocator = result.arena.child_allocator;
        result.arena.deinit();
        allocator.destroy(result.arena);
        result.* = undefined;
    }
};

/// Runs an authored HumanTask turn under an injected clock and durable attempt port.
pub fn drive(allocator: Allocator, io: Io, clock: task.Clock, port: Port, invocation: Invocation) Error!Result {
    if (invocation.flow.len == 0 or invocation.execution.len == 0) return error.InvalidRunState;
    try io.checkCancel();
    const result_arena = try allocator.create(std.heap.ArenaAllocator);
    result_arena.* = .init(allocator);
    errdefer {
        result_arena.deinit();
        allocator.destroy(result_arena);
    }
    const output = result_arena.allocator();
    const prepared = switch (try invocation.task.prepareWithClock(output, io, clock)) {
        .ready => |ready| ready,
        .failed => |detail| {
            var failure = detail;
            failure.task = try output.dupe(u8, failure.task);
            return .{ .arena = result_arena, .outcome = .{ .failed = failure } };
        },
    };
    const name = invocation.task.name;
    const common = if (prepared.duration_ms) |duration| Deadline{
        .duration_ms = duration,
        .clock_name = try std.fmt.allocPrint(output, "HumanTask/{s}/timeout", .{name}),
        .clock_deferred = try std.fmt.allocPrint(output, "DurableClock/HumanTask/{s}/timeout", .{name}),
        .race_deferred = &.{},
    } else null;
    var retained: Retained = .{};
    for (1..@as(usize, prepared.max_attempts) + 1) |index| {
        try io.checkCancel();
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const attempt = try prepareAttempt(arena, invocation, prepared, @intCast(index), common);
        switch (try port.await_attempt(port.context, arena, io, attempt)) {
            .waiting => return .{ .arena = result_arena, .outcome = .{ .waiting = .{
                .token = try output.dupe(u8, attempt.waiting.token),
                .request = try output.dupe(u8, attempt.waiting.request),
            } } },
            .timeout => {
                if (attempt.deadline == null) return error.InvalidRaceResult;
                const timeout = invocation.task.timeout_ms orelse return error.InvalidRaceResult;
                var buffer: [64]u8 = undefined;
                var writer: Io.Writer = .fixed(&buffer);
                try canonical.writeNumber(&writer, timeout);
                const message = try std.fmt.allocPrint(output, "Nobody answered \"{s}\" within {s} ms.", .{ name, writer.buffered() });
                return .{ .arena = result_arena, .outcome = .{ .failed = .{
                    .code = .timeout,
                    .task = try output.dupe(u8, name),
                    .attempts = index,
                    .rejections = retained.entries.items,
                    .message = message,
                } } };
            },
            .answered => |value| {
                const complaint = try invocation.task.request.validate(arena, value) orelse return .{
                    .arena = result_arena,
                    .outcome = .{ .answered = try copyAnswer(arena, output, value) },
                };
                const text = try std.fmt.allocPrint(arena, "attempt {d}: {s}", .{ index, complaint });
                try retained.add(output, text);
                try port.record_rejection(port.context, arena, io, .{
                    .address = attempt.address,
                    .step = try std.fmt.allocPrint(arena, "HumanTask/{s}#{d}/rejected", .{ name, index }),
                    .task = name,
                    .attempt = attempt.number,
                    .reason = complaint,
                });
            },
        }
    }
    return .{ .arena = result_arena, .outcome = .{ .failed = .{
        .code = .rejected,
        .task = try output.dupe(u8, name),
        .attempts = prepared.max_attempts,
        .rejections = retained.entries.items,
        .message = try std.fmt.allocPrint(output, "\"{s}\" was asked {d} times without an answer it could accept.", .{ name, prepared.max_attempts }),
    } } };
}

fn prepareAttempt(arena: Allocator, invocation: Invocation, prepared: task.Prepared, number: u16, common: ?Deadline) Error!Attempt {
    const name = invocation.task.name;
    const address: deferred.Address = .{
        .flow_name = invocation.flow,
        .execution_id = invocation.execution,
        .deferred_name = try task.deferredName(arena, name, number),
    };
    var deadline = common;
    if (deadline) |*timer| {
        timer.race_deferred = try std.fmt.allocPrint(arena, "raceAll/HumanTask/{s}#{d}", .{ name, number });
    }
    return .{
        .address = address,
        .number = number,
        .waiting = .{ .token = try address.encode(arena), .request = try prepared.question(arena, number) },
        .deadline = deadline,
    };
}

fn copyAnswer(scratch: Allocator, arena: Allocator, value: Json) Error!Json {
    var snapshot = try task.schema.admitAnswer(scratch, value);
    defer snapshot.deinit();
    if (snapshot == .refused) return error.InvalidRecordedAnswer;
    var output: Io.Writer.Allocating = .init(scratch);
    defer output.deinit();
    try task.schema.writeAdmitted(&output.writer, snapshot.ok.value);
    return std.json.parseFromSliceLeaky(Json, arena, output.written(), .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidRecordedAnswer,
    };
}

const Retained = struct {
    entries: std.ArrayList([]const u8) = .empty,
    chars: usize = 0,
    omitted: usize = 0,

    fn add(retained: *Retained, arena: Allocator, entry: []const u8) Error!void {
        const max = task.max_retained_rejection_chars;
        if (retained.omitted != 0) {
            const previous = retained.entries.pop() orelse return error.InvalidRejectionHistory;
            retained.chars -= previous.len;
        }
        const width = try countUnits(entry);
        if (retained.omitted == 0 and width <= max - retained.chars) {
            try retained.entries.append(arena, try arena.dupe(u8, entry));
            retained.chars += width;
            return;
        }
        retained.omitted += 1;
        const omission = "{d} further rejections were omitted.";
        while (std.fmt.count(omission, .{retained.omitted}) > max - retained.chars) {
            const dropped = retained.entries.pop() orelse return error.InvalidRejectionHistory;
            retained.chars -= try countUnits(dropped);
            retained.omitted += 1;
        }
        const marker = try std.fmt.allocPrint(arena, omission, .{retained.omitted});
        try retained.entries.append(arena, marker);
        retained.chars += marker.len;
    }
};

fn countUnits(text: []const u8) Error!usize {
    const view = std.unicode.Utf8View.init(text) catch return error.InvalidRejectionHistory;
    var iterator = view.iterator();
    var count: usize = 0;
    while (iterator.nextCodepointSlice()) |scalar| count += if (scalar.len == 4) @as(usize, 2) else 1;
    return count;
}

test "HumanTask replays a rejected answer, keeps one clock, and parks on a new token" {
    const Driver = struct {
        const first_answer: Json = .{ .string = "maybe" };
        version: enum { unopened, first, declined, expired } = .unopened,
        attempted: usize = 0,
        rejection_recorded: bool = false,
        rejection_transitions: usize = 0,
        indicated: usize = 0,

        fn awaitAttempt(context: ?*anyopaque, allocator: Allocator, _: Io, attempt: Attempt) Port.Error!Settlement {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidRunState));
            const deadline = attempt.deadline orelse return error.InvalidRunState;
            if (!std.mem.eql(u8, deadline.clock_name, "HumanTask/staging/timeout") or
                !std.mem.eql(u8, deadline.clock_deferred, "DurableClock/HumanTask/staging/timeout") or
                deadline.duration_ms != 0.000001 or task.answerAttempt(attempt.address.deferred_name) != attempt.number or
                !std.mem.eql(u8, attempt.waiting.reason, "approval"))
                return error.InvalidRunState;
            const expected = try std.fmt.allocPrint(allocator, "raceAll/HumanTask/staging#{d}", .{attempt.number});
            defer allocator.free(expected);
            if (!std.mem.eql(u8, deadline.race_deferred, expected)) return error.InvalidRunState;
            self.attempted += 1;
            if (self.version == .unopened) return .waiting;
            if (attempt.number == 1) return .{ .answered = first_answer };
            if (attempt.number != 2) return error.InvalidRunState;
            return switch (self.version) {
                .first => .waiting,
                .declined => .{ .answered = .{ .bool = false } },
                .expired => .timeout,
                .unopened => error.InvalidRunState,
            };
        }

        fn reject(context: ?*anyopaque, _: Allocator, _: Io, record: Rejection) Port.Error!void {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidRunState));
            if (record.attempt != 1 or
                !std.mem.eql(u8, record.step, "HumanTask/staging#1/rejected") or
                !std.mem.eql(u8, record.reason, "The answer must be a boolean.") or
                !std.mem.eql(u8, record.address.deferred_name, "WaitFor/staging#1"))
                return error.RejectionConflict;
            if (self.rejection_recorded) return;
            self.rejection_recorded = true;
            self.rejection_transitions += 1;
        }

        fn now(context: ?*anyopaque, _: Io) task.Clock.Error!i64 {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidClock));
            self.indicated += 1;
            return 30;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var host: Driver = .{};
    const clock: task.Clock = .{ .context = &host, .now_ms = Driver.now };
    const port: Port = .{ .context = &host, .await_attempt = Driver.awaitAttempt, .record_rejection = Driver.reject };
    const invocation: Invocation = .{
        .flow = "release",
        .execution = "r-1",
        .task = .{ .name = "staging", .prompt = "Ship now?", .request = .{ .kind = .confirm }, .timeout_ms = 0.0000005 },
    };
    var open = try drive(allocator, io, clock, port, invocation);
    defer open.deinit();
    try std.testing.expect(std.mem.indexOf(u8, open.outcome.waiting.request, "\"attempt\":1") != null);
    host.version = .first;
    var second = try drive(allocator, io, clock, port, invocation);
    defer second.deinit();
    try std.testing.expect(std.mem.indexOf(u8, second.outcome.waiting.request, "\"attempt\":2") != null);
    try std.testing.expect(!std.mem.eql(u8, open.outcome.waiting.token, second.outcome.waiting.token));
    host.version = .expired;
    var expired = try drive(allocator, io, clock, port, invocation);
    defer expired.deinit();
    try std.testing.expectEqual(.timeout, expired.outcome.failed.code);
    try std.testing.expectEqual(@as(usize, 2), expired.outcome.failed.attempts);
    try std.testing.expectEqualStrings("attempt 1: The answer must be a boolean.", expired.outcome.failed.rejections[0]);
    host.version = .declined;
    var resolved = try drive(allocator, io, clock, port, invocation);
    defer resolved.deinit();
    try std.testing.expect(!resolved.outcome.answered.bool);
    try std.testing.expectEqual(@as(usize, 1), host.rejection_transitions);
    try std.testing.expectEqual(@as(usize, 7), host.attempted);
    try std.testing.expectEqual(@as(usize, 4), host.indicated);
}

test "HumanTask terminal rejection retains bounded diagnostics and records every attempt" {
    const Host = struct {
        recorded: usize = 0,

        fn awaitAttempt(_: ?*anyopaque, _: Allocator, _: Io, attempt: Attempt) Port.Error!Settlement {
            if (attempt.deadline != null) return error.InvalidRunState;
            const scalar: [1000]u8 = @splat('a');
            return .{ .answered = .{ .string = scalar ++ "" } };
        }

        fn reject(context: ?*anyopaque, _: Allocator, _: Io, record: Rejection) Port.Error!void {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidRunState));
            if (record.attempt != self.recorded + 1) return error.RejectionConflict;
            self.recorded += 1;
        }

        fn now(_: ?*anyopaque, _: Io) task.Clock.Error!i64 {
            return error.InvalidClock;
        }
    };
    const allocator = std.testing.allocator;
    var host: Host = .{};
    const port: Port = .{ .context = &host, .await_attempt = Host.awaitAttempt, .record_rejection = Host.reject };
    const clock: task.Clock = .{ .context = null, .now_ms = Host.now };
    const invocation: Invocation = .{
        .flow = "release",
        .execution = "r-2",
        .task = .{
            .name = "staging",
            .prompt = "Which build?",
            .request = .{ .kind = .select, .options = &.{ "canary", "stable" } },
            .max_attempts = 32,
        },
    };
    var result = try drive(allocator, std.testing.io, clock, port, invocation);
    defer result.deinit();
    try std.testing.expectEqual(.rejected, result.outcome.failed.code);
    try std.testing.expectEqual(@as(usize, 32), result.outcome.failed.attempts);
    try std.testing.expectEqual(@as(usize, 32), host.recorded);
    var count: usize = 0;
    const rejections = result.outcome.failed.rejections;
    for (rejections) |entry| count += try countUnits(entry);
    try std.testing.expect(count <= task.max_retained_rejection_chars);
    try std.testing.expect(rejections.len < 32);
    const marker = try std.fmt.allocPrint(allocator, "{d} further rejections were omitted.", .{32 + 1 - rejections.len});
    defer allocator.free(marker);
    try std.testing.expectEqualStrings(marker, rejections[rejections.len - 1]);
}
