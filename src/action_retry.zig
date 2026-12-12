//! The Action.retry combinator with an explicit attempt and ordinal scope.
const std = @import("std");
const ordinal = @import("action_ordinals.zig");
const identity = @import("step_identity.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Attempt = struct {
    number: u64,
    slot: *ordinal.OrdinalSlot,

    pub fn ordinals(attempt: Attempt) identity.Ordinals {
        return attempt.slot.ordinals();
    }
};

pub fn Outcome(comptime Success: type, comptime Failure: type) type {
    return union(enum) { success: Success, failure: Failure };
}

pub fn Work(comptime Success: type, comptime Failure: type) type {
    return struct {
        context: ?*anyopaque,
        execute: *const fn (?*anyopaque, Allocator, Io, Attempt) anyerror!Outcome(Success, Failure),
    };
}

pub fn Options(comptime Failure: type) type {
    return struct {
        times: ?u64 = null,
        while_failure: ?Predicate = null,
        until_failure: ?Predicate = null,

        pub const Predicate = struct {
            context: ?*anyopaque,
            test_failure: *const fn (?*anyopaque, Allocator, Io, Failure) anyerror!bool,
        };

        fn continues(options: @This(), allocator: Allocator, io: Io, failure: Failure, attempt: u64) anyerror!bool {
            if (options.while_failure) |predicate| {
                if (!try predicate.test_failure(predicate.context, allocator, io, failure)) return false;
            }
            if (options.until_failure) |predicate| {
                if (try predicate.test_failure(predicate.context, allocator, io, failure)) return false;
            }
            return if (options.times) |limit| attempt <= limit else true;
        }
    };
}

/// The outermost call uses a fresh sequence. Nested calls use its sequence
/// and the enclosing attempt's slot. A work callback joins its children
/// before returning. Only the typed failure result enters the retry policy.
pub fn retry(
    comptime Success: type,
    comptime Failure: type,
    sequence: *ordinal.Sequence,
    enclosing: ?*ordinal.OrdinalSlot,
    work: Work(Success, Failure),
    options: Options(Failure),
) anyerror!Outcome(Success, Failure) {
    var slot = try ordinal.OrdinalSlot.init(sequence, enclosing);
    const result = run(Success, Failure, sequence.allocator, sequence.io, &slot, work, options);
    try slot.finish();
    return result;
}

fn run(
    comptime Success: type,
    comptime Failure: type,
    allocator: Allocator,
    io: Io,
    slot: *ordinal.OrdinalSlot,
    work: Work(Success, Failure),
    options: Options(Failure),
) anyerror!Outcome(Success, Failure) {
    while (true) {
        try io.checkCancel();
        const attempt = try slot.beginAttempt();
        const result = try work.execute(work.context, allocator, io, .{ .number = attempt, .slot = slot });
        if (result == .success) return result;
        if (!try options.continues(allocator, io, result.failure, attempt)) return result;
    }
}

test "action retry drives typed failures with ordered predicates and leaves the final failure intact" {
    const Fixture = struct {
        calls: u64 = 0,
        effects: [8]u8 = undefined,
        effects_len: usize = 0,

        fn allocate(pointer: ?*anyopaque, _: Allocator, _: []const u8) identity.IdentityError!u64 {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.calls += 1;
            return fixture.calls;
        }

        fn work(pointer: ?*anyopaque, allocator: Allocator, _: Io, attempt: Attempt) anyerror!Outcome(void, u64) {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            const service = attempt.ordinals();
            const first = try service.next(service.context, allocator, "operation");
            try std.testing.expectEqual(1, first);
            fixture.effects[fixture.effects_len] = 'a';
            fixture.effects_len += 1;
            return .{ .failure = attempt.number };
        }

        fn keep(pointer: ?*anyopaque, _: Allocator, _: Io, _: u64) anyerror!bool {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.effects[fixture.effects_len] = 'w';
            fixture.effects_len += 1;
            return true;
        }

        fn stop(pointer: ?*anyopaque, _: Allocator, _: Io, _: u64) anyerror!bool {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.effects[fixture.effects_len] = 'u';
            fixture.effects_len += 1;
            return false;
        }
    };
    var fixture: Fixture = .{};
    var sequence = ordinal.Sequence.init(std.testing.allocator, std.testing.io, .{ .context = &fixture, .next = Fixture.allocate });
    defer sequence.deinit() catch |err| std.log.err("closing typed retry fixture: {t}", .{err});
    const result = try retry(void, u64, &sequence, null, .{ .context = &fixture, .execute = Fixture.work }, .{
        .times = 1,
        .while_failure = .{ .context = &fixture, .test_failure = Fixture.keep },
        .until_failure = .{ .context = &fixture, .test_failure = Fixture.stop },
    });
    try std.testing.expect(result == .failure);
    try std.testing.expectEqual(2, result.failure);
    try std.testing.expectEqual(1, fixture.calls);
    try std.testing.expectEqualStrings("awuawu", fixture.effects[0..fixture.effects_len]);
}

test "a nested ordinal context returns its progress after a defect without retrying it" {
    const Fixture = struct {
        sequence: *ordinal.Sequence,
        counter: u64 = 0,
        defects: u64 = 0,

        fn allocate(pointer: ?*anyopaque, _: Allocator, _: []const u8) identity.IdentityError!u64 {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.counter += 1;
            return fixture.counter;
        }

        fn outer(pointer: ?*anyopaque, allocator: Allocator, _: Io, attempt: Attempt) anyerror!Outcome(u64, void) {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            try std.testing.expectEqual(1, try attempt.slot.nextOrdinal(allocator, "operation"));
            try std.testing.expectError(error.BrokenFixture, retry(void, void, fixture.sequence, attempt.slot, .{ .context = fixture, .execute = inner }, .{}));
            return .{ .success = try attempt.slot.nextOrdinal(allocator, "operation") };
        }

        fn inner(pointer: ?*anyopaque, allocator: Allocator, _: Io, attempt: Attempt) anyerror!Outcome(void, void) {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.defects += 1;
            try std.testing.expectEqual(1, attempt.number);
            try std.testing.expectEqual(2, try attempt.slot.nextOrdinal(allocator, "operation"));
            return error.BrokenFixture;
        }
    };
    var sequence: ordinal.Sequence = undefined;
    var fixture: Fixture = .{ .sequence = &sequence };
    sequence = ordinal.Sequence.init(std.testing.allocator, std.testing.io, .{ .context = &fixture, .next = Fixture.allocate });
    defer sequence.deinit() catch |err| std.log.err("closing nested retry fixture: {t}", .{err});
    const result = try retry(u64, void, &sequence, null, .{ .context = &fixture, .execute = Fixture.outer }, .{});
    try std.testing.expect(result == .success);
    try std.testing.expectEqual(3, result.success);
    try std.testing.expectEqual(1, fixture.defects);
    try std.testing.expectError(error.InvalidIdentity, ordinal.OrdinalSlot.init(&sequence, null));
}
