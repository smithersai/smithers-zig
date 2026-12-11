//! Read, propose, approve, and apply with an explicit dry-run report path.
const std = @import("std");
const common = @import("common.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const Read = struct { input: Json };
pub const Propose = struct { input: Json, context: Json };
pub const Approval = struct { input: Json, proposal: Json };
pub const Apply = struct { input: Json, proposal: Json };
pub const Report = struct { input: Json, proposal: Json, applied: ?Json, dry_run: bool };

pub const Options = struct {
    read: common.Member(Read),
    propose: common.Member(Propose),
    apply: common.Member(Apply),
    report: common.Member(Report),
    approval: ?common.Member(Approval) = null,
    dry_run: bool = false,
};

pub fn run(runtime: common.Runtime, input: Json, options: Options) Allocator.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, input, options);
    return result;
}

fn execute(arena: Allocator, io: std.Io, input: Json, options: Options) Allocator.Error!common.Exit {
    const context = try options.read.call(arena, io, .{ .input = input });
    if (context != .success) return context;
    const proposed = try options.propose.call(arena, io, .{ .input = input, .context = context.success });
    if (proposed != .success) return proposed;
    const proposal = proposed.success;
    var applied: ?Json = null;
    if (!options.dry_run) {
        if (options.approval) |approve| {
            const decision = try approve.call(arena, io, .{ .input = input, .proposal = proposal });
            if (decision != .success) return decision;
            if (!common.isString(decision.success, "approved")) {
                return .{ .schema_error = .{ .expected = "approved", .actual = decision.success } };
            }
        }
        const accepted = try options.apply.call(arena, io, .{ .input = input, .proposal = proposal });
        if (accepted != .success) return accepted;
        applied = accepted.success;
    }
    return options.report.call(arena, io, .{
        .input = input,
        .proposal = proposal,
        .applied = applied,
        .dry_run = options.dry_run,
    });
}

test "dry run bypasses approval and mutation and a denial refuses before apply" {
    const Case = struct {
        contacts: usize = 0,

        fn read(_: ?*anyopaque, _: Allocator, _: std.Io, request: Read) common.MemberError!common.Exit {
            return .{ .success = request.input };
        }
        fn propose(_: ?*anyopaque, _: Allocator, _: std.Io, request: Propose) common.MemberError!common.Exit {
            return .{ .success = request.context };
        }
        fn apply(ptr: ?*anyopaque, _: Allocator, _: std.Io, _: Apply) common.MemberError!common.Exit {
            const ctx: *@This() = @ptrCast(@alignCast(ptr.?));
            ctx.contacts += 1;
            return .{ .success = .null };
        }
        fn deny(ptr: ?*anyopaque, _: Allocator, _: std.Io, _: Approval) common.MemberError!common.Exit {
            const ctx: *@This() = @ptrCast(@alignCast(ptr.?));
            ctx.contacts += 1;
            return .{ .success = .{ .bool = true } };
        }
        fn report(_: ?*anyopaque, _: Allocator, _: std.Io, request: Report) common.MemberError!common.Exit {
            return .{ .success = .{ .bool = request.dry_run and request.applied == null } };
        }
    };
    var calls: Case = .{};
    const runtime: common.Runtime = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    var options: Options = .{
        .read = .{ .run = Case.read },
        .propose = .{ .run = Case.propose },
        .apply = .{ .context = &calls, .run = Case.apply },
        .report = .{ .run = Case.report },
        .approval = .{ .context = &calls, .run = Case.deny },
        .dry_run = true,
    };
    var dry = try run(runtime, .null, options);
    defer dry.deinit();
    try std.testing.expect(dry.exit.success.bool);
    try std.testing.expectEqual(@as(usize, 0), calls.contacts);
    options.dry_run = false;
    var denied = try run(runtime, .null, options);
    defer denied.deinit();
    try std.testing.expectEqualStrings("approved", denied.exit.schema_error.expected);
    try std.testing.expectEqual(@as(usize, 1), calls.contacts);
}
