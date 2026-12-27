//! Native Smithers pattern operations and data-only round decisions.
const std = @import("std");
const canonical = @import("canonical.zig");
const crypto = @import("crypto.zig");
const common = @import("patterns/common.zig");
const fanout = @import("patterns/fanout.zig");

pub const PatternError = common.PatternError;
pub const PatternErrorCode = common.PatternErrorCode;
pub const Member = common.Member;
pub const MemberError = common.MemberError;
pub const Exit = common.Exit;
pub const Runtime = common.Runtime;
pub const Run = common.Run;
pub const accepted = common.accepted;

pub const Bounded = fanout.Bounded;
pub const Quarantine = fanout.Quarantine;
pub const FanoutMember = fanout.Member;
pub const Priority = fanout.Priority;
pub const Burndown = @import("patterns/burndown.zig");
pub const CheckSuite = @import("patterns/check_suite.zig");
pub const Debate = @import("patterns/debate.zig");
pub const DelegationChain = @import("patterns/delegation_chain.zig");
pub const DriftDetector = @import("patterns/drift_detector.zig");
pub const Escalation = @import("patterns/escalation.zig");
pub const Intervene = @import("patterns/intervene.zig");
pub const Kanban = @import("patterns/kanban.zig");
pub const MapReduce = @import("patterns/map_reduce.zig");
pub const MergeQueue = @import("patterns/merge_queue.zig");
pub const Optimizer = @import("patterns/optimizer.zig");
pub const Panel = @import("patterns/panel.zig");
pub const Recursion = @import("patterns/recursion.zig");
pub const Stall = @import("patterns/stall.zig");
pub const ReviewLoop = @import("patterns/review_loop.zig");
pub const Runbook = @import("patterns/runbook.zig");
pub const Saga = @import("patterns/saga.zig");
pub const ScanFixVerify = @import("patterns/scan_fix_verify.zig");
pub const Sidecar = @import("patterns/sidecar.zig");
pub const Supervisor = @import("patterns/supervisor.zig");
pub const Trellis = @import("patterns/trellis.zig");
pub const TrellisFlow = @import("patterns/trellis_flow.zig");

/// SHA-256 of RFC 8785 JSON, with a missing fingerprint for unrepresentable values.
pub const canonical_fingerprint: Stall.Fingerprint = .{ .digest = fingerprint };

fn fingerprint(_: ?*anyopaque, arena: common.Allocator, value: common.Json) common.Allocator.Error!?[64]u8 {
    const bytes = canonical.serialize(arena, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    defer arena.free(bytes);
    return crypto.Digest.standard.digest(bytes) catch return null;
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("patterns/conformance.zig");
    _ = @import("patterns/scheduling_test.zig");
}

test "stall observation compares sorted check sets and chooses tree before output" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const policy: Stall.Policy = .{ .rounds = 2, .on = .park };
    const first = try Stall.observe(allocator, canonical_fingerprint, policy, .{}, .{
        .tree = "tree",
        .checks = &.{ "beta", "alpha", "alpha" },
        .output = .null,
    });
    try std.testing.expectEqual(null, first.stalled);
    const next = try Stall.observe(allocator, canonical_fingerprint, policy, first.state, .{
        .tree = "tree",
        .checks = &.{ "alpha", "beta" },
        .output = .null,
    });
    const verdict = next.stalled.?;
    try std.testing.expectEqual(Stall.Signal.tree, verdict.signal);
    try std.testing.expectEqual(Stall.On.park, verdict.on);
    try std.testing.expectEqual(@as(usize, 2), next.state.checks.?.rounds);
    try std.testing.expectEqual(@as(usize, 2), next.state.output.?.rounds);
    const reset = try Stall.observe(allocator, canonical_fingerprint, policy, next.state, .{
        .checks = &.{},
        .output = .{ .float = std.math.inf(f64) },
    });
    try std.testing.expectEqual(Stall.State{}, reset.state);
}

test "review approves before a stall and final rejection exhausts before observing" {
    const Case = struct {
        fn produce(_: ?*anyopaque, _: common.Allocator, _: std.Io, input: common.Json) MemberError!Exit {
            return .{ .success = input };
        }
        fn review(ptr: ?*anyopaque, _: common.Allocator, _: std.Io, req: ReviewLoop.Review) MemberError!Exit {
            return .{ .success = .{ .bool = ptr != null and req.round == 2 } };
        }
        fn revise(_: ?*anyopaque, _: common.Allocator, _: std.Io, req: ReviewLoop.Revise) MemberError!Exit {
            return .{ .success = req.output };
        }
    };
    const runtime: Runtime = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    var marker: u8 = 1;
    var options: ReviewLoop.Options = .{
        .produce = .{ .run = Case.produce },
        .review = .{ .context = &marker, .run = Case.review },
        .revise = .{ .run = Case.revise },
        .max_rounds = 3,
        .stall = .{ .policy = .{ .rounds = 2, .on = .escalate } },
    };
    var approved = try ReviewLoop.run(runtime, canonical_fingerprint, .null, options);
    defer approved.deinit();
    try std.testing.expectEqualStrings("Approved", approved.exit.success.object.get("_tag").?.string);
    options.review.context = null;
    var stalled = try ReviewLoop.run(runtime, canonical_fingerprint, .null, options);
    defer stalled.deinit();
    try std.testing.expectEqual(PatternErrorCode.stalled, stalled.exit.pattern_error.code);
    options.max_rounds = 2;
    var exhausted = try ReviewLoop.run(runtime, canonical_fingerprint, .null, options);
    defer exhausted.deinit();
    try std.testing.expectEqualStrings("Exhausted", exhausted.exit.success.object.get("_tag").?.string);
}
