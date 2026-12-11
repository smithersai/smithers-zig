//! Apply the native fixed-case and exact scorer contracts to admission fixtures.
const std = @import("std");
const crypto = @import("../crypto.zig");
const evals = @import("../evals.zig");
const scorers = @import("../scorers.zig");
const validator = @import("validator.zig");

pub const Error = validator.Error || scorers.Error || error{InvalidAuthoringCase};

pub const Grade = struct {
    report: validator.Report,
    score: ?f64,

    pub fn deinit(result: *Grade) void {
        result.report.deinit();
        result.* = undefined;
    }
};

/// A case input is JSONL text and its expected value is a boolean acceptance
/// label. A failed import service leaves the case ungraded.
pub fn grade(
    allocator: std.mem.Allocator,
    io: std.Io,
    digest: crypto.Digest,
    imports: validator.ImportCheck,
    case: evals.Case,
    limits: validator.Limits,
) Error!Grade {
    const expected = case.expected orelse return error.InvalidAuthoringCase;
    if (expected != .bool or case.input != .string) return error.InvalidAuthoringCase;
    var report = try validator.validateDataset(allocator, io, imports, case.input.string, limits);
    errdefer report.deinit();
    if (report.verdict == .unavailable) return .{ .report = report, .score = null };
    const scorer = try scorers.exact(allocator, digest);
    var evaluated = try scorer.score(allocator, io, .{
        .input = .null,
        .output = .{ .string = label(report.isValid()) },
        .ground_truth = .{ .string = label(expected.bool) },
    });
    defer evaluated.deinit();
    if (evaluated.outcome != .scored) return error.InvalidScore;
    return .{ .report = report, .score = evaluated.outcome.scored.score };
}

fn label(valid: bool) []const u8 {
    return if (valid) "accepted" else "rejected";
}
