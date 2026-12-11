//! Offline review preparation, captured file outputs, and verified disposition.
const std = @import("std");
const model = @import("review_workflows/model.zig");
const aggregate = @import("review_workflows/finalize.zig");
const verification = @import("review_workflows/verify.zig");
const Allocator = std.mem.Allocator;

pub const Schema = model;
pub const Error = model.Error;
pub const Limits = model.Limits;
pub const Severity = model.Severity;
pub const ReviewComment = model.Comment;
pub const ReviewWarning = model.Warning;
pub const ReviewRunOutput = model.RunOutput;
pub const ReviewVerdict = model.Verdict;
pub const ReviewInput = model.Input;
pub const PreparedReview = model.Prepared;
pub const ReviewResult = model.ReviewResult;
pub const Verification = verification.Verification;
pub const applyFindingVerdicts = verification.apply;
pub const dedupeFindings = aggregate.dedupe;
pub const finalizeNativeReview = aggregate.native;
pub const mergeFileBatch = aggregate.mergeFileBatch;
pub const reviewVerdict = verification.verdict;
pub const rankSeverity = aggregate.rankSeverity;

pub const Reader = struct {
    context: ?*anyopaque = null,
    /// Loads an already captured preparation. Snapshot data live in the call arena.
    prepared: *const fn (?*anyopaque, Allocator, std.Io, ReviewInput) Error!PreparedReview,
    /// Reads a completed file step by its recorded ID. A missing output is data.
    outcome: *const fn (?*anyopaque, Allocator, std.Io, []const u8) Error!?model.AgentOutput,
};

pub const VerificationReader = struct {
    context: ?*anyopaque = null,
    /// Reads precomputed verdicts whose indices address this ordered finding list.
    read: *const fn (?*anyopaque, Allocator, std.Io, []const ReviewComment) Error!verification.Verification,
};

pub const Services = struct { reader: Reader, verifier: ?VerificationReader = null };
pub const Options = struct { limits: Limits = .{}, narrator_failure: []const u8 = "" };

pub const Report = struct {
    arena: std.heap.ArenaAllocator,
    target: model.Target,
    review: ReviewRunOutput,
    verdict: ReviewVerdict,

    pub fn deinit(report: *Report) void {
        report.arena.deinit();
        report.* = undefined;
    }
};

/// Reviews an immutable snapshot using persisted inputs only.
pub fn run(allocator: Allocator, io: std.Io, services: Services, input: ReviewInput, options: Options) Error!Report {
    if (!std.math.isFinite(input.timeout) or input.timeout < 1) return error.InvalidSchema;
    try io.checkCancel();
    var memory: std.heap.ArenaAllocator = .init(allocator);
    errdefer memory.deinit();
    const arena = memory.allocator();
    const prepared = try services.reader.prepared(services.reader.context, arena, io, input);
    const files = if (prepared.prompt.shouldReview and input.runReview) prepared.prompt.files else &.{};
    if (files.len > options.limits.max_files) return error.ReviewLimit;
    const outcomes = try arena.alloc(model.FileOutcome, files.len);
    for (files, outcomes) |file, *result| {
        try io.checkCancel();
        result.* = .{ .fileId = file.id, .output = services.reader.outcome(services.reader.context, arena, io, file.id) catch |err| switch (err) {
            error.ChangeSetUnreadable => .{ .status = .failed, .message = @errorName(err) },
            else => return err,
        } };
    }
    var review = try aggregate.native(arena, io, input, prepared.prompt, prepared.preview, outcomes, options.limits);
    review = try verification.markCap(arena, review, input.verify, options.limits);
    if (input.verify and review.comments.len > 0 and review.comments.len <= model.max_verifiable_findings) {
        const observed: verification.Verification = if (services.verifier) |verifier|
            verifier.read(verifier.context, arena, io, review.comments) catch |err| switch (err) {
                error.InvalidSchema, error.ChangeSetUnreadable => .{ .failed = @errorName(err) },
                else => return err,
            }
        else
            .{ .failed = "" };
        review = try verification.apply(arena, review, observed, options.limits);
    }
    review = try verification.withNarratorWarning(arena, review, options.narrator_failure, options.limits);
    return .{ .arena = memory, .target = prepared.target, .review = review, .verdict = verification.verdict(review) };
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("review_workflows/conformance.zig");
}
