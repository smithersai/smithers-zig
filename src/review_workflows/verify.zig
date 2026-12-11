//! Applies precomputed finding verdicts and classifies whole-review outcomes.
const std = @import("std");
const model = @import("model.zig");
const aggregate = @import("finalize.zig");
const Allocator = std.mem.Allocator;
const Error = model.Error;
const eql = std.mem.eql;

pub const Verification = union(enum) { decisions: []const model.FindingVerdict, failed: []const u8 };

pub fn verdict(review: model.RunOutput) model.Verdict {
    if (review.status != .success) return .incomplete;
    for (review.warnings) |warning| {
        if (eql(u8, warning.type, "verifier_error") or eql(u8, warning.type, "verifier_skipped") or
            eql(u8, warning.type, "verifier_incomplete")) return .incomplete;
    }
    for (review.comments) |comment| {
        if (@backingInt(comment.severity) <= @backingInt(model.block_severity)) return .fail;
    }
    return .pass;
}

pub fn markCap(arena: Allocator, review: model.RunOutput, requested: bool, limits: model.Limits) Error!model.RunOutput {
    if (!requested or review.comments.len <= model.max_verifiable_findings) return review;
    const message = try std.fmt.allocPrint(arena, "{d} findings exceeds the {d}-finding verification cap; findings are unverified.", .{ review.comments.len, model.max_verifiable_findings });
    return appendWarning(arena, review, .{ .type = "verifier_skipped", .message = message }, limits);
}

pub fn withNarratorWarning(arena: Allocator, review: model.RunOutput, failure: []const u8, limits: model.Limits) Error!model.RunOutput {
    if (failure.len == 0) return review;
    var output = try appendWarning(arena, review, .{ .type = "narrator_error", .message = failure }, limits);
    output.status = degrade(review.status);
    return output;
}

/// A verdict must be the only decision for its index. Missing and ambiguous
/// verdicts leave the finding and its severity intact.
pub fn apply(arena: Allocator, review: model.RunOutput, verification: Verification, limits: model.Limits) Error!model.RunOutput {
    const decisions = switch (verification) {
        .decisions => |recorded| recorded,
        .failed => |failure| {
            const detail = if (failure.len == 0) "Finding verification produced no output" else failure;
            const message = try std.fmt.allocPrint(arena, "coding/review: {s}; findings are unverified.", .{detail});
            var result = try appendWarning(arena, review, .{ .type = "verifier_error", .message = message }, limits);
            result.status = degrade(result.status);
            return result;
        },
    };
    if (review.comments.len > limits.max_findings or decisions.len > limits.max_findings or
        review.warnings.len > limits.max_warnings) return error.ReviewLimit;
    var scratch: std.heap.ArenaAllocator = .init(arena);
    defer scratch.deinit();
    const temporary = scratch.allocator();

    const changes = try temporary.alloc(Change, review.comments.len);
    @memset(changes, .{});
    for (decisions) |decision| {
        const index = position(decision.index, changes.len) orelse continue;
        changes[index].count += 1;
    }

    var log: aggregate.Warnings = .{ .arena = arena, .limits = limits };
    try log.items.appendSlice(arena, review.warnings);
    var dropped: usize = 0;
    for (decisions) |decision| {
        const index = position(decision.index, changes.len) orelse {
            const message = try std.fmt.allocPrint(temporary, "Verifier returned a verdict for unknown finding index {d}; ignored.", .{decision.index});
            try log.push(.{ .type = "verifier_unknown_index", .message = message });
            continue;
        };
        const change = &changes[index];
        if (change.count != 1) continue;
        const finding = review.comments[index];
        switch (decision.verdict) {
            .keep => {},
            .drop => {
                change.dropped = true;
                dropped += 1;
                const message = if (decision.reason.len > 0) decision.reason else "Finding refuted by the verification pass.";
                try log.push(.{ .file = finding.path, .type = "verifier_dropped", .message = message });
            },
            .demote => {
                const current = @backingInt(finding.severity);
                const requested = if (decision.severity) |severity| @backingInt(severity) else @as(u8, current) + 1;
                const next: model.Severity = @fromBackingInt(@intCast(@min(@max(current, requested), @backingInt(model.Severity.info))));
                change.severity = next;
                const message = if (decision.reason.len > 0) decision.reason else try std.fmt.allocPrint(temporary, "Finding demoted to {s} by the verification pass.", .{@tagName(next)});
                try log.push(.{ .file = finding.path, .type = "verifier_demoted", .message = message });
            },
        }
    }
    const kept = try arena.alloc(model.Comment, review.comments.len - dropped);
    var out: usize = 0;
    var incomplete = false;
    for (review.comments, changes, 0..) |finding, change, index| {
        if (change.count != 1) {
            incomplete = true;
            const message = if (change.count == 0)
                try std.fmt.allocPrint(temporary, "Verifier returned no verdict for finding index {d}; finding is unverified.", .{index})
            else
                try std.fmt.allocPrint(temporary, "Verifier returned {d} verdicts for finding index {d}; finding is unverified.", .{ change.count, index });
            try log.push(.{ .file = finding.path, .type = "verifier_incomplete", .message = message });
        }
        if (change.dropped) continue;
        kept[out] = finding;
        kept[out].severity = change.severity orelse finding.severity;
        out += 1;
    }
    var output = review;
    output.comments = kept;
    output.warnings = log.items.items;
    if (incomplete) output.status = degrade(review.status);
    if (output.summary) |*summary| summary.comments = @floatFromInt(kept.len);
    if (dropped > 0) {
        output.message = try std.fmt.allocPrint(arena, "{s} Verification dropped {d} finding{s}.", .{ review.message, dropped, if (dropped == 1) "" else "s" });
    }
    return output;
}

const Change = struct { count: usize = 0, dropped: bool = false, severity: ?model.Severity = null };

fn position(value: f64, count: usize) ?usize {
    if (!std.math.isFinite(value) or value < 0 or value >= @as(f64, @floatFromInt(count)) or @floor(value) != value)
        return null;
    return @intFromFloat(value);
}

fn degrade(status: model.RunStatus) model.RunStatus {
    return if (status == .success) .completed_with_warnings else status;
}

fn appendWarning(arena: Allocator, review: model.RunOutput, warning: model.Warning, limits: model.Limits) Error!model.RunOutput {
    if (review.warnings.len >= limits.max_warnings) return error.ReviewLimit;
    var log: aggregate.Warnings = .{ .arena = arena, .limits = limits };
    try log.items.appendSlice(arena, review.warnings);
    try log.push(warning);
    var output = review;
    output.warnings = log.items.items;
    return output;
}
