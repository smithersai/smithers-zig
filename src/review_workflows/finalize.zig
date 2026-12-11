//! File-scoped review aggregation, normalization, duplicate removal, and coverage.
const std = @import("std");
const model = @import("model.zig");
const text = @import("text.zig");
const anchor = @import("anchor.zig");
const ordering = @import("../capability/resource.zig");
const Allocator = std.mem.Allocator;
const Error = model.Error;
const eql = std.mem.eql;

pub const Deduped = struct { comments: []model.Comment, dropped: usize };

pub fn rankSeverity(severity: []const u8) u8 {
    return @backingInt(std.meta.stringToEnum(model.Severity, severity) orelse .minor);
}

/// The returned array borrows the selected comments' text.
pub fn dedupe(arena: Allocator, io: std.Io, comments: []const model.Comment, limits: model.Limits) Error!Deduped {
    if (comments.len > limits.max_findings) return error.ReviewLimit;
    var memory: std.heap.ArenaAllocator = .init(arena);
    defer memory.deinit();
    const scratch = memory.allocator();
    const kept = try arena.alloc(model.Comment, comments.len);
    errdefer arena.free(kept);
    const keys = try scratch.alloc([]const u21, comments.len);
    var used: usize = 0;
    var dropped: usize = 0;
    var budget = limits.max_edit_cells;
    for (comments) |comment| {
        try io.checkCancel();
        try model.isText(comment.content, limits.max_text_bytes);
        const key = try text.key(scratch, comment.content);
        const duplicate: ?usize = for (kept[0..used], keys[0..used], 0..) |prior, previous, index| {
            if (budget == 0) return error.ReviewLimit;
            budget -= 1;
            if (!eql(u8, prior.path, comment.path) or prior.startLine > comment.endLine or comment.startLine > prior.endLine)
                continue;
            const same = if (key.len == 0 or previous.len == 0)
                eql(u8, text.trim(comment.content), text.trim(prior.content))
            else
                try text.near(arena, &budget, key, previous);
            if (same) break index;
        } else null;
        if (duplicate) |index| {
            dropped += 1;
            if (@backingInt(comment.severity) < @backingInt(kept[index].severity)) {
                kept[index] = comment;
                keys[index] = key;
            }
        } else {
            kept[used] = comment;
            keys[used] = key;
            used += 1;
        }
    }
    const output = try arena.realloc(kept, used);
    return .{ .comments = output, .dropped = dropped };
}

pub fn mergeFileBatch(arena: Allocator, previous: []const model.FileOutcome, batch: []const model.FileOutcome) Error![]const model.FileOutcome {
    const merged = try std.mem.concat(arena, model.FileOutcome, &.{ previous, batch });
    std.mem.sort(model.FileOutcome, merged[previous.len..], {}, fileLess);
    return merged;
}

fn fileLess(_: void, left: model.FileOutcome, right: model.FileOutcome) bool {
    return ordering.utf16Order(left.fileId, right.fileId) == .lt;
}

/// Finalize only against the captured preparation. Outputs identify files by
/// step ID and cannot substitute their own path or diff for anchoring.
pub fn native(
    arena: Allocator,
    io: std.Io,
    input: model.Input,
    prepared: model.Prompt,
    preview: model.Preview,
    outcomes: []const model.FileOutcome,
    limits: model.Limits,
) Error!model.RunOutput {
    if (!std.math.isFinite(prepared.reviewableFiles) or prepared.reviewableFiles < 0) return error.InvalidSchema;
    if (prepared.files.len > limits.max_files or preview.entries.len > limits.max_files or outcomes.len > limits.max_files)
        return error.ReviewLimit;
    var log: Warnings = .{ .arena = arena, .limits = limits };
    for (prepared.warnings) |warning| try log.push(warning);
    if (!prepared.shouldReview or !input.runReview) {
        const message = if (prepared.message.len > 0) prepared.message else "Review skipped.";
        try model.isText(message, limits.max_text_bytes);
        return .{ .status = .skipped, .ok = true, .message = try arena.dupe(u8, message), .warnings = log.items.items };
    }

    var memory: std.heap.ArenaAllocator = .init(arena);
    defer memory.deinit();
    const scratch = memory.allocator();
    var by_id: std.StringHashMapUnmanaged(?model.AgentOutput) = .empty;
    for (outcomes) |answer| {
        try model.isText(answer.fileId, limits.max_text_bytes);
        try by_id.put(scratch, answer.fileId, answer.output);
    }
    var paths: std.StringHashMapUnmanaged(void) = .empty;
    for (preview.entries) |entry| {
        if (!entry.willReview) continue;
        try model.isText(entry.path, limits.max_text_bytes);
        try paths.put(scratch, entry.path, {});
    }

    var truncated: usize = 0;
    for (prepared.files) |file| {
        try io.checkCancel();
        try model.isText(file.id, limits.max_text_bytes);
        try model.isText(file.path, limits.max_text_bytes);
        if (file.diff.len > limits.max_diff_bytes) return error.ReviewLimit;
        const length = std.unicode.calcUtf16LeLen(file.diff) catch return error.InvalidDiff;
        if (length <= model.diff_limit) continue;
        truncated += 1;
        const message = try std.fmt.allocPrint(scratch, "File review prompt was truncated at {d} of {d} diff characters; characters {d}-{d} were not reviewed.", .{ model.diff_limit, length, model.diff_limit + 1, length });
        try log.push(.{ .file = file.path, .type = "diff_truncated", .message = message });
    }
    if (@as(f64, @floatFromInt(truncated)) > prepared.reviewableFiles) return error.InvalidSchema;

    var comments: std.ArrayList(model.Comment) = .empty;
    var failed: usize = 0;
    var dropped: usize = 0;
    var considered: usize = 0;
    var comparisons = limits.max_anchor_comparisons;
    for (prepared.files) |file| {
        try io.checkCancel();
        const answer = (by_id.get(file.id) orelse null) orelse {
            failed += 1;
            try log.push(.{ .file = file.path, .type = "subtask_error", .message = "Native Smithers file review did not produce output." });
            continue;
        };
        const message = text.trim(answer.message);
        if (answer.status != .success) {
            const fault = answer.status == .failed or answer.status == .completed_with_errors;
            if (answer.status == .failed) failed += 1;
            try log.push(.{
                .file = file.path,
                .type = if (fault) "subtask_error" else "subtask_warning",
                .message = if (message.len > 0) message else switch (answer.status) {
                    .failed => "Native Smithers file review failed.",
                    .completed_with_errors => "Native Smithers file review completed with errors.",
                    .completed_with_warnings => "Native Smithers file review completed with warnings.",
                    .success => unreachable,
                },
            });
        }
        for (answer.warnings) |warning| try log.push(warning);
        if (answer.comments.len > limits.max_findings - considered) return error.ReviewLimit;
        considered += answer.comments.len;
        var file_memory: std.heap.ArenaAllocator = .init(arena);
        defer file_memory.deinit();
        var diff: ?anchor.Diff = null;
        for (answer.comments) |comment| {
            try model.isText(comment.path, limits.max_text_bytes);
            const path = text.trim(comment.path);
            if (path.len > 0 and !eql(u8, path, file.path)) {
                const warning = try std.fmt.allocPrint(file_memory.allocator(), "Dropped comment targeting {s} from review of {s}.", .{ path, file.path });
                try log.push(.{ .file = file.path, .type = "out_of_scope_comment", .message = warning });
                continue;
            }
            if (text.trim(comment.content).len == 0 or !paths.contains(file.path)) {
                dropped += 1;
                continue;
            }
            if (diff == null) diff = try anchor.Diff.parse(file_memory.allocator(), file.diff);
            const normalized = try normalize(arena, comment, file.path, limits);
            try comments.append(arena, try diff.?.finding(arena, &comparisons, normalized));
        }
    }
    if (dropped > 0) {
        const warning = try std.fmt.allocPrint(scratch, "Dropped {d} comment(s) outside the reviewable file set.", .{dropped});
        try log.push(.{ .type = "out_of_scope_comment", .message = warning });
    }
    const cleaned = try dedupe(arena, io, comments.items, limits);
    if (cleaned.dropped > 0) {
        const warning = try std.fmt.allocPrint(scratch, "Dropped {d} duplicate comment(s); kept the highest-severity copy.", .{cleaned.dropped});
        try log.push(.{ .type = "duplicate_comment", .message = warning });
    }
    std.mem.sort(model.Comment, cleaned.comments, {}, commentLess);

    const status: model.RunStatus = if (failed >= prepared.files.len)
        .failed
    else if (log.items.items.len > 0)
        .completed_with_warnings
    else
        .success;
    const summary: model.Summary = .{
        .filesReviewed = prepared.reviewableFiles - @as(f64, @floatFromInt(truncated)),
        .comments = @floatFromInt(cleaned.comments.len),
    };
    const message = if (status == .failed)
        try std.fmt.allocPrint(arena, "All {d} file review(s) failed.", .{prepared.files.len})
    else if (truncated > 0)
        try std.fmt.allocPrint(arena, "Review incomplete: {d} file diff(s) truncated; {d} comment(s). See diagnostics.", .{ truncated, cleaned.comments.len })
    else if (cleaned.comments.len > 0)
        try std.fmt.allocPrint(arena, "Reviewed {d} file(s) and produced {d} comment(s).", .{ prepared.reviewableFiles, cleaned.comments.len })
    else if (status == .completed_with_warnings)
        "No comments generated. Review completed with warnings; see diagnostics."
    else
        "No comments generated. Looks good to me.";
    return .{
        .status = status,
        .ok = status != .failed,
        .message = message,
        .summary = summary,
        .comments = cleaned.comments,
        .warnings = log.items.items,
        .@"error" = if (status == .failed) "Native Smithers review failed." else "",
    };
}

fn normalize(arena: Allocator, comment: model.Comment, path: []const u8, limits: model.Limits) Error!model.Comment {
    if (!std.math.isFinite(comment.startLine) or !std.math.isFinite(comment.endLine)) return error.InvalidSchema;
    const start = @max(0, comment.startLine);
    var output = comment;
    output.path = try arena.dupe(u8, path);
    output.startLine = start;
    output.endLine = @max(start, comment.endLine);
    inline for (.{ "content", "suggestionCode", "existingCode", "thinking" }) |field| {
        const input = @field(comment, field);
        try model.isText(input, limits.max_text_bytes);
        @field(output, field) = try arena.dupe(u8, text.trim(input));
    }
    return output;
}

fn commentLess(_: void, left: model.Comment, right: model.Comment) bool {
    if (left.severity != right.severity) return @backingInt(left.severity) < @backingInt(right.severity);
    switch (ordering.utf16Order(left.path, right.path)) {
        .lt => return true,
        .gt => return false,
        .eq => return left.startLine < right.startLine,
    }
}

pub const Warnings = struct {
    arena: Allocator,
    limits: model.Limits,
    items: std.ArrayList(model.Warning) = .empty,

    pub fn push(log: *Warnings, warning: model.Warning) Error!void {
        if (log.items.items.len >= log.limits.max_warnings) return error.ReviewLimit;
        try model.isText(warning.file, log.limits.max_text_bytes);
        try model.isText(warning.type, log.limits.max_text_bytes);
        try model.isText(warning.message, log.limits.max_text_bytes);
        try log.items.append(log.arena, .{
            .file = try log.arena.dupe(u8, warning.file),
            .type = try log.arena.dupe(u8, warning.type),
            .message = try log.arena.dupe(u8, warning.message),
        });
    }
};
