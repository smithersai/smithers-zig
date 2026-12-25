//! The versioned rewind record that startup recovery resumes from.
const std = @import("std");
const journal = @import("../journal.zig");
const compensation = @import("compensation.zig");
const wire = @import("wire.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Phase = enum {
    audit_written,
    preflight_complete,
    compensated,
    archive_committed,
    completed,
    rolled_back,
    terminal_failure,
};

/// The status a rewind found, and gives back when nothing was committed.
pub const RestStatus = enum { pending, suspended };

pub const ChildWarning = struct {
    child_run_id: journal.RunId,
    parent_seq: journal.Seq,
    reason: []const u8,
};

pub const Detail = struct {
    phase: Phase = .audit_written,
    original_status: RestStatus,
    suffix_count: u64 = 0,
    suffix_tail_seq: ?journal.Seq = null,
    /// The history generation read under the claim. The archive commit writes
    /// its rows with this number, which makes them proof of this commit.
    generation: ?u64 = null,
    target_change_id: ?[]const u8 = null,
    target_operation_id: ?[]const u8 = null,
    compensation: ?compensation.Result = null,
    warnings: []const ChildWarning = &.{},
    cancelled_children: []const journal.RunId = &.{},
    /// Children planned for cancellation that are not cancelled yet.
    pending_children: ?[]const journal.RunId = null,
    failure: ?[]const u8 = null,
    rollback_failure: ?[]const u8 = null,

    pub fn toJson(detail: Detail, arena: Allocator) Allocator.Error!Json {
        var fields: wire.Builder = .{ .arena = arena };
        try fields.number("version", 1);
        try fields.text("phase", @tagName(detail.phase));
        try fields.text("originalStatus", @tagName(detail.original_status));
        try fields.number("suffixCount", detail.suffix_count);
        try fields.number("suffixTailSeq", detail.suffix_tail_seq);
        try fields.number("generation", detail.generation);
        try fields.text("targetChangeId", detail.target_change_id);
        try fields.text("targetOperationId", detail.target_operation_id);
        if (detail.compensation) |result| try fields.put("compensation", try result.toJson(arena));
        var warnings: std.json.Array = .init(arena);
        for (detail.warnings) |warning| {
            var item: wire.Builder = .{ .arena = arena };
            try item.text("childRunId", warning.child_run_id);
            try item.number("parentSeq", warning.parent_seq);
            try item.text("reason", warning.reason);
            try warnings.append(item.build());
        }
        try fields.put("warnings", .{ .array = warnings });
        try fields.texts("cancelledChildren", detail.cancelled_children);
        if (detail.pending_children) |children| try fields.texts("pendingChildren", children);
        try fields.text("failure", detail.failure);
        try fields.text("rollbackFailure", detail.rollback_failure);
        return fields.build();
    }

    /// The result borrows `value` and keeps its lists in `arena`.
    pub fn fromJson(arena: Allocator, value: ?Json) wire.DecodeError!Detail {
        const fields: wire.Reader = try .init(value);
        if (try fields.integer("version") != 1) return error.Malformed;
        const list = fields.raw("warnings") orelse return error.Malformed;
        if (list != .array) return error.Malformed;
        const warnings = try arena.alloc(ChildWarning, list.array.items.len);
        for (warnings, list.array.items) |*warning, item| {
            const members: wire.Reader = try .init(item);
            warning.* = .{
                .child_run_id = try wire.required(try members.identifier("childRunId")),
                .parent_seq = try wire.required(try members.integer("parentSeq")),
                .reason = try wire.required(try members.string("reason")),
            };
        }
        return .{
            .phase = try wire.required(try fields.literal(Phase, "phase")),
            .original_status = try wire.required(try fields.literal(RestStatus, "originalStatus")),
            .suffix_count = try wire.required(try fields.integer("suffixCount")),
            .suffix_tail_seq = try fields.integer("suffixTailSeq"),
            .generation = try fields.integer("generation"),
            .target_change_id = try fields.identifier("targetChangeId"),
            .target_operation_id = try fields.identifier("targetOperationId"),
            .compensation = if (fields.raw("compensation")) |result| try .fromJson(arena, result) else null,
            .warnings = warnings,
            .cancelled_children = try wire.required(try fields.names(arena, "cancelledChildren")),
            .pending_children = try fields.names(arena, "pendingChildren"),
            .failure = try fields.string("failure"),
            .rollback_failure = try fields.string("rollbackFailure"),
        };
    }
};
