//! The pinned PlanStoreError value. A Zig error carries only its code, so a
//! store leaves the message and cause of a refused call in a caller's slot.
const std = @import("std");
const keys = @import("../keys.zig");
const plan = @import("../plan.zig");
const model = @import("model.zig");

const Writer = std.Io.Writer;

pub const PlanStoreFailure = struct {
    code: model.PlanStoreErrorCode,
    message: Message,
    /// Null for a rule the store checks itself. Never written to the wire.
    cause: ?anyerror = null,

    /// The slices belong to the plan passed to the refused call.
    pub const Message = union(enum) {
        contract,
        integrity,
        record_generation: Generation,
        record_base_digest: struct { plan_id: []const u8, base_digest: keys.StoredKey, digest: keys.StoredKey },
        record_node_generation: struct { plan_id: []const u8, node_id: []const u8, generation: u32 },
        append_empty: Generation,
        append_moved: Generation,
        append_diverged: []const u8,
        plan_row,
        node_row,
        stored_integrity,
        persistence,

        pub const Generation = struct { plan_id: []const u8, generation: u32 };

        pub fn format(message: Message, writer: *Writer) Writer.Error!void {
            try message.compose(Plain{ .writer = writer });
        }

        fn compose(message: Message, out: anytype) Writer.Error!void {
            switch (message) {
                .contract => try out.text("plan violates the persistence contract"),
                .integrity => try out.text("plan does not match its compiled integrity contract"),
                .record_generation => |found| {
                    try out.text("plan ");
                    try out.text(found.plan_id);
                    try out.print(" has generation {d}; record requires generation 0", .{found.generation});
                },
                .record_base_digest => |found| {
                    try out.text("plan ");
                    try out.text(found.plan_id);
                    try out.print(" has base digest {s}, but generation 0 digest is {s}", .{ &found.base_digest.text(), &found.digest.text() });
                },
                .record_node_generation => |found| {
                    try out.text("plan ");
                    try out.text(found.plan_id);
                    try out.text(" node ");
                    try out.text(found.node_id);
                    try out.print(" has generation {d}; record requires node generation 0", .{found.generation});
                },
                .append_empty => |found| {
                    try out.text("plan ");
                    try out.text(found.plan_id);
                    try out.print(" generation {d} has no nodes to append", .{found.generation});
                },
                .append_moved => |found| {
                    try out.text("plan ");
                    try out.text(found.plan_id);
                    try out.print(" was never recorded, or generation {d} was skipped or moved under the append", .{found.generation});
                },
                .append_diverged => |plan_id| {
                    try out.text("plan ");
                    try out.text(plan_id);
                    try out.text(" recorded plan's nodes diverge from the plan this append was grown from");
                },
                .plan_row => try out.text("could not decode flows_plans row"),
                .node_row => try out.text("could not decode flows_plan_nodes row"),
                .stored_integrity => try out.text("stored plan failed integrity verification"),
                .persistence => try out.text("plan persistence failed"),
            }
        }
    };

    pub fn err(failure: PlanStoreFailure) model.PlanStoreError {
        return switch (failure.code) {
            .invalid_plan => error.InvalidPlan,
            .constraint => error.Constraint,
            .decode_failed => error.DecodeFailed,
            .persistence_failed => error.PersistenceFailed,
        };
    }

    pub fn format(failure: PlanStoreFailure, writer: *Writer) Writer.Error!void {
        try writer.print("{s}: {f}", .{ model.PlanStoreErrorCode.tag, failure.message });
    }

    /// The pinned schema also encodes a driver cause. That value can name a
    /// database path, so the native wire form leaves it out.
    pub fn jsonStringify(failure: PlanStoreFailure, stream: *std.json.Stringify) Writer.Error!void {
        try stream.beginObject();
        try stream.objectField("_tag");
        try stream.write(model.PlanStoreErrorCode.tag);
        try stream.objectField("code");
        try stream.write(failure.code);
        try stream.objectField("message");
        try stream.beginWriteRaw();
        try stream.writer.writeByte('"');
        try failure.message.compose(Escaped{ .writer = stream.writer });
        try stream.writer.writeByte('"');
        stream.endWriteRaw();
        try stream.endObject();
    }
};

const Plain = struct {
    writer: *Writer,

    fn text(plain: Plain, bytes: []const u8) Writer.Error!void {
        try plain.writer.writeAll(bytes);
    }

    fn print(plain: Plain, comptime template: []const u8, args: anytype) Writer.Error!void {
        try plain.writer.print(template, args);
    }
};

const Escaped = struct {
    writer: *Writer,

    fn text(escaped: Escaped, bytes: []const u8) Writer.Error!void {
        try std.json.Stringify.encodeJsonStringChars(bytes, .{}, escaped.writer);
    }

    /// Templates and their arguments hold only digits, digests and plain ASCII.
    fn print(escaped: Escaped, comptime template: []const u8, args: anytype) Writer.Error!void {
        try escaped.writer.print(template, args);
    }
};

/// Each call replaces the slot, with null when it succeeds, is canceled or runs
/// out of memory. Concurrent callers need a copy of the store with its own slot.
pub const Diagnostics = struct {
    failure: ?PlanStoreFailure = null,

    pub fn refuse(diagnostics: *Diagnostics, failure: PlanStoreFailure) model.PlanStoreError {
        diagnostics.failure = failure;
        return failure.err();
    }

    /// A plan the compiler could not reproduce. The digest host's own failure
    /// is refused the same way, and stays visible as the cause.
    pub fn unverified(diagnostics: *Diagnostics, cause: plan.Error, code: enum { invalid_plan, decode_failed }) model.PlanStoreError {
        if (cause == error.OutOfMemory) return error.OutOfMemory;
        return diagnostics.refuse(switch (code) {
            .invalid_plan => .{ .code = .invalid_plan, .message = .integrity, .cause = cause },
            .decode_failed => .{ .code = .decode_failed, .message = .stored_integrity, .cause = cause },
        });
    }

    /// Describes an error that no step has reported. The snapshot store keeps
    /// no rows, so its corrupt state is always an integrity failure.
    pub fn settle(diagnostics: *Diagnostics, cause: model.PlanStoreError) model.PlanStoreError {
        const code = model.PlanStoreErrorCode.fromError(cause) orelse {
            diagnostics.failure = null;
            return cause;
        };
        if (diagnostics.failure != null) return cause;
        return diagnostics.refuse(.{ .code = code, .message = switch (code) {
            .invalid_plan => .integrity,
            .decode_failed => .stored_integrity,
            .constraint, .persistence_failed => .persistence,
        }, .cause = cause });
    }

    /// A call works on its own frame and reports once at its end, so callers
    /// that share a slot can overwrite a report but never change a result.
    pub fn report(diagnostics: *const Diagnostics, slot: ?*Diagnostics) void {
        if (slot) |out| out.* = diagnostics.*;
    }
};
