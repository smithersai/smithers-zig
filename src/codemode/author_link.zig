//! Bridges the typed author seat into a capability-checked Chain entry.
const std = @import("std");
const author = @import("author.zig");
const script = @import("author_script.zig");
const catalog = @import("catalog.zig");
const runner = @import("runner.zig");
const crypto = @import("../crypto.zig");
const fields = @import("../journal/action_fact_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Selection = union(enum) {
    script: runner.Script,
    shape: script.Rejection,
    failure: author.AuthorError,
};

/// The calling host supplies the stable prefix and author port. The Chain
/// catalog consumes this entry with the pinned model capability claim.
pub const Entry = struct {
    allocator: Allocator,
    prefix: []const u8,
    digester: crypto.Digest,
    declaration_digest: [64]u8,
    seat: author.Service,

    pub fn init(allocator: Allocator, prefix: []const u8, digester: crypto.Digest, seat: author.Service) runner.ScriptFailure!Entry {
        if (prefix.len > author.max_output_bytes) return error.ResourceLimit;
        if (!std.unicode.utf8ValidateSlice(prefix)) return error.InvalidOutcome;
        const digest = author.declaration.digest(digester) catch return error.InvalidOutcome;
        return .{
            .allocator = allocator,
            .prefix = try allocator.dupe(u8, prefix),
            .digester = digester,
            .declaration_digest = digest,
            .seat = seat,
        };
    }

    pub fn deinit(entry: *Entry) void {
        entry.allocator.free(entry.prefix);
        entry.* = undefined;
    }

    pub fn declaration(entry: *Entry) catalog.Entry {
        return .{
            .name = author.declaration.name,
            .description = author.declaration.description,
            .capabilities = &.{author.declaration.capability},
            .digest = &entry.declaration_digest,
            .context = entry,
            .invoke = invoke,
        };
    }

    /// Direct authoring is for a trusted caller who already holds the model
    /// capability. Script calls enter through the catalog declaration instead.
    pub fn select(entry: *const Entry, arena: Allocator, io: Io, payload: std.json.Value) runner.ScriptFailure!Selection {
        return entry.selectAt(arena, io, payload, null);
    }

    pub fn selectAt(entry: *const Entry, arena: Allocator, io: Io, payload: std.json.Value, slot: ?catalog.CallSlot) runner.ScriptFailure!Selection {
        const context = try author.contextOf(arena, payload);
        const answer = try entry.seat.run(arena, io, .{ .prefix = entry.prefix, .context = context, .slot = slot });
        return switch (answer) {
            .failure => |failure| .{ .failure = failure },
            .output => |text| switch (try script.extract(arena, entry.digester, text)) {
                .extracted => |program| .{ .script = program },
                .rejected => |reason| .{ .shape = reason },
            },
        };
    }

    fn invoke(context: ?*anyopaque, arena: Allocator, io: Io, payload: std.json.Value, slot: catalog.CallSlot) runner.ScriptFailure!catalog.Result {
        const entry: *const Entry = @ptrCast(@alignCast(context orelse return error.ToolFailed));
        return switch (try entry.selectAt(arena, io, payload, slot)) {
            .script => |program| .{ .value = try fields.record(arena, &.{
                .{ "text", fields.text(program.text) },
                .{ "digest", fields.text(try arena.dupe(u8, &program.digest)) },
            }) },
            .shape => |reason| .{ .failure = .{ .cause = "shape", .message = try describeShape(arena, reason) } },
            .failure => |failure| .{ .failure = .{ .cause = failure.cause orelse @tagName(failure.code), .message = failure.message } },
        };
    }
};

fn describeShape(arena: Allocator, reason: script.Rejection) Allocator.Error![]const u8 {
    return switch (reason) {
        .no_block => "the author output contains no fenced Zig block",
        .multiple_blocks => |count| try std.fmt.allocPrint(arena, "the author output contains {d} fenced Zig blocks, expected exactly one", .{count}),
        .invalid_text => "the fenced Zig block is not valid Unicode text",
        .limit_exceeded => "the authored Zig source exceeds its byte limit",
    };
}
