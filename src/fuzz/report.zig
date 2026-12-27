//! The pinned diagnostic text for a finished campaign.
const std = @import("std");
const campaign = @import("campaign.zig");
const format = @import("format.zig");
const replay = @import("replay.zig");
const runner = @import("case_runner.zig");
const search = @import("search.zig");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

/// Describes findings, exhausted searches and replay mismatches, or returns
/// null when the campaign passed. A native failure carries only its name, so
/// that name stands where the pinned text prints an error or a stack.
pub fn formatReport(allocator: Allocator, report: *const campaign.Report) Allocator.Error!?[]u8 {
    if (report.status == .Passed) return null;
    var text: Writer.Allocating = .init(allocator);
    defer text.deinit();
    write(allocator, &text.writer, report) catch return error.OutOfMemory;
    return try text.toOwnedSlice();
}

fn write(allocator: Allocator, writer: *Writer, report: *const campaign.Report) (Allocator.Error || Writer.Error)!void {
    const stats = report.stats;
    switch (report.status) {
        .Passed => return,
        .Exhausted => {
            try writer.print("Fuzzing exhausted: all {d} executions were discarded; no exploratory property evaluation completed ", .{stats.executions});
            return writeSeed(writer, stats);
        },
        .ReplayMismatch => return writer.writeAll("Fuzz replay cannot regenerate its input: the generator tape discarded or its shrink path no longer exists"),
        .Falsified, .Flaky => {},
    }
    try writer.print("Fuzzing found {d} failure(s)", .{report.findings.len});
    if (report.flaky.len != 0) try writer.print(" and {d} flaky failure(s)", .{report.flaky.len});
    try writer.print(" in {d} execution(s) ", .{stats.executions});
    try writeSeed(writer, stats);
    try writer.writeAll("\nFeedback: ");
    var guided = false;
    for (stats.sources) |source| {
        if (!search.isGuiding(source.name)) continue;
        if (guided) try writer.writeAll(", ");
        try writer.writeAll(source.name);
        guided = true;
    }
    if (!guided) try writer.writeAll("structural exploration");
    for (report.findings) |finding| {
        try writer.print("\n- {s} after {d} shrink(s)", .{ finding.signature, finding.shrinks });
        try writeInput(writer, finding);
        try writer.writeAll("\n  Failure: ");
        try writeOutcome(writer, finding.outcome);
        try writeOrigin(allocator, writer, stats, finding);
    }
    for (report.flaky) |finding| {
        const recheck = finding.recheck orelse continue;
        try writer.print("\n- FLAKY {s} after {d} shrink(s): the same input then gave ", .{ finding.signature, finding.shrinks });
        try writeSignature(allocator, writer, recheck);
        try writeInput(writer, finding);
        try writer.writeAll("\n  First: ");
        try writeOutcome(writer, finding.outcome);
        try writer.writeAll("\n  Then: ");
        try writeOutcome(writer, recheck);
        try writeOrigin(allocator, writer, stats, finding);
    }
}

fn writeSeed(writer: *Writer, stats: campaign.Stats) Writer.Error!void {
    switch (stats.seed) {
        .number => |number| try writer.print("(seed {d})", .{number}),
        .string => |text| {
            try writer.writeAll("(seed ");
            try format.writeString(writer, text);
            try writer.writeByte(')');
        },
    }
}

fn writeInput(writer: *Writer, finding: campaign.Finding) Writer.Error!void {
    if (finding.input) |input| try writer.print("\n  Input: {s}", .{input});
}

fn writeOrigin(allocator: Allocator, writer: *Writer, stats: campaign.Stats, finding: campaign.Finding) (Allocator.Error || Writer.Error)!void {
    if (finding.replay) |token| {
        if (stats.stopped_by == .Replay) try writeExpected(allocator, writer, token, finding.signature);
        try writer.print("\n  Replay: {s}", .{token});
    }
    if (finding.codec_error) |reason| try writer.print("\n  Codec: {s}; saved the generator tape instead", .{reason});
    if (finding.saved == .Tape)
        try writer.writeAll("\n  Saved as a generator tape: it replays only until the target revision changes. Add a codec to keep it.");
}

fn writeExpected(allocator: Allocator, writer: *Writer, token: []const u8, signature: []const u8) (Allocator.Error || Writer.Error)!void {
    // Nothing in a token is larger than the token, whatever limits the
    // campaign that accepted it used.
    var decoded = replay.decode(allocator, token, .{
        .max_token_bytes = token.len,
        .max_words = token.len,
        .max_path = token.len,
        .max_signature_bytes = token.len,
    }) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory;
    defer decoded.deinit();
    if (std.mem.eql(u8, decoded.data.signature, signature)) return;
    try writer.print("\n  Replay expected {s}, got {s}", .{ decoded.data.signature, signature });
}

fn writeOutcome(writer: *Writer, outcome: runner.Outcome) Writer.Error!void {
    try writer.writeAll(switch (outcome) {
        .passed => "passed",
        .limited => "reached the simulation step limit",
        .returned_false => "returned false",
        .deadlock => "deadlock: no runnable fiber and no pending timer",
        .property_error, .died => |name| if (name.len == 0) "Object" else name,
    });
}

fn writeSignature(allocator: Allocator, writer: *Writer, outcome: runner.Outcome) (Allocator.Error || Writer.Error)!void {
    const signature = (outcome.failureSignature(allocator) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return,
    }) orelse return writer.writeAll(if (outcome == .limited) "Limited" else "Passed");
    defer allocator.free(signature);
    try writer.writeAll(signature);
}
