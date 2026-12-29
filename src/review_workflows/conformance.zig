//! Offline conformance for captured review evidence and disposition.
const std = @import("std");
const review = @import("../review_workflows.zig");
const model = @import("model.zig");
const finalize = @import("finalize.zig");
const text = @import("text.zig");
const verify = @import("verify.zig");
const anchor = @import("anchor.zig");
const Allocator = std.mem.Allocator;

test "review schemas apply omission defaults while rejecting coercions" {
    const allocator = std.testing.allocator;
    var output = try model.decode(model.AgentOutput, allocator, "{\"comments\":[{\"content\":\"Check the default\"}]}", .{});
    defer output.deinit();
    try std.testing.expectEqual(.success, output.value.status);
    try std.testing.expectEqual(.minor, output.value.comments[0].severity);
    try std.testing.expectEqual(.other, output.value.comments[0].category);
    try std.testing.expectEqual(.plausible, output.value.comments[0].confidence);
    try std.testing.expectEqual(@as(f64, 0), output.value.comments[0].endLine);
    try std.testing.expectError(error.InvalidSchema, model.decode(model.AgentOutput, allocator, "{\"comments\":[{\"startLine\":\"4\"}]}", .{}));
    try std.testing.expectError(error.InvalidSchema, model.decode(model.AgentOutput, allocator, "{\"comments\":[{\"severity\":0}]}", .{}));
    try std.testing.expectError(error.InvalidSchema, model.decode(model.AgentOutput, allocator, "{\"comments\":null}", .{}));

    var input = try model.normalizeInput(allocator, "{\"repo\":null,\"runReview\":false,\"concurrency\":null}", .{});
    defer input.deinit();
    try std.testing.expectEqualStrings(".", input.value.repo);
    try std.testing.expect(!input.value.runReview);
    try std.testing.expectEqual(@as(f64, 8), input.value.concurrency);
    try std.testing.expectError(error.InvalidSchema, model.decode(model.Input, allocator, "{\"timeout\":0}", .{}));
    var legacy = try model.decode(model.ReviewResult, allocator,
        \\{"target":{"repoDir":".","mode":"workspace","ref":""},"review":{"status":"success","ok":true},
        \\ "walkthrough":{"path":""},"story":{"chapters":[]}}
    , .{});
    defer legacy.deinit();
    try std.testing.expectEqual(.incomplete, legacy.value.verdict);
    var decisions = try model.decode(model.VerifyVerdicts, allocator, "{\"verdicts\":[{\"verdict\":\"keep\"}]}", .{});
    defer decisions.deinit();
    try std.testing.expectEqual(@as(f64, -1), decisions.value.verdicts[0].index);
}

test "finding dedupe folds scripts and compatibility characters and retains disjoint findings" {
    const allocator = std.testing.allocator;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const reviews = [_]model.Comment{
        .{ .path = "example.zig", .startLine = 1, .endLine = 3, .content = "Ｆｉｘ Ångström ﬁeld!" },
        .{ .path = "example.zig", .startLine = 2, .endLine = 3, .content = "fix A\u{030a}ngström field", .severity = .major },
        .{ .path = "example.zig", .startLine = 6, .endLine = 7, .content = "fix Ångström field" },
        .{ .path = "example.zig", .startLine = 10, .endLine = 10, .content = "空の一覧で既定の組が表示されない" },
        .{ .path = "example.zig", .startLine = 10, .endLine = 10, .content = "別の色がメニューに表示される" },
        .{ .path = "example.zig", .startLine = 12, .endLine = 12, .content = "Список отображает пустой раздел" },
        .{ .path = "example.zig", .startLine = 12, .endLine = 12, .content = "Список отображает пустой разделы", .severity = .critical },
        .{ .path = "example.zig", .content = "💥💥" },
        .{ .path = "example.zig", .content = "🔔🔔" },
        .{ .path = "example.zig", .content = " 💥💥 " },
    };
    const result = try finalize.dedupe(arena, std.testing.io, &reviews, .{});
    try std.testing.expectEqual(@as(usize, 3), result.dropped);
    try std.testing.expectEqual(@as(usize, 7), result.comments.len);
    try std.testing.expectEqual(.major, result.comments[0].severity);
    try std.testing.expectEqual(@as(f64, 6), result.comments[1].startLine);
    try std.testing.expectEqual(.critical, result.comments[4].severity);
    try std.testing.expectEqualStrings("🔔🔔", result.comments[6].content);
    try std.testing.expectEqual(@as(u8, @backingInt(model.Severity.minor)), finalize.rankSeverity("unknown"));
}

test "finding dedupe reorders and composes marks added in Unicode 17" {
    const allocator = std.testing.allocator;
    const normalized = try text.key(allocator, "a\u{1add}\u{0301}");
    defer allocator.free(normalized);
    try std.testing.expectEqualSlices(u21, &.{ 0xe1, 0x1add }, normalized);
    // Marks of the same class block composition and keep their order.
    const blocked = try text.key(allocator, "a\u{1acf}\u{0301}");
    defer allocator.free(blocked);
    try std.testing.expectEqualSlices(u21, &.{ 'a', 0x1acf, 0x301 }, blocked);

    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const reviews = [_]model.Comment{
        .{ .path = "example.zig", .startLine = 1, .endLine = 1, .content = "a\u{1add}\u{0301}" },
        .{ .path = "example.zig", .startLine = 1, .endLine = 1, .content = "\u{e1}\u{1add}", .severity = .major },
    };
    const result = try finalize.dedupe(memory.allocator(), std.testing.io, &reviews, .{});
    try std.testing.expectEqual(@as(usize, 1), result.dropped);
    try std.testing.expectEqual(.major, result.comments[0].severity);
}

test "new-side anchors require actual lines and respect deleted-only provenance" {
    const allocator = std.testing.allocator;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const diff_text =
        \\--- a/example.zig
        \\+++ b/example.zig
        \\@@ -4,3 +9,4 @@
        \\ unchanged
        \\-removed default
        \\+inserted label
        \\+new default
        \\ tail
        \\@@ -20,1 +30,2 @@
        \\ unchanged later
        \\+inserted label
    ;
    const parsed = try anchor.Diff.parse(memory.allocator(), diff_text);
    var budget: usize = 2000;
    const removed = try parsed.finding(allocator, &budget, .{ .existingCode = "removed default", .startLine = 11, .endLine = 11 });
    try std.testing.expectEqual(@as(f64, 0), removed.startLine);
    const unique = try parsed.finding(allocator, &budget, .{ .existingCode = " +new default\n", .startLine = 200, .endLine = 201 });
    try std.testing.expectEqual(@as(f64, 11), unique.startLine);
    try std.testing.expectEqual(@as(f64, 11), unique.endLine);
    const multiple = try parsed.finding(allocator, &budget, .{ .existingCode = "inserted label" });
    try std.testing.expectEqual(@as(f64, 0), multiple.startLine);
    const range = try parsed.finding(allocator, &budget, .{ .startLine = 10, .endLine = 12 });
    try std.testing.expectEqual(@as(f64, 10), range.startLine);
    try std.testing.expectEqual(@as(f64, 12), range.endLine);
}

test "aggregation orders scoped findings, keeps severe duplicates and counts only complete diffs" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const diff = "@@ -1,1 +1,2 @@\n source\n+default path\n";
    const symbols = try arena.alloc([4]u8, 30_001);
    @memset(symbols, "🌊".*);
    const files = [_]model.File{
        .{ .id = "b", .path = "b.zig", .status = "modified", .insertions = 1, .deletions = 0, .diff = diff, .prompt = "" },
        .{ .id = "a", .path = "a.zig", .status = "modified", .insertions = 1, .deletions = 0, .diff = diff, .prompt = "" },
        .{ .id = "wide", .path = "wide.zig", .status = "modified", .insertions = 1, .deletions = 0, .diff = std.mem.sliceAsBytes(symbols), .prompt = "" },
    };
    const preview: model.Preview = .{
        .totalInsertions = 3,
        .totalDeletions = 0,
        .totalFiles = 3,
        .reviewableCount = 3,
        .excludedCount = 0,
        .entries = &.{
            .{ .path = "a.zig", .status = "modified", .insertions = 1, .deletions = 0, .willReview = true },
            .{ .path = "b.zig", .status = "modified", .insertions = 1, .deletions = 0, .willReview = true },
            .{ .path = "wide.zig", .status = "modified", .insertions = 1, .deletions = 0, .willReview = true },
        },
    };
    const prepared: model.Prompt = .{
        .repoDir = ".",
        .mode = .workspace,
        .ref = "",
        .shouldReview = true,
        .reviewableFiles = 3,
        .excludedFiles = 0,
        .files = &files,
    };
    const outcomes = [_]model.FileOutcome{
        .{ .fileId = "a", .output = .{
            .status = .completed_with_warnings,
            .message = "   ",
            .summary = .{ .totalTokens = 999 },
            .comments = &.{
                .{ .content = "Using the wrong default", .existingCode = "default path", .severity = .major },
                .{ .content = " ", .existingCode = "default path" },
            },
        } },
        .{ .fileId = "b", .output = .{ .comments = &.{
            .{ .path = " a.zig ", .content = "out of scope evidence", .severity = .critical },
            .{ .content = "The chosen default is different.", .startLine = 2, .endLine = 2, .severity = .minor },
            .{ .content = "The chosen default is different", .existingCode = "default path", .severity = .major },
        } } },
    };
    const result = try finalize.native(arena, io, .{}, prepared, preview, &outcomes, .{});
    try std.testing.expectEqual(.completed_with_warnings, result.status);
    try std.testing.expectEqual(.incomplete, verify.verdict(result));
    try std.testing.expectEqual(@as(usize, 2), result.comments.len);
    try std.testing.expectEqualStrings("a.zig", result.comments[0].path);
    try std.testing.expectEqualStrings("b.zig", result.comments[1].path);
    try std.testing.expectEqual(@as(f64, 2), result.comments[1].startLine);
    try std.testing.expectEqual(@as(f64, 2), result.summary.?.filesReviewed);
    try std.testing.expect(result.summary.?.totalTokens == null);
    try std.testing.expectEqualStrings("diff_truncated", result.warnings[0].type);
    try std.testing.expect(std.mem.find(u8, result.warnings[0].message, "60002 diff characters") != null);
    try std.testing.expectEqualStrings("out_of_scope_comment", result.warnings[1].type);
    try std.testing.expectEqualStrings("Native Smithers file review completed with warnings.", result.warnings[2].message);
    try std.testing.expectEqualStrings("subtask_error", result.warnings[3].type);
    try std.testing.expectEqualStrings("duplicate_comment", result.warnings[5].type);
    const skipped = try finalize.native(arena, io, .{ .runReview = false }, prepared, preview, &outcomes, .{});
    try std.testing.expectEqual(.skipped, skipped.status);
    try std.testing.expectEqual(@as(usize, 0), skipped.warnings.len);
}

test "verification retains ambiguous findings, floors demotion and counts only confirmed drops" {
    const allocator = std.testing.allocator;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const initial: model.RunOutput = .{
        .status = .success,
        .ok = true,
        .message = "Reviewed.",
        .summary = .{ .comments = 4 },
        .comments = &.{
            .{ .content = "ambiguous", .path = "trial-0", .severity = .critical },
            .{ .content = "refuted", .path = "trial-1", .severity = .major },
            .{ .content = "advisory", .path = "trial-2", .severity = .minor },
            .{ .content = "advice", .path = "trial-3", .severity = .info },
        },
    };
    const applied = try verify.apply(arena, initial, .{ .decisions = &.{
        .{ .index = 0, .verdict = .drop },
        .{ .index = 0, .verdict = .demote },
        .{ .index = 1, .verdict = .drop, .reason = "The fixture keeps the selected value." },
        .{ .index = 2, .verdict = .demote, .severity = .critical },
        .{ .index = 3, .verdict = .demote },
        .{ .index = 1.5, .verdict = .keep },
        .{ .index = 15, .verdict = .drop },
    } }, .{});
    try std.testing.expectEqual(.incomplete, verify.verdict(applied));
    try std.testing.expectEqual(.completed_with_warnings, applied.status);
    try std.testing.expectEqual(@as(usize, 3), applied.comments.len);
    try std.testing.expectEqual(.critical, applied.comments[0].severity);
    try std.testing.expectEqual(.minor, applied.comments[1].severity);
    try std.testing.expectEqual(.info, applied.comments[2].severity);
    try std.testing.expectEqual(@as(f64, 3), applied.summary.?.comments);
    try std.testing.expectEqualStrings("Reviewed. Verification dropped 1 finding.", applied.message);
    try std.testing.expectEqualStrings("verifier_unknown_index", applied.warnings[3].type);
    try std.testing.expectEqualStrings("verifier_incomplete", applied.warnings[5].type);

    const verified = try verify.apply(arena, initial, .{ .decisions = &.{
        .{ .index = 0, .verdict = .drop },
        .{ .index = 1, .verdict = .demote },
        .{ .index = 2, .verdict = .keep },
        .{ .index = 3, .verdict = .keep },
    } }, .{});
    try std.testing.expectEqual(.pass, verify.verdict(verified));
    var large = initial;
    const excess: [41]model.Comment = @splat(.{ .severity = .minor });
    large.comments = &excess;
    const cap = try verify.markCap(arena, large, true, .{});
    try std.testing.expectEqual(.success, cap.status);
    try std.testing.expectEqualStrings("verifier_skipped", cap.warnings[0].type);
    try std.testing.expectEqual(.incomplete, verify.verdict(cap));
    try std.testing.expectEqual(.pass, verify.verdict(try verify.markCap(arena, large, false, .{})));
}

test "offline workflow reads one pinned snapshot, scopes verdict indices and propagates partial verification" {
    const Fixture = struct {
        captures: usize = 0,
        reads: usize = 0,
        verified: usize = 0,
        omit: bool = false,
        const diff = "@@ -1 +1,2 @@\n original\n+new default\n";
        const input_files = [_]model.File{
            .{ .id = "first", .path = "first.zig", .status = "modified", .insertions = 1, .deletions = 0, .diff = diff, .prompt = "" },
        };
        fn prepared(context: ?*anyopaque, _: Allocator, _: std.Io, _: model.Input) model.Error!model.Prepared {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.captures += 1;
            return .{
                .target = .{ .mode = .workspace, .repoDir = "/synthetic", .ref = "" },
                .prompt = .{ .shouldReview = true, .mode = .workspace, .repoDir = "/synthetic", .ref = "", .reviewableFiles = 1, .excludedFiles = 0, .files = &input_files },
                .preview = .{
                    .totalInsertions = 1,
                    .totalDeletions = 0,
                    .totalFiles = 1,
                    .reviewableCount = 1,
                    .excludedCount = 0,
                    .entries = &.{.{ .path = "first.zig", .status = "modified", .insertions = 1, .deletions = 0, .willReview = true }},
                },
            };
        }
        fn outcome(context: ?*anyopaque, _: Allocator, _: std.Io, id: []const u8) model.Error!?model.AgentOutput {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.reads += 1;
            if (!std.mem.eql(u8, id, "first")) return error.InvalidSchema;
            return .{ .comments = &.{.{ .content = "The default label changed", .severity = .major, .existingCode = "new default" }} };
        }
        fn score(context: ?*anyopaque, _: Allocator, _: std.Io, findings: []const model.Comment) model.Error!verify.Verification {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.verified += 1;
            if (findings.len != 1 or findings[0].startLine != 2) return error.InvalidSchema;
            if (state.omit) return .{ .decisions = &.{} };
            return .{ .decisions = &.{.{ .index = 0, .verdict = .demote }} };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    const services: review.Services = .{
        .reader = .{ .context = &fixture, .prepared = Fixture.prepared, .outcome = Fixture.outcome },
        .verifier = .{ .context = &fixture, .read = Fixture.score },
    };
    var accepted = try review.run(allocator, io, services, .{}, .{});
    defer accepted.deinit();
    try std.testing.expectEqual(.pass, accepted.verdict);
    try std.testing.expectEqual(@as(usize, 1), fixture.captures);
    try std.testing.expectEqual(@as(usize, 1), fixture.reads);
    try std.testing.expectEqual(@as(usize, 1), fixture.verified);
    fixture.omit = true;
    var incomplete = try review.run(allocator, io, services, .{}, .{});
    defer incomplete.deinit();
    try std.testing.expectEqual(.incomplete, incomplete.verdict);
    try std.testing.expectEqual(.major, incomplete.review.comments[0].severity);
    var no_verification = try review.run(allocator, io, services, .{ .verify = false }, .{});
    defer no_verification.deinit();
    try std.testing.expectEqual(.fail, no_verification.verdict);
    try std.testing.expectEqual(@as(usize, 2), fixture.verified);
    var skipped = try review.run(allocator, io, services, .{ .runReview = false }, .{});
    defer skipped.deinit();
    try std.testing.expectEqual(.incomplete, skipped.verdict);
    try std.testing.expectEqual(@as(usize, 3), fixture.reads);
}

test "merge keeps recorded rounds and sorts only the new batch by UTF-16 file ID" {
    const allocator = std.testing.allocator;
    const previous = [_]model.FileOutcome{
        .{ .fileId = "old-z", .output = null },
        .{ .fileId = "old-a", .output = .{} },
    };
    const batch = [_]model.FileOutcome{
        .{ .fileId = "\u{e000}", .output = null },
        .{ .fileId = "\u{1f9ea}", .output = .{} },
        .{ .fileId = "new-a", .output = .{ .status = .failed } },
    };
    const merged = try finalize.mergeFileBatch(allocator, &previous, &batch);
    defer allocator.free(merged);
    for (merged, [_][]const u8{ "old-z", "old-a", "new-a", "\u{1f9ea}", "\u{e000}" }) |item, id|
        try std.testing.expectEqualStrings(id, item.fileId);
    try std.testing.expectEqual(.failed, merged[2].output.?.status);
    try std.testing.expect(merged[4].output == null);
}
