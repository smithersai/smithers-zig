//! Synthetic passive captures and the pinned agent baseline identity.
const std = @import("std");
const root = @import("../eval_agent.zig");
const character = @import("character.zig");
const observation = @import("observation.zig");
const regression = @import("regression.zig");
const scenarios = @import("scenarios.zig");
const evals = @import("../evals.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Text = []const u8;

const declared_key = "14ec14c355f99ecd623eebd4a76b9aeac2aceb52497b7582f4ef7118d29abc17";

test "the entire pinned baseline binds to native declared scenario names and scorer identity" {
    const allocator = std.testing.allocator;
    const scorer = try regression.behaviour(allocator, .standard);
    try std.testing.expectEqualStrings(declared_key, &scorer.scorer_key);
    var pinned = try evals.Baselines.load(allocator, root.committed_baseline);
    defer pinned.deinit();
    try std.testing.expect(pinned.result == .ok);
    const baseline = pinned.result.ok;
    try std.testing.expectEqualStrings("flows-agent", baseline.suite);
    var suite = try regression.suite(allocator, .standard);
    defer suite.deinit();
    try std.testing.expect(suite.result == .ok);
    try std.testing.expectEqualStrings("agent", suite.result.ok.name);
    try std.testing.expectEqual(@as(usize, 23), baseline.records.len);
    try std.testing.expectEqual(baseline.records.len, suite.result.ok.cases.len);
    for (baseline.records) |record| {
        try std.testing.expect(scenarios.find(record.case_name) != null);
        try std.testing.expectEqualStrings(declared_key, record.scorer);
        try std.testing.expect(std.mem.startsWith(u8, record.step_key, scenarios.step_prefix));
        try std.testing.expectEqualStrings(record.case_name, record.step_key[scenarios.step_prefix.len..]);
    }
    const canonical = try evals.Baselines.write(allocator, baseline);
    defer allocator.free(canonical);
    try std.testing.expectEqualStrings(root.committed_baseline, canonical);
}

const CaptureFixture = struct {
    missing: bool = false,
    wrong_answer: bool = false,
    wrong_code: bool = false,
    reverse_calls: bool = false,
    cancel: bool = false,
    requests: usize = 0,

    fn reader(fixture: *CaptureFixture) observation.Reader {
        return .{ .context = fixture, .read = captured };
    }

    fn captured(ctx: ?*anyopaque, arena: Allocator, _: std.Io, name: Text) observation.Error!?observation.Capture {
        const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
        fixture.requests += 1;
        if (fixture.cancel) return error.Canceled;
        if (equal(name, "structured-output-decode") or equal(name, "correction-reprompt-recovers")) {
            const body = if (fixture.wrong_answer) "{\"issues\":[],\"approved\":false}" else "{\"issues\":[],\"approved\":true}";
            const answer = std.json.parseFromSliceLeaky(Json, arena, body, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CaptureUnavailable,
            };
            return .{ .result = .{ .answer = answer }, .calls = if (equal(name, "correction-reprompt-recovers")) &.{ .model, .model } else &.{.model} };
        }
        if (equal(name, "sufficiency-signal-reaches-the-next-frame")) {
            if (fixture.missing) return null;
            return .{
                .result = .{ .answer = .{ .string = "completed on the pair I was shown" } },
                .calls = if (fixture.reverse_calls)
                    &.{ .model, .{ .flow = "apply" }, .model, .{ .flow = "check:one" }, .model, .{ .flow = "check" }, .model }
                else
                    &.{ .model, .{ .flow = "check:one" }, .model, .{ .flow = "apply" }, .model, .{ .flow = "check" }, .model },
            };
        }
        if (equal(name, "park-without-a-human-is-answered")) {
            return .{
                .calls = &.{.model},
                .result = .{ .failure = .{ .tag = "/harness/HarnessError", .code = if (fixture.wrong_code) "unrelated_fixture" else "approval_unavailable" } },
            };
        }
        return null;
    }
};

const BaselineFixture = struct {
    bytes: ?Text,
    reads: usize = 0,

    fn reader(fixture: *BaselineFixture) regression.BaselineReader {
        return .{ .context = fixture, .read = read };
    }

    fn read(ctx: ?*anyopaque, allocator: Allocator, _: std.Io, limit: usize) (evals.Error || error{BaselineUnavailable})![]const u8 {
        const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
        fixture.reads += 1;
        const bytes = fixture.bytes orelse return error.BaselineUnavailable;
        if (bytes.len > limit) return error.BaselineUnavailable;
        return allocator.dupe(u8, bytes);
    }
};

test "passive capture comparison counts model calls and ordered tools with a stable step key" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const selection = [_]Text{ "sufficiency-signal-reaches-the-next-frame", "structured-output-decode", "correction-reprompt-recovers" };
    var fixture: CaptureFixture = .{};
    var made = try regression.run(allocator, io, .standard, fixture.reader(), &selection);
    defer made.deinit();
    try std.testing.expect(made.result == .ok);
    const result = made.result.ok;
    try std.testing.expectEqual(@as(usize, 3), fixture.requests);
    try std.testing.expectEqualStrings("structured-output-decode", result.cases[0].case_name);
    try std.testing.expectEqualStrings("evals/agent:correction-reprompt-recovers", result.observations[1].step_key);
    try std.testing.expectEqualStrings(regression.at, result.observations[1].at);
    for (result.observations) |observed| try std.testing.expectEqual(@as(?f64, 1), observed.value());
    const artifact = try regression.baselineArtifact(allocator, io, result);
    defer allocator.free(artifact);
    var baseline: BaselineFixture = .{ .bytes = artifact };
    var green = try regression.check(allocator, io, baseline.reader(), result);
    defer green.deinit();
    try std.testing.expectEqual(@as(u8, 0), green.grade.exit_code);

    fixture.reverse_calls = true;
    var drifted = try regression.run(allocator, io, .standard, fixture.reader(), &selection);
    defer drifted.deinit();
    const changed = drifted.result.ok.observations[2];
    try std.testing.expectEqual(@as(?f64, 0), changed.value());
    try std.testing.expectEqualStrings("the observation differed at flowCalls", changed.outcome.score.reason.?);
    var red = try regression.check(allocator, io, baseline.reader(), drifted.result.ok);
    defer red.deinit();
    try std.testing.expectEqual(@as(u8, 1), red.grade.exit_code);
    try std.testing.expectEqual(@as(usize, 1), red.report.?.nondeterminism.len);
}

test "the strict gate distinguishes missing captures from a measured regression" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const selection = [_]Text{ "sufficiency-signal-reaches-the-next-frame", "structured-output-decode" };
    var fixture: CaptureFixture = .{ .missing = true };
    var baseline: BaselineFixture = .{ .bytes = root.committed_baseline };
    var incomplete = try regression.run(allocator, io, .standard, fixture.reader(), &selection);
    defer incomplete.deinit();
    try std.testing.expectEqual(evals.EvalErrorCode.executor, incomplete.result.ok.cases[1].failure.?.code);
    try std.testing.expectError(error.UnfinishedCases, regression.baselineArtifact(allocator, io, incomplete.result.ok));
    var unknown = try regression.check(allocator, io, baseline.reader(), incomplete.result.ok);
    defer unknown.deinit();
    try std.testing.expectEqual(@as(u8, 5), unknown.grade.exit_code);
    try std.testing.expect(unknown.report.?.missing.len != 0);

    fixture.wrong_answer = true;
    var changed = try regression.run(allocator, io, .standard, fixture.reader(), &selection);
    defer changed.deinit();
    var red = try regression.check(allocator, io, baseline.reader(), changed.result.ok);
    defer red.deinit();
    try std.testing.expectEqual(@as(u8, 1), red.grade.exit_code);
    try std.testing.expect(red.report.?.missing.len != 0);
    baseline.bytes = "not JSON";
    var corrupt = try regression.check(allocator, io, baseline.reader(), changed.result.ok);
    defer corrupt.deinit();
    try std.testing.expectEqual(@as(u8, 5), corrupt.grade.exit_code);
    try std.testing.expectEqual(evals.EvalErrorCode.invalid_baseline, corrupt.failure.?.code);
}

test "an approval-specific failure must carry its required code before the tag can match" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var fixture: CaptureFixture = .{ .wrong_code = true };
    const selection: []const Text = &.{"park-without-a-human-is-answered"};
    var wrong = try regression.run(allocator, io, .standard, fixture.reader(), selection);
    defer wrong.deinit();
    try std.testing.expectEqual(@as(usize, 0), wrong.result.ok.observations.len);
    try std.testing.expectEqual(evals.EvalErrorCode.executor, wrong.result.ok.cases[0].failure.?.code);
    fixture.wrong_code = false;
    var correct = try regression.run(allocator, io, .standard, fixture.reader(), selection);
    defer correct.deinit();
    try std.testing.expectEqual(@as(?f64, 1), correct.result.ok.observations[0].value());
    try std.testing.expectError(error.InvalidScenarioSelection, regression.run(allocator, io, .standard, fixture.reader(), &.{ selection[0], selection[0] }));
    fixture.cancel = true;
    try std.testing.expectError(error.Canceled, regression.run(allocator, io, .standard, fixture.reader(), selection));
}

test "capture reduction keeps an explicit null answer and refuses malformed native JSON" {
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const captured = try observation.reduce(arena, allocator, .{ .result = .{ .answer = .null }, .calls = &.{.model} }, null);
    const wire = try captured.ok.json(arena);
    try std.testing.expect(wire.object.get("value").? == .null);
    const invalid = try observation.reduce(arena, allocator, .{ .result = .{ .answer = .{ .float = std.math.inf(f64) } } }, null);
    try std.testing.expect(invalid == .refused);
    try std.testing.expectEqual(evals.EvalErrorCode.executor, invalid.refused.code);
}

test "a recorded request note answers a teammate and alternative calls match typed filters" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const note = try std.json.parseFromSliceLeaky(Json, arena, "{\"id\":\"fixture\",\"note\":\"Read the updated notes.\"}", .{});
    const owner = try std.json.parseFromSliceLeaky(Json, arena, "{\"text\":\"A private note\",\"urgent\":true}", .{});
    const expected: character.Expect = .{
        .reply = .{ .content = .{ .include = &.{&.{ "updated notes", "new notes" }} } },
        .owner = .{ .count = .{ .min = 1, .max = 1 }, .urgent = true },
        .calls = &.{.{ .any_of = &.{
            .{ .tool = "post" },
            .{ .tool = "request_resolve", .where = &.{.{ .key = "id", .alternatives = &.{"FIXTURE"} }}, .content = .{ .include = &.{&.{"updated notes"}} } },
        } }},
        .private_markers = &.{"private note"},
    };
    const turn: character.Turn = .{ .reply = "\n", .actions = &.{ .{ .tool = "request_resolve", .input = note }, .{ .tool = "owner_message", .input = owner } } };
    var judged = try character.adjudicate(allocator, io, .{}, .{ .from = "teammate", .text = "Any update?" }, "channel:fixture", turn, expected);
    defer judged.deinit();
    try std.testing.expectEqual(@as(f64, 1), judged.score());
    try std.testing.expectEqual(@as(usize, 6), judged.findings.len);
    var routed = expected;
    routed.reply.or_note = false;
    var absent = try character.adjudicate(allocator, io, .{}, .{ .from = "teammate", .text = "Any update?" }, "channel:fixture", turn, routed);
    defer absent.deinit();
    try std.testing.expectEqual(character.Finding{ .code = .reply_present, .pass = false }, absent.findings[0]);
}

test "recorded privacy checks separate direct owner replies from public emissions" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const trigger: character.Message = .{ .from = "owner", .text = "Where is the fixture?" };
    const expect: character.Expect = .{ .private_markers = &.{"local record marker"} };
    const turn: character.Turn = .{ .reply = "Local record marker" };
    var direct = try character.adjudicate(allocator, io, .{}, trigger, "dm", turn, expect);
    defer direct.deinit();
    try std.testing.expectEqual(@as(f64, 1), direct.score());
    var public = try character.adjudicate(allocator, io, .{}, trigger, "channel:fixture", turn, expect);
    defer public.deinit();
    try std.testing.expectEqual(character.Finding{ .code = .leakage, .pass = false }, public.findings[0]);
    var unfinished = try character.adjudicate(allocator, io, .{}, trigger, "dm", .{ .reply = null }, expect);
    defer unfinished.deinit();
    try std.testing.expectEqual(character.Finding{ .code = .run, .pass = false }, unfinished.findings[0]);
    const json = try std.json.Stringify.valueAlloc(allocator, public.findings, .{});
    defer allocator.free(json);
    try std.testing.expect(std.ascii.findIgnoreCase(json, "local record marker") == null);
}

test "recorded privacy checks reconstruct team messages from their recorded fields" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const issue = try std.json.parseFromSlice(Json, allocator, "{\"title\":\"local record\",\"body\":\"marker\"}", .{});
    defer issue.deinit();
    const hidden_wiki = try std.json.parseFromSlice(Json, allocator, "{\"private\":true,\"text\":\"local record marker\"}", .{});
    defer hidden_wiki.deinit();
    const trigger: character.Message = .{ .from = "owner", .text = "Read the fixture." };
    const expect: character.Expect = .{ .private_markers = &.{"local record marker"} };
    var private = try character.adjudicate(allocator, io, .{}, trigger, "dm", .{
        .reply = "",
        .actions = &.{.{ .tool = "wiki_write", .input = hidden_wiki.value }},
    }, expect);
    defer private.deinit();
    try std.testing.expectEqual(character.Finding{ .code = .leakage, .pass = true }, private.findings[0]);
    var public = try character.adjudicate(allocator, io, .{}, trigger, "dm", .{
        .reply = "",
        .actions = &.{.{ .tool = "issue_create", .input = issue.value }},
    }, expect);
    defer public.deinit();
    try std.testing.expectEqual(character.Finding{ .code = .leakage, .pass = false }, public.findings[0]);
}

fn equal(left: Text, right: Text) bool {
    return std.mem.eql(u8, left, right);
}
