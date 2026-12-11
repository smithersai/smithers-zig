//! Inert, precomputed inputs for the pinned SWE-bench reporting contracts.
const std = @import("std");
const model = @import("model.zig");
const matrix = @import("matrix.zig");
const ledger = @import("ledger.zig");
const score = @import("score.zig");

test "SWE-bench admits ASCII instance identifiers and unique dataset membership" {
    const alloc = std.testing.allocator;
    for ([_][]const u8{ "a__1", "Owner__thing-1", "a___1", "a..b__0.1" }) |id|
        try std.testing.expect(model.validInstanceId(id));
    for ([_][]const u8{ "", "a", "__x", "a__", ".a__1", "a__-x", "a__1/extra", "a__é", "a__x\n", "a__1 x" }) |id|
        try std.testing.expect(!model.validInstanceId(id));

    var saved = try model.Dataset.decode(alloc,
        \\[{"instance_id":"fixture__101","base_commit":"synthetic-revision","repo":"fixture/synthetic","ignored":true},
        \\{"instance_id":"other___1","base_commit":"revision"}]
    , .{});
    defer saved.deinit();
    try std.testing.expectEqualStrings("synthetic-revision", saved.lookup("fixture__101").?.base_commit);
    try std.testing.expectEqualStrings("fixture/synthetic", saved.lookup("fixture__101").?.repo.?);
    try std.testing.expect(saved.lookup("fixture__102") == null);
    try std.testing.expectError(error.DuplicateInstance, model.Dataset.decode(alloc,
        \\[{"instance_id":"a__1","base_commit":"x"},{"instance_id":"a__1","base_commit":"x"}]
    , .{}));
    try std.testing.expectError(error.InvalidInstance, model.Dataset.decode(alloc,
        \\[{"instance_id":"a__1","base_commit":""}]
    , .{}));
    try std.testing.expectError(error.InvalidDataset, model.Dataset.decode(alloc, "{}", .{}));
}

test "SWE-bench rejects conflicting verdict evidence and preserves missing versus empty" {
    const alloc = std.testing.allocator;
    var report = try model.Report.decode(alloc,
        \\{"resolved_ids":["stub__2","stub__2"],"empty_patch_ids":["stub__1"],"ignored":{"value":true}}
    , .{});
    defer report.deinit();
    try std.testing.expect(report.verdict("stub__1") == .@"empty patch");
    try std.testing.expect(report.verdict("stub__2") == .resolved);
    try std.testing.expect(report.verdict("stub__3") == .@"not graded");
    try std.testing.expectError(error.ConflictingVerdicts, model.Report.decode(alloc,
        \\{"resolved_ids":["stub__2"],"error_ids":["stub__2"]}
    , .{}));
    try std.testing.expectError(error.InvalidReport, model.Report.decode(alloc, "{\"error_ids\":{}}", .{}));
    try std.testing.expectError(error.EvaluationLimit, model.Report.decode(alloc, "{\"resolved_ids\":[\"stub__1\"]}", .{ .items = 0 }));
    try std.testing.expectError(error.InvalidReport, matrix.OwnedSelection.decode(alloc, "{\"instance\":\"stub__1\",\"selected\":\"r0\"}", .{}));
}

test "SWE-bench matrix preserves measured choice, oracle rank, and disagreements" {
    const alloc = std.testing.allocator;
    var flows_one = try model.Report.decode(alloc, "{\"resolved_ids\":[\"stub__1\"],\"unresolved_ids\":[\"stub__2\"]}", .{});
    defer flows_one.deinit();
    var flows_two = try model.Report.decode(alloc, "{\"unresolved_ids\":[\"stub__1\"],\"resolved_ids\":[\"stub__2\"]}", .{});
    defer flows_two.deinit();
    var codex_one = try model.Report.decode(alloc, "{\"error_ids\":[\"stub__1\"]}", .{});
    defer codex_one.deinit();
    var codex_two = try model.Report.decode(alloc, "{\"unresolved_ids\":[\"stub__1\"],\"empty_patch_ids\":[\"stub__2\"]}", .{});
    defer codex_two.deinit();
    var selected = try model.Report.decode(alloc, "{\"unresolved_ids\":[\"stub__1\"],\"resolved_ids\":[\"stub__2\"]}", .{});
    defer selected.deinit();
    var receipt = try matrix.OwnedSelection.decode(alloc,
        \\{"instance":"stub__1","selected":"r2","selectedRunId":"stub__1-r2","candidates":[{"score":2},{"score":1}]}
    , .{});
    defer receipt.deinit();

    const options: matrix.Options = .{
        .prefix = "synthetic",
        .instances = &.{ "stub__1", "stub__2", "stub__3" },
        .flows = &.{ &flows_one, &flows_two, null },
        .codex = &.{ &codex_one, &codex_two, null },
        .selected = &selected,
        .selections = &.{ receipt.value, .{ .instance = "stub__2", .round = 1 } },
        .patch_bytes = &.{.{ .instance = "stub__1", .flows = &.{ 8, 7, 0 }, .codex = &.{ 0, 12, 0 }, .selected = 7 }},
    };
    var report = try matrix.summarize(alloc, options, .{});
    defer report.deinit();
    try std.testing.expectEqual(@as(usize, 1), report.totals.singleAttempt.flows);
    try std.testing.expectEqual(@as(usize, 2), report.totals.bestOfN.flowsOracle);
    try std.testing.expectEqual(@as(usize, 1), report.totals.bestOfN.flowsSelected);
    try std.testing.expectEqual(@as(usize, 0), report.totals.bestOfN.codexOracle);
    try std.testing.expectEqual(@as(usize, 9), report.totals.reliability.runs);
    try std.testing.expectEqual(@as(usize, 1), report.totals.selector.hits);
    try std.testing.expectEqual(@as(usize, 1), report.totals.selector.misses);
    try std.testing.expectEqual(@as(usize, 1), report.totals.selector.notApplicable);
    try std.testing.expectEqual(@as(usize, 1), report.totals.selector.disagreements);
    try std.testing.expect(report.rows[0].selectorQuality == .miss);
    try std.testing.expect(report.rows[0].bestOfN.codexOracle == .unresolved);
    try std.testing.expectEqual(@as(u64, 7), report.rows[0].patchBytes.?.selected);
    try std.testing.expect(report.rows[0].selection.?.agrees);
    try std.testing.expectEqual(@as(f64, 2), report.rows[0].selection.?.score.?);
    try std.testing.expect(!report.rows[1].selection.?.agrees);
    try std.testing.expect(report.rows[1].bestOfN.codexOracle == .@"empty patch");
    try std.testing.expect(report.rows[2].bestOfN.codexOracle == .@"not graded");
    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    try report.writeScore(&out.writer);
    try std.testing.expect(std.mem.find(u8, out.written(), "Codex (grader oracle)") != null);
    var structured: std.Io.Writer.Allocating = .init(alloc);
    defer structured.deinit();
    try report.writeJson(&structured.writer);
    const rendered = try std.json.parseFromSlice(std.json.Value, alloc, structured.written(), .{});
    defer rendered.deinit();
    try std.testing.expect(rendered.value.object.get("generatedAt").? == .null);
    try std.testing.expect(rendered.value.object.get("arena") == null);
    const result_rows = rendered.value.object.get("rows").?.array.items;
    try std.testing.expectEqualStrings("unresolved", result_rows[0].object.get("bestOfN").?.object.get("codexOracle").?.string);
    try std.testing.expectError(error.EvaluationLimit, matrix.summarize(alloc, options, .{ .matrix_cells = 17 }));
}

test "SWE-bench ledger retains paid retries and separates torn tail from malformed rows" {
    const alloc = std.testing.allocator;
    const data =
        \\{"kind":"header","subject":"first","head":"original","at":1000,"jobs":2}
        \\{"kind":"instance","id":"stub__1","state":"pulled","at":1010}
        \\{"kind":"instance","id":"stub__1","state":"ran","patchBytes":10,"wallSeconds":40,"cost":{"usd":1.5,"usage":{"inputTokens":100000}}}
        \\{"kind":"instance","id":"stub__1","state":"pulled","at":1100}
        \\{"kind":"instance","id":"stub__1","state":"ran","patchBytes":20,"wallSeconds":80,"cost":{"usd":9,"usage":{"inputTokens":12}}}
        \\{"kind":"instance","id":"stub__1","state":"graded","at":5000,"verdict":"resolved","cost":{"totalUsd":2,"usd":7,"usage":{"inputTokens":100000}}}
        \\{"kind":"instance","id":"stub__1","state":"cleaned","at":6000}
        \\{"kind":"header","subject":"resumed","head":"updated","at":4000,"jobs":4,"budgetUsd":10}
        \\{"kind":"note"}
        \\{"broken":
        \\{"kind":"instance","id":"bad.id","state":"unknown"}
        \\{"kind":
    ;
    var reader: std.Io.Reader = .fixed(data);
    var manifest = try ledger.Ledger.read(alloc, &reader, .{});
    defer manifest.deinit();
    try std.testing.expect(manifest.torn);
    try std.testing.expectEqual(@as(usize, 2), manifest.malformed.len);
    try std.testing.expectEqual(@as(usize, 10), manifest.malformed[0].line);
    try std.testing.expect(manifest.malformed[0].reason == .syntax);
    try std.testing.expectEqual(@as(usize, 11), manifest.malformed[1].line);
    try std.testing.expect(manifest.malformed[1].reason == .shape);
    try std.testing.expect(manifest.states.get("stub__1").?.isDone());
    try std.testing.expectEqual(@as(u64, 20), manifest.states.get("stub__1").?.patchBytes.?);

    var report = try score.summarize(alloc, &manifest, null, .{ .now_ms = 7000, .total = 2 });
    defer report.deinit();
    try std.testing.expectEqualStrings("first", report.header.subject.?);
    try std.testing.expectEqualStrings("original", report.header.head.?);
    try std.testing.expectEqual(@as(usize, 1), report.differingSubjects);
    try std.testing.expectEqual(@as(u64, 4), report.header.jobs.?);
    try std.testing.expectEqual(@as(usize, 1), report.graded);
    try std.testing.expectEqual(@as(usize, 2), report.attempts);
    try std.testing.expectEqual(@as(usize, 1), report.retried);
    try std.testing.expectEqual(@as(u64, 350), report.knownSpendCents);
    try std.testing.expectEqual(@as(f64, 3.5), report.spentUsd.?);
    try std.testing.expectEqual(@as(f64, 1.75), report.meanUsd.?);
    try std.testing.expectEqual(@as(u64, 200_000), report.tokens.inputTokens);
    try std.testing.expectEqual(@as(f64, 5), report.elapsedSeconds);
    try std.testing.expectEqual(@as(f64, 12000), report.etaObserved.?);
    try std.testing.expectEqual(@as(f64, 27000), report.etaModelled.?);
    try std.testing.expectEqual(@as(usize, 1), report.notes);
}

test "SWE-bench reports paired denominators and unknown cost without turning either into zero" {
    const alloc = std.testing.allocator;
    var manifest = try ledger.Ledger.decode(alloc,
        \\{"kind":"instance","id":"stub__1","state":"ran","cost":{"usd":1}}
        \\{"kind":"instance","id":"stub__1","state":"graded","verdict":"resolved","cost":null}
        \\{"kind":"instance","id":"stub__2","state":"graded","verdict":"eval error","cost":{"usd":5,"totalUsd":null,"usage":{"reasoningTokens":3}}}
        \\{"kind":"instance","id":"psf__requests-1766","state":"graded","verdict":"unresolved","cost":{"usd":0.006}}
        \\{"kind":"instance","id":"psf__requests-2317","state":"graded","verdict":"unresolved","cost":{"usd":0.006}}
    , .{});
    defer manifest.deinit();
    try std.testing.expect(!manifest.torn);
    var dataset = try model.Dataset.decode(alloc,
        \\[{"instance_id":"stub__1","base_commit":"fixture","repo":"z-last"},
        \\{"instance_id":"stub__2","base_commit":"fixture","repo":"a-first"},
        \\{"instance_id":"psf__requests-1766","base_commit":"fixture","repo":"synthetic-pair"},
        \\{"instance_id":"psf__requests-2317","base_commit":"fixture","repo":"synthetic-pair"}]
    , .{});
    defer dataset.deinit();
    var report = try score.summarize(alloc, &manifest, &dataset, .{ .now_ms = 0 });
    defer report.deinit();
    try std.testing.expectEqualStrings("synthetic-pair", report.repos[0].repo);
    try std.testing.expectEqual(@as(usize, 2), report.repos[0].graded);
    try std.testing.expectEqualStrings("a-first", report.repos[1].repo);
    try std.testing.expectEqualStrings("z-last", report.repos[2].repo);
    try std.testing.expectEqual(@as(usize, 4), report.denominator.raw);
    try std.testing.expectEqual(@as(usize, 2), report.denominator.scored);
    try std.testing.expectEqual(@as(usize, 2), report.denominator.excluded.len);
    try std.testing.expectEqual(@as(f64, 0.25), report.rate.point);
    try std.testing.expectEqual(@as(f64, 0.5), report.scoredRate.point);
    try std.testing.expectEqual(@as(usize, 2), report.unknownAttempts);
    try std.testing.expectEqual(@as(u64, 1), report.knownSpendCents);
    try std.testing.expect(report.spentUsd == null);
    try std.testing.expect(report.meanUsd == null);
    try std.testing.expectEqual(@as(u64, 3), report.tokens.reasoningTokens);
    const interval = try score.wilson(8, 25);
    try std.testing.expectApproxEqAbs(@as(f64, 0.1720519), interval.low, 0.00001);
    try std.testing.expectApproxEqAbs(@as(f64, 0.5158973), interval.high, 0.00001);
    try std.testing.expectEqual(score.Interval{ .low = 0, .high = 1, .point = 0 }, try score.wilson(0, 0));

    var out: std.Io.Writer.Allocating = .init(alloc);
    defer out.deinit();
    try report.writeScore(&out.writer);
    try std.testing.expect(std.mem.find(u8, out.written(), "Resolve rate 50.0% over 2 scored of 4 run") != null);
    try std.testing.expect(std.mem.find(u8, out.written(), "over all 4 graded was 25.0%") != null);
    try std.testing.expect(std.mem.find(u8, out.written(), "Known costs total $0.01") != null);
}

test "SWE-bench fresh attempts clear stale verdict columns and stream reads enforce the byte budget" {
    const alloc = std.testing.allocator;
    const raw =
        \\{"kind":"instance","id":"stub__1","state":"graded","verdict":"resolved","patchBytes":100,"cost":{"usd":1}}
        \\{"kind":"instance","id":"stub__1","state":"pulled"}
        \\{"kind":"instance","id":"stub__1","state":"failed"}
    ;
    var manifest = try ledger.Ledger.decode(alloc, raw, .{});
    defer manifest.deinit();
    const state = manifest.states.get("stub__1").?;
    try std.testing.expect(state.verdict == null);
    try std.testing.expect(state.patchBytes == null);
    try std.testing.expect(!state.isDone());
    try std.testing.expectEqual(@as(usize, 1), manifest.attempts.len);

    var reader: std.Io.Reader = .fixed(raw);
    try std.testing.expectError(error.EvaluationLimit, ledger.Ledger.read(alloc, &reader, .{ .bytes = raw.len - 1 }));
    try std.testing.expectError(error.EvaluationLimit, ledger.Ledger.decode(alloc, raw, .{ .items = 2 }));
}
