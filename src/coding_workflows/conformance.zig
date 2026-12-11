const std = @import("std");
const crypto = @import("../crypto.zig");
const model = @import("model.zig");
const verify = @import("verify.zig");
const policy = @import("policy.zig");
const Allocator = std.mem.Allocator;
const testing = std.testing;
const digest = crypto.Digest.standard;

const source: model.StackBase = .{
    .commitId = "0123456789abcdef0123456789abcdef01234567",
    .ref = "refs/smithers/workspaces/00000000-0000-4000-8000-000000000001/sources/0123456789abcdef0123456789abcdef01234567",
};
const base: model.Revision = .{ .changeId = "base", .commitId = "parent", .treeId = "base-tree", .operationId = "op", .parentCommitIds = &.{} };
const head: model.Revision = .{ .changeId = "head", .commitId = source.commitId, .treeId = "tree", .operationId = "op", .parentCommitIds = &.{base.commitId} };
const check: model.Check = .{ .id = "lint", .target = "//pkg:lint", .flow = "lint/Lint", .flowDigest = "sha256:checker", .tier = .fast, .required = true };
const second: model.Check = .{ .id = "test", .target = "//pkg:test", .flow = "test/Test", .flowDigest = "sha256:checker", .tier = .fast, .required = true };
const optional: model.Check = .{ .id = "docs", .target = "//pkg:docs", .flow = "docs/Docs", .flowDigest = "sha256:checker", .tier = .slow, .required = false };
const delivery: model.Check = .{ .id = "ready", .target = "//pkg:ready", .flow = "ready/Ready", .flowDigest = "sha256:checker", .tier = .delivery, .required = true };
const atoms = [_]model.Revision{head};
const writes = &.{ "src/ß😀.zig", "docs/quote\".md" };
const implementation: model.Implementation = .{ .change = "first", .parent = base, .atoms = &atoms, .head = head, .reads = &.{}, .writes = writes };
const change: model.Change = .{
    .id = "first",
    .title = "Improve docs",
    .intent = "Document settings",
    .implementation = "docs/Change",
    .implementationDigest = "sha256:change",
    .atoms = &.{.{ .changeId = head.changeId, .message = "Write docs", .intent = "Document settings", .reads = &.{}, .writes = writes }},
    .checks = &.{ check, second, optional, delivery },
};
const plan: model.Plan = .{ .prompt = "Improve docs", .memoryRevision = "memory", .base = base, .changes = &.{change} };

fn passing(allocator: Allocator, current: model.Implementation, checked: model.Check) verify.Error!model.Receipt {
    const input = try verify.checkInputDigest(allocator, digest, current, checked);
    return .{
        .checkId = checked.id,
        .target = checked.target,
        .tier = checked.tier,
        .change = current.change,
        .commitId = current.head.commitId,
        .treeId = current.head.treeId,
        .inputDigest = try allocator.dupe(u8, &input),
        .status = .passed,
        .evidence = "recorded",
        .findings = &.{},
    };
}

test "coding Verify receipts bind flow, exact head, and ordered paths to the pinned RFC 8785 digest" {
    const current = verify.verifyImplementation(&atoms, writes);
    const hash = try verify.checkInputDigest(testing.allocator, digest, current, check);
    try testing.expectEqualStrings("sha256:1b290c34d352594bbb81348cf9c345590f6a709a79e76cf72730af357d56f3f3", &hash);
    try testing.expectEqualStrings(base.commitId, current.reviewBase().?);
    var receipt: model.Receipt = .{
        .checkId = check.id,
        .target = check.target,
        .tier = check.tier,
        .change = current.change,
        .commitId = current.head.commitId,
        .treeId = current.head.treeId,
        .inputDigest = &hash,
        .status = .passed,
        .evidence = "",
        .findings = &.{},
    };
    try testing.expect(try verify.receiptMatches(testing.allocator, digest, current, check, receipt));
    var altered_check = check;
    altered_check.flowDigest = "newflow";
    try testing.expect(!try verify.receiptMatches(testing.allocator, digest, current, altered_check, receipt));
    const reordered = verify.verifyImplementation(&atoms, &.{ writes[1], writes[0] });
    try testing.expect(!try verify.receiptMatches(testing.allocator, digest, reordered, check, receipt));
    receipt.treeId = "stale-tree";
    try testing.expect(!try verify.receiptMatches(testing.allocator, digest, current, check, receipt));
}

test "coding Verify prioritizes the first exact outage and ignores stale and later duplicate outages" {
    var owner = std.heap.ArenaAllocator.init(testing.allocator);
    defer owner.deinit();
    const arena = owner.allocator();
    const candidate = verify.verifyImplementation(&atoms, writes);
    const lint = try passing(arena, candidate, check);
    var outage = try passing(arena, candidate, optional);
    outage.status = .superseded;
    outage.fault = .infra;
    const read = try verify.verifySummary(arena, digest, &.{ check, optional }, candidate, &.{ lint, outage });
    try testing.expectEqual(.check_infra, read.refused.code);
    try testing.expectEqualStrings("//pkg:docs: check infrastructure unavailable", read.refused.message);
    const docs = try passing(arena, candidate, optional);
    const quiet = try verify.verifySummary(arena, digest, &.{ check, optional }, candidate, &.{ lint, docs, outage });
    try testing.expectEqual(.passed, quiet.result.status);
    outage.inputDigest = "old";
    const stale = try verify.verifySummary(arena, digest, &.{ optional, second, check }, candidate, &.{outage});
    try testing.expectEqual(.failed, stale.result.status);
    try testing.expectEqualStrings(second.id, stale.result.failed[0]);
    try testing.expectEqualStrings(check.id, stale.result.failed[1]);
    try testing.expectEqualStrings("old", stale.result.receipts[0].inputDigest);
}

test "coding Verify requires a passing exact receipt without findings and preserves legacy receipt fields" {
    var owner = std.heap.ArenaAllocator.init(testing.allocator);
    defer owner.deinit();
    const arena = owner.allocator();
    const candidate = verify.verifyImplementation(&atoms, writes);
    var receipt = try passing(arena, candidate, check);
    receipt.findings = &.{.{ .owner = candidate.change, .message = "Missing example", .sourceCommitId = head.commitId }};
    const outcome = try verify.verifySummary(arena, digest, &.{check}, candidate, &.{receipt});
    try testing.expectEqual(.failed, outcome.result.status);
    try testing.expectEqualStrings("lint", outcome.result.failed[0]);
    const encoded = try outcome.result.encode(testing.allocator);
    defer testing.allocator.free(encoded);
    try testing.expect(std.mem.indexOf(u8, encoded, "\"fault\"") == null);
    try testing.expect(std.mem.indexOf(u8, encoded, "\"finishedAt\"") == null);
    const decoded = try verify.VerifyResult.decode(testing.allocator, encoded);
    defer decoded.deinit();
    @memset(encoded, 0);
    try testing.expectEqualStrings("Missing example", decoded.value.receipts[0].findings[0].message);
    try testing.expectError(error.InvalidReceipt, verify.VerifyResult.decode(testing.allocator, "{\"status\":\"blocked\",\"failed\":[],\"receipts\":[]}"));
}

test "coding Verify receipt decoding refuses explicit nulls and coercion of literals and timestamps" {
    const template =
        \\{{"status":"passed","failed":[],"receipts":[{{"checkId":"lint","target":"//pkg:lint",
        \\ "tier":"fast","change":"first","commitId":"commit","treeId":"tree","inputDigest":"digest",
        \\ "status":"passed","evidence":"","findings":[]{s}}}]}}
    ;
    const accepted = try std.fmt.allocPrint(testing.allocator, template, .{",\"startedAt\":4.2e1,\"finishedAt\":9007199254740991"});
    defer testing.allocator.free(accepted);
    const decoded = try verify.VerifyResult.decode(testing.allocator, accepted);
    defer decoded.deinit();
    try testing.expectEqual(@as(?i64, 42), decoded.value.receipts[0].startedAt);
    for ([_][]const u8{ ",\"fault\":null", ",\"fault\":0", ",\"fault\":\"0\"", ",\"startedAt\":\"42\"", ",\"finishedAt\":9007199254740992" }) |optional_fields| {
        const invalid = try std.fmt.allocPrint(testing.allocator, template, .{optional_fields});
        defer testing.allocator.free(invalid);
        try testing.expectError(error.InvalidReceipt, verify.VerifyResult.decode(testing.allocator, invalid));
    }
}

const Captured = struct {
    observed: verify.VerifyEvidence.Source = .{ .resolved = head },
    source_count: usize = 0,
    checks_count: usize = 0,

    fn readSource(context: ?*anyopaque, _: Allocator, _: std.Io, requested: model.StackBase) verify.VerifyEvidence.ReadError!verify.VerifyEvidence.Source {
        const state: *Captured = @ptrCast(@alignCast(context.?));
        state.source_count += 1;
        if (!model.eql(requested.ref, source.ref)) return error.EvidenceUnavailable;
        return state.observed;
    }

    fn readChecks(context: ?*anyopaque, allocator: Allocator, _: std.Io, input: verify.VerifyInput, current: model.Implementation) verify.VerifyEvidence.ReadError![]const model.Receipt {
        const state: *Captured = @ptrCast(@alignCast(context.?));
        state.checks_count += 1;
        const receipts = try allocator.alloc(model.Receipt, input.checks.len);
        for (input.checks, receipts) |declared, *receipt| {
            receipt.* = passing(allocator, current, declared) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidReceipt,
            };
        }
        return receipts;
    }
};

test "coding Verify admission rejects duplicated IDs before evidence and skips check reads for empty suites" {
    var captured: Captured = .{};
    const reader: verify.VerifyEvidence = .{ .context = &captured, .source = Captured.readSource, .checks = Captured.readChecks };
    var duplicate = try verify.verify(testing.allocator, testing.io, digest, reader, .{ .source = source, .checks = &.{ check, check }, .writes = writes });
    defer duplicate.deinit();
    try testing.expectEqual(.invalid_request, duplicate.outcome.refused.code);
    try testing.expectEqual(@as(usize, 0), captured.source_count);
    var empty = try verify.verify(testing.allocator, testing.io, digest, reader, .{ .source = source, .checks = &.{}, .writes = writes });
    defer empty.deinit();
    try testing.expectEqual(.passed, empty.outcome.result.status);
    try testing.expectEqual(@as(usize, 1), captured.source_count);
    try testing.expectEqual(@as(usize, 0), captured.checks_count);
    var verified = try verify.verify(testing.allocator, testing.io, digest, reader, .{ .source = source, .checks = &.{check}, .writes = writes });
    defer verified.deinit();
    try testing.expectEqual(.passed, verified.outcome.result.status);
    try testing.expectEqual(@as(usize, 1), captured.checks_count);
    try testing.expectEqualStrings(head.commitId, verified.outcome.result.receipts[0].commitId);
}

test "coding Verify distinguishes retained source mismatch, change and missing evidence" {
    var captured: Captured = .{ .observed = .{ .resolved = base } };
    const reader: verify.VerifyEvidence = .{ .context = &captured, .source = Captured.readSource, .checks = Captured.readChecks };
    const input: verify.VerifyInput = .{ .source = source, .checks = &.{check}, .writes = writes };
    var wrong = try verify.verify(testing.allocator, testing.io, digest, reader, input);
    defer wrong.deinit();
    try testing.expectEqual(.source_refused, wrong.outcome.refused.code);
    captured.observed = .changed;
    var changed = try verify.verify(testing.allocator, testing.io, digest, reader, input);
    defer changed.deinit();
    try testing.expectEqual(.source_changed, changed.outcome.refused.code);
    captured.observed = .missing;
    var missing = try verify.verify(testing.allocator, testing.io, digest, reader, input);
    defer missing.deinit();
    try testing.expectEqual(.source_missing, missing.outcome.refused.code);
    try testing.expectEqual(@as(usize, 0), captured.checks_count);
    var invalid = input;
    invalid.source.ref = "refs/heads/main";
    try testing.expectError(error.InvalidSchema, verify.verify(testing.allocator, testing.io, digest, reader, invalid));
}

test "coding plan validates per-change check ownership and unique native identities" {
    var owner = std.heap.ArenaAllocator.init(testing.allocator);
    defer owner.deinit();
    const arena = owner.allocator();
    try testing.expectEqual(null, try policy.validatePlan(arena, plan));
    var amended = plan;
    amended.changes = &.{ change, change };
    try testing.expectEqualStrings("Duplicate Change first", (try policy.validatePlan(arena, amended)).?.message);
    var repeated = change;
    repeated.checks = &.{ check, check };
    amended.changes = &.{repeated};
    try testing.expectEqualStrings("Duplicate check lint in first", (try policy.validatePlan(arena, amended)).?.message);
    repeated.id = "second";
    repeated.checks = &.{check};
    amended.changes = &.{ change, repeated };
    try testing.expectEqualStrings("JJ change head has more than one owner", (try policy.validatePlan(arena, amended)).?.message);
}

test "coding fast gate validates the linear chain and exact receipts before outage and red gates" {
    var owner = std.heap.ArenaAllocator.init(testing.allocator);
    defer owner.deinit();
    const arena = owner.allocator();
    var lint = try passing(arena, implementation, check);
    var suite = try passing(arena, implementation, second);
    try testing.expectEqual(.accepted, std.meta.activeTag(try policy.fastGate(arena, digest, change, base, implementation, &.{ lint, suite })));
    lint.status = .failed;
    suite.status = .failed;
    suite.fault = .infra;
    try testing.expectEqual(.check_infra, (try policy.fastGate(arena, digest, change, base, implementation, &.{ lint, suite })).refused.code);
    suite.fault = .factory;
    try testing.expectEqual(.fast_gate, (try policy.fastGate(arena, digest, change, base, implementation, &.{ lint, suite })).refused.code);
    lint.fault = .infra;
    suite.inputDigest = "old";
    try testing.expectEqual(.invalid_receipt, (try policy.fastGate(arena, digest, change, base, implementation, &.{ lint, suite })).refused.code);
    var other = implementation;
    other.atoms = &.{};
    try testing.expectEqual(.stale_revision, (try policy.fastGate(arena, digest, change, base, other, &.{})).refused.code);
    other = implementation;
    other.head.operationId = "changed-op";
    try testing.expectEqual(.stale_revision, (try policy.fastGate(arena, digest, change, base, other, &.{})).refused.code);
}

test "coding assessment omits delivery, synthesizes legacy failures and checks finding ownership" {
    var owner = std.heap.ArenaAllocator.init(testing.allocator);
    defer owner.deinit();
    const arena = owner.allocator();
    var lint = try passing(arena, implementation, check);
    const suite = try passing(arena, implementation, second);
    const docs = try passing(arena, implementation, optional);
    var completed: model.ValidatedChange = .{ .implementation = implementation, .receipts = &.{ lint, suite, docs } };
    try testing.expectEqual(.validated, (try policy.assess(arena, digest, plan, &.{completed})).result.status);
    lint.status = .superseded;
    completed.receipts = &.{ lint, suite, docs };
    const failed = (try policy.assess(arena, digest, plan, &.{completed})).result;
    try testing.expectEqual(.@"changes-requested", failed.status);
    try testing.expectEqualStrings("lint: superseded", failed.findings[0].message);
    lint.findings = &.{.{ .owner = "unrelated", .message = "Missing example", .sourceCommitId = head.commitId }};
    completed.receipts = &.{ lint, suite, docs };
    try testing.expectEqual(.invalid_receipt, (try policy.assess(arena, digest, plan, &.{completed})).refused.code);
}

const FencedHead = struct {
    calls: usize = 0,
    observed: ?model.Revision,
    fn read(context: ?*anyopaque, _: Allocator, _: std.Io) verify.VerifyEvidence.ReadError!?model.Revision {
        const self: *FencedHead = @ptrCast(@alignCast(context.?));
        self.calls += 1;
        return self.observed;
    }
};

test "coding finalization checks durable equality before reading a fresh operation fence" {
    const completed = [_]model.ValidatedChange{.{ .implementation = implementation, .receipts = &.{} }};
    const assessed: model.Result = .{ .status = .validated, .changes = &completed, .findings = &.{} };
    var current = head;
    current.operationId = "fresh";
    var snapshot: FencedHead = .{ .observed = current };
    const read: policy.HeadReader = .{ .context = &snapshot, .head = FencedHead.read };
    var altered = assessed;
    altered.status = .@"changes-requested";
    try testing.expectEqual(.invalid_receipt, (try policy.fenceVibeSource(testing.allocator, testing.io, read, assessed, altered)).refused.code);
    try testing.expectEqual(@as(usize, 0), snapshot.calls);
    const accepted = try policy.fenceVibeSource(testing.allocator, testing.io, read, assessed, assessed);
    try testing.expectEqualStrings("fresh", accepted.validatedHead.operationId);
    current.parentCommitIds = &.{"other"};
    snapshot.observed = current;
    try testing.expectEqual(.stale_revision, (try policy.fenceVibeSource(testing.allocator, testing.io, read, assessed, assessed)).refused.code);
}
