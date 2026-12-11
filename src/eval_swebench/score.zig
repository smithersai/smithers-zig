//! Deterministic fullbench scoreboard and cost accounting.
const std = @import("std");
const model = @import("model.zig");
const ledger = @import("ledger.zig");
const resource = @import("../capability/resource.zig");
const Allocator = model.Allocator;
const Error = model.Error;

pub const Interval = struct { point: f64, low: f64, high: f64 };

/// The source's 95% Wilson interval, including its empty-population range.
pub fn wilson(successes: usize, total: usize) error{InvalidReport}!Interval {
    if (successes > total) return error.InvalidReport;
    if (total == 0) return .{ .point = 0, .low = 0, .high = 1 };
    const z = 1.959963984540054;
    const count: f64 = @floatFromInt(total);
    const point = @as(f64, @floatFromInt(successes)) / count;
    const denominator = 1 + (z * z) / count;
    const centre = (point + (z * z) / (2 * count)) / denominator;
    const half = (z * @sqrt((point * (1 - point)) / count + (z * z) / (4 * count * count))) / denominator;
    return .{ .point = point, .low = @max(0, centre - half), .high = @min(1, centre + half) };
}

pub const Exclusion = struct { id: []const u8, cause: []const u8, reportedIn: []const u8 = "fullbench/reports/rerun-r92.md" };
pub const pinned_exclusions = [_]Exclusion{
    .{ .id = "psf__requests-1766", .cause = "The grading container lacked an HTTPS httpbin route, and the public service was degraded during regrading." },
    .{ .id = "psf__requests-2317", .cause = "The same httpbin dependency was degraded. The public-service regrade refused 22 of 133 PASS_TO_PASS and 5 of 8 FAIL_TO_PASS checks." },
};
pub const Denominators = struct { raw: usize, scored: usize, excluded: []const Exclusion };
pub const Repo = struct { repo: []const u8, graded: usize = 0, resolved: usize = 0 };
pub const Options = struct {
    now_ms: i64,
    total: ?usize = null,
    exclusions: []const Exclusion = &pinned_exclusions,
};

pub const Summary = struct {
    arena: std.heap.ArenaAllocator,
    header: ledger.Header,
    sessions: usize,
    differingSubjects: usize,
    total: usize,
    graded: usize = 0,
    resolved: usize = 0,
    unresolved: usize = 0,
    emptyPatch: usize = 0,
    evalErrors: usize = 0,
    failed: usize = 0,
    inFlight: usize = 0,
    remaining: usize = 0,
    rate: Interval = undefined,
    denominator: Denominators = undefined,
    scoredResolved: usize = 0,
    scoredRate: Interval = undefined,
    rateExcludingRigFaults: ?Interval = null,
    attempts: usize = 0,
    retried: usize = 0,
    knownSpendCents: u64 = 0,
    spentUsd: ?f64 = null,
    unknownAttempts: usize = 0,
    meanUsd: ?f64 = null,
    projectedUsd: ?f64 = null,
    tokens: ledger.Usage = .{},
    wallTotalSeconds: f64 = 0,
    meanWallSeconds: ?f64 = null,
    elapsedSeconds: f64 = 0,
    observedPerInstance: ?f64 = null,
    modelledPerInstance: ?f64 = null,
    etaObserved: ?f64 = null,
    etaModelled: ?f64 = null,
    repos: []const Repo = &.{},
    malformed: []const ledger.Malformed = &.{},
    torn: bool = false,
    notes: usize = 0,

    pub fn deinit(summary: *Summary) void {
        summary.arena.deinit();
        summary.* = undefined;
    }

    pub fn writeScore(summary: Summary, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("# SWE-bench Verified\n\n");
        if (summary.denominator.raw == summary.denominator.scored) {
            try writer.print("Resolve rate {d:.1}% (95% Wilson {d:.1}% to {d:.1}%) across {d} graded.\n\n", .{
                summary.rate.point * 100, summary.rate.low * 100, summary.rate.high * 100, summary.graded,
            });
        } else {
            try writer.print("Resolve rate {d:.1}% over {d} scored of {d} run (95% Wilson {d:.1}% to {d:.1}%).\n", .{
                summary.scoredRate.point * 100, summary.denominator.scored,    summary.denominator.raw,
                summary.scoredRate.low * 100,   summary.scoredRate.high * 100,
            });
            try writer.print("The raw rate over all {d} graded was {d:.1}%.\n\n", .{ summary.graded, summary.rate.point * 100 });
            try writer.writeAll("## Excluded from scoring\n\n");
            for (summary.denominator.excluded) |item| try writer.print("- {s}\n", .{item.id});
            try writer.writeByte('\n');
        }
        try writer.print("{d} graded, {d} remaining, {d} failed, {d} in flight.\n", .{
            summary.graded, summary.remaining, summary.failed, summary.inFlight,
        });
        try writer.print("{d} recorded attempts, including {d} paid retries.\n", .{ summary.attempts, summary.retried });
        if (summary.spentUsd) |amount| {
            try writer.print("Total cost ${d:.2}.\n", .{amount});
        } else {
            try writer.print("Cost is unknown for {d} attempt(s). Known costs total ${d}.{d:0>2}.\n", .{
                summary.unknownAttempts, summary.knownSpendCents / 100, summary.knownSpendCents % 100,
            });
        }
        if (summary.differingSubjects != 0) {
            try writer.print("{d} of {d} sessions recorded a different subject.\n", .{ summary.differingSubjects, summary.sessions });
        }
        if (summary.torn or summary.malformed.len != 0) {
            try writer.print("{d} malformed ledger line(s). A torn tail was {s}.\n", .{
                summary.malformed.len, if (summary.torn) "present" else "absent",
            });
        }
    }
};

/// All timing values come from the recorded ledger and the supplied clock reading.
pub fn summarize(allocator: Allocator, manifest: *const ledger.Ledger, dataset: ?*const model.Dataset, options: Options) Error!Summary {
    const first = if (manifest.headers.len == 0) ledger.Header{} else manifest.headers[0];
    const last = if (manifest.headers.len == 0) ledger.Header{} else manifest.headers[manifest.headers.len - 1];
    const dataset_count = if (dataset) |source| source.rows.len else 0;
    var result: Summary = .{
        .arena = .init(allocator),
        .header = last,
        .sessions = manifest.headers.len,
        .differingSubjects = 0,
        .total = options.total orelse if (dataset_count == 0) 500 else dataset_count,
        .malformed = manifest.malformed,
        .torn = manifest.torn,
        .notes = manifest.notes,
    };
    errdefer result.deinit();
    const out = result.arena.allocator();
    result.header.subject = first.subject;
    result.header.subjectSource = first.subjectSource;
    result.header.head = first.head;
    inline for (.{ "subject", "subjectSource", "head", "seat", "runId" }) |name| {
        if (@field(result.header, name)) |value| @field(result.header, name) = try out.dupe(u8, value);
    }
    result.malformed = try out.dupe(ledger.Malformed, manifest.malformed);
    for (manifest.headers) |session| {
        if (!sameOptional(session.subject, first.subject)) result.differingSubjects += 1;
    }

    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var excluded: std.StringHashMapUnmanaged(Exclusion) = .empty;
    for (options.exclusions) |entry| {
        if (!model.validInstanceId(entry.id) or entry.cause.len == 0 or
            !std.unicode.utf8ValidateSlice(entry.cause) or !std.unicode.utf8ValidateSlice(entry.reportedIn)) return error.InvalidReport;
        if (excluded.contains(entry.id)) return error.DuplicateInstance;
        try excluded.putNoClobber(scratch, entry.id, entry);
    }
    var used: std.ArrayList(Exclusion) = .empty;
    var repos: std.StringHashMapUnmanaged(Repo) = .empty;
    var wall_count: usize = 0;
    var earliest: ?i64 = null;
    var latest: ?i64 = null;
    var earliest_key: ?i64 = null;
    for (manifest.states.values()) |state| {
        const at = state.at orelse 0;
        if (earliest_key == null or at < earliest_key.?) {
            earliest_key = at;
            earliest = state.at;
        }
        latest = @max(latest orelse at, at);
        if (state.wallSeconds) |wall| {
            wall_count += 1;
            result.wallTotalSeconds += wall;
        }
        if (state.state == .failed) result.failed += 1;
        if (state.state == .pulled or state.state == .ran) result.inFlight += 1;
        const verdict = state.verdict orelse continue;

        result.graded += 1;
        switch (verdict) {
            .resolved => result.resolved += 1,
            .unresolved => result.unresolved += 1,
            .@"empty patch" => result.emptyPatch += 1,
            .@"eval error" => result.evalErrors += 1,
            .@"not graded" => return error.InvalidLedger,
        }
        if (excluded.get(state.id)) |item| {
            try used.append(out, .{
                .id = try out.dupe(u8, item.id),
                .cause = try out.dupe(u8, item.cause),
                .reportedIn = try out.dupe(u8, item.reportedIn),
            });
        } else if (verdict == .resolved) {
            result.scoredResolved += 1;
        }
        const name = if (dataset) |index| repoOf(index, state.id) else "unknown";
        const row = try repos.getOrPut(scratch, name);
        if (!row.found_existing) row.value_ptr.* = .{ .repo = try out.dupe(u8, name) };
        row.value_ptr.graded += 1;
        if (verdict == .resolved) row.value_ptr.resolved += 1;
    }
    if (result.graded > result.total) return error.InvalidLedger;
    result.remaining = result.total - result.graded;
    std.mem.sort(Exclusion, used.items, {}, exclusionLess);
    result.denominator = .{ .raw = result.graded, .scored = result.graded - used.items.len, .excluded = used.items };
    result.rate = try wilson(result.resolved, result.graded);
    result.scoredRate = try wilson(result.scoredResolved, result.denominator.scored);
    if (result.evalErrors != 0) result.rateExcludingRigFaults = try wilson(result.resolved, result.graded - result.evalErrors);

    if (!std.math.isFinite(result.wallTotalSeconds)) return error.EvaluationLimit;
    if (wall_count != 0) result.meanWallSeconds = result.wallTotalSeconds / float(wall_count);
    const start: f64 = @floatFromInt(first.at orelse earliest orelse options.now_ms);
    const end: f64 = @floatFromInt(latest orelse options.now_ms);
    result.elapsedSeconds = @max(0, (end - start) / 1000);
    if (result.graded != 0) result.observedPerInstance = result.elapsedSeconds / float(result.graded);
    if (result.meanWallSeconds) |mean| result.modelledPerInstance = mean / @as(f64, @floatFromInt(last.jobs orelse 2));
    const now: f64 = @floatFromInt(options.now_ms);
    if (result.observedPerInstance) |rate| result.etaObserved = now + rate * float(result.remaining) * 1000;
    if (result.modelledPerInstance) |rate| {
        const eta = now + rate * float(result.remaining) * 1000;
        if (!std.math.isFinite(eta)) return error.EvaluationLimit;
        result.etaModelled = eta;
    }
    const repo_rows = try out.alloc(Repo, repos.count());
    var iterator = repos.valueIterator();
    for (repo_rows) |*row| row.* = iterator.next().?.*;
    std.mem.sort(Repo, repo_rows, {}, repoLess);
    result.repos = repo_rows;

    try addSpend(scratch, manifest.attempts, &result);
    return result;
}

fn addSpend(scratch: Allocator, attempts: []const ledger.Attempt, summary: *Summary) Error!void {
    var by_instance: std.StringArrayHashMapUnmanaged(f64) = .empty;
    for (attempts) |attempt| {
        const entry = try by_instance.getOrPut(scratch, attempt.id);
        if (!entry.found_existing) entry.value_ptr.* = 0;
        const cost = attempt.cost orelse ledger.Cost{};
        try summary.tokens.add(cost.usage);
        if (cost.usd) |amount| {
            entry.value_ptr.* += amount;
        } else {
            summary.unknownAttempts += 1;
        }
    }
    var known: f64 = 0;
    for (by_instance.values()) |usd| known += usd;
    const cents = @round(known * 100);
    if (!std.math.isFinite(cents) or cents > 9_007_199_254_740_991) return error.EvaluationLimit;
    summary.knownSpendCents = @intFromFloat(cents);
    summary.attempts = attempts.len;
    summary.retried = attempts.len - by_instance.count();
    if (summary.unknownAttempts != 0) return;
    const total = cents / 100;
    summary.spentUsd = total;
    if (attempts.len == 0) return;
    const mean = total / float(attempts.len);
    summary.meanUsd = mean;
    summary.projectedUsd = mean * float(summary.total);
}

fn float(value: usize) f64 {
    return @floatFromInt(value);
}

fn sameOptional(left: ?[]const u8, right: ?[]const u8) bool {
    if (left) |value| return if (right) |other| std.mem.eql(u8, value, other) else false;
    return right == null;
}

fn repoOf(dataset: *const model.Dataset, id: []const u8) []const u8 {
    const entry = dataset.lookup(id) orelse return "unknown";
    return entry.repo orelse "unknown";
}

fn exclusionLess(_: void, left: Exclusion, right: Exclusion) bool {
    return std.mem.order(u8, left.id, right.id) == .lt;
}

fn repoLess(_: void, left: Repo, right: Repo) bool {
    if (left.graded != right.graded) return left.graded > right.graded;
    return resource.utf16Order(left.repo, right.repo) == .lt;
}
