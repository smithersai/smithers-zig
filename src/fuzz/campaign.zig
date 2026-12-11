//! Seeded search, corpus rehydration, and confirmed failure regression.
const std = @import("std");
const runner = @import("case_runner.zig");
const search_api = @import("search.zig");
const corpus = @import("corpus.zig");
const replay = @import("replay.zig");
const tape = @import("tape.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const FuzzError = runner.FuzzError;
pub const Feedback = search_api.Feedback;
pub const FeedbackLimits = search_api.FeedbackLimits;

pub fn Codec(comptime Value: type) type {
    return struct {
        id: []const u8,
        context: ?*anyopaque = null,
        encode: *const fn (?*anyopaque, Allocator, Io, Value) anyerror![]const u8,
        decode: *const fn (?*anyopaque, Allocator, Io, []const u8) anyerror!Value,
    };
}

pub fn Target(comptime Value: type) type {
    return struct {
        id: []const u8,
        revision: []const u8,
        case: runner.Target(Value),
        codec: ?Codec(Value) = null,
        feedback_context: ?*anyopaque = null,
        /// Called once for each completed exploratory evaluation, including
        /// same-revision corpus inputs replayed to rebuild guidance.
        feedback: ?*const fn (?*anyopaque, Io, Value, runner.Outcome, *Feedback) anyerror!void = null,
    };
}

pub const Clock = struct {
    context: ?*anyopaque,
    monotonic_ms: *const fn (?*anyopaque, Io) u64,
};

pub const Options = struct {
    seed: tape.Seed,
    executions: u64,
    size: u64 = 100,
    min_executions: u64 = 0,
    plateau: ?u64 = null,
    duration_ms: ?u64 = null,
    clock: ?Clock = null,
    max_shrinks: usize = 1000,
    max_findings: usize = 1,
    max_report_findings: usize = 512,
    max_active_inputs: usize = 512,
    max_corpus_words: usize = 512 * 1024,
    limits: corpus.Limits = .{},
    feedback_limits: FeedbackLimits = .{},
};

pub const Stop = enum { Executions, Findings, Plateau, Duration };
pub const Status = enum { Passed, Falsified, Flaky, Exhausted };

pub const Stats = struct {
    seed: tape.Seed,
    executions: u64 = 0,
    discards: u64 = 0,
    corpus: usize = 0,
    features: usize = 0,
    guided_features: usize = 0,
    score_champions: usize = 0,
    regressions: usize = 0,
    stale: usize = 0,
    stopped_by: Stop = .Executions,
};

pub const Finding = struct {
    signature: []const u8,
    replay: ?[]const u8,
    outcome: runner.Outcome,
    recheck: ?runner.Outcome = null,
    execution: u64,
    shrinks: usize,
    saved: enum { None, Tape, Value },
    store_key: ?[16]u8 = null,
    codec_fallback: bool = false,
};

pub const Report = struct {
    arena: std.heap.ArenaAllocator,
    status: Status,
    stats: Stats,
    findings: []const Finding,
    flaky: []const Finding,

    pub fn deinit(report: *Report) void {
        report.arena.deinit();
        report.* = undefined;
    }
};

const Findings = struct {
    allocator: Allocator,
    maximum: usize,
    confirmed: std.array_hash_map.String(Finding) = .empty,
    flaky: std.array_hash_map.String(Finding) = .empty,

    fn record(found: *Findings, candidate: Finding) FuzzError!bool {
        var group = if (candidate.recheck == null) &found.confirmed else &found.flaky;
        const existing = group.getPtr(candidate.signature);
        if (existing != null and candidate.recheck != null) return false;
        if (existing == null and found.confirmed.count() + found.flaky.count() >= found.maximum) return error.Corpus;
        var owned = candidate;
        owned.signature = try found.allocator.dupe(u8, candidate.signature);
        if (candidate.replay) |token| owned.replay = try found.allocator.dupe(u8, token);
        owned.outcome = try candidate.outcome.copy(found.allocator);
        if (candidate.recheck) |outcome| owned.recheck = try outcome.copy(found.allocator);
        if (existing) |slot| {
            slot.* = owned;
        } else {
            try group.put(found.allocator, owned.signature, owned);
        }
        return true;
    }
};

const Loaded = struct {
    stored: corpus.StoredEntry,
    decoded: corpus.Decoded,
};

/// Run a campaign with explicit storage, seed and optional monotonic clock.
/// Each resume recreates the seeded search and restores same-revision tapes
/// in durable order. Zero exploratory executions are read-only regressions.
pub fn runTarget(
    comptime Value: type,
    allocator: Allocator,
    io: Io,
    target: Target(Value),
    store: ?corpus.Store,
    options: Options,
) FuzzError!Report {
    return runTargetWithStore(Value, allocator, io, target, if (store) |*snapshot_store| snapshot_store.service() else null, options);
}

pub fn runTargetWithStore(
    comptime Value: type,
    allocator: Allocator,
    io: Io,
    target: Target(Value),
    store: ?corpus.Port,
    options: Options,
) FuzzError!Report {
    try io.checkCancel();
    if (target.id.len == 0 or target.revision.len == 0 or
        target.id.len > options.limits.max_metadata_bytes or target.revision.len > options.limits.max_metadata_bytes or
        !std.unicode.utf8ValidateSlice(target.id) or !std.unicode.utf8ValidateSlice(target.revision) or
        options.max_findings == 0 or options.max_report_findings < options.max_findings or
        options.plateau == 0 or (options.duration_ms != null and options.clock == null) or
        options.executions > tape.max_safe_integer or options.min_executions > tape.max_safe_integer) return error.Configuration;
    if (options.seed == .string and options.seed.string.len > options.limits.max_metadata_bytes) return error.Configuration;
    if (target.codec) |codec| {
        if (codec.id.len == 0 or codec.id.len > options.limits.max_metadata_bytes or !std.unicode.utf8ValidateSlice(codec.id)) return error.Configuration;
    }
    var report: Report = .{ .arena = .init(allocator), .status = .Passed, .stats = .{ .seed = options.seed }, .findings = &.{}, .flaky = &.{} };
    errdefer report.deinit();
    const owner = report.arena.allocator();
    if (options.seed == .string) report.stats.seed.string = try owner.dupe(u8, options.seed.string);
    var scratch_arena: std.heap.ArenaAllocator = .init(allocator);
    defer scratch_arena.deinit();
    const scratch = scratch_arena.allocator();
    var found: Findings = .{ .allocator = owner, .maximum = options.max_report_findings };
    var search: search_api.Search = .{
        .allocator = scratch,
        .generator = try .init(options.seed, options.size),
        .limits = options.feedback_limits,
        .max_inputs = options.max_active_inputs,
        .max_words = options.limits.replay.max_words,
        .max_corpus_words = options.max_corpus_words,
    };
    var now = if (options.clock) |clock| clock.monotonic_ms(clock.context, io) else 0;
    const deadline = if (options.duration_ms) |milliseconds| @as(u128, now) + milliseconds else null;
    var loaded: std.ArrayList(Loaded) = .empty;
    defer for (loaded.items) |*entry| entry.decoded.deinit();
    var pending: std.ArrayList(replay.Case) = .empty;
    if (store) |storage| {
        var snapshot = try storage.load(scratch, io, target.id);
        defer snapshot.deinit();
        if (snapshot.entries.len > options.limits.max_entries) return error.Corpus;
        for (snapshot.entries) |entry| {
            try io.checkCancel();
            try loaded.ensureUnusedCapacity(scratch, 1);
            const decoded = try corpus.decode(allocator, entry.text, options.limits);
            loaded.appendAssumeCapacity(.{ .stored = entry, .decoded = decoded });
            if (decoded.entry.kind != entry.kind) return error.Corpus;
        }
        for (loaded.items) |entry| {
            if (entry.decoded.entry.kind == .Failure) {
                try regression(Value, allocator, io, target, entry, options, &found, &report.stats);
                continue;
            }
            if (options.executions == 0) continue;
            if (!std.mem.eql(u8, entry.decoded.entry.revision, target.revision)) {
                report.stats.stale += 1;
                continue;
            }
            try pending.append(scratch, entry.decoded.entry.case);
        }
    }

    var replay_index: usize = 0;
    var since_progress: u64 = 0;
    while (true) {
        if (found.confirmed.count() >= options.max_findings) {
            report.stats.stopped_by = .Findings;
            break;
        }
        if (report.stats.executions >= options.executions) break;
        try io.checkCancel();
        if (report.stats.executions >= options.min_executions) {
            if (options.plateau) |limit| if (since_progress >= limit) {
                report.stats.stopped_by = .Plateau;
                break;
            };
            if (deadline) |end| {
                const clock = options.clock.?;
                const reading = clock.monotonic_ms(clock.context, io);
                if (reading < now) return error.Configuration;
                now = reading;
                if (now >= end) {
                    report.stats.stopped_by = .Duration;
                    break;
                }
            }
        }

        var iteration: std.heap.ArenaAllocator = .init(allocator);
        defer iteration.deinit();
        const local = iteration.allocator();
        const proposed = if (replay_index < pending.items.len) saved: {
            defer replay_index += 1;
            break :saved pending.items[replay_index];
        } else try search.proposal(local, report.stats.executions);
        report.stats.executions += 1;
        since_progress += 1;
        var observed = try runner.measureCase(Value, allocator, io, target.case, proposed, options.limits.replay);
        defer observed.deinit();
        if (observed.result != .evaluated or observed.result.evaluated.outcome == .limited) {
            report.stats.discards += 1;
            continue;
        }
        const evaluated = observed.result.evaluated;
        const candidate = evaluated.captured orelse return error.Execution;
        var feedback: Feedback = .{ .allocator = local, .limits = options.feedback_limits };
        if (target.feedback) |measure| {
            measure(target.feedback_context, io, evaluated.value, evaluated.outcome, &feedback) catch |err|
                return normalize(err, error.Feedback);
        }
        try feedback.builtin(candidate, evaluated.outcome);
        if (try search.admit(candidate, feedback)) {
            since_progress = 0;
            if (store) |storage| {
                const wire = try corpus.encode(local, .{ .kind = .Input, .revision = target.revision, .case = candidate }, options.limits);
                const key = try corpus.inputKey(wire);
                try storage.save(allocator, io, target.id, .{ .kind = .Input, .key = &key, .text = wire });
            }
        }
        const signature = evaluated.signature orelse continue;
        if (found.confirmed.contains(signature)) continue;
        if (try newFailure(Value, allocator, io, target, candidate, evaluated.outcome, store, options, &found, report.stats.executions))
            since_progress = 0;
    }

    report.stats.corpus = search.entries.items.len;
    report.stats.features = search.pairs.count();
    report.stats.guided_features = search.guided;
    report.stats.score_champions = search.champions.count();
    report.findings = found.confirmed.values();
    report.flaky = found.flaky.values();
    report.status = if (report.findings.len > 0)
        .Falsified
    else if (report.flaky.len > 0)
        .Flaky
    else if (report.stats.executions != 0 and report.stats.discards == report.stats.executions)
        .Exhausted
    else
        .Passed;
    return report;
}

fn regression(
    comptime Value: type,
    allocator: Allocator,
    io: Io,
    target: Target(Value),
    loaded: Loaded,
    options: Options,
    found: *Findings,
    stats: *Stats,
) FuzzError!void {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const local = arena.allocator();
    const entry = loaded.decoded.entry;
    const matches_revision = std.mem.eql(u8, entry.revision, target.revision);
    const signature = entry.signature orelse return error.Corpus;
    const token = if (matches_revision) replay.encode(local, .{ .case = entry.case, .path = entry.path, .signature = signature }, options.limits.replay) catch |err|
        return normalize(err, error.Corpus) else null;
    var evaluated = if (entry.value) |encoded| actual: {
        const codec = target.codec orelse return error.Codec;
        if (!std.mem.eql(u8, encoded.codec, codec.id)) return error.Codec;
        const value = codec.decode(codec.context, local, io, encoded.text) catch |err| return normalize(err, error.Codec);
        break :actual try runner.confirmValue(Value, allocator, io, target.case, value, entry.case, options.limits.replay);
    } else actual: {
        const replay_token = token orelse {
            stats.stale += 1;
            return;
        };
        break :actual try runner.confirmReplayCase(Value, allocator, io, target.case, replay_token, options.limits.replay);
    };
    defer evaluated.deinit();
    if (evaluated.result != .evaluated) {
        stats.stale += 1;
        return;
    }
    stats.regressions += 1;
    const result = evaluated.result.evaluated;
    const actual = result.signature orelse return;
    const current = if (matches_revision) replay.encode(local, .{ .case = entry.case, .path = entry.path, .signature = actual }, options.limits.replay) catch |err|
        return normalize(err, error.Corpus) else null;
    _ = try found.record(.{
        .signature = actual,
        .outcome = result.outcome,
        .recheck = recheck(result.confirmation),
        .replay = current,
        .execution = 0,
        .shrinks = 0,
        .saved = if (entry.value == null) .Tape else .Value,
        .store_key = engineKey(loaded.stored.key),
    });
}

fn newFailure(
    comptime Value: type,
    allocator: Allocator,
    io: Io,
    target: Target(Value),
    candidate: replay.Case,
    outcome: runner.Outcome,
    store: ?corpus.Port,
    options: Options,
    found: *Findings,
    execution: u64,
) FuzzError!bool {
    var reduced = try runner.shrinkObservedCase(Value, allocator, io, target.case, candidate, outcome, options.limits.replay, .{ .max_shrinks = options.max_shrinks });
    defer reduced.deinit();
    if (reduced.result != .evaluated) return error.Generation;
    const final = reduced.result.evaluated;
    const stable_token = final.replay orelse return error.Generation;
    const actual = final.signature orelse return error.Generation;
    var finding: Finding = .{
        .signature = actual,
        .outcome = final.outcome,
        .replay = stable_token,
        .execution = execution,
        .recheck = recheck(final.confirmation),
        .shrinks = final.shrinks,
        .saved = .None,
    };
    if (finding.recheck == null) if (store) |storage| {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const local = arena.allocator();
        var encoded: ?corpus.Value = null;
        if (target.codec) |codec| {
            if (codec.encode(codec.context, local, io, final.value)) |text| {
                if (text.len <= options.limits.max_entry_bytes and std.unicode.utf8ValidateSlice(text)) {
                    encoded = .{ .codec = codec.id, .text = text };
                } else {
                    finding.codec_fallback = true;
                }
            } else |err| {
                if (err == error.Canceled or err == error.OutOfMemory) return normalize(err, error.Codec);
                finding.codec_fallback = true;
            }
        }
        var decoded = replay.decode(allocator, stable_token, options.limits.replay) catch |err| return normalize(err, error.Execution);
        defer decoded.deinit();
        const key = try corpus.failureKey(local, target.revision, actual, stable_token, encoded);
        const wire = try corpus.encode(local, .{
            .kind = .Failure,
            .case = decoded.data.case,
            .path = decoded.data.path,
            .revision = target.revision,
            .signature = actual,
            .value = encoded,
        }, options.limits);
        try storage.save(allocator, io, target.id, .{ .kind = .Failure, .key = &key, .text = wire });
        finding.store_key = key;
        finding.saved = if (encoded == null) .Tape else .Value;
    };
    return found.record(finding);
}

fn engineKey(key: []const u8) ?[16]u8 {
    if (key.len != 16) return null;
    for (key) |byte| if (!std.ascii.isDigit(byte) and (byte < 'a' or byte > 'f')) return null;
    return key[0..16].*;
}

fn recheck(confirmation: runner.Confirmation) ?runner.Outcome {
    return switch (confirmation) {
        .flaky => |outcome| outcome,
        else => null,
    };
}

fn normalize(err: anyerror, fallback: FuzzError) FuzzError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => fallback,
    };
}
