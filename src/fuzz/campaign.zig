//! Seeded search, corpus rehydration, and confirmed failure regression.
const std = @import("std");
const runner = @import("case_runner.zig");
const search_api = @import("search.zig");
const corpus = @import("corpus.zig");
const replay = @import("replay.zig");
const tape = @import("tape.zig");
const diagnostics = @import("diagnostic.zig");
const format_api = @import("format.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const FuzzError = runner.FuzzError;
pub const Feedback = search_api.Feedback;
pub const FeedbackLimits = search_api.FeedbackLimits;
pub const Diagnostic = diagnostics.Diagnostic;
pub const Reason = diagnostics.Reason;
pub const Format = format_api.Format;
/// A ready-made Format for JSON values and plain Zig data.
pub const nativeFormat = format_api.native;
pub const formatReport = @import("report.zig").formatReport;

/// Leaves the number of executions to the other budgets.
pub const unbounded_executions = std.math.maxInt(u64);
const default_duration_ms = 10_000;

pub fn Codec(comptime Value: type) type {
    return struct {
        id: []const u8,
        context: ?*anyopaque = null,
        encode: *const fn (?*anyopaque, Allocator, Io, Value) anyerror![]const u8,
        decode: *const fn (?*anyopaque, Allocator, Io, []const u8) anyerror!Value,
    };
}

/// The value codec a pinned schema target gets by default, for JSON values
/// and plain Zig data. Decoding ignores unknown object members.
pub fn jsonCodec(comptime Value: type) Codec(Value) {
    return .{ .id = "json", .encode = struct {
        fn encode(_: ?*anyopaque, allocator: Allocator, _: Io, value: Value) anyerror![]const u8 {
            return format_api.jsonAlloc(allocator, value);
        }
    }.encode, .decode = struct {
        fn decode(_: ?*anyopaque, allocator: Allocator, _: Io, text: []const u8) anyerror!Value {
            return std.json.parseFromSliceLeaky(Value, allocator, text, .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
        }
    }.decode };
}

pub fn Target(comptime Value: type) type {
    return struct {
        /// Corpus identity, required by runTarget and unused by run.
        id: []const u8 = "",
        revision: []const u8 = "",
        case: runner.Target(Value),
        codec: ?Codec(Value) = null,
        feedback_context: ?*anyopaque = null,
        /// Called once for each completed exploratory evaluation, including
        /// same-revision corpus inputs replayed to rebuild guidance.
        feedback: ?*const fn (?*anyopaque, Io, Value, runner.Outcome, *Feedback) anyerror!void = null,
        /// Renders inputs for findings and for the note lines of newly saved
        /// failures. Without it findings carry no input text and saved
        /// failures carry no note.
        format: ?Format(Value) = null,
    };
}

pub const Clock = struct {
    context: ?*anyopaque,
    monotonic_ms: *const fn (?*anyopaque, Io) u64,
};

pub const Options = struct {
    seed: tape.Seed,
    /// Without executions, plateau or duration_ms the run lasts 10 seconds on
    /// the injected clock.
    executions: u64 = unbounded_executions,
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
    /// Replays this one token instead of searching. The store, the seed and
    /// every budget are then unused.
    replay: ?[]const u8 = null,
    /// Names the property's execution driver in diagnostics.
    execution_name: []const u8 = "live",
    diagnostic: ?*Diagnostic = null,
};

pub const Stop = enum { Executions, Findings, Plateau, Duration, Replay };
pub const Status = enum { Passed, Falsified, Flaky, Exhausted, ReplayMismatch };
pub const Source = struct { name: []const u8, features: usize };

pub const Stats = struct {
    seed: tape.Seed,
    executions: u64 = 0,
    discards: u64 = 0,
    corpus: usize = 0,
    features: usize = 0,
    /// Distinct features per feedback source, in the pinned property order.
    sources: []const Source = &.{},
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
    /// Why value encoding fell back to the generator tape.
    codec_error: ?[]const u8 = null,
    /// The final and the first failing input, when the target has a format.
    input: ?[]const u8 = null,
    initial_input: ?[]const u8 = null,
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
        inline for (.{ "replay", "codec_error", "input", "initial_input" }) |field| {
            if (@field(candidate, field)) |text| @field(owned, field) = try found.allocator.dupe(u8, text);
        }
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

const Reporter = struct {
    diagnostic: ?*Diagnostic,

    fn fail(reporter: Reporter, reason: Reason, comptime format: []const u8, args: anytype) FuzzError {
        if (reporter.diagnostic) |diagnostic| diagnostic.set(reason, format, args);
        return switch (reason) {
            inline else => |tag| @field(FuzzError, @tagName(tag)),
        };
    }

    /// Describes an error that already has a code, unless the callback that
    /// raised it left a more precise message.
    fn explain(reporter: Reporter, err: FuzzError, comptime format: []const u8, args: anytype) FuzzError {
        const reason: Reason = switch (err) {
            error.OutOfMemory, error.Canceled => return err,
            inline else => |tag| @field(Reason, @errorName(tag)),
        };
        if (reporter.diagnostic) |diagnostic| {
            if (diagnostic.reason == null) diagnostic.set(reason, format, args);
        }
        return err;
    }
};

/// Forwards to a case target and notes the name of any error its callbacks
/// return, which the case runner reduces to an error code.
fn Traced(comptime Value: type) type {
    return struct {
        case: runner.Target(Value),
        execution: []const u8,
        diagnostic: *Diagnostic,
        const Self = @This();

        fn target(traced: *Self) runner.Target(Value) {
            return .{
                .generator_context = traced,
                .property_context = traced,
                .min_cost = traced.case.min_cost,
                .generate = generate,
                .shrink = if (traced.case.shrink == null) null else shrink,
                .shrink_attempt = if (traced.case.shrink_attempt == null) null else shrinkAttempt,
                .property = property,
            };
        }

        fn note(traced: *Self, err: anyerror, reason: Reason, comptime format: []const u8, args: anytype) anyerror {
            if (err != error.OutOfMemory and err != error.Canceled) traced.diagnostic.set(reason, format ++ " died: {t}", args ++ .{err});
            return err;
        }

        fn generate(context: ?*anyopaque, allocator: Allocator, io: Io, state: *runner.Generation) anyerror!?Value {
            const traced: *Self = @ptrCast(@alignCast(context.?));
            return traced.case.generate(traced.case.generator_context, allocator, io, state) catch |err|
                return traced.note(err, .Generation, "the generator", .{});
        }

        fn shrink(context: ?*anyopaque, allocator: Allocator, io: Io, value: Value, index: u64) anyerror!?Value {
            const traced: *Self = @ptrCast(@alignCast(context.?));
            return traced.case.shrink.?(traced.case.generator_context, allocator, io, value, index) catch |err|
                return traced.note(err, .Generation, "a shrink candidate", .{});
        }

        fn shrinkAttempt(context: ?*anyopaque, allocator: Allocator, io: Io, value: Value, position: u64) anyerror!runner.ShrinkAttempt(Value) {
            const traced: *Self = @ptrCast(@alignCast(context.?));
            return traced.case.shrink_attempt.?(traced.case.generator_context, allocator, io, value, position) catch |err|
                return traced.note(err, .Generation, "a shrink candidate", .{});
        }

        fn property(context: ?*anyopaque, allocator: Allocator, io: Io, value: Value, schedule: *tape.Cursor) anyerror!runner.Outcome {
            const traced: *Self = @ptrCast(@alignCast(context.?));
            return traced.case.property(traced.case.property_context, allocator, io, value, schedule) catch |err|
                return traced.note(err, .Execution, "the {s} execution", .{traced.execution});
        }
    };
}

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

/// Runs a campaign with an in-memory corpus. Nothing is loaded or saved, so
/// the target needs no id or revision.
pub fn run(comptime Value: type, allocator: Allocator, io: Io, target: Target(Value), options: Options) FuzzError!Report {
    return start(Value, allocator, io, target, null, options);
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
    if (options.diagnostic) |diagnostic| diagnostic.* = .{};
    const reporter: Reporter = .{ .diagnostic = options.diagnostic };
    for ([_][]const u8{ target.id, target.revision }) |text| {
        if (!validMetadata(text, options.limits)) return reporter.fail(.Configuration, "a target needs an id and a revision of at most {d} UTF-8 bytes", .{options.limits.max_metadata_bytes});
    }
    return start(Value, allocator, io, target, store, options);
}

fn validMetadata(text: []const u8, limits: corpus.Limits) bool {
    return text.len > 0 and text.len <= limits.max_metadata_bytes and std.unicode.utf8ValidateSlice(text);
}

fn start(comptime Value: type, allocator: Allocator, io: Io, target: Target(Value), store: ?corpus.Port, options: Options) FuzzError!Report {
    try io.checkCancel();
    const diagnostic = options.diagnostic orelse return campaign(Value, allocator, io, target, store, options);
    diagnostic.* = .{};
    var traced: Traced(Value) = .{ .case = target.case, .execution = options.execution_name, .diagnostic = diagnostic };
    var observed = target;
    observed.case = traced.target();
    const reporter: Reporter = .{ .diagnostic = diagnostic };
    return campaign(Value, allocator, io, observed, store, options) catch |err| return reporter.explain(err, "the campaign exceeds a native limit", .{});
}

fn campaign(
    comptime Value: type,
    allocator: Allocator,
    io: Io,
    target: Target(Value),
    store: ?corpus.Port,
    options: Options,
) FuzzError!Report {
    const reporter: Reporter = .{ .diagnostic = options.diagnostic };
    const unbounded = options.executions == unbounded_executions;
    const minimum = "{s} must be a safe integer greater than or equal to {d}";
    if (!unbounded and options.executions > tape.max_safe_integer) return reporter.fail(.Configuration, minimum, .{ "executions", 0 });
    if (options.min_executions > tape.max_safe_integer) return reporter.fail(.Configuration, minimum, .{ "min_executions", 0 });
    if (options.plateau == 0) return reporter.fail(.Configuration, minimum, .{ "plateau", 1 });
    if (options.size > tape.max_safe_integer) return reporter.fail(.Configuration, minimum, .{ "size", 0 });
    if (options.max_findings == 0) return reporter.fail(.Configuration, minimum, .{ "max_findings", 1 });
    if (options.max_report_findings < options.max_findings) return reporter.fail(.Configuration, "max_report_findings must not be less than max_findings", .{});
    if (options.seed == .string and options.seed.string.len > options.limits.max_metadata_bytes) return reporter.fail(.Configuration, "a text seed holds at most {d} bytes", .{options.limits.max_metadata_bytes});
    if (target.codec) |codec| {
        if (!validMetadata(codec.id, options.limits)) return reporter.fail(.Configuration, "a codec needs an id of at most {d} UTF-8 bytes", .{options.limits.max_metadata_bytes});
    }
    if (options.replay) |token| return replayToken(Value, allocator, io, target, token, options, reporter);
    const fallback_ms: ?u64 = if (unbounded and options.plateau == null) default_duration_ms else null;
    const duration_ms = options.duration_ms orelse fallback_ms;
    if (duration_ms != null and options.clock == null) return reporter.fail(.Configuration, "a run bounded by time needs a clock", .{});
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
        .generator = runner.CaseGenerator.init(options.seed, options.size) catch |err| return reporter.explain(err, "a seed is a safe integer or UTF-8 text", .{}),
        .limits = options.feedback_limits,
        .max_inputs = options.max_active_inputs,
        .max_words = options.limits.replay.max_words,
        .max_corpus_words = options.max_corpus_words,
    };
    var now = if (options.clock) |clock| clock.monotonic_ms(clock.context, io) else 0;
    const deadline = if (duration_ms) |milliseconds| @as(u128, now) + milliseconds else null;
    var loaded: std.ArrayList(Loaded) = .empty;
    defer for (loaded.items) |*entry| entry.decoded.deinit();
    var pending: std.ArrayList(replay.Case) = .empty;
    if (store) |storage| {
        var snapshot = storage.load(scratch, io, target.id) catch |err| return reporter.explain(err, "the corpus store died while loading: {t}", .{err});
        defer snapshot.deinit();
        if (snapshot.entries.len > options.limits.max_entries) return reporter.fail(.Corpus, "the corpus holds more than {d} entries", .{options.limits.max_entries});
        for (snapshot.entries) |entry| {
            try io.checkCancel();
            try loaded.ensureUnusedCapacity(scratch, 1);
            var detail: diagnostics.Message = .{};
            const decoded = corpus.decodeDetailed(allocator, entry.text, options.limits, &detail) catch |err|
                return reporter.explain(err, "cannot read {t} {s}: {s}", .{ entry.kind, entry.key, detail.slice() });
            loaded.appendAssumeCapacity(.{ .stored = entry, .decoded = decoded });
            if (decoded.entry.kind != entry.kind) return reporter.fail(.Corpus, "cannot read {t} {s}: its text is an entry of the other kind", .{ entry.kind, entry.key });
        }
        for (loaded.items) |entry| {
            if (entry.decoded.entry.kind == .Failure) {
                try regression(Value, allocator, io, target, entry, options, reporter, &found, &report.stats);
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
                if (reading < now) return reporter.fail(.Configuration, "the injected clock moved backwards", .{});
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
                return reporter.explain(normalize(err, error.Feedback), "the target feedback died: {t}", .{err});
        }
        try feedback.builtin(candidate, evaluated.outcome);
        if (try search.admit(candidate, feedback)) {
            since_progress = 0;
            if (store) |storage| {
                const wire = try corpus.encode(local, .{ .kind = .Input, .revision = target.revision, .case = candidate }, options.limits);
                const key = try corpus.inputKey(wire);
                storage.save(allocator, io, target.id, .{ .kind = .Input, .key = &key, .text = wire }) catch |err|
                    return reporter.explain(err, "the corpus store died while saving Input {s}: {t}", .{ key, err });
            }
        }
        const signature = evaluated.signature orelse continue;
        if (found.confirmed.contains(signature)) continue;
        if (try newFailure(Value, allocator, io, target, candidate, evaluated.outcome, store, options, reporter, &found, report.stats.executions))
            since_progress = 0;
    }

    report.stats.corpus = search.entries.items.len;
    report.stats.features = search.pairs.count();
    const sources = try owner.alloc(Source, search.sources.count());
    var order: format_api.PropertyOrder = .{ .names = search.sources.keys() };
    for (sources) |*source| {
        const index = order.next().?;
        source.* = .{ .name = try owner.dupe(u8, search.sources.keys()[index]), .features = search.sources.values()[index] };
    }
    report.stats.sources = sources;
    report.stats.guided_features = search.guided;
    report.stats.score_champions = search.champions.count();
    settle(&report, found);
    return report;
}

fn settle(report: *Report, found: Findings) void {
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
}

/// Replays one token against the current target and confirms what it finds.
/// The failure may differ from the one the token recorded.
fn replayToken(
    comptime Value: type,
    allocator: Allocator,
    io: Io,
    target: Target(Value),
    token: []const u8,
    options: Options,
    reporter: Reporter,
) FuzzError!Report {
    var detail: diagnostics.Message = .{};
    var decoded = replay.decodeDetailed(allocator, token, options.limits.replay, &detail) catch |err|
        return reporter.explain(normalize(err, error.Configuration), "invalid replay token: {s}", .{detail.slice()});
    const shrinks = decoded.data.path.len;
    decoded.deinit();
    var report: Report = .{
        .arena = .init(allocator),
        .status = .ReplayMismatch,
        .stats = .{ .seed = .{ .string = "replay" }, .executions = 1, .stopped_by = .Replay },
        .findings = &.{},
        .flaky = &.{},
    };
    errdefer report.deinit();
    var replayed = runner.confirmReplayCase(Value, allocator, io, target.case, token, options.limits.replay) catch |err|
        return reporter.explain(err, "the {s} execution reached its step limit during replay", .{options.execution_name});
    defer replayed.deinit();
    if (replayed.result != .evaluated) {
        report.stats.stale = 1;
        return report;
    }
    const result = replayed.result.evaluated;
    var found: Findings = .{ .allocator = report.arena.allocator(), .maximum = 1 };
    if (result.signature) |signature| {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        _ = try found.record(.{
            .signature = signature,
            .outcome = result.outcome,
            .recheck = recheck(result.confirmation),
            .replay = token,
            .execution = 1,
            .shrinks = shrinks,
            .saved = .None,
            .input = try render(Value, target, arena.allocator(), io, result.value, 2),
            .initial_input = try render(Value, target, arena.allocator(), io, result.initial, 2),
        });
    }
    settle(&report, found);
    return report;
}

/// A formatter that cannot render a value must not hide the finding, so only
/// cancellation and allocation failure leave the campaign.
fn render(comptime Value: type, target: Target(Value), allocator: Allocator, io: Io, value: Value, space: u8) FuzzError!?[]const u8 {
    const format = target.format orelse return null;
    const text = format.write(format.context, allocator, io, value, space) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        else => return null,
    };
    return if (std.unicode.utf8ValidateSlice(text)) text else null;
}

fn regression(
    comptime Value: type,
    allocator: Allocator,
    io: Io,
    target: Target(Value),
    loaded: Loaded,
    options: Options,
    reporter: Reporter,
    found: *Findings,
    stats: *Stats,
) FuzzError!void {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const local = arena.allocator();
    const entry = loaded.decoded.entry;
    const limited = "the {s} execution reached its step limit while replaying a saved failure";
    const matches_revision = std.mem.eql(u8, entry.revision, target.revision);
    const signature = entry.signature orelse return error.Corpus;
    const token = if (matches_revision) replay.encode(local, .{ .case = entry.case, .path = entry.path, .signature = signature }, options.limits.replay) catch |err|
        return normalize(err, error.Corpus) else null;
    var evaluated = if (entry.value) |encoded| actual: {
        const known = if (target.codec) |codec| codec.id else "none";
        const codec = target.codec orelse return reporter.fail(.Codec, "a saved failure uses the {s} codec, but the target has {s}", .{ encoded.codec, known });
        if (!std.mem.eql(u8, encoded.codec, codec.id)) return reporter.fail(.Codec, "a saved failure uses the {s} codec, but the target has {s}", .{ encoded.codec, known });
        const value = codec.decode(codec.context, local, io, encoded.text) catch |err|
            return reporter.explain(normalize(err, error.Codec), "the {s} codec cannot decode a saved value: {t}", .{ codec.id, err });
        break :actual runner.confirmValue(Value, allocator, io, target.case, value, entry.case, options.limits.replay) catch |err|
            return reporter.explain(err, limited, .{options.execution_name});
    } else actual: {
        const replay_token = token orelse {
            stats.stale += 1;
            return;
        };
        break :actual runner.confirmReplayCase(Value, allocator, io, target.case, replay_token, options.limits.replay) catch |err|
            return reporter.explain(err, limited, .{options.execution_name});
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
    const input = try render(Value, target, local, io, result.value, 2);
    _ = try found.record(.{
        .input = input,
        .initial_input = input,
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
    reporter: Reporter,
    found: *Findings,
    execution: u64,
) FuzzError!bool {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const local = arena.allocator();
    var reduced = runner.shrinkObservedCase(Value, allocator, io, target.case, candidate, outcome, options.limits.replay, .{ .max_shrinks = options.max_shrinks }) catch |err|
        return if (err == error.Generation) reporter.explain(err, "the generator is not deterministic: a failing tape discarded", .{}) else err;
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
        .input = try render(Value, target, local, io, final.value, 2),
        .initial_input = try render(Value, target, local, io, final.initial, 2),
    };
    if (finding.recheck == null) if (store) |storage| {
        var encoded: ?corpus.Value = null;
        if (target.codec) |codec| {
            const refusal = if (codec.encode(codec.context, local, io, final.value)) |text| refusal: {
                if (text.len > options.limits.max_entry_bytes) break :refusal "TooLong";
                if (!std.unicode.utf8ValidateSlice(text)) break :refusal "InvalidUtf8";
                encoded = .{ .codec = codec.id, .text = text };
                break :refusal null;
            } else |err| refusal: {
                if (err == error.Canceled or err == error.OutOfMemory) return normalize(err, error.Codec);
                break :refusal @errorName(err);
            };
            if (refusal) |name| {
                finding.codec_fallback = true;
                finding.codec_error = try std.fmt.allocPrint(local, "the {s} codec cannot encode a value: {s}", .{ codec.id, name });
            }
        }
        var decoded = replay.decode(allocator, stable_token, options.limits.replay) catch |err| return normalize(err, error.Execution);
        defer decoded.deinit();
        const key = try corpus.failureKey(local, target.revision, actual, stable_token, encoded);
        var entry: corpus.Entry = .{
            .kind = .Failure,
            .case = decoded.data.case,
            .path = decoded.data.path,
            .revision = target.revision,
            .signature = actual,
            .value = encoded,
        };
        var wire = try corpus.encode(local, entry, options.limits);
        if (target.format != null) {
            const described = if (encoded) |value| value.text else try render(Value, target, local, io, final.value, 0);
            if (described) |text| {
                entry.note = try std.fmt.allocPrint(local, "{s}\n{s}", .{ actual, text });
                // The note is for people. One that does not fit is left out.
                if (corpus.encode(local, entry, options.limits)) |noted| {
                    wire = noted;
                } else |err| if (err != error.Corpus) return err;
            }
        }
        storage.save(allocator, io, target.id, .{ .kind = .Failure, .key = &key, .text = wire }) catch |err|
            return reporter.explain(err, "the corpus store died while saving Failure {s}: {t}", .{ key, err });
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
