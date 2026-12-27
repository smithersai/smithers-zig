//! Report text, token replay, memory corpora and error messages. Expected
//! strings, keys, counts and traces come from running Fuzz.runTarget and
//! Fuzz.formatReport of @smthrs/fuzz at 22e35152356d4d1a9f46e8e93a26be620af7a1a6
//! on the same generators, properties and seeds.
const std = @import("std");
const campaign = @import("campaign.zig");
const corpus = @import("corpus.zig");
const runner = @import("case_runner.zig");
const tape = @import("tape.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;

const recorded_false = "fuzz1:WzEsMixmYWxzZSwzLCJCQUFBQUEiLDUsIkJnQUFBQSIsWzEsMF0sIlJldHVybmVkRmFsc2UiXQ";
const recorded_deadlock = "fuzz1:WzEsMixmYWxzZSwzLCJCQUFBQUEiLDUsIkJnQUFBQSIsW10sIkRlYWRsb2NrIl0";

fn expectReport(expected: ?[]const u8, report: *const campaign.Report) !void {
    const actual = try campaign.formatReport(allocator, report);
    defer if (actual) |text| allocator.free(text);
    if (expected) |text| return testing.expectEqualStrings(text, actual orelse return error.MissingReport);
    try testing.expect(actual == null);
}

test "fuzz report text matches the pinned formatter for every outcome" {
    var report: campaign.Report = .{
        .arena = .init(allocator),
        .status = .Falsified,
        .stats = .{ .seed = .{ .string = "a\"b" }, .executions = 12, .stopped_by = .Findings, .sources = &.{
            .{ .name = "3", .features = 2 },
            .{ .name = "9", .features = 1 },
            .{ .name = "zone", .features = 1 },
            .{ .name = "structural", .features = 4 },
            .{ .name = "causes", .features = 1 },
        } },
        .findings = &.{
            .{
                .signature = "ReturnedFalse",
                .outcome = .returned_false,
                .execution = 1,
                .shrinks = 2,
                .saved = .Tape,
                .replay = recorded_false,
                .codec_error = "the csv codec cannot encode a value: Odd",
                .input = "{\n  \"id\": 1,\n  \"tags\": [\n    \"x\",\n    \"y\"\n  ]\n}",
            },
            .{ .signature = "Deadlock", .outcome = .deadlock, .execution = 1, .shrinks = 0, .saved = .Value, .replay = null, .input = "[4]" },
        },
        .flaky = &.{
            .{ .signature = "PropertyError:Boom", .outcome = .{ .property_error = "Boom" }, .recheck = .limited, .execution = 1, .shrinks = 0, .saved = .None, .replay = null, .input = "null" },
            .{ .signature = "Died:Crash", .outcome = .{ .died = "Crash" }, .recheck = .{ .property_error = "Boom" }, .execution = 1, .shrinks = 0, .saved = .None, .replay = null, .input = "\"q\"" },
            .{ .signature = "Deadlock", .outcome = .deadlock, .recheck = .passed, .execution = 1, .shrinks = 0, .saved = .None, .replay = null, .input = "true" },
        },
    };
    defer report.deinit();
    try expectReport("Fuzzing found 2 failure(s) and 3 flaky failure(s) in 12 execution(s) (seed \"a\\\"b\")\n" ++
        "Feedback: 3, 9, zone\n" ++
        "- ReturnedFalse after 2 shrink(s)\n" ++
        "  Input: {\n  \"id\": 1,\n  \"tags\": [\n    \"x\",\n    \"y\"\n  ]\n}\n" ++
        "  Failure: returned false\n" ++
        "  Replay: " ++ recorded_false ++ "\n" ++
        "  Codec: the csv codec cannot encode a value: Odd; saved the generator tape instead\n" ++
        "  Saved as a generator tape: it replays only until the target revision changes. Add a codec to keep it.\n" ++
        "- Deadlock after 0 shrink(s)\n  Input: [4]\n  Failure: deadlock: no runnable fiber and no pending timer\n" ++
        "- FLAKY PropertyError:Boom after 0 shrink(s): the same input then gave Limited\n" ++
        "  Input: null\n  First: Boom\n  Then: reached the simulation step limit\n" ++
        "- FLAKY Died:Crash after 0 shrink(s): the same input then gave PropertyError:Boom\n" ++
        "  Input: \"q\"\n  First: Crash\n  Then: Boom\n" ++
        "- FLAKY Deadlock after 0 shrink(s): the same input then gave Passed\n" ++
        "  Input: true\n  First: deadlock: no runnable fiber and no pending timer\n  Then: passed", &report);

    report.stats.seed = .{ .number = 7 };
    report.stats.sources = report.stats.sources[3..];
    report.status = .Flaky;
    report.findings = &.{};
    report.flaky = &.{.{ .signature = "ReturnedFalse", .outcome = .returned_false, .recheck = .passed, .execution = 1, .shrinks = 0, .saved = .None, .replay = null, .input = "1" }};
    try expectReport("Fuzzing found 0 failure(s) and 1 flaky failure(s) in 12 execution(s) (seed 7)\n" ++
        "Feedback: structural exploration\n" ++
        "- FLAKY ReturnedFalse after 0 shrink(s): the same input then gave Passed\n" ++
        "  Input: 1\n  First: returned false\n  Then: passed", &report);
    report.status = .Exhausted;
    try expectReport("Fuzzing exhausted: all 12 executions were discarded; no exploratory property evaluation completed (seed 7)", &report);
    report.status = .ReplayMismatch;
    try expectReport("Fuzz replay cannot regenerate its input: the generator tape discarded or its shrink path no longer exists", &report);
    report.status = .Passed;
    try expectReport(null, &report);
}

/// Two numbers below one hundred, halved one at a time. The property fails
/// once their sum reaches a limit that a test can move.
const Pairs = struct {
    limit: u32 = 120,
    calls: usize = 0,
    fail_only: ?usize = null,
    trace: std.ArrayList(u8) = .empty,

    fn deinit(pairs: *Pairs) void {
        pairs.trace.deinit(allocator);
    }

    fn target(pairs: *Pairs) campaign.Target([2]u32) {
        return .{
            .id = "pairs",
            .revision = "one",
            .case = .{ .property_context = pairs, .generate = generate, .shrink = shrink, .property = property },
            .feedback = feedback,
            .codec = .{ .id = "csv", .encode = encode, .decode = decode },
            .format = campaign.nativeFormat([2]u32),
        };
    }

    fn generate(_: ?*anyopaque, _: Allocator, _: Io, state: *runner.Generation) !?[2]u32 {
        const first = (try state.random.next()) % 100;
        return .{ first, (try state.random.next()) % 100 };
    }

    fn shrink(_: ?*anyopaque, _: Allocator, _: Io, pair: [2]u32, index: u64) !?[2]u32 {
        var position = index;
        if (pair[0] > 0) {
            if (position == 0) return .{ pair[0] >> 1, pair[1] };
            position -= 1;
        }
        return if (pair[1] > 0 and position == 0) .{ pair[0], pair[1] >> 1 } else null;
    }

    fn property(context: ?*anyopaque, _: Allocator, _: Io, pair: [2]u32, schedule: *tape.Cursor) !runner.Outcome {
        const pairs: *Pairs = @ptrCast(@alignCast(context.?));
        pairs.calls += 1;
        var buffer: [16]u8 = undefined;
        try pairs.trace.appendSlice(allocator, try std.fmt.bufPrint(&buffer, "{d},{d} ", .{ pair[0], pair[1] }));
        _ = try schedule.next();
        if (pairs.fail_only) |call| return if (pairs.calls == call) .returned_false else .passed;
        return if (pair[0] + pair[1] >= pairs.limit) .{ .property_error = "Boom" } else .passed;
    }

    fn feedback(_: ?*anyopaque, _: Io, pair: [2]u32, _: runner.Outcome, sink: *campaign.Feedback) !void {
        if (pair[0] > 50) try sink.observe("high");
        try sink.feature("zone", &.{'0' + @as(u8, @intCast(pair[0] / 25))});
    }

    fn encode(_: ?*anyopaque, owner: Allocator, _: Io, pair: [2]u32) ![]const u8 {
        if (pair[0] % 2 == 1) return error.Odd;
        return std.fmt.allocPrint(owner, "{d},{d}", .{ pair[0], pair[1] });
    }

    fn decode(_: ?*anyopaque, _: Allocator, _: Io, text: []const u8) ![2]u32 {
        const comma = std.mem.findScalar(u8, text, ',') orelse return error.NotAPair;
        return .{ try std.fmt.parseInt(u32, text[0..comma], 10), try std.fmt.parseInt(u32, text[comma + 1 ..], 10) };
    }

    fn expectTrace(pairs: *Pairs, expected: []const u8) !void {
        try testing.expectEqualStrings(expected, std.mem.trimEnd(u8, pairs.trace.items, " "));
        pairs.trace.clearRetainingCapacity();
    }
};

const Resume = struct {
    seed: i64,
    executions: u64,
    text: []const u8,
    keys: []const []const u8,
    failure: []const u8,
    trace: []const u8,
    resumed: []const u8,
};

const resumes = [_]Resume{ .{
    .seed = 3,
    .executions = 4,
    .text = "Fuzzing found 1 failure(s) in 4 execution(s) (seed 3)\nFeedback: zone, observations\n" ++
        "- PropertyError:Boom after 1 shrink(s)\n  Input: [\n  76,\n  45\n]\n  Failure: Boom\n" ++
        "  Replay: fuzz1:WzEwLDYsZmFsc2UsMzQwNTgyNDY5MSwiUUtfSzExV1ZZZFkiLDMzNTQ4NzE5OTgsIkFBQUFBQSIsW10sIlByb3BlcnR5RXJyb3I6Qm9vbSJd",
    .keys = &.{ "5c161c97448cb82e", "d59a02cd5e36c634", "3f777e92d1ff24c7", "634fe29bc34da575", "747a4dee82d4fae7" },
    .failure = "effect-fuzz 2\nkind failure\nrevision \"one\"\nsize 10\nbias 6\nnull-prototype false\nkey 3405824691\n" ++
        "tape QK_K11WVYdY\nschedule-key 3354871998\nschedule AAAAAA\nsignature \"PropertyError:Boom\"\npath \n" ++
        "codec \"csv\"\nvalue \"76,45\"\n# PropertyError:Boom\n# 76,45\n",
    .trace = "48,46 3,7 7,58 76,45 38,45 76,22 76,45 76,45",
    .resumed = "76,45 48,46 3,7 7,58 76,45",
}, .{
    .seed = 6,
    .executions = 3,
    .text = "Fuzzing found 1 failure(s) in 3 execution(s) (seed 6)\nFeedback: zone, observations\n" ++
        "- PropertyError:Boom after 1 shrink(s)\n  Input: [\n  85,\n  35\n]\n  Failure: Boom\n" ++
        "  Replay: fuzz1:WzYsMix0cnVlLDI0NTA5NDkyMTQsIjJiRFpaQmZGZzdNIiwyODcxMDA1NywiQUFBQUFBIixbXSwiUHJvcGVydHlFcnJvcjpCb29tIl0\n" ++
        "  Codec: the csv codec cannot encode a value: Odd; saved the generator tape instead\n" ++
        "  Saved as a generator tape: it replays only until the target revision changes. Add a codec to keep it.",
    .keys = &.{ "961363b49b3a9cd4", "97999c02d7f20955", "dd654fc54aebe930", "25a42816a3aee8a8" },
    .failure = "effect-fuzz 2\nkind failure\nrevision \"one\"\nsize 6\nbias 2\nnull-prototype true\nkey 2450949214\n" ++
        "tape 2bDZZBfFg7M\nschedule-key 28710057\nschedule AAAAAA\nsignature \"PropertyError:Boom\"\npath \n" ++
        "# PropertyError:Boom\n# [85,35]\n",
    .trace = "26,69 43,14 85,35 42,35 85,17 85,35 85,35",
    .resumed = "85,35 26,69 43,14 85,35",
} };

test "fuzz memory corpus keeps first-saved order across a pinned save and resume" {
    for (resumes) |expected| {
        var store: corpus.MemoryStore = .init(allocator);
        defer store.deinit();
        var pairs: Pairs = .{};
        defer pairs.deinit();
        const target = pairs.target();
        var first = try campaign.runTargetWithStore([2]u32, allocator, io, target, store.service(), .{ .seed = .{ .number = expected.seed }, .executions = 60 });
        defer first.deinit();
        try testing.expectEqual(expected.executions, first.stats.executions);
        try expectReport(expected.text, &first);
        try pairs.expectTrace(expected.trace);
        var saved = try store.load(allocator, io, target.id);
        defer saved.deinit();
        try testing.expectEqual(expected.keys.len, saved.entries.len);
        for (saved.entries, expected.keys, 0..) |entry, key, index| {
            try testing.expectEqualStrings(key, entry.key);
            try testing.expectEqual(if (index + 1 == expected.keys.len) corpus.Kind.Failure else .Input, entry.kind);
        }
        try testing.expectEqualStrings(expected.failure, saved.entries[saved.entries.len - 1].text);

        // The defect is fixed, so the fixture passes and the inputs reload.
        pairs.limit = 300;
        var again = try campaign.runTargetWithStore([2]u32, allocator, io, target, store.service(), .{ .seed = .{ .number = 9 }, .executions = expected.executions });
        defer again.deinit();
        try testing.expectEqual(.Passed, again.status);
        try testing.expectEqual(@as(usize, 1), again.stats.regressions);
        try pairs.expectTrace(expected.resumed);
        try testing.expectEqualStrings("zone", again.stats.sources[0].name);
        try testing.expectEqual(@as(usize, 1), again.stats.sources[2].features);
        try testing.expectEqualStrings("causes", again.stats.sources[2].name);
    }
}

test "fuzz memory corpus replaces in place, isolates targets and refuses without changing entries" {
    var store: corpus.MemoryStore = .init(allocator);
    defer store.deinit();
    store.limits = .{ .max_entries = 2, .max_store_bytes = 8, .max_entry_bytes = 6 };
    const port = store.service();
    try port.save(allocator, io, "", .{ .kind = .Input, .key = "zz", .text = "one" });
    try port.save(allocator, io, "", .{ .kind = .Failure, .key = "zz", .text = "two" });
    try port.save(allocator, io, "", .{ .kind = .Input, .key = "zz", .text = "three" });
    try testing.expectError(error.Corpus, port.save(allocator, io, "", .{ .kind = .Input, .key = "third", .text = "" }));
    try testing.expectError(error.Corpus, port.save(allocator, io, "", .{ .kind = .Failure, .key = "zz", .text = "four" }));
    try testing.expectError(error.Corpus, port.save(allocator, io, "", .{ .kind = .Failure, .key = "zz", .text = "seven!!" }));
    try testing.expectError(error.Corpus, port.save(allocator, io, "", .{ .kind = .Failure, .key = "zz", .text = "\xff" }));
    var loaded = try port.load(allocator, io, "");
    defer loaded.deinit();
    try testing.expectEqual(@as(usize, 2), loaded.entries.len);
    try testing.expectEqual(.Input, loaded.entries[0].kind);
    try testing.expectEqualStrings("three", loaded.entries[0].text);
    try testing.expectEqualStrings("two", loaded.entries[1].text);
    var other = try port.load(allocator, io, "other");
    defer other.deinit();
    try testing.expectEqual(@as(usize, 0), other.entries.len);
}

test "fuzz campaign replays one token without a search, a store or a budget" {
    var store: corpus.MemoryStore = .init(allocator);
    defer store.deinit();
    var pairs: Pairs = .{ .limit = 0 };
    defer pairs.deinit();
    const target = pairs.target();
    var options: campaign.Options = .{ .seed = .{ .number = 1 }, .replay = recorded_false };
    var moved = try campaign.runTargetWithStore([2]u32, allocator, io, target, store.service(), options);
    defer moved.deinit();
    try testing.expectEqual(.Replay, moved.stats.stopped_by);
    try testing.expectEqual(@as(u64, 1), moved.stats.executions);
    try testing.expectEqual(@as(u64, 1), moved.findings[0].execution);
    try testing.expectEqual(.None, moved.findings[0].saved);
    try testing.expectEqualStrings("[\n  4,\n  66\n]", moved.findings[0].initial_input.?);
    try expectReport("Fuzzing found 1 failure(s) in 1 execution(s) (seed \"replay\")\nFeedback: structural exploration\n" ++
        "- PropertyError:Boom after 2 shrink(s)\n  Input: [\n  2,\n  33\n]\n  Failure: Boom\n" ++
        "  Replay expected ReturnedFalse, got PropertyError:Boom\n  Replay: " ++ recorded_false, &moved);
    try testing.expectEqual(@as(usize, 0), store.targets.count());

    pairs.limit = 300;
    var fixed = try campaign.runTarget([2]u32, allocator, io, target, null, options);
    defer fixed.deinit();
    try testing.expectEqual(.Passed, fixed.status);
    try testing.expectEqual(@as(usize, 0), fixed.stats.stale);

    pairs.calls = 0;
    pairs.fail_only = 1;
    var flaky = try campaign.run([2]u32, allocator, io, target, options);
    defer flaky.deinit();
    try testing.expectEqual(.Flaky, flaky.status);
    try testing.expectEqual(.passed, flaky.flaky[0].recheck.?);

    // This path selects a second child that a pair of zeros does not have.
    options.replay = "fuzz1:WzEsMixmYWxzZSwzLCJBQUFBQUFBQUFBQSIsNSwiIixbMV0sIkRlYWRsb2NrIl0";
    var stale = try campaign.run([2]u32, allocator, io, target, options);
    defer stale.deinit();
    try testing.expectEqual(.ReplayMismatch, stale.status);
    try testing.expectEqual(@as(usize, 1), stale.stats.stale);
    options.plateau = 0;
    try testing.expectError(error.Configuration, campaign.run([2]u32, allocator, io, target, options));
}

test "fuzz run needs no identity and defaults to ten seconds of injected time" {
    const Ticks = struct {
        now: u64 = 5,
        fn read(context: ?*anyopaque, _: Io) u64 {
            const ticks: *@This() = @ptrCast(@alignCast(context.?));
            defer ticks.now += 2500;
            return ticks.now;
        }
    };
    var pairs: Pairs = .{ .limit = 300 };
    defer pairs.deinit();
    var target = pairs.target();
    target.id = "";
    target.revision = "";
    var diagnostic: campaign.Diagnostic = .{};
    try testing.expectError(error.Configuration, campaign.runTarget([2]u32, allocator, io, target, null, .{ .seed = .{ .number = 1 }, .executions = 1, .diagnostic = &diagnostic }));
    try testing.expectError(error.Configuration, campaign.run([2]u32, allocator, io, target, .{ .seed = .{ .number = 1 } }));
    var ticks: Ticks = .{};
    var options: campaign.Options = .{ .seed = .{ .number = 1 }, .clock = .{ .context = &ticks, .monotonic_ms = Ticks.read } };
    var timed = try campaign.run([2]u32, allocator, io, target, options);
    defer timed.deinit();
    try testing.expectEqual(.Duration, timed.stats.stopped_by);
    try testing.expectEqual(@as(u64, 3), timed.stats.executions);
    // Any explicit budget replaces the default one.
    options.plateau = 6;
    var settled = try campaign.run([2]u32, allocator, io, target, options);
    defer settled.deinit();
    try testing.expectEqual(.Plateau, settled.stats.stopped_by);
}

const Faults = struct {
    generate_error: ?anyerror = null,
    shrink_error: ?anyerror = null,
    property_error: ?anyerror = null,
    feedback_error: ?anyerror = null,
    load_error: ?runner.FuzzError = null,
    save_error: ?runner.FuzzError = null,
    codec_id: ?[]const u8 = null,
    discard: enum { never, always, on_shrink } = .never,
    outcome: runner.Outcome = .passed,
    entries: []const corpus.StoredEntry = &.{},
    replay: ?[]const u8 = null,

    const port: corpus.Port.VTable = .{ .load = load, .save = save };

    fn from(context: ?*anyopaque) *const Faults {
        return @ptrCast(@alignCast(context.?));
    }

    fn generate(context: ?*anyopaque, _: Allocator, _: Io, state: *runner.Generation) !?u32 {
        const faults = from(context);
        if (faults.generate_error) |err| return err;
        const word = try state.random.next();
        if (faults.discard == .always or (faults.discard == .on_shrink and state.shrinks)) return null;
        return word % 100;
    }

    fn shrink(context: ?*anyopaque, _: Allocator, _: Io, _: u32, _: u64) !?u32 {
        return from(context).shrink_error orelse null;
    }

    fn property(context: ?*anyopaque, _: Allocator, _: Io, _: u32, _: *tape.Cursor) !runner.Outcome {
        return from(context).property_error orelse from(context).outcome;
    }

    fn feedback(context: ?*anyopaque, _: Io, _: u32, _: runner.Outcome, _: *campaign.Feedback) !void {
        if (from(context).feedback_error) |err| return err;
    }

    fn encode(_: ?*anyopaque, _: Allocator, _: Io, _: u32) ![]const u8 {
        return error.Unused;
    }

    fn decode(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) !u32 {
        return error.Broken;
    }

    fn load(context: *const anyopaque, owner: Allocator, _: Io, _: []const u8) runner.FuzzError!corpus.Snapshot {
        const faults: *const Faults = @ptrCast(@alignCast(context));
        if (faults.load_error) |err| return err;
        var arena: std.heap.ArenaAllocator = .init(owner);
        errdefer arena.deinit();
        const entries = try arena.allocator().dupe(corpus.StoredEntry, faults.entries);
        return .{ .arena = arena, .entries = entries, .revision = null };
    }

    fn save(context: *const anyopaque, _: Allocator, _: Io, _: []const u8, _: corpus.StoredEntry) runner.FuzzError!void {
        const faults: *const Faults = @ptrCast(@alignCast(context));
        if (faults.save_error) |err| return err;
    }

    fn run(faults: *Faults, owner: Allocator, diagnostic: ?*campaign.Diagnostic) runner.FuzzError!campaign.Report {
        return campaign.runTargetWithStore(u32, owner, io, .{
            .id = "t",
            .revision = "one",
            .case = .{ .generator_context = faults, .property_context = faults, .generate = generate, .shrink = shrink, .property = property },
            .feedback_context = faults,
            .feedback = feedback,
            .codec = if (faults.codec_id) |id| .{ .id = id, .encode = encode, .decode = decode } else null,
        }, .{ .context = faults, .vtable = &port }, .{
            .seed = .{ .number = 1 },
            .executions = 2,
            .replay = faults.replay,
            .execution_name = "simulation",
            .diagnostic = diagnostic,
        });
    }
};

const bare_failure = "effect-fuzz 2\nkind failure\nrevision \"one\"\nsize 1\nbias 2\nnull-prototype false\nkey 1\ntape \n" ++
    "schedule-key 2\nschedule \nsignature \"Deadlock\"\npath \n";

fn stored(comptime extra: []const u8) []const corpus.StoredEntry {
    return &.{.{ .kind = .Failure, .key = "abc", .text = bare_failure ++ extra }};
}

test "fuzz diagnostics carry the pinned reason and message for each failing part" {
    const Case = struct { Faults, campaign.Reason, []const u8 };
    const cases = [_]Case{
        .{ .{ .generate_error = error.Broken }, .Generation, "the generator died: Broken" },
        .{ .{ .shrink_error = error.Broken, .outcome = .returned_false }, .Generation, "a shrink candidate died: Broken" },
        .{ .{ .discard = .on_shrink, .outcome = .returned_false }, .Generation, "the generator is not deterministic: a failing tape discarded" },
        .{ .{ .property_error = error.Broken }, .Execution, "the simulation execution died: Broken" },
        .{ .{ .feedback_error = error.Broken }, .Feedback, "the target feedback died: Broken" },
        .{ .{ .load_error = error.Corpus }, .Corpus, "the corpus store died while loading: Corpus" },
        .{ .{ .save_error = error.Corpus }, .Corpus, "the corpus store died while saving Input f87acdd5be6df437: Corpus" },
        .{ .{ .entries = stored("path 1\n") }, .Corpus, "cannot read Failure abc: duplicate field \"path\"" },
        .{ .{ .entries = stored("codec \"json\"\nvalue \"1\"\n") }, .Codec, "a saved failure uses the json codec, but the target has none" },
        .{ .{ .entries = stored("codec \"json\"\nvalue \"1\"\n"), .codec_id = "csv" }, .Codec, "a saved failure uses the json codec, but the target has csv" },
        .{ .{ .entries = stored("codec \"csv\"\nvalue \"1\"\n"), .codec_id = "csv" }, .Codec, "the csv codec cannot decode a saved value: Broken" },
        .{ .{ .entries = stored(""), .outcome = .limited }, .Execution, "the simulation execution reached its step limit while replaying a saved failure" },
        .{ .{ .replay = recorded_deadlock, .outcome = .limited }, .Execution, "the simulation execution reached its step limit during replay" },
        .{ .{ .replay = "fuzz1:e30" }, .Configuration, "invalid replay token: a replay token holds nine fields" },
    };
    for (cases) |case| {
        var faults, const reason, const message = case;
        var diagnostic: campaign.Diagnostic = .{};
        if (faults.run(allocator, &diagnostic)) |success| {
            var report = success;
            report.deinit();
            return error.ExpectedFailure;
        } else |err| try testing.expectEqualStrings(@tagName(reason), @errorName(err));
        try testing.expectEqual(reason, diagnostic.reason.?);
        try testing.expectEqualStrings(message, diagnostic.message());
        // A diagnostic only adds text. The error code does not depend on it.
        if (faults.run(allocator, null)) |_| return error.ExpectedFailure else |err| try testing.expectEqualStrings(@tagName(reason), @errorName(err));
    }
    var discarding: Faults = .{ .discard = .always };
    var diagnostic: campaign.Diagnostic = .{};
    diagnostic.set(.Codec, "left over", .{});
    var exhausted = try discarding.run(allocator, &diagnostic);
    defer exhausted.deinit();
    try testing.expectEqual(.Exhausted, exhausted.status);
    try testing.expect(diagnostic.reason == null and diagnostic.message().len == 0);
    discarding.replay = recorded_deadlock;
    var mismatch = try discarding.run(allocator, null);
    defer mismatch.deinit();
    try testing.expectEqual(.ReplayMismatch, mismatch.status);
}

test "fuzz diagnostics stay empty for cancellation and allocation failure and cut long text cleanly" {
    var diagnostic: campaign.Diagnostic = .{};
    var faults: Faults = .{ .generate_error = error.Canceled };
    try testing.expectError(error.Canceled, faults.run(allocator, &diagnostic));
    try testing.expect(diagnostic.reason == null);
    faults = .{ .property_error = error.OutOfMemory };
    try testing.expectError(error.OutOfMemory, faults.run(allocator, &diagnostic));
    try testing.expect(diagnostic.reason == null);
    var wide: [1400]u8 = undefined;
    for (&wide, 0..) |*byte, index| byte.* = "é"[index % 2];
    diagnostic.set(.Corpus, "x{s}", .{&wide});
    try testing.expectEqual(@as(usize, 1023), diagnostic.message().len);
    try testing.expect(std.unicode.utf8ValidateSlice(diagnostic.message()));
}

test "fuzz scores follow pinned infinity and NaN rules and builtin names never guide" {
    const Scored = struct {
        calls: usize = 0,
        values: []const f64,
        source: ?[]const u8 = null,

        fn generate(_: ?*anyopaque, _: Allocator, _: Io, state: *runner.Generation) !?u32 {
            return (try state.random.next()) % 12;
        }

        fn property(_: ?*anyopaque, _: Allocator, _: Io, _: u32, _: *tape.Cursor) !runner.Outcome {
            return .passed;
        }

        fn feedback(context: ?*anyopaque, _: Io, _: u32, _: runner.Outcome, sink: *campaign.Feedback) !void {
            const scored: *@This() = @ptrCast(@alignCast(context.?));
            scored.calls += 1;
            if (scored.source) |source| try sink.feature(source, "k");
            // The feature map settles well before this execution.
            if (scored.calls == 150) for (scored.values) |value| try sink.score("s", value);
        }
    };
    const inf = std.math.inf(f64);
    const nan = std.math.nan(f64);
    const cases = [_]struct { []const f64, usize, usize }{
        .{ &.{}, 9, 0 }, .{ &.{5}, 10, 1 }, .{ &.{inf}, 10, 1 }, .{ &.{-inf}, 9, 0 }, .{ &.{ nan, 5 }, 9, 0 }, .{ &.{ 5, nan }, 9, 0 },
    };
    for (cases) |case| {
        const values, const corpus_size, const champions = case;
        var scored: Scored = .{ .values = values };
        var report = try campaign.run(u32, allocator, io, .{
            .case = .{ .generate = Scored.generate, .property = Scored.property },
            .feedback_context = &scored,
            .feedback = Scored.feedback,
        }, .{ .seed = .{ .number = 1 }, .executions = 200 });
        defer report.deinit();
        try testing.expectEqual(corpus_size, report.stats.corpus);
        try testing.expectEqual(champions, report.stats.score_champions);
    }
    const Named = struct { []const u8, usize, usize, []const campaign.Source };
    const named = [_]Named{
        .{ "structural", 0, 7, &.{ .{ .name = "structural", .features = 16 }, .{ .name = "causes", .features = 1 } } },
        .{ "causes", 0, 7, &.{ .{ .name = "causes", .features = 2 }, .{ .name = "structural", .features = 15 } } },
        .{ "custom", 1, 8, &.{ .{ .name = "custom", .features = 1 }, .{ .name = "structural", .features = 16 }, .{ .name = "causes", .features = 1 } } },
    };
    for (named) |case| {
        const source, const guided, const corpus_size, const sources = case;
        var scored: Scored = .{ .values = &.{}, .source = source };
        var report = try campaign.run(u32, allocator, io, .{
            .case = .{ .generate = Scored.generate, .property = Scored.property },
            .feedback_context = &scored,
            .feedback = Scored.feedback,
        }, .{ .seed = .{ .number = 1 }, .executions = 60 });
        defer report.deinit();
        try testing.expectEqual(guided, report.stats.guided_features);
        try testing.expectEqual(corpus_size, report.stats.corpus);
        try testing.expectEqualDeep(sources, report.stats.sources);
    }
}

test "fuzz drops a note that does not fit and keeps the finding when formatting fails" {
    const Broken = struct {
        fn write(_: ?*anyopaque, owner: Allocator, _: Io, _: [2]u32, _: u8) anyerror![]const u8 {
            _ = try owner.alloc(u8, 3);
            return error.Unprintable;
        }
    };
    var pairs: Pairs = .{};
    defer pairs.deinit();
    var target = pairs.target();
    target.codec = null;
    const options: campaign.Options = .{ .seed = .{ .number = 6 }, .executions = 3 };
    const without_note = resumes[1].failure[0..std.mem.find(u8, resumes[1].failure, "# ").?];
    for (0..2) |round| {
        var store: corpus.MemoryStore = .init(allocator);
        defer store.deinit();
        var bounded = options;
        if (round == 0) target.format = .{ .write = Broken.write } else {
            target.format = campaign.nativeFormat([2]u32);
            bounded.limits.max_entry_bytes = without_note.len + 8;
        }
        var report = try campaign.runTargetWithStore([2]u32, allocator, io, target, store.service(), bounded);
        defer report.deinit();
        try testing.expectEqual(.Falsified, report.status);
        try testing.expectEqual(round == 0, report.findings[0].input == null);
        var saved = try store.load(allocator, io, target.id);
        defer saved.deinit();
        try testing.expectEqualStrings(without_note, saved.entries[saved.entries.len - 1].text);
    }
}

test "fuzz reports, replays and memory corpora release under allocation failure" {
    try testing.checkAllAllocationFailures(allocator, struct {
        fn check(owner: Allocator) !void {
            var store: corpus.MemoryStore = .init(owner);
            defer store.deinit();
            var faults: Faults = .{ .outcome = .{ .died = "Crash" }, .codec_id = "csv" };
            var diagnostic: campaign.Diagnostic = .{};
            var target: campaign.Target(u32) = .{
                .id = "t",
                .revision = "one",
                .case = .{ .generator_context = &faults, .property_context = &faults, .generate = Faults.generate, .property = Faults.property },
                .codec = .{ .id = "csv", .encode = Faults.encode, .decode = Faults.decode },
                .format = campaign.nativeFormat(u32),
            };
            var report = try campaign.runTargetWithStore(u32, owner, io, target, store.service(), .{ .seed = .{ .number = 1 }, .executions = 2, .diagnostic = &diagnostic });
            defer report.deinit();
            const text = (try campaign.formatReport(owner, &report)).?;
            defer owner.free(text);
            target.codec = null;
            faults.outcome = .deadlock;
            var replayed = try campaign.run(u32, owner, io, target, .{ .seed = .{ .number = 1 }, .replay = report.findings[0].replay });
            defer replayed.deinit();
            const moved = (try campaign.formatReport(owner, &replayed)).?;
            defer owner.free(moved);
            try testing.expect(std.mem.find(u8, moved, "Replay expected Died:Crash, got Deadlock") != null);
        }
    }.check, .{});
}
