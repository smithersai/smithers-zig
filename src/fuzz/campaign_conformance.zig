const std = @import("std");
const campaign = @import("campaign.zig");
const corpus = @import("corpus.zig");
const replay = @import("replay.zig");
const runner = @import("case_runner.zig");
const engine_store = @import("../engine_store.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;

const sample: replay.Case = .{
    .size = 12,
    .bias = 3,
    .null_prototype = true,
    .generation = .{ .key = 42, .words = &.{ 0, 0xabcdef09, 0xffffffff } },
    .schedule = .{ .key = 91, .words = &.{ 1, 2 } },
};
const revision = "rev\nphase ";
const input_fixture =
    "effect-fuzz 2\nkind input\nrevision \"rev\\nphase \"\nsize 12\nbias 3\nnull-prototype true\n" ++
    "key 42\ntape AAAAAAnvzav_____\nschedule-key 91\nschedule AQAAAAIAAAA\npath \n";
const replay_fixture =
    "fuzz1:WzEyLDMsdHJ1ZSw0MiwiQUFBQUFBbnZ6YXZfX19fXyIsOTEsIkFRQUFBQUlBQUFBIixbMiwwXSwiUmV0dXJuZWRGYWxzZSJd";
const guidance_trace = [_]u32{
    6, 8, 2, 7, 0, 4, 10, 5, 9, 5, 9, 6,  8, 8,  4, 2, 10, 7,  7,  9,  6,
    5, 3, 3, 4, 2, 1, 3,  3, 2, 3, 8, 10, 8, 11, 7, 5, 11, 11, 11, 11, 4,
};
const guidance_keys = [_][]const u8{
    "262b7fd9793e15f0", "511061942e8b6b4f", "5f4c1ec69774652b", "7983bb9aa26f11cd", "8466164eaa1afe68",
    "93a6ef77418556ca", "ced1592bd2e2dceb", "ddc8a8dc481e9004", "e50478db25d6c6a1",
};

test "fuzz corpus source wire preserves v2 quotes, v1 reads, and tape or codec fingerprints" {
    const input = try corpus.encode(allocator, .{ .kind = .Input, .revision = revision, .case = sample }, .{});
    defer allocator.free(input);
    try testing.expectEqualStrings(input_fixture, input);
    try testing.expectEqualStrings("263fe4d12f67369b", &(try corpus.inputKey(input)));
    const failure: corpus.Entry = .{
        .kind = .Failure,
        .revision = revision,
        .case = sample,
        .signature = "ReturnedFalse",
        .path = &.{ 2, 0 },
        .value = .{ .codec = "codec-1", .text = "0\n42" },
        .note = "ReturnedFalse\nexample",
    };
    const encoded = try corpus.encode(allocator, failure, .{});
    defer allocator.free(encoded);
    try testing.expectEqualStrings(
        "effect-fuzz 2\nkind failure\nrevision \"rev\\nphase \"\nsize 12\nbias 3\nnull-prototype true\n" ++
            "key 42\ntape AAAAAAnvzav_____\nschedule-key 91\nschedule AQAAAAIAAAA\nsignature \"ReturnedFalse\"\n" ++
            "path 2.0\ncodec \"codec-1\"\nvalue \"0\\n42\"\n# ReturnedFalse\n# example\n",
        encoded,
    );
    var decoded = try corpus.decode(allocator, encoded, .{});
    defer decoded.deinit();
    try testing.expectEqualStrings(revision, decoded.entry.revision);
    try testing.expectEqualSlices(u32, sample.generation.words, decoded.entry.case.generation.words);
    try testing.expectEqualSlices(u32, sample.schedule.words, decoded.entry.case.schedule.words);
    try testing.expectEqualSlices(u64, failure.path, decoded.entry.path);
    try testing.expectEqualStrings("0\n42", decoded.entry.value.?.text);
    try testing.expectEqualStrings("29ca49ef80b1b570", &(try corpus.failureKey(allocator, revision, failure.signature.?, replay_fixture, null)));
    try testing.expectEqualStrings("8b79bb71b8a45df8", &(try corpus.failureKey(allocator, revision, failure.signature.?, replay_fixture, failure.value)));
    const legacy =
        "effect-fuzz 1\nkind failure\nrevision old\nsize 1\nbias 2\nnull-prototype false\n" ++
        "key 1\ntape \nschedule-key 2\nschedule \nsignature Deadlock\npath 4\n# legacy note\n";
    var old = try corpus.decode(allocator, legacy, .{});
    defer old.deinit();
    try testing.expectEqualStrings("Deadlock", old.entry.signature.?);
    try testing.expectEqual(@as(u64, 4), old.entry.path[0]);
    try testing.expectError(error.Corpus, corpus.decode(allocator, legacy ++ "path 1\n", .{}));
    try testing.expectError(error.Corpus, corpus.decode(allocator, input_fixture, .{ .max_entry_bytes = 16 }));
    try testing.expectError(error.Corpus, corpus.decode(allocator, input_fixture, .{ .replay = .{ .max_words = 2 } }));
}

test "fuzz durable corpus reopens sorted namespaces and applies entry limits atomically" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const backend: engine_store.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const store: corpus.Store = .{ .backend = backend.service(), .limits = .{ .max_entries = 2 } };
    const first: corpus.StoredEntry = .{ .kind = .Input, .key = "1111111111111111", .text = input_fixture };
    try store.save(allocator, io, "target/path", first);
    const second: corpus.StoredEntry = .{ .kind = .Failure, .key = "9999999999999999", .text = input_fixture };
    try store.save(allocator, io, "target/path", second);
    try store.save(allocator, io, "target/path", second);
    try testing.expectError(error.Corpus, store.save(allocator, io, "target/path", .{
        .kind = .Failure,
        .key = "0000000000000000",
        .text = input_fixture,
    }));
    try testing.expectError(error.Corpus, store.save(allocator, io, "target/path", .{ .kind = .Input, .key = "../not-a-key", .text = input_fixture }));
    const reopened: engine_store.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const durable: corpus.Store = .{ .backend = reopened.service() };
    var snapshot = try durable.load(allocator, io, "target/path");
    defer snapshot.deinit();
    try testing.expectEqual(@as(?u64, 2), snapshot.revision);
    try testing.expectEqual(@as(usize, 2), snapshot.entries.len);
    try testing.expectEqual(.Failure, snapshot.entries[0].kind);
    try testing.expectEqualStrings(first.key, snapshot.entries[1].key);
    var isolated = try durable.load(allocator, io, "other-target");
    defer isolated.deinit();
    try testing.expectEqual(@as(usize, 0), isolated.entries.len);
}

const Synthetic = struct {
    trace: [96]u32 = undefined,
    observed: usize = 0,
    executed: usize = 0,
    generated: usize = 0,
    target_fails: enum { never, always, first_call } = .never,
    allow_generate: bool = true,

    fn target(self: *Synthetic, id: []const u8, rev: []const u8) campaign.Target(u32) {
        return .{
            .id = id,
            .revision = rev,
            .case = .{
                .generator_context = self,
                .generate = generate,
                .property_context = self,
                .property = property,
            },
            .feedback_context = self,
            .feedback = feedback,
        };
    }

    fn generate(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, state: *runner.Generation) !?u32 {
        const self: *Synthetic = @ptrCast(@alignCast(context.?));
        self.generated += 1;
        if (!self.allow_generate) return null;
        return (try state.random.next()) % 12;
    }

    fn property(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: u32, schedule: *@import("tape.zig").Cursor) !runner.Outcome {
        const self: *Synthetic = @ptrCast(@alignCast(context.?));
        self.executed += 1;
        _ = try schedule.next();
        return switch (self.target_fails) {
            .never => .passed,
            .always => .returned_false,
            .first_call => if (self.executed == 1) .returned_false else .passed,
        };
    }

    fn feedback(context: ?*anyopaque, _: std.Io, value: u32, _: runner.Outcome, sink: *campaign.Feedback) !void {
        const self: *Synthetic = @ptrCast(@alignCast(context.?));
        if (self.observed == self.trace.len) return error.TraceLimit;
        self.trace[self.observed] = value;
        self.observed += 1;
        var label: [12]u8 = undefined;
        try sink.observe(try std.fmt.bufPrint(&label, "branch-{d}", .{value % 4}));
        if (value % 2 == 1) try sink.observe("odd");
        try sink.score("branch score", @floatFromInt(value));
    }

    fn encode(_: ?*anyopaque, owner: std.mem.Allocator, _: std.Io, value: u32) ![]const u8 {
        return std.fmt.allocPrint(owner, "{d}", .{value});
    }

    fn decode(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, text: []const u8) !u32 {
        return std.fmt.parseInt(u32, text, 10);
    }
};

test "fuzz campaign seeds deterministically and replays durable input order on reopen" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const backend: engine_store.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const durable: corpus.Store = .{ .backend = backend.service() };
    const options: campaign.Options = .{ .seed = .{ .string = "synthetic seed" }, .executions = 42, .max_shrinks = 0 };
    var first: Synthetic = .{};
    var cached = try campaign.runTarget(u32, allocator, io, first.target("guide", "one"), durable, options);
    defer cached.deinit();
    try testing.expectEqual(.Passed, cached.status);
    try testing.expectEqual(@as(u64, 42), cached.stats.executions);
    try testing.expectEqual(@as(usize, 1), cached.stats.score_champions);
    try testing.expectEqual(@as(usize, 5), cached.stats.guided_features);
    try testing.expectEqual(@as(usize, 21), cached.stats.features);
    try testing.expectEqualSlices(u32, &guidance_trace, first.trace[0..first.observed]);
    var second: Synthetic = .{};
    var repeat = try campaign.runTarget(u32, allocator, io, second.target("guide", "one"), null, options);
    defer repeat.deinit();
    try testing.expectEqualSlices(u32, first.trace[0..42], second.trace[0..42]);
    try testing.expectEqual(cached.stats.corpus, repeat.stats.corpus);
    const reopened: engine_store.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const persisted: corpus.Store = .{ .backend = reopened.service() };
    var snapshot = try persisted.load(allocator, io, "guide");
    defer snapshot.deinit();
    try testing.expectEqual(guidance_keys.len, snapshot.entries.len);
    for (snapshot.entries, guidance_keys) |entry, expected| try testing.expectEqualStrings(expected, entry.key);
    var reader: Synthetic = .{};
    var read_options = options;
    read_options.executions = snapshot.entries.len;
    var resumed = try campaign.runTarget(u32, allocator, io, reader.target("guide", "one"), persisted, read_options);
    defer resumed.deinit();
    try testing.expectEqual(read_options.executions, resumed.stats.executions);
    try testing.expectEqual(@as(usize, 8), resumed.stats.corpus);
    try testing.expectEqualSlices(u32, &.{ 11, 8, 9, 10, 6, 2, 7, 5, 4 }, reader.trace[0..reader.observed]);
    for (snapshot.entries, 0..) |saved, index| {
        var entry = try corpus.decode(allocator, saved.text, .{});
        defer entry.deinit();
        try testing.expectEqual(.Input, entry.entry.kind);
        try testing.expectEqual(entry.entry.case.generation.words[0] % 12, reader.trace[index]);
    }
    var revised: Synthetic = .{};
    var after_revision = try campaign.runTarget(u32, allocator, io, revised.target("guide", "two"), persisted, .{
        .seed = options.seed,
        .executions = 1,
    });
    defer after_revision.deinit();
    try testing.expectEqual(snapshot.entries.len, after_revision.stats.stale);
}

test "fuzz campaign stores confirmed values across revisions and preserves regression-only snapshots" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const backend: engine_store.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const durable: corpus.Store = .{ .backend = backend.service() };
    var synthetic: Synthetic = .{ .target_fails = .always };
    var target = synthetic.target("value regression", "one");
    target.codec = .{ .id = "decimal", .encode = Synthetic.encode, .decode = Synthetic.decode };
    var options: campaign.Options = .{ .seed = .{ .number = 666 }, .executions = 1, .max_shrinks = 0 };
    var first = try campaign.runTarget(u32, allocator, io, target, durable, options);
    defer first.deinit();
    try testing.expectEqual(.Falsified, first.status);
    try testing.expectEqual(.Value, first.findings[0].saved);
    try testing.expectEqual(.Findings, first.stats.stopped_by);
    const stable_key = first.findings[0].store_key.?;
    var before = try durable.load(allocator, io, target.id);
    defer before.deinit();
    try testing.expectEqual(.Failure, before.entries[0].kind);
    try testing.expectEqualStrings(&stable_key, before.entries[0].key);

    options.executions = 0;
    target.revision = "two";
    synthetic.allow_generate = false;
    const calls = synthetic.generated;
    var regression = try campaign.runTarget(u32, allocator, io, target, durable, options);
    defer regression.deinit();
    try testing.expectEqual(.Falsified, regression.status);
    try testing.expectEqual(@as(usize, 1), regression.stats.regressions);
    try testing.expectEqual(@as(u64, 0), regression.stats.executions);
    try testing.expectEqual(@as(?[]const u8, null), regression.findings[0].replay);
    try testing.expectEqual(calls, synthetic.generated);
    var after = try durable.load(allocator, io, target.id);
    defer after.deinit();
    try testing.expectEqual(before.revision, after.revision);

    target.codec.?.id = "changed codec";
    try testing.expectError(error.Codec, campaign.runTarget(u32, allocator, io, target, durable, options));
}

test "fuzz campaign keeps a flaky candidate visible and persists only confirmed tape failures" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const backend: engine_store.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const durable: corpus.Store = .{ .backend = backend.service() };
    var synthetic: Synthetic = .{ .target_fails = .first_call };
    var target = synthetic.target("flaky", "one");
    var options: campaign.Options = .{ .seed = .{ .number = 666 }, .executions = 2, .max_shrinks = 0 };
    var result = try campaign.runTarget(u32, allocator, io, target, durable, options);
    defer result.deinit();
    try testing.expectEqual(.Flaky, result.status);
    try testing.expectEqual(@as(u64, 2), result.stats.executions);
    try testing.expectEqual(.passed, result.flaky[0].recheck.?);
    try testing.expectEqual(.None, result.flaky[0].saved);
    var stored = try durable.load(allocator, io, target.id);
    defer stored.deinit();
    for (stored.entries) |entry| try testing.expectEqual(.Input, entry.kind);

    synthetic.target_fails = .always;
    target.id = "tape regression";
    var confirmed = try campaign.runTarget(u32, allocator, io, target, durable, options);
    defer confirmed.deinit();
    try testing.expectEqual(.Tape, confirmed.findings[0].saved);
    target.revision = "two";
    options.executions = 0;
    var stale = try campaign.runTarget(u32, allocator, io, target, durable, options);
    defer stale.deinit();
    try testing.expectEqual(@as(usize, 1), stale.stats.stale);
    try testing.expectEqual(.Passed, stale.status);
}

test "fuzz campaign uses an injected clock and execution floor before duration stop" {
    const Clock = struct {
        ms: u64 = 0,
        fn read(context: ?*anyopaque, _: std.Io) u64 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            defer self.ms += 1;
            return self.ms;
        }
    };
    var clock: Clock = .{};
    var synthetic: Synthetic = .{};
    var report = try campaign.runTarget(u32, allocator, io, synthetic.target("bounded", "v1"), null, .{
        .seed = .{ .number = 5 },
        .executions = 20,
        .min_executions = 4,
        .duration_ms = 0,
        .clock = .{ .context = &clock, .monotonic_ms = Clock.read },
    });
    defer report.deinit();
    try testing.expectEqual(.Duration, report.stats.stopped_by);
    try testing.expectEqual(@as(u64, 4), report.stats.executions);
}

test "fuzz corpus and campaign release under allocation failure" {
    try testing.checkAllAllocationFailures(allocator, struct {
        fn run(owner: std.mem.Allocator) !void {
            var entry = try corpus.decode(owner, input_fixture, .{});
            defer entry.deinit();
            const wire = try corpus.encode(owner, entry.entry, .{});
            defer owner.free(wire);
            var synthetic: Synthetic = .{ .target_fails = .always };
            const target = synthetic.target("allocation fixture", "v1");
            var report = try campaign.runTarget(u32, owner, io, target, null, .{
                .seed = .{ .number = 5 },
                .executions = 1,
                .max_shrinks = 0,
            });
            defer report.deinit();
            try testing.expectEqual(.Falsified, report.status);
        }
    }.run, .{});
}

test "fuzz corpus retries a competing publication without losing either entry" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file: engine_store.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const Conflict = struct {
        underlying: engine_store.Store,
        attempts: usize = 0,
        const operations: engine_store.Store.VTable = .{ .load = load, .commit = commit };

        fn load(context: *const anyopaque, owner: std.mem.Allocator, project_io: std.Io, id: []const u8) engine_store.StoreError!?engine_store.Snapshot {
            const self: *const @This() = @ptrCast(@alignCast(context));
            return self.underlying.load(owner, project_io, id);
        }

        fn commit(context: *const anyopaque, owner: std.mem.Allocator, project_io: std.Io, id: []const u8, expected: ?u64, bytes: []const u8) engine_store.StoreError!u64 {
            const self: *@This() = @ptrCast(@alignCast(@constCast(context)));
            self.attempts += 1;
            if (self.attempts == 1) {
                const rival = try std.json.Stringify.valueAlloc(owner, .{
                    .version = @as(u8, 1),
                    .entries = [_]corpus.StoredEntry{.{
                        .kind = .Input,
                        .key = "2222222222222222",
                        .text = input_fixture,
                    }},
                }, .{});
                defer owner.free(rival);
                _ = try self.underlying.commit(owner, project_io, id, expected, rival);
                return error.RevisionConflict;
            }
            return self.underlying.commit(owner, project_io, id, expected, bytes);
        }
    };
    var backing: Conflict = .{ .underlying = file.service() };
    const storage: corpus.Store = .{ .backend = .{ .context = &backing, .vtable = &Conflict.operations } };
    try storage.save(allocator, io, "merge", .{
        .kind = .Input,
        .key = "1111111111111111",
        .text = input_fixture,
    });
    try testing.expectEqual(@as(usize, 2), backing.attempts);
    var snapshot = try storage.load(allocator, io, "merge");
    defer snapshot.deinit();
    try testing.expectEqual(@as(usize, 2), snapshot.entries.len);
    try testing.expectEqualStrings("1111111111111111", snapshot.entries[0].key);
    try testing.expectEqualStrings("2222222222222222", snapshot.entries[1].key);
}
