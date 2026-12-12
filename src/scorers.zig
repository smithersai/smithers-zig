//! Native scorer declarations, deterministic evaluations, and replay-stable identity.
const std = @import("std");
const bounded_json = @import("bounded_json.zig");
const canonical = @import("canonical.zig");
const crypto = @import("crypto.zig");
const common = @import("scorers/common.zig");
const builtins = @import("scorers/builtin.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Error = common.Error;
pub const EvalError = common.EvalError;
pub const Input = common.Input;
pub const Result = common.Result;
pub const Outcome = common.Outcome;
pub const ScorerError = common.ScorerError;
pub const ScorerErrorCode = common.Code;
pub const Custom = common.Custom;
pub const Sampling = @import("scorers/sampling.zig").Sampling;
pub const ScoreGate = @import("scorers/gate.zig");
pub const ScoreStore = @import("scorers/score_store.zig");
pub const Scoring = @import("scorers/scoring.zig");
pub const Rubric = @import("scorers/rubric.zig");
pub const Checks = @import("scorers/checks.zig");
pub const diff = @import("scorers/diff.zig");
pub const Command = builtins.Command;
pub const DiffOptions = builtins.DiffOptions;
pub const LatencyOptions = builtins.LatencyOptions;
pub const SchemaOptions = builtins.SchemaOptions;
pub const TestsOptions = builtins.TestsOptions;

pub const Declaration = struct {
    id: []const u8,
    version: []const u8,
    name: ?[]const u8 = null,
    description: ?[]const u8 = null,
    config: ?Json = null,
};

pub const Options = struct { declaration: Declaration, score: Custom };

pub const Scorer = struct {
    id: []const u8,
    version: []const u8,
    name: []const u8,
    description: ?[]const u8,
    scorer_key: [64]u8,
    evaluator: builtins.Evaluator,

    /// Arguments and evaluator context are borrowed. Evaluation allocations belong to the returned run.
    pub fn score(scorer: Scorer, allocator: Allocator, io: std.Io, input: Input) EvalError!Run {
        try io.checkCancel();
        const arena = try allocator.create(std.heap.ArenaAllocator);
        arena.* = .init(allocator);
        errdefer release(arena);
        var outcome = try scorer.evaluator.score(arena.allocator(), io, input);
        if (outcome == .scored) {
            const result = outcome.scored;
            if (!common.validScore(result.score)) {
                outcome = common.failed(.invalid_score, "A scorer result must carry a finite score in [0, 1]");
            } else if (result.reason) |reason| if (!std.unicode.utf8ValidateSlice(reason)) {
                outcome = common.failed(.invalid_score, "A scorer reason must carry valid UTF-8 text");
            };
        }
        return .{ .arena = arena, .outcome = outcome };
    }
};

pub const Run = struct {
    arena: *std.heap.ArenaAllocator,
    outcome: Outcome,

    pub fn deinit(result: *Run) void {
        release(result.arena);
        result.* = undefined;
    }
};

/// A binding keeps the scorer, target identity, and borrowed observations intact.
pub const Binding = struct {
    scorer: Scorer,
    applies_to: []const u8,
    ground_truth: ?Json = null,
    context: ?Json = null,
    sampling: Sampling = .all,
};

pub fn make(allocator: Allocator, digest: crypto.Digest, options: Options) Error!Scorer {
    return declare(allocator, digest, options.declaration, .{ .custom = options.score });
}

fn declare(
    allocator: Allocator,
    digest: crypto.Digest,
    declaration: Declaration,
    evaluator: builtins.Evaluator,
) Error!Scorer {
    if (!common.nonblank(declaration.id) or !common.nonblank(declaration.version)) return error.InvalidDeclaration;
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var admitted = try bounded_json.admit(arena, declaration.config orelse .null, .{
        .max_depth = 1_000,
        .max_members = std.math.maxInt(usize),
        .max_nodes = std.math.maxInt(usize),
    }, .{});
    defer admitted.deinit();
    if (admitted == .refused) return error.InvalidDeclaration;
    const material = try common.object(arena, &.{
        .{ .key = "id", .value = common.asString(declaration.id) },
        .{ .key = "version", .value = common.asString(declaration.version) },
        .{ .key = "config", .value = admitted.ok.value },
    });
    const bytes = canonical.serialize(arena, material) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidDeclaration,
    };
    return .{
        .id = declaration.id,
        .version = declaration.version,
        .name = declaration.name orelse declaration.id,
        .description = declaration.description,
        .scorer_key = digest.digest(bytes) catch return error.InvalidDeclaration,
        .evaluator = evaluator,
    };
}

pub fn exact(allocator: Allocator, digest: crypto.Digest) Error!Scorer {
    return declare(allocator, digest, .{ .id = "smithers/scorers/exact", .version = "1", .name = "exact" }, .exact);
}

pub fn contains(allocator: Allocator, digest: crypto.Digest) Error!Scorer {
    const declaration: Declaration = .{ .id = "smithers/scorers/contains", .version = "1", .name = "contains" };
    return declare(allocator, digest, declaration, .contains);
}

pub fn latency(allocator: Allocator, digest: crypto.Digest, options: LatencyOptions) Error!Scorer {
    const max = options.max_ms;
    const warn = options.warn_ms orelse max;
    if (!std.math.isFinite(max) or max <= 0 or !std.math.isFinite(warn) or warn < 0 or warn > max) {
        return error.InvalidDeclaration;
    }
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const config = try common.object(scratch.allocator(), &.{
        .{ .key = "maxMs", .value = .{ .float = max } },
        .{ .key = "warnMs", .value = .{ .float = warn } },
    });
    return declare(allocator, digest, .{
        .id = "smithers/scorers/latency",
        .version = "1",
        .name = "latency",
        .config = config,
    }, .{ .latency = .{ .max_ms = max, .warn_ms = warn } });
}

pub fn diffSize(allocator: Allocator, digest: crypto.Digest, options: DiffOptions) Error!Scorer {
    return diffScorer(allocator, digest, "diffSize", options, .{ .diff_size = options });
}

pub fn touchedFiles(allocator: Allocator, digest: crypto.Digest, options: DiffOptions) Error!Scorer {
    return diffScorer(allocator, digest, "touchedFiles", options, .{ .touched_files = options });
}

fn diffScorer(
    allocator: Allocator,
    digest: crypto.Digest,
    comptime name: []const u8,
    options: DiffOptions,
    evaluator: builtins.Evaluator,
) Error!Scorer {
    if (options.max > common.max_safe_integer) return error.InvalidDeclaration;
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const config = try common.object(scratch.allocator(), &.{
        .{ .key = "max", .value = .{ .integer = @intCast(options.max) } },
    });
    return declare(allocator, digest, .{
        .id = "smithers/scorers/" ++ name,
        .version = "1",
        .name = name,
        .config = config,
    }, evaluator);
}

pub fn schemaAdherence(allocator: Allocator, digest: crypto.Digest, options: SchemaOptions) Error!Scorer {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var config = try common.object(arena, &.{
        .{ .key = "encoded", .value = options.encoded },
        .{ .key = "decoded", .value = options.decoded },
    });
    if (options.id) |id| try config.object.put(arena, "id", common.asString(id));
    if (options.name) |name| try config.object.put(arena, "name", common.asString(name));
    return declare(allocator, digest, .{
        .id = options.id orelse "smithers/scorers/schema-adherence",
        .version = options.version orelse "1",
        .name = options.name orelse "schemaAdherence",
        .config = config,
    }, .{ .schema = options.checker });
}

pub fn testsPass(allocator: Allocator, digest: crypto.Digest, options: TestsOptions) Error!Scorer {
    if (!common.nonblank(options.command) or options.timeout_ms == 0 or options.timeout_ms > common.max_safe_integer) {
        return error.InvalidDeclaration;
    }
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const config = try common.object(scratch.allocator(), &.{
        .{ .key = "command", .value = common.asString(options.command) },
        .{ .key = "timeoutMs", .value = .{ .integer = @intCast(options.timeout_ms) } },
    });
    return declare(allocator, digest, .{
        .id = "smithers/scorers/tests-pass",
        .version = "1",
        .name = "testsPass",
        .config = config,
    }, .{ .tests_pass = options });
}

fn release(arena: *std.heap.ArenaAllocator) void {
    const parent = arena.child_allocator;
    arena.deinit();
    parent.destroy(arena);
}

test {
    std.testing.refAllDecls(@This());
}

test "normalized text and containment keep their distinct contracts and durable identities" {
    const allocator = std.testing.allocator;
    const exact_scorer = try exact(allocator, .standard);
    const key = "b2564b38e7ab439d6f3c7f2bba8259861770122a52ffabdc6b2f89057756361c";
    try std.testing.expectEqualStrings(key, &exact_scorer.scorer_key);
    const input: Input = .{
        .input = .null,
        .output = .{ .string = "\u{feff}Alpha\u{a0}\t Beta \n" },
        .ground_truth = .{ .string = "Alpha Beta" },
    };
    var match = try exact_scorer.score(allocator, std.testing.io, input);
    defer match.deinit();
    try std.testing.expectEqual(@as(f64, 1), match.outcome.scored.score);
    const contains_scorer = try contains(allocator, .standard);
    var mismatch = try contains_scorer.score(allocator, std.testing.io, input);
    defer mismatch.deinit();
    try std.testing.expectEqual(@as(f64, 0), mismatch.outcome.scored.score);
    var missing = try exact_scorer.score(allocator, std.testing.io, .{ .input = .null, .output = .{ .integer = 1 } });
    defer missing.deinit();
    try std.testing.expectEqual(ScorerErrorCode.inconclusive, missing.outcome.failed.code);
}

test "latency grades the configured warning and inclusive endpoints" {
    const allocator = std.testing.allocator;
    const scorer = try latency(allocator, .standard, .{ .max_ms = 200, .warn_ms = 100 });
    const input: Input = .{ .input = .null, .output = .null, .context = .{ .integer = 150 } };
    var between = try scorer.score(allocator, std.testing.io, input);
    defer between.deinit();
    try std.testing.expectEqual(@as(f64, 0.5), between.outcome.scored.score);
    const no_warning = try latency(allocator, .standard, .{ .max_ms = 100 });
    const same_threshold = try latency(allocator, .standard, .{ .max_ms = 100, .warn_ms = 100 });
    try std.testing.expectEqual(no_warning.scorer_key, same_threshold.scorer_key);
    var at_maximum = input;
    at_maximum.context = .{ .integer = 100 };
    var at = try no_warning.score(allocator, std.testing.io, at_maximum);
    defer at.deinit();
    try std.testing.expectEqual(@as(f64, 1), at.outcome.scored.score);
    const over: LatencyOptions = .{ .max_ms = 100, .warn_ms = 101 };
    try std.testing.expectError(error.InvalidDeclaration, latency(allocator, .standard, over));
}

test "diff scorers preserve Git path identity, empty files, and header-like changed lines" {
    const source =
        \\diff --git "a/\303\251.txt" "b/\303\251.txt"
        \\--- "a/\303\251.txt"
        \\+++ "b/\303\251.txt"
        \\@@ -1 +1 @@
        \\--- a/example
        \\+++ b/example
        \\diff --git a/empty b/empty
        \\new file mode 100644
        \\diff --git a/é.txt b/é.txt
        \\--- a/é.txt
        \\+++ b/é.txt
        \\@@ -2,0 +2 @@
        \\+extra
    ;
    const allocator = std.testing.allocator;
    const counts = try diff.count(allocator, source);
    try std.testing.expectEqual(diff.Counts{ .added = 2, .removed = 1, .files = 2 }, counts);
    const size = try diffSize(allocator, .standard, .{ .max = 2 });
    const paths = try touchedFiles(allocator, .standard, .{ .max = 2 });
    const input: Input = .{ .input = .null, .output = .{ .string = source } };
    var too_big = try size.score(allocator, std.testing.io, input);
    defer too_big.deinit();
    try std.testing.expectEqual(@as(f64, 0), too_big.outcome.scored.score);
    var as_expected = try paths.score(allocator, std.testing.io, input);
    defer as_expected.deinit();
    try std.testing.expectEqual(@as(f64, 1), as_expected.outcome.scored.score);
    var incomplete = try size.score(allocator, std.testing.io, .{
        .input = .null,
        .output = .{ .string = "--- a/a\n+++ b/a\n@@ -1,2 +1 @@\n+changed" },
    });
    defer incomplete.deinit();
    try std.testing.expectEqual(ScorerErrorCode.inconclusive, incomplete.outcome.failed.code);
}

test "schema and sandbox services receive the subject and deadline and preserve inconclusive scores" {
    const Fixture = struct {
        calls: usize = 0,
        fail: bool = false,

        fn decode(_: ?*anyopaque, _: Allocator, _: std.Io, output: Json) EvalError!?[]const u8 {
            return if (output == .integer) null else "expected integer\n  at output";
        }

        fn command(context: ?*anyopaque, _: Allocator, _: std.Io, request: Command.Request) Command.RunError!i64 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.calls += 1;
            if (!std.mem.eql(u8, request.command, "fixture test") or request.timeout != .duration or
                request.timeout.duration.raw.toMilliseconds() != 50) return error.Unavailable;
            return if (self.fail) error.TimedOut else 2;
        }
    };
    const allocator = std.testing.allocator;
    const schema = try schemaAdherence(allocator, .standard, .{
        .checker = .{ .check = Fixture.decode },
        .encoded = .{ .string = "integer" },
        .decoded = .{ .string = "integer" },
    });
    const subject: Input = .{ .input = .null, .output = .{ .string = "opaque example" } };
    var mismatch = try schema.score(allocator, std.testing.io, subject);
    defer mismatch.deinit();
    const explanation = "Output does not match schema: expected integer at output";
    try std.testing.expectEqualStrings(explanation, mismatch.outcome.scored.reason.?);
    var fixture: Fixture = .{};
    const command = try testsPass(allocator, .standard, .{
        .command = "fixture test",
        .sandbox = .{ .context = &fixture, .run = Fixture.command },
        .timeout_ms = 50,
    });
    var failure = try command.score(allocator, std.testing.io, subject);
    defer failure.deinit();
    try std.testing.expectEqual(@as(f64, 0), failure.outcome.scored.score);
    try std.testing.expectEqualStrings("Command exited 2", failure.outcome.scored.reason.?);
    fixture.fail = true;
    var fault = try command.score(allocator, std.testing.io, subject);
    defer fault.deinit();
    try std.testing.expectEqual(ScorerErrorCode.inconclusive, fault.outcome.failed.code);
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);
}

test {
    _ = Scoring;
    _ = Rubric;
    _ = Checks;
}

test "sampling matches the upstream UTF-16 framed and UTF-8 hashed vectors" {
    const cases = .{
        .{ "target", "scorer", "v1", @as(f64, 0.2564394793007523) },
        .{ "", "", "s", @as(f64, 0.9462956271599978) },
        .{ "étape", "scorer", "v1", @as(f64, 0.3897779656108469) },
        .{ "\u{1d306}", "s", "seed", @as(f64, 0.06866220640949905) },
        .{ "a:b", "c", "d", @as(f64, 0.10413320036605) },
    };
    inline for (cases) |row| {
        const above: Sampling = .{ .ratio = .{ .value = row[3] + 1e-9, .seed = row[2] } };
        const below: Sampling = .{ .ratio = .{ .value = row[3] - 1e-9, .seed = row[2] } };
        try std.testing.expect(try above.decide(row[0], row[1]));
        try std.testing.expect(!try below.decide(row[0], row[1]));
    }
}
