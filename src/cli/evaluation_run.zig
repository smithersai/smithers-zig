//! Drive an authored Zig suite and publish its terminal project artifact.
const std = @import("std");
const smithers = @import("smithers");
const native_read = @import("native_read.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const evals = smithers.evals;
const files = smithers.evaluation_files;
const runtime = smithers.evaluation_runtime;
const artifacts = smithers.evaluation_artifact;
const score_store = smithers.scorers.ScoreStore;

pub const Options = struct {
    selector: []const u8,
    id: ?[]const u8,
    at: ?[]const u8,
    trials: ?usize,
    k: ?usize,
    sqlite_library: ?[]const u8,
    additional_output: ?[]const u8,
};

pub const Services = struct {
    allocator: Allocator,
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    project_path: []const u8,
    output: *Io.Writer,
    environment: *std.process.Environ.Map,
};

pub fn run(services: Services, options: Options) !u8 {
    const arena = services.arena;
    const io = services.io;
    const mint = smithers.flow.ExecutionIdSource.fresh;
    const id = options.id orelse try mint.mint(mint.context, arena, io, .standard, runtime.flow_name, .null);
    const file = try files.runPath(arena, services.project_path, id);
    if (try files.runExists(services.allocator, io, services.dir, id)) return exists(services, file, "run-id");
    const at = if (options.at) |text| canonical: {
        const millis = smithers.calendar.parseIso(text) orelse return invalidTime(services);
        const formatted = try smithers.calendar.iso(arena, millis);
        if (!std.mem.eql(u8, formatted, text)) return invalidTime(services);
        break :canonical text;
    } else try smithers.calendar.iso(arena, native_read.clock.now_ms(null, io));
    const library = options.sqlite_library orelse return error.SqliteLibraryRequired;
    const source = smithers.evaluation_discovery.readModule(
        services.allocator,
        io,
        services.dir,
        services.project_path,
        options.selector,
    ) catch |err| switch (err) {
        error.AmbiguousEvaluationSuite => return refusal(services, "UsageError", "Ambiguous evaluation suite; specify its file", 2),
        error.InvalidEvaluationSelector, error.FileNotFound => return refusal(
            services,
            "UsageError",
            "Select a Zig suite under the project's evals directory",
            2,
        ),
        error.InvalidEvaluationModule => return refusal(services, "eval_module_invalid", "The suite must be a .eval.zig module", 5),
        else => return err,
    };
    defer services.allocator.free(source);

    const environment = services.environment;
    const sandbox: smithers.linux_sandbox.Sandbox = .{
        .zig_root = environment.get("SMITHERS_ZIG_ROOT") orelse return error.RunnerUnavailable,
        .bubblewrap = environment.get("SMITHERS_BUBBLEWRAP") orelse return error.RunnerUnavailable,
        .scratch = environment.get("SMITHERS_CODEMODE_SCRATCH") orelse return error.RunnerUnavailable,
        .digester = .standard,
        .observer = .{ .context = null, .event_fn = stage, .failure_fn = sandboxFailure },
    };
    var module = smithers.evaluation_module.load(services.allocator, io, .{
        .runner = sandbox.runnerService(),
        .digest = .standard,
    }, source) catch |err| switch (err) {
        error.InvalidEvaluationModule => return refusal(services, "eval_module_invalid", "The Zig module returned an invalid suite declaration", 5),
        error.Compile, error.Runtime, error.ToolDenied, error.InvalidFrame, error.InvalidOutcome => return refusal(
            services,
            "eval_module_failed",
            "Could not load the Zig evaluation module",
            5,
        ),
        else => return err,
    };
    defer module.deinit();

    var host: LocalState = undefined;
    try host.open(services, library);
    defer host.deinit();
    const input: smithers.evaluation_request.Input = .{ .run_id = id, .at = at, .trials = options.trials, .k = options.k };
    const result = try drive(services, &host, module.suite, module.executor, input);
    if (result == .refused) return refusal(services, @tagName(result.refused.code), result.refused.message, 5);
    var saved = try artifacts.read(services.allocator, result.ok);
    defer saved.deinit();

    var rendered: Io.Writer.Allocating = .init(services.allocator);
    defer rendered.deinit();
    try std.json.Stringify.value(saved.parsed.value, .{ .whitespace = .indent_2 }, &rendered.writer);
    try rendered.writer.writeByte('\n');
    const bytes = rendered.written();
    files.publishJson(services.allocator, io, files.ArtifactFiles{ .project = services.dir }, id, bytes, false) catch |err| switch (err) {
        error.PathAlreadyExists => return exists(services, file, "run-id"),
        else => return err,
    };
    if (options.additional_output) |output| {
        const path = try std.fs.path.resolve(arena, &.{ services.project_path, output });
        if (!std.mem.eql(u8, path, file)) {
            files.publishPath(services.allocator, io, services.dir, path, bytes, false) catch |err| switch (err) {
                error.PathAlreadyExists => return exists(services, path, "output"),
                else => return err,
            };
        }
    }
    if (inconclusive(saved.artifact)) return refusal(
        services,
        "eval_inconclusive",
        try std.fmt.allocPrint(arena, "Evaluation is inconclusive; results saved to {s}", .{file}),
        5,
    );
    var writer: std.json.Stringify = .{ .writer = services.output };
    try writer.beginObject();
    try writer.objectField("file");
    try writer.write(file);
    const value = saved.parsed.value.object;
    for (value.keys(), value.values()) |key, item| {
        try writer.objectField(key);
        try writer.write(item);
    }
    if (saved.artifact.trials_summary) |trial| {
        try writer.objectField("summary");
        try writer.write(try trialSummary(arena, trial, saved.artifact.k orelse 1));
    }
    try writer.endObject();
    try services.output.writeByte('\n');
    return 0;
}

fn drive(
    services: Services,
    host: *LocalState,
    suite: evals.Suite,
    executor: evals.CaseExecutor,
    input: smithers.evaluation_request.Input,
) !evals.Result([]const u8) {
    const io = services.io;
    var seed: [8]u8 = undefined;
    try io.randomSecure(&seed);
    var random = std.Random.DefaultPrng.init(std.mem.readInt(u64, &seed, .little));
    var faults = smithers.flow.Fault.Registry.init(services.allocator, io);
    defer faults.deinit();
    const dependencies: runtime.Services = .{
        .runtime = .{
            .allocator = services.allocator,
            .io = io,
            .store = host.executions.service(),
            .actions = .{ .context = null, .run = unavailable },
            .clock = .{ .context = null, .now_ms = native_read.clock.now_ms },
            .digest = .standard,
            .random = random.random(),
            .policy = smithers.retry_policy.transient,
            .observer = .{ .context = null, .transition = transition },
        },
        .faults = &faults,
        .runner = .{
            .executor = executor,
            .scoring = .{ .store = host.scores.service(), .redactor = .structural },
        },
    };
    while (true) {
        var next = try runtime.advance(dependencies, suite, input);
        defer next.deinit();
        if (next.result == .refused) {
            const failure = next.result.refused;
            return .{ .refused = .{
                .code = failure.code,
                .message = try services.arena.dupe(u8, failure.message),
            } };
        }
        switch (next.result.ok) {
            .completed => |contents| return .{ .ok = try services.arena.dupe(u8, contents) },
            .waiting => |progress| {
                const time = progress.wake_at_ms orelse {
                    if (progress.status == .pending) continue;
                    return .{ .refused = .{ .code = .executor, .message = "Evaluation has not settled; resume its run identity" } };
                };
                const delay = @max(1, @min(1000, time -| native_read.clock.now_ms(null, io)));
                try io.sleep(.fromMilliseconds(delay), .awake);
            },
        }
    }
}

const LocalState = struct {
    library: smithers.sqlite.Library,
    connection: smithers.sqlite.Connection,
    writer: smithers.database.DurableWriter,
    executions: smithers.engine_store_sql.SqlStore,
    scores: score_store.SqlScoreStore,

    fn open(state: *LocalState, services: Services, library: []const u8) !void {
        const io = services.io;
        services.dir.createDir(io, ".flows", .fromMode(0o700)) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        const directory = try services.dir.openDir(io, ".flows", .{ .follow_symlinks = false });
        defer directory.close(io);
        var physical: [Io.Dir.max_path_bytes]u8 = undefined;
        const len = try directory.realPath(io, &physical);
        const path = try std.fs.path.joinZ(services.arena, &.{ physical[0..len], "engine.db" });
        state.library = try smithers.sqlite.Library.open(library);
        errdefer state.library.close();
        state.connection = try smithers.sqlite.Connection.open(&state.library, io, path, .{ .no_follow = true, .busy_timeout_ms = 1000 });
        errdefer state.close();
        state.writer = .{
            .allocator = services.allocator,
            .io = io,
            .client = state.connection.service(),
            .observer = .{ .context = null, .event = sqlEvent },
        };
        state.executions = .{ .writer = &state.writer };
        state.scores = .{ .writer = &state.writer, .redactor = .structural };
        try state.executions.initialize();
        try state.scores.initialize();
    }

    fn close(state: *LocalState) void {
        state.connection.close() catch |err| std.log.warn("closing evaluation database failed with {t}", .{err});
    }

    fn deinit(state: *LocalState) void {
        state.close();
        state.library.close();
    }
};

fn inconclusive(artifact: artifacts.Artifact) bool {
    if (artifact.observations.len == 0) return true;
    for (artifact.cases) |entry| if (entry.failure != null) return true;
    for (artifact.observations) |entry| if (entry.outcome == .inconclusive) return true;
    return false;
}

fn trialSummary(arena: Allocator, trial: evals.Trials.Aggregate, k: usize) Allocator.Error![]const u8 {
    var sum: f64 = 0;
    for (trial.per_case) |item| sum += item.summary.stderr;
    const count: f64 = @floatFromInt(trial.cases);
    const numberText = artifacts.numberText;
    return std.fmt.allocPrint(arena, "pass@1={s}; pass@{d}={s}; pass^{d}={s}; stderr={s}", .{
        try numberText(arena, trial.pass_at_1),
        k,
        try numberText(arena, trial.pass_at_k),
        k,
        try numberText(arena, trial.pass_hat_k),
        try numberText(arena, sum / count),
    });
}

fn invalidTime(services: Services) Io.Writer.Error!u8 {
    return refusal(services, "invalid_run_options", "Use a canonical UTC timestamp such as 2026-01-01T00:00:00.000Z", 5);
}

fn exists(services: Services, file: []const u8, flag: []const u8) !u8 {
    return refusal(services, "eval_run_exists", try std.fmt.allocPrint(
        services.arena,
        "{s} already exists; pass another --{s} or remove it",
        .{ file, flag },
    ), 5);
}

fn refusal(services: Services, code: []const u8, message: []const u8, exit_code: u8) Io.Writer.Error!u8 {
    try std.json.Stringify.value(.{ .code = code, .message = message, .exitCode = exit_code }, .{}, services.output);
    try services.output.writeByte('\n');
    return exit_code;
}

fn stage(_: ?*anyopaque, digest: [64]u8, phase: smithers.linux_sandbox.Phase) void {
    std.log.debug("evaluation module {s} phase={t}", .{ &digest, phase });
}

fn sandboxFailure(_: ?*anyopaque, digest: [64]u8, event: smithers.linux_sandbox.Failure) void {
    std.log.warn("evaluation module {s} {t} failed with {t}", .{ &digest, event.phase, event.reason });
}

fn unavailable(_: ?*anyopaque, _: Allocator, _: Io, _: smithers.engine.ActionRequest) smithers.engine.RuntimeError!smithers.engine.ActionOutcome {
    return error.UnresolvedAction;
}

fn transition(_: ?*anyopaque, _: []const u8, revision: u64, status: smithers.engine.Status, cursor: usize) void {
    std.log.debug("evaluation revision={d} status={t} step={d}", .{ revision, status, cursor });
}

fn sqlEvent(_: ?*anyopaque, event: smithers.database.WriteObserver.Event, err: smithers.database.DatabaseError) void {
    std.log.warn("evaluation database {t} failed with {t}", .{ event, err });
}
