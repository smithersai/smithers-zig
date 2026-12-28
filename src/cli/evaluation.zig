//! Saved eval commands backed by native artifact, regression, and score ports.
const std = @import("std");
const smithers = @import("smithers");
const project_root = @import("project_root.zig");
const run_command = @import("evaluation_run.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const evals = smithers.evals;
const files = smithers.evaluation_files;
const artifacts = smithers.evaluation_artifact;
const store = smithers.scorers.ScoreStore;

pub const help =
    \\Usage: smithers-zig eval list [--root <directory>]
    \\       smithers-zig eval run <suite> [--root <directory>] [--sqlite-library <library>] [--run-id <id>] [--at <utc>] [--trials <n>] [--k <n>] [--output <path>]
    \\       smithers-zig eval baseline <run> [--root <directory>] [--output <path>] [--force]
    \\       smithers-zig eval compare <run> [--root <directory>] [--baseline <path>] [--mean <score>] [--min <score>] [--output <path>]
    \\       smithers-zig eval scores <run> [--root <directory>] [--sqlite-library <library>]
    \\
;
const Action = enum { list, run, baseline, compare, scores };
const Options = struct {
    action: Action,
    run_id: ?[]const u8 = null,
    root: ?[]const u8 = null,
    explicit_id: ?[]const u8 = null,
    at: ?[]const u8 = null,
    trials: ?usize = null,
    k: ?usize = null,
    output: ?[]const u8 = null,
    baseline: ?[]const u8 = null,
    sqlite_library: ?[]const u8 = null,
    mean: ?f64 = null,
    min: ?f64 = null,
    force: bool = false,

    fn parse(args: []const []const u8) error{ InvalidArguments, RemoteEvaluation }!Options {
        var options: Options = .{ .action = std.meta.stringToEnum(Action, args[0]) orelse return error.InvalidArguments };
        var index: usize = 1;
        while (index < args.len) : (index += 1) {
            const arg = args[index];
            if (!std.mem.startsWith(u8, arg, "--")) {
                if (options.run_id != null or arg.len == 0 or options.action == .list) return error.InvalidArguments;
                options.run_id = arg;
                continue;
            }
            if (std.mem.eql(u8, arg, "--json")) continue;
            if (std.mem.eql(u8, arg, "--force")) {
                if (options.action != .baseline or options.force) return error.InvalidArguments;
                options.force = true;
                continue;
            }
            if (index + 1 == args.len) return error.InvalidArguments;
            index += 1;
            const value = args[index];
            if (value.len == 0 or std.mem.indexOfScalar(u8, value, 0) != null) return error.InvalidArguments;
            if (std.mem.eql(u8, arg, "--remote")) return error.RemoteEvaluation;
            if (options.action == .compare and (std.mem.eql(u8, arg, "--mean") or std.mem.eql(u8, arg, "--min"))) {
                const slot = if (std.mem.eql(u8, arg, "--mean")) &options.mean else &options.min;
                if (slot.* != null) return error.InvalidArguments;
                const number = std.fmt.parseFloat(f64, value) catch return error.InvalidArguments;
                if (!std.math.isFinite(number) or number < 0 or number > 1) return error.InvalidArguments;
                slot.* = number;
                continue;
            }
            if (options.action == .run and (std.mem.eql(u8, arg, "--trials") or std.mem.eql(u8, arg, "--k"))) {
                const slot = if (std.mem.eql(u8, arg, "--trials")) &options.trials else &options.k;
                if (slot.* != null) return error.InvalidArguments;
                const count = std.fmt.parseInt(usize, value, 10) catch return error.InvalidArguments;
                if (count == 0 or count > evals.limits.trials) return error.InvalidArguments;
                slot.* = count;
                continue;
            }
            const slot = if (std.mem.eql(u8, arg, "--root"))
                &options.root
            else if ((options.action == .baseline or options.action == .compare or options.action == .run) and std.mem.eql(u8, arg, "--output"))
                &options.output
            else if (options.action == .compare and std.mem.eql(u8, arg, "--baseline"))
                &options.baseline
            else if ((options.action == .scores or options.action == .run) and std.mem.eql(u8, arg, "--sqlite-library"))
                &options.sqlite_library
            else if (options.action == .run and std.mem.eql(u8, arg, "--run-id"))
                &options.explicit_id
            else if (options.action == .run and std.mem.eql(u8, arg, "--at"))
                &options.at
            else
                return error.InvalidArguments;
            if (slot.* != null) return error.InvalidArguments;
            slot.* = value;
        }
        if (options.action != .list and options.run_id == null) return error.InvalidArguments;
        return options;
    }
};

const Project = struct {
    allocator: Allocator,
    arena: Allocator,
    io: Io,
    output: *Io.Writer,
    dir: Io.Dir,
    path: []const u8,
};

pub fn run(init: std.process.Init, output: *Io.Writer, args: []const []const u8) !u8 {
    if (args.len == 0 or std.mem.eql(u8, args[0], "--help") or (args.len == 2 and std.mem.eql(u8, args[1], "--help"))) {
        try output.writeAll(help);
        return 0;
    }
    var options = Options.parse(args) catch |err| switch (err) {
        error.RemoteEvaluation => return refusal(output, "UsageError", "Evaluation commands operate on local projects", 2),
        error.InvalidArguments => return refusal(output, "UsageError", "Invalid eval command arguments", 2),
    };
    if (options.action == .scores or options.action == .run) options.sqlite_library = options.sqlite_library orelse init.environ_map.get("SMITHERS_SQLITE_LIBRARY");
    var scratch: std.heap.ArenaAllocator = .init(init.gpa);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const path = try project_root.find(arena, init.io, options.root);
    const dir = try Io.Dir.openDirAbsolute(init.io, path, .{ .follow_symlinks = false });
    defer dir.close(init.io);
    const project: Project = .{ .allocator = init.gpa, .arena = arena, .io = init.io, .output = output, .dir = dir, .path = path };

    const performed = if (options.action == .run) run_command.run(.{
        .allocator = init.gpa,
        .arena = arena,
        .io = init.io,
        .dir = dir,
        .project_path = path,
        .output = output,
        .environment = init.environ_map,
    }, .{
        .selector = options.run_id orelse return error.InvalidArguments,
        .id = options.explicit_id,
        .at = options.at,
        .trials = options.trials,
        .k = options.k,
        .sqlite_library = options.sqlite_library,
        .additional_output = options.output,
    }) else execute(project, options);
    return performed catch |err| switch (err) {
        error.OutOfMemory, error.Canceled, error.WriteFailed => |cause| return cause,
        error.InvalidRunId => refusal(output, "UsageError", "Run IDs must contain only letters, digits, '.', '_' or '-'", 2),
        error.EvalDirectoryUnreadable => refusal(output, "eval_directory_unreadable", "Cannot read the project's evals directory", 5),
        error.SqliteLibraryRequired => refusal(
            output,
            if (options.action == .run) "eval_run_failed" else "eval_scores_failed",
            "Pass --sqlite-library to open the project score store",
            5,
        ),
        error.RunnerUnavailable => refusal(output, "eval_run_failed", "The Zig Code Mode sandbox is unavailable", 5),
        else => {
            const code = switch (options.action) {
                .list => "eval_list_failed",
                .run => "eval_run_failed",
                .baseline => "eval_baseline_failed",
                .compare => "eval_compare_failed",
                .scores => "eval_scores_failed",
            };
            return refusal(output, code, @errorName(err), 5);
        },
    };
}

fn execute(project: Project, options: Options) !u8 {
    if (options.action == .list) {
        const found = try smithers.evaluation_discovery.list(project.arena, project.io, project.dir, project.path);
        try emit(project.output, .{ .suites = found });
        return 0;
    }
    const run_id = options.run_id orelse return error.InvalidArguments;
    if (options.action == .scores) return scores(project, run_id, options.sqlite_library);
    var loaded = try files.readRun(project.allocator, project.io, project.dir, run_id);
    switch (loaded) {
        .refused => |code| return refusal(project.output, @tagName(code), switch (code) {
            .eval_run_not_found => "No saved evaluation run was found; run the suite first",
            .eval_run_invalid => "The selected file is not a saved evaluation run",
            .eval_baseline_not_found => "No committed evaluation baseline was found",
        }, 5),
        .ok => |*saved| {
            defer saved.deinit();
            if (options.action == .baseline) return makeBaseline(project, options, saved.artifact);
            return compare(project, options, saved.artifact);
        },
    }
}

fn makeBaseline(project: Project, options: Options, artifact: artifacts.Artifact) !u8 {
    var complete = artifact.observations.len > 0;
    for (artifact.cases) |entry| if (entry.failure != null) {
        complete = false;
        break;
    };
    for (artifact.observations) |entry| if (entry.outcome != .score) {
        complete = false;
        break;
    };
    if (!complete) return refusal(
        project.output,
        "eval_run_incomplete",
        "Cannot commit an incomplete or inconclusive evaluation as a baseline",
        5,
    );
    const observed = try artifact.toRun(project.arena);
    var baseline = try evals.Baselines.fromRun(project.allocator, observed);
    defer baseline.deinit();
    if (baseline.result == .refused) return evalFailure(project.output, baseline.result.refused);
    const bytes = try evals.Baselines.write(project.allocator, baseline.result.ok);
    defer project.allocator.free(bytes);
    const path = if (options.output) |path| try std.fs.path.resolve(project.arena, &.{ project.path, path }) else try files.defaultBaselinePath(project.arena, project.path, artifact.suite);
    files.publishPath(project.allocator, project.io, project.dir, path, bytes, options.force) catch |err| switch (err) {
        error.PathAlreadyExists => return refusal(
            project.output,
            "eval_baseline_exists",
            try std.fmt.allocPrint(project.arena, "{s} already exists; rerun with --force to replace it", .{path}),
            5,
        ),
        else => return err,
    };
    try emit(project.output, .{ .file = path, .suite = artifact.suite, .runId = artifact.run_id, .observations = artifact.observations.len });
    return 0;
}

// Only a byte-identical report is a completed retry. Keep the exclusive
// publication path for new files and never replace an existing report.
fn sameReport(project: Project, path: []const u8, bytes: []const u8) !bool {
    const existing = files.readSource(project.allocator, project.io, project.dir, path, bytes.len) catch |err| switch (err) {
        error.InvalidEvaluationArtifact => return false,
        else => return err,
    };
    defer project.allocator.free(existing);
    return std.mem.eql(u8, existing, bytes);
}

fn compare(project: Project, options: Options, artifact: artifacts.Artifact) !u8 {
    const path = if (options.baseline) |path| try std.fs.path.resolve(project.arena, &.{ project.path, path }) else try files.defaultBaselinePath(project.arena, project.path, artifact.suite);
    const bytes = files.readSource(project.allocator, project.io, project.dir, path, evals.baseline_max_length) catch |err| switch (err) {
        error.FileNotFound => return refusal(
            project.output,
            "eval_baseline_not_found",
            try std.fmt.allocPrint(project.arena, "No baseline at {s}; write one with eval baseline", .{path}),
            5,
        ),
        else => return err,
    };
    defer project.allocator.free(bytes);
    var baseline = try evals.Baselines.load(project.allocator, bytes);
    defer baseline.deinit();
    if (baseline.result == .refused) return evalFailure(project.output, baseline.result.refused);
    const observed = try artifact.toRun(project.arena);
    const compared = try evals.Regression.compare(project.arena, baseline.result.ok, observed, .{});
    if (compared == .refused) return evalFailure(project.output, compared.refused);
    const report = compared.ok;
    const gate = try evals.Gate.check(project.arena, report, .{ .mean = options.mean, .min = options.min });
    if (gate == .refused) return refusal(project.output, "eval_compare_failed", @tagName(gate.refused.code), 5);
    const grade = try evals.Gate.ciGrade(project.arena, gate.verdict);
    const result = .{
        .report = try artifacts.comparison(project.arena, report),
        .verdict = gate.verdict,
        .exitCode = grade.exit_code,
        .summary = grade.summary,
    };
    if (options.output) |file| {
        const full = try std.fs.path.resolve(project.arena, &.{ project.path, file });
        var serialized: Io.Writer.Allocating = .init(project.allocator);
        defer serialized.deinit();
        try std.json.Stringify.value(result, .{ .whitespace = .indent_2 }, &serialized.writer);
        try serialized.writer.writeByte('\n');
        const report_bytes = serialized.written();
        files.publishPath(project.allocator, project.io, project.dir, full, report_bytes, false) catch |err| switch (err) {
            error.PathAlreadyExists => if (!try sameReport(project, full, report_bytes)) return refusal(
                project.output,
                "eval_output_exists",
                try std.fmt.allocPrint(project.arena, "{s} already exists; choose a different --output path", .{full}),
                5,
            ),
            else => return err,
        };
    }
    if (grade.exit_code != 0) {
        const code = if (grade.exit_code == 1) "eval_regression" else "eval_inconclusive";
        return refusal(project.output, code, try std.fmt.allocPrint(
            project.arena,
            "{s}; regressions={d}, nondeterminism={d}, missing={d}; use --output to save the full report",
            .{ grade.summary, report.regressions.len, report.nondeterminism.len, report.missing.len },
        ), grade.exit_code);
    }
    try emit(project.output, result);
    return grade.exit_code;
}

fn scores(project: Project, run_id: []const u8, library: ?[]const u8) !u8 {
    var loaded: ?files.ReadRun = files.readRunId(project.allocator, project.io, project.dir, run_id) catch |err| switch (err) {
        error.InvalidRunId => null,
        else => return err,
    };
    if (loaded) |*result| switch (result.*) {
        .ok => |*saved| {
            defer saved.deinit();
            const values = try artifacts.observationsJson(project.arena, saved.artifact.observations);
            try emit(project.output, .{ .runId = run_id, .scores = values });
            return 0;
        },
        .refused => |code| if (code == .eval_run_invalid)
            return refusal(project.output, @tagName(code), "The selected file is not a saved evaluation run", 5),
    };
    const path = ".flows/engine.db";
    if (!try project_root.exists(project.dir, project.io, path)) {
        try emit(project.output, .{ .runId = run_id, .scores = &[0]DatabaseObservation{} });
        return 0;
    }
    if ((try project.dir.statFile(project.io, path, .{ .follow_symlinks = false })).kind != .file) return error.InvalidScoreStore;
    var physical: [Io.Dir.max_path_bytes]u8 = undefined;
    const path_len = try project.dir.realPath(project.io, &physical);
    const filename = try std.fs.path.joinZ(project.arena, &.{ physical[0..path_len], path });
    var sqlite = try smithers.sqlite.Library.open(library orelse return error.SqliteLibraryRequired);
    defer sqlite.close();
    var connection = smithers.sqlite.Connection.open(&sqlite, project.io, filename, .{
        .read_only = true,
        .create = false,
        .no_follow = true,
        .busy_timeout_ms = 1000,
    }) catch |err| {
        std.log.warn("opening eval score store failed with {t}", .{err});
        return err;
    };
    defer connection.close() catch |err| std.log.warn("closing eval score store {t}", .{err});
    var writer: smithers.database.DurableWriter = .{
        .allocator = project.allocator,
        .io = project.io,
        .client = connection.service(),
        .observer = .{ .context = null, .event = sqlEvent },
    };
    // Own this connection for the whole read so pagination sees a single snapshot.
    const client = connection.service();
    try client.control(project.io, .begin);
    errdefer rollback(client, project.io);
    var present = false;
    try writer.query("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'flows_scores'", &.{}, .{
        .context = &present,
        .row = markPresent,
    });
    const sql: store.SqlScoreStore = .{ .writer = &writer, .redactor = .structural };
    var result: Io.Writer.Allocating = .init(project.allocator);
    defer result.deinit();
    var json: std.json.Stringify = .{ .writer = &result.writer };
    try json.beginObject();
    try json.objectField("runId");
    try json.write(run_id);
    try json.objectField("scores");
    try json.beginArray();
    const page_size = 128;
    var offset: u64 = 0;
    while (present) {
        var page = try sql.service().observations(project.allocator, project.io, .{ .target_step_key = run_id }, .{
            .limit = page_size,
            .offset = offset,
        }, null);
        defer page.deinit();
        for (page.items) |entry| {
            try json.write(DatabaseObservation{ .value = entry });
            if (result.written().len > artifacts.max_bytes) return error.EvaluationScoreLimit;
        }
        if (page.items.len < page_size) break;
        offset += page.items.len;
    }
    try json.endArray();
    try json.endObject();
    try client.control(project.io, .commit);
    try project.output.writeAll(result.written());
    try project.output.writeByte('\n');
    return 0;
}

fn rollback(client: smithers.database.SqlClient, io: Io) void {
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    client.control(io, .rollback) catch |err| std.log.warn("rolling back eval score read failed with {t}", .{err});
}

fn markPresent(context: ?*anyopaque, row: []const smithers.database.Field) smithers.database.DatabaseError!void {
    if (row.len != 1 or row[0].value != .integer or row[0].value.integer != 1) return error.Schema;
    const present: *bool = @ptrCast(@alignCast(context orelse return error.Schema));
    present.* = true;
}

fn sqlEvent(_: ?*anyopaque, stage: smithers.database.WriteObserver.Event, err: smithers.database.DatabaseError) void {
    std.log.warn("eval score store {t} failed with {t}", .{ stage, err });
}

const DatabaseObservation = struct {
    value: store.Observation,

    pub fn jsonStringify(entry: DatabaseObservation, writer: *std.json.Stringify) Io.Writer.Error!void {
        const value = entry.value;
        try writer.beginObject();
        try writer.objectField("kind");
        try writer.write(@tagName(value.value));
        try writer.objectField("targetStepKey");
        try writer.write(value.target_step_key);
        try writer.objectField("scorerKey");
        try writer.write(value.scorer_key);
        try writer.objectField("at");
        try writer.write(value.at);
        if (value.reason()) |reason| {
            try writer.objectField("reason");
            try writer.write(reason);
        }
        switch (value.value) {
            .score => |score| {
                try writer.objectField("score");
                try writer.write(score.score);
                if (score.meta) |meta| {
                    try writer.objectField("meta");
                    try writer.write(meta);
                }
            },
            .inconclusive => |failed| {
                try writer.objectField("code");
                try writer.write(@tagName(failed.code));
            },
        }
        try writer.endObject();
    }
};

fn emit(output: *Io.Writer, value: anytype) Io.Writer.Error!void {
    try std.json.Stringify.value(value, .{}, output);
    try output.writeByte('\n');
}

fn evalFailure(output: *Io.Writer, failure: evals.EvalError) Io.Writer.Error!u8 {
    return refusal(output, @tagName(failure.code), failure.message, 5);
}

fn refusal(output: *Io.Writer, code: []const u8, message: []const u8, exit_code: u8) Io.Writer.Error!u8 {
    try emit(output, .{ .code = code, .message = message, .exitCode = exit_code });
    return exit_code;
}
