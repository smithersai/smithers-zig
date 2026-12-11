//! Best-of-n scoring over precomputed evaluator reports and selection receipts.
const std = @import("std");
const model = @import("model.zig");
const Allocator = model.Allocator;
const Error = model.Error;
const Verdict = model.Verdict;

pub const SelectionEvidence = struct {
    instance: []const u8,
    round: usize,
    run_id: ?[]const u8 = null,
    score: ?f64 = null,
    candidates: usize = 0,
};

pub const OwnedSelection = struct {
    arena: std.heap.ArenaAllocator,
    value: SelectionEvidence,

    pub fn deinit(selection: *OwnedSelection) void {
        selection.arena.deinit();
        selection.* = undefined;
    }

    /// Candidate paths and journal contents are outside the evidence contract.
    pub fn decode(allocator: Allocator, text: []const u8, limits: model.Limits) Error!OwnedSelection {
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const raw = model.parse(scratch.allocator(), text, limits.jsonLimits(limits.bytes)) catch |err| switch (err) {
            error.InvalidJson => return error.InvalidReport,
            else => |host| return host,
        };
        const id = model.string(raw, "instance") orelse return error.InvalidReport;
        if (!model.validInstanceId(id)) return error.InvalidInstance;
        const picked = model.string(raw, "selected") orelse return error.InvalidReport;
        if (picked.len < 2 or picked[0] != 'r' or picked[1] == '0') return error.InvalidReport;
        for (picked[1..]) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidReport;
        const round = std.fmt.parseInt(usize, picked[1..], 10) catch return error.InvalidReport;
        var candidates: usize = 0;
        var score: ?f64 = null;
        if (model.field(raw, "candidates")) |value| {
            if (value != .array) return error.InvalidReport;
            candidates = value.array.items.len;
            if (candidates > limits.items) return error.EvaluationLimit;
            if (candidates != 0) {
                if (value.array.items[0] != .object) return error.InvalidReport;
                if (model.field(value.array.items[0], "score")) |number| {
                    if (number != .null) score = model.number(number) orelse return error.InvalidReport;
                }
            }
        }
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const out = arena.allocator();
        const run_id = if (model.field(raw, "selectedRunId")) |value| blk: {
            if (value != .string) return error.InvalidReport;
            break :blk try out.dupe(u8, value.string);
        } else null;
        return .{ .arena = arena, .value = .{
            .instance = try out.dupe(u8, id),
            .round = round,
            .run_id = run_id,
            .score = score,
            .candidates = candidates,
        } };
    }
};

pub const PatchBytes = struct { instance: []const u8, flows: []const u64, codex: []const u64, selected: u64 };
pub const Options = struct {
    prefix: []const u8,
    instances: []const []const u8,
    flows: []const ?*const model.Report,
    codex: []const ?*const model.Report,
    selected: ?*const model.Report = null,
    selections: []const SelectionEvidence = &.{},
    patch_bytes: []const PatchBytes = &.{},
};
pub const Selection = struct {
    index: []const u8,
    runId: ?[]const u8,
    score: ?f64,
    candidates: usize,
    roundVerdict: Verdict,
    agrees: bool,
};

pub const Quality = enum { hit, miss, @"n/a" };
pub const Row = struct {
    instance: []const u8,
    flows: []const Verdict,
    codex: []const Verdict,
    singleAttempt: Arm(Verdict),
    reliability: struct { flows: usize, codex: usize, of: usize },
    selection: ?Selection,
    bestOfN: struct { flows: Verdict, codexOracle: Verdict, codexOracleIsGenerous: bool = true },
    selectorQuality: Quality,
    patchBytes: ?struct { flows: []const u64, codex: []const u64, selected: u64 },
};
fn Arm(comptime T: type) type {
    return struct { flows: T, codex: T };
}

pub const Totals = struct {
    instances: usize,
    runsPerInstance: usize,
    singleAttempt: Arm(usize) = .{ .flows = 0, .codex = 0 },
    bestOfN: struct { flowsSelected: usize = 0, codexOracle: usize = 0, flowsOracle: usize = 0 } = .{},
    reliability: struct { flowsResolvedRuns: usize = 0, codexResolvedRuns: usize = 0, runs: usize },
    selector: struct { hits: usize = 0, misses: usize = 0, notApplicable: usize = 0, disagreements: usize = 0 } = .{},
};

pub const Report = struct {
    arena: std.heap.ArenaAllocator,
    prefix: []const u8,
    generatedAt: ?i64 = null,
    instances: []const []const u8,
    rows: []const Row,
    totals: Totals,

    pub fn deinit(report: *Report) void {
        report.arena.deinit();
        report.* = undefined;
    }

    pub fn writeJson(report: Report, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try std.json.Stringify.value(.{
            .prefix = report.prefix,
            .generatedAt = report.generatedAt,
            .runsPerInstance = report.totals.runsPerInstance,
            .instances = report.instances,
            .disclosure = .{
                .flowsBestOfN = "The selected Flows run comes from the pre-grading selection receipt.",
                .codexBestOfN = "The grader's oracle takes the best recorded Codex verdict and gives an upper bound.",
                .comparability = "The Flows column measures the recorded selection. The Codex column uses the benefit of hindsight.",
            },
            .totals = report.totals,
            .rows = report.rows,
        }, .{ .whitespace = .indent_2 }, writer);
        try writer.writeByte('\n');
    }

    /// Render the measured selection and the grader's oracle as separate columns.
    pub fn writeScore(report: Report, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("# SWE-bench reliability matrix\n\n");
        try writer.print("{d} instances, {d} runs per instance and arm.\n\n", .{ report.totals.instances, report.totals.runsPerInstance });
        try writer.writeAll("| Arm | First run resolved | Best-of-n resolved | All resolved runs |\n| --- | ---: | ---: | ---: |\n");
        try writer.print("| Flows (recorded selection) | {d} | {d} | {d} of {d} |\n", .{
            report.totals.singleAttempt.flows, report.totals.bestOfN.flowsSelected, report.totals.reliability.flowsResolvedRuns, report.totals.reliability.runs,
        });
        try writer.print("| Codex (grader oracle) | {d} | {d} | {d} of {d} |\n\n", .{
            report.totals.singleAttempt.codex, report.totals.bestOfN.codexOracle, report.totals.reliability.codexResolvedRuns, report.totals.reliability.runs,
        });
        try writer.writeAll("Flows uses the recorded selection. The Codex oracle takes the best graded verdict in each set of runs, giving an upper bound.\n\n");
        try writer.print("Selector hits {d}, misses {d}, unavailable opportunities {d}, repeated grading disagreements {d}.\n", .{
            report.totals.selector.hits, report.totals.selector.misses, report.totals.selector.notApplicable, report.totals.selector.disagreements,
        });
    }
};

pub fn summarize(allocator: Allocator, options: Options, limits: model.Limits) Error!Report {
    const rounds = options.flows.len;
    if (rounds == 0 or rounds != options.codex.len or options.prefix.len == 0 or
        !std.unicode.utf8ValidateSlice(options.prefix) or options.instances.len == 0) return error.InvalidReport;
    if (options.prefix.len > limits.line_bytes or options.selections.len > limits.items or
        options.patch_bytes.len > limits.items or options.instances.len > limits.items or
        rounds > limits.matrix_cells / 2 / options.instances.len) return error.EvaluationLimit;

    var temp: std.heap.ArenaAllocator = .init(allocator);
    defer temp.deinit();
    const scratch = temp.allocator();
    var text_bytes = options.prefix.len;
    if (text_bytes > limits.bytes) return error.EvaluationLimit;
    var instances: std.StringHashMapUnmanaged(void) = .empty;
    for (options.instances) |id| {
        if (id.len > limits.bytes - text_bytes) return error.EvaluationLimit;
        text_bytes += id.len;
        if (!model.validInstanceId(id)) return error.InvalidInstance;
        if ((try instances.getOrPut(scratch, id)).found_existing) return error.DuplicateInstance;
    }
    var selected: std.StringHashMapUnmanaged(SelectionEvidence) = .empty;
    for (options.selections) |selection| {
        if (!instances.contains(selection.instance) or selection.round == 0 or selection.round > rounds) return error.InvalidReport;
        if (selection.score) |number| if (!std.math.isFinite(number)) return error.InvalidReport;
        if (selection.run_id) |id| {
            if (id.len > limits.bytes - text_bytes) return error.EvaluationLimit;
            text_bytes += id.len;
            if (!std.unicode.utf8ValidateSlice(id)) return error.InvalidReport;
        }
        if (selected.contains(selection.instance)) return error.DuplicateInstance;
        try selected.putNoClobber(scratch, selection.instance, selection);
    }
    var bytes: std.StringHashMapUnmanaged(PatchBytes) = .empty;
    for (options.patch_bytes) |entry| {
        if (!instances.contains(entry.instance) or entry.flows.len != rounds or entry.codex.len != rounds) return error.InvalidReport;
        if (bytes.contains(entry.instance)) return error.DuplicateInstance;
        try bytes.putNoClobber(scratch, entry.instance, entry);
    }

    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const out = arena.allocator();
    var totals: Totals = .{ .instances = options.instances.len, .runsPerInstance = rounds, .reliability = .{ .runs = rounds * options.instances.len } };
    const rows = try out.alloc(Row, options.instances.len);
    const ids = try out.alloc([]const u8, options.instances.len);
    for (options.instances, ids, rows) |id, *copy, *row| {
        copy.* = try out.dupe(u8, id);
        const flow = try out.alloc(Verdict, rounds);
        const codex = try out.alloc(Verdict, rounds);
        for (flow, options.flows) |*outcome, source| outcome.* = cell(source, id);
        for (codex, options.codex) |*outcome, source| outcome.* = cell(source, id);
        const flows_wins = std.mem.countScalar(Verdict, flow, .resolved);
        const codex_wins = std.mem.countScalar(Verdict, codex, .resolved);
        const flows_selected = cell(options.selected, id);
        const oracle_result = oracle(codex);
        const selection: ?Selection = if (selected.get(id)) |receipt| blk: {
            const round = flow[receipt.round - 1];
            break :blk .{
                .index = try std.fmt.allocPrint(out, "r{d}", .{receipt.round}),
                .runId = if (receipt.run_id) |name| try out.dupe(u8, name) else null,
                .score = receipt.score,
                .candidates = receipt.candidates,
                .roundVerdict = round,
                .agrees = round == flows_selected or round == .@"not graded",
            };
        } else null;
        const quality: Quality = if (flows_wins == 0) .@"n/a" else if (flows_selected == .resolved) .hit else .miss;
        row.* = .{
            .instance = copy.*,
            .flows = flow,
            .codex = codex,
            .singleAttempt = .{ .flows = flow[0], .codex = codex[0] },
            .reliability = .{ .flows = flows_wins, .codex = codex_wins, .of = rounds },
            .selection = selection,
            .bestOfN = .{ .flows = flows_selected, .codexOracle = oracle_result },
            .selectorQuality = quality,
            .patchBytes = if (bytes.get(id)) |entry| .{
                .flows = try out.dupe(u64, entry.flows),
                .codex = try out.dupe(u64, entry.codex),
                .selected = entry.selected,
            } else null,
        };
        totals.singleAttempt.flows += @intFromBool(flow[0] == .resolved);
        totals.singleAttempt.codex += @intFromBool(codex[0] == .resolved);
        totals.bestOfN.flowsSelected += @intFromBool(flows_selected == .resolved);
        totals.bestOfN.codexOracle += @intFromBool(oracle_result == .resolved);
        totals.bestOfN.flowsOracle += @intFromBool(flows_wins != 0);
        totals.reliability.flowsResolvedRuns += flows_wins;
        totals.reliability.codexResolvedRuns += codex_wins;
        switch (quality) {
            .hit => totals.selector.hits += 1,
            .miss => totals.selector.misses += 1,
            .@"n/a" => totals.selector.notApplicable += 1,
        }
        if (selection) |receipt| if (!receipt.agrees) {
            totals.selector.disagreements += 1;
        };
    }
    return .{ .arena = arena, .rows = rows, .instances = ids, .prefix = try out.dupe(u8, options.prefix), .totals = totals };
}

fn cell(report: ?*const model.Report, id: []const u8) Verdict {
    return if (report) |source| source.verdict(id) else .@"not graded";
}

fn oracle(outcomes: []const Verdict) Verdict {
    var best: Verdict = .@"not graded";
    for (outcomes) |outcome| {
        if (@backingInt(outcome) < @backingInt(best)) best = outcome;
    }
    return best;
}
