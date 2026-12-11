//! Baseline v2 records exact anchor and severity drift for offline reviews.
const std = @import("std");
const canonical = @import("../canonical.zig");
const model = @import("model.zig");
const score = @import("score.zig");
const Allocator = std.mem.Allocator;
const Error = model.Error;
const eql = std.mem.eql;

pub const version = 2;

pub const Anchor = struct {
    path: []const u8,
    line: f64,
    anchoredLine: ?f64,
    severity: ?model.Severity,
    expectedSeverity: model.Severity,
};

pub const Record = struct {
    fixture: []const u8,
    status: []const u8,
    matches: usize,
    falsePositives: usize,
    falseNegatives: usize,
    anchors: []const Anchor,
};

pub const Baseline = struct {
    version: u32 = 2,
    reviewer: enum { deterministic } = .deterministic,
    records: []const Record,
};

const Group = struct {
    labels: std.ArrayList(model.Label) = .empty,
    matches: std.AutoHashMapUnmanaged(usize, *const score.MatchedFinding) = .empty,
};

/// Captures every planted anchor in the author's original fixture order.
pub fn baselineFrom(
    arena: Allocator,
    io: std.Io,
    labels: []const model.Label,
    runs: []const model.FixtureOutcome,
    scored: score.CorpusScore,
    options: model.Options,
) Error!Baseline {
    if (labels.len > options.max_labels or runs.len > options.max_fixtures or
        scored.matches.len > options.max_labels or scored.fixtures.len > options.max_fixtures) return error.EvaluationLimit;
    var temporary: std.heap.ArenaAllocator = .init(arena);
    defer temporary.deinit();
    const scratch = temporary.allocator();

    var groups: std.StringHashMapUnmanaged(Group) = .empty;
    for (labels) |label| {
        try io.checkCancel();
        try model.validateLabel(label, options);
        const slot = try groups.getOrPut(scratch, label.fixture());
        if (!slot.found_existing) {
            if (groups.count() > options.max_fixtures) return error.EvaluationLimit;
            slot.value_ptr.* = .{};
        }
        try slot.value_ptr.labels.append(scratch, label);
    }
    for (scored.matches) |*match| {
        try io.checkCancel();
        const group = groups.getPtr(match.label.fixture) orelse return error.InvalidBaseline;
        if (match.labelIndex >= group.labels.items.len) return error.InvalidBaseline;
        const reference = group.labels.items[match.labelIndex];
        if (reference != .planted or !eql(u8, reference.planted.file, match.label.file) or
            reference.planted.line != match.label.line or reference.planted.severity != match.label.severity or
            !validLine(match.findingLine)) return error.InvalidBaseline;
        const slot = try group.matches.getOrPut(scratch, match.labelIndex);
        if (slot.found_existing) return error.InvalidBaseline;
        slot.value_ptr.* = match;
    }

    var scores: std.StringHashMapUnmanaged(score.FixtureScore) = .empty;
    for (scored.fixtures) |fixture| {
        const slot = try scores.getOrPut(scratch, fixture.fixture);
        if (slot.found_existing) return error.DuplicateFixture;
        slot.value_ptr.* = fixture;
    }
    var names: std.StringHashMapUnmanaged(void) = .empty;
    const records = try arena.alloc(Record, runs.len);
    for (runs, records) |run, *record| {
        try io.checkCancel();
        try model.validateFixture(run.fixture, options);
        if (!model.validText(run.status, options.max_text_bytes)) return error.InvalidBaseline;
        if ((try names.getOrPut(scratch, run.fixture)).found_existing) return error.DuplicateFixture;
        var anchors: std.ArrayList(Anchor) = .empty;
        if (groups.get(run.fixture)) |group| {
            for (group.labels.items, 0..) |label, index| {
                if (label != .planted) continue;
                const bug = label.planted;
                const pair = group.matches.get(index);
                try anchors.append(arena, .{
                    .path = try arena.dupe(u8, bug.file),
                    .line = bug.line,
                    .anchoredLine = if (pair) |found| found.findingLine else null,
                    .severity = if (pair) |found| found.finding.severity else null,
                    .expectedSeverity = bug.severity,
                });
            }
        }
        const fixture = scores.get(run.fixture);
        record.* = .{
            .fixture = try arena.dupe(u8, run.fixture),
            .status = try arena.dupe(u8, run.status),
            .matches = if (fixture) |value| value.matches else 0,
            .falsePositives = if (fixture) |value| value.falsePositives else 0,
            .falseNegatives = if (fixture) |value| value.falseNegatives else 0,
            .anchors = anchors.items,
        };
    }
    std.mem.sortUnstable(Record, records, {}, recordLess);
    return .{ .version = version, .records = records };
}

fn validLine(value: f64) bool {
    return std.math.isFinite(value) and value > 0 and value <= model.max_safe_integer;
}

fn recordLess(_: void, left: Record, right: Record) bool {
    return model.fixtureLess({}, left.fixture, right.fixture);
}

pub const Gate = struct {
    status: enum(u8) { passed = 0, failed = 1, unavailable = 2 },
    disagreements: []const []const u8,

    pub fn exitCode(result: Gate) u8 {
        return @backingInt(result.status);
    }
};

/// An absent or unreadable baseline is reported by the caller as null.
pub fn gate(arena: Allocator, io: std.Io, expected: ?Baseline, current: Baseline, options: model.Options) Error!Gate {
    const previous = expected orelse return .{
        .status = .unavailable,
        .disagreements = &.{"could not read the seeded review baseline"},
    };
    const changes = try drift(arena, io, previous, current, options);
    return .{ .status = if (changes.len == 0) .passed else .failed, .disagreements = changes };
}

pub fn drift(arena: Allocator, io: std.Io, baseline: Baseline, current: Baseline, options: model.Options) Error![]const []const u8 {
    if (baseline.version != current.version) {
        const message = try std.fmt.allocPrint(arena, "baseline version {d} -> {d}: re-record with --update", .{ baseline.version, current.version });
        return arena.dupe([]const u8, &.{message});
    }
    if (baseline.records.len > options.max_fixtures or current.records.len > options.max_fixtures) return error.EvaluationLimit;
    var memory: std.heap.ArenaAllocator = .init(arena);
    defer memory.deinit();
    const scratch = memory.allocator();
    var expected: std.StringHashMapUnmanaged(*const Record) = .empty;
    var before: usize = 0;
    for (baseline.records) |*record| {
        try io.checkCancel();
        try validateRecord(record.*, options, &before);
        const slot = try expected.getOrPut(scratch, record.fixture);
        if (slot.found_existing) return error.DuplicateFixture;
        slot.value_ptr.* = record;
    }
    var total: usize = 0;
    var current_names: std.StringHashMapUnmanaged(void) = .empty;
    var changes: Changes = .{ .arena = arena };
    for (current.records) |record| {
        try io.checkCancel();
        try validateRecord(record, options, &total);
        if ((try current_names.getOrPut(scratch, record.fixture)).found_existing) return error.DuplicateFixture;
        const previous = expected.get(record.fixture) orelse {
            try changes.add("{s}: not in the baseline", .{record.fixture});
            continue;
        };
        if (!eql(u8, record.status, previous.status))
            try changes.add("{s}: status {s} -> {s}", .{ record.fixture, previous.status, record.status });
        inline for (.{
            .{ "matches", "matched bugs" },
            .{ "falsePositives", "false positives" },
            .{ "falseNegatives", "missed bugs" },
        }) |metric| {
            if (@field(record, metric[0]) != @field(previous, metric[0]))
                try changes.add("{s}: {s} {d} -> {d}", .{
                    record.fixture, metric[1], @field(previous, metric[0]), @field(record, metric[0]),
                });
        }
        try anchorDrift(&changes, record, previous.*);
    }
    for (baseline.records) |record| {
        if (!current_names.contains(record.fixture))
            try changes.add("{s}: in the baseline but not in this run", .{record.fixture});
    }
    return changes.items.items;
}

fn validateRecord(record: Record, options: model.Options, count: *usize) Error!void {
    try model.validateFixture(record.fixture, options);
    if (!model.validText(record.status, options.max_text_bytes)) return error.InvalidBaseline;
    if (record.anchors.len > options.max_labels - count.*) return error.EvaluationLimit;
    count.* += record.anchors.len;
    for (record.anchors) |anchor| {
        if (anchor.path.len == 0 or !model.validText(anchor.path, options.max_text_bytes) or
            !validLine(anchor.line) or (anchor.anchoredLine == null) != (anchor.severity == null))
            return error.InvalidBaseline;
        if (anchor.anchoredLine) |line| if (!validLine(line)) return error.InvalidBaseline;
    }
}

const Changes = struct {
    arena: Allocator,
    items: std.ArrayList([]const u8) = .empty,

    fn add(out: *Changes, comptime format: []const u8, arguments: anytype) Allocator.Error!void {
        const message = try std.fmt.allocPrint(out.arena, format, arguments);
        errdefer out.arena.free(message);
        try out.items.append(out.arena, message);
    }
};

fn anchorDrift(out: *Changes, current: Record, previous: Record) Error!void {
    const fixture = current.fixture;
    if (current.anchors.len != previous.anchors.len) {
        return out.add("{s}: planted bugs {d} -> {d}", .{ fixture, previous.anchors.len, current.anchors.len });
    }
    for (current.anchors, previous.anchors) |now, before| {
        var label_buffer: [64]u8 = undefined;
        const label_line = try lineText(&label_buffer, before.line);
        if (!eql(u8, now.path, before.path) or now.line != before.line) {
            var new_label: [64]u8 = undefined;
            try out.add("{s}: planted bug {s}:{s} -> {s}:{s}", .{
                fixture, before.path, label_line, now.path, try lineText(&new_label, now.line),
            });
            continue;
        }
        if (now.expectedSeverity != before.expectedSeverity) {
            try out.add("{s}: {s}:{s} labelled severity {s} -> {s}", .{
                fixture, before.path, label_line, @tagName(before.expectedSeverity), @tagName(now.expectedSeverity),
            });
        }
        if (now.anchoredLine != before.anchoredLine) {
            var before_text: [64]u8 = undefined;
            var now_text: [64]u8 = undefined;
            try out.add("{s}: {s}:{s} anchored at {s} -> {s}", .{
                fixture, before.path, label_line, try lineText(&before_text, before.anchoredLine), try lineText(&now_text, now.anchoredLine),
            });
        }
        if (now.severity != before.severity) {
            try out.add("{s}: {s}:{s} severity {s} -> {s}", .{
                fixture, before.path, label_line, severityText(before.severity), severityText(now.severity),
            });
        }
    }
}

fn lineText(buffer: []u8, value: ?f64) Error![]const u8 {
    const line = value orelse return "missed";
    var output: std.Io.Writer = .fixed(buffer);
    canonical.writeNumber(&output, line) catch return error.InvalidBaseline;
    return output.buffered();
}

fn severityText(value: ?model.Severity) []const u8 {
    return if (value) |severity| @tagName(severity) else "missed";
}
