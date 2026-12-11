//! Offline labels and precomputed review observations.
const std = @import("std");
const review = @import("../review_workflows/model.zig");
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || std.Io.Cancelable || error{
    InvalidLabel,
    InvalidFinding,
    InvalidFixture,
    DuplicateFixture,
    InvalidTolerance,
    InvalidBaseline,
    EvaluationLimit,
};
pub const Severity = review.Severity;
pub const ReviewStatus = review.RunStatus;
pub const max_safe_integer = 9_007_199_254_740_991;

pub const Label = union(enum) {
    planted: Planted,
    clean: Clean,

    pub const Planted = struct {
        fixture: []const u8,
        file: []const u8,
        line: f64,
        severity: Severity,
        description: []const u8 = "",
    };
    pub const Clean = struct { fixture: []const u8, description: []const u8 = "" };

    pub fn fixture(label: Label) []const u8 {
        return switch (label) {
            inline else => |value| value.fixture,
        };
    }
};

pub const Finding = struct {
    path: []const u8,
    startLine: ?f64 = null,
    endLine: ?f64 = null,
    severity: Severity,
    content: ?[]const u8 = null,
    category: ?[]const u8 = null,
    confidence: ?[]const u8 = null,

    pub fn fromReview(comment: review.Comment) Finding {
        return .{
            .path = comment.path,
            .startLine = comment.startLine,
            .endLine = comment.endLine,
            .severity = comment.severity,
            .content = comment.content,
            .category = @tagName(comment.category),
            .confidence = @tagName(comment.confidence),
        };
    }

    pub fn line(finding: Finding) ?f64 {
        if (finding.startLine) |start| if (start > 0) return start;
        if (finding.endLine) |end| if (end > 0) return end;
        return null;
    }
};

pub const FixtureFindings = struct { fixture: []const u8, findings: []const Finding };
pub const FixtureOutcome = struct { fixture: []const u8, status: []const u8 };
pub const RecordedReview = struct { fixture: []const u8, status: ReviewStatus, findings: []const Finding };

pub const Options = struct {
    matchTolerance: f64 = 3,
    tightTolerance: f64 = 1,
    max_fixtures: usize = 8192,
    max_labels: usize = 100_000,
    max_findings: usize = 100_000,
    max_candidates: usize = 1_000_000,
    max_comparisons: usize = 4_000_000,
    max_text_bytes: usize = 64 * 1024,

    pub fn validate(options: Options) Error!void {
        if (!std.math.isFinite(options.matchTolerance) or !std.math.isFinite(options.tightTolerance) or
            options.matchTolerance < 0 or options.tightTolerance < 0) return error.InvalidTolerance;
    }
};

pub fn validText(text: []const u8, maximum: usize) bool {
    return text.len <= maximum and std.unicode.utf8ValidateSlice(text);
}

pub fn validateFixture(fixture: []const u8, options: Options) Error!void {
    if (fixture.len == 0 or !validText(fixture, options.max_text_bytes)) return error.InvalidFixture;
}

pub fn validateLabel(label: Label, options: Options) Error!void {
    try validateFixture(label.fixture(), options);
    const description = switch (label) {
        inline else => |value| value.description,
    };
    if (!validText(description, options.max_text_bytes)) return error.InvalidLabel;
    if (label == .planted) {
        const bug = label.planted;
        if (bug.file.len == 0 or !validText(bug.file, options.max_text_bytes) or
            !std.math.isFinite(bug.line) or bug.line <= 0 or bug.line > max_safe_integer) return error.InvalidLabel;
    }
}

pub fn validateFinding(finding: Finding, options: Options) Error!void {
    if (!validText(finding.path, options.max_text_bytes)) return error.InvalidFinding;
    for ([_]?[]const u8{ finding.content, finding.category, finding.confidence }) |field| {
        if (field) |value| if (!validText(value, options.max_text_bytes)) return error.InvalidFinding;
    }
    if (finding.startLine) |line| if (!std.math.isFinite(line) or @abs(line) > max_safe_integer) return error.InvalidFinding;
    if (finding.endLine) |line| if (!std.math.isFinite(line) or @abs(line) > max_safe_integer) return error.InvalidFinding;
}

pub fn fixtureLess(_: void, left: []const u8, right: []const u8) bool {
    return @import("../capability/resource.zig").utf16Order(left, right) == .lt;
}
