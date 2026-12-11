//! Pinned structured review data shared by the offline workflow rounds.
const std = @import("std");
const Allocator = std.mem.Allocator;
pub const Json = std.json.Value;

pub const Error = Allocator.Error || std.Io.Cancelable || error{
    InvalidSchema,
    InvalidDiff,
    ReviewLimit,
    ChangeSetUnreadable,
    WalkthroughUnwritable,
};

pub const Severity = enum { critical, major, minor, info };
pub const Category = enum { correctness, security, performance, @"data-loss", tests, docs, style, other };
pub const Confidence = enum { confirmed, plausible };
pub const FileStatus = enum { success, completed_with_warnings, completed_with_errors, failed };
pub const RunStatus = enum { success, skipped, completed_with_warnings, completed_with_errors, failed };
pub const Verdict = enum { pass, fail, incomplete };
pub const Mode = enum { workspace, range, commit };

pub const block_severity: Severity = .major;
pub const diff_limit = 60_000;
pub const max_verifiable_findings = 40;

pub const Limits = struct {
    max_wire_bytes: usize = 16 * 1024 * 1024,
    max_files: usize = 4096,
    max_findings: usize = 4096,
    max_warnings: usize = 16384,
    max_text_bytes: usize = 128 * 1024,
    max_diff_bytes: usize = 4 * 1024 * 1024,
    max_edit_cells: usize = 5_000_000,
    max_anchor_comparisons: usize = 5_000_000,
};

pub const Comment = struct {
    path: []const u8 = "",
    content: []const u8 = "",
    suggestionCode: []const u8 = "",
    existingCode: []const u8 = "",
    startLine: f64 = 0,
    endLine: f64 = 0,
    thinking: []const u8 = "",
    severity: Severity = .minor,
    category: Category = .other,
    confidence: Confidence = .plausible,
};

pub const Warning = struct { file: []const u8 = "", message: []const u8 = "", type: []const u8 = "" };
pub const Summary = struct {
    filesReviewed: f64 = 0,
    comments: f64 = 0,
    totalTokens: ?f64 = null,
    inputTokens: ?f64 = null,
    outputTokens: ?f64 = null,
    elapsed: []const u8 = "",
};

pub const AgentOutput = struct {
    status: FileStatus = .success,
    message: []const u8 = "",
    summary: ?Summary = null,
    comments: []const Comment = &.{},
    warnings: []const Warning = &.{},
};

pub const File = struct {
    id: []const u8,
    path: []const u8,
    status: []const u8,
    insertions: f64,
    deletions: f64,
    diff: []const u8,
    prompt: []const u8,
};

pub const FileOutcome = struct { fileId: []const u8, output: ?AgentOutput };
pub const Target = struct { repoDir: []const u8, mode: Mode, ref: []const u8 };

pub const Prompt = struct {
    shouldReview: bool,
    repoDir: []const u8,
    mode: Mode,
    ref: []const u8,
    reviewableFiles: f64,
    excludedFiles: f64,
    files: []const File = &.{},
    message: []const u8 = "",
    warnings: []const Warning = &.{},
};

pub const PreviewEntry = struct {
    path: []const u8,
    status: []const u8,
    insertions: f64,
    deletions: f64,
    willReview: bool,
    excludeReason: []const u8 = "",
};

pub const Preview = struct {
    entries: []const PreviewEntry = &.{},
    totalInsertions: f64,
    totalDeletions: f64,
    totalFiles: f64,
    reviewableCount: f64,
    excludedCount: f64,
};

pub const Prepared = struct {
    target: Target,
    preview: Preview,
    prompt: Prompt,
};

pub const Input = struct {
    repo: []const u8 = ".",
    from: []const u8 = "",
    to: []const u8 = "",
    commit: []const u8 = "",
    background: []const u8 = "",
    rule: []const u8 = "",
    concurrency: f64 = 8,
    timeout: f64 = 10,
    runReview: bool = true,
    out: []const u8 = "",
    narrate: bool = true,
    title: []const u8 = "",
    split: bool = false,
    verify: bool = true,
    reviewSeat: []const u8 = "coding/review",
    narrateSeat: []const u8 = "coding/implement",
};

pub const RunOutput = struct {
    status: RunStatus,
    ok: bool,
    reviewer: []const u8 = "smithers-native",
    message: []const u8 = "",
    summary: ?Summary = null,
    comments: []const Comment = &.{},
    warnings: []const Warning = &.{},
    @"error": []const u8 = "",
};

pub const ReviewResult = struct {
    target: Target,
    review: RunOutput,
    verdict: Verdict = .incomplete,
};

pub const FindingVerdict = struct {
    index: f64 = -1,
    verdict: enum { keep, drop, demote },
    severity: ?Severity = null,
    reason: []const u8 = "",
};

pub const VerifyVerdicts = struct { verdicts: []const FindingVerdict = &.{} };

pub fn Owned(comptime T: type) type {
    return struct {
        arena: std.heap.ArenaAllocator,
        value: T,

        pub fn deinit(result: *@This()) void {
            result.arena.deinit();
            result.* = undefined;
        }
    };
}

/// Structured boundaries default omitted fields and reject type coercions.
pub fn decode(comptime T: type, allocator: Allocator, bytes: []const u8, limits: Limits) Error!Owned(T) {
    var memory: std.heap.ArenaAllocator = .init(allocator);
    errdefer memory.deinit();
    const arena = memory.allocator();
    const input = try parse(arena, bytes, limits);
    const output = try read(T, arena, input);
    if (T == Input and output.timeout < 1) return error.InvalidSchema;
    return .{ .arena = memory, .value = output };
}

/// The legacy OpenCode boundary treats non-record values and null fields as missing.
pub fn normalizeInput(allocator: Allocator, bytes: []const u8, limits: Limits) Error!Owned(Input) {
    var memory: std.heap.ArenaAllocator = .init(allocator);
    errdefer memory.deinit();
    const arena = memory.allocator();
    var input = try parse(arena, bytes, limits);
    if (input != .object) input = .{ .object = .empty };
    var index: usize = 0;
    while (index < input.object.count()) {
        if (input.object.values()[index] == .null) {
            input.object.orderedRemoveAt(index);
        } else index += 1;
    }
    const output = try read(Input, arena, input);
    if (output.timeout < 1) return error.InvalidSchema;
    return .{ .arena = memory, .value = output };
}

fn parse(arena: Allocator, bytes: []const u8, limits: Limits) Error!Json {
    if (bytes.len > limits.max_wire_bytes) return error.ReviewLimit;
    return std.json.parseFromSliceLeaky(Json, arena, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSchema,
    };
}

fn read(comptime T: type, allocator: Allocator, value: Json) Error!T {
    if (T == []const u8) {
        if (value != .string or !std.unicode.utf8ValidateSlice(value.string)) return error.InvalidSchema;
        return value.string;
    }
    switch (@typeInfo(T)) {
        .bool => return if (value == .bool) value.bool else error.InvalidSchema,
        .float => {
            const number: f64 = switch (value) {
                .integer => |integer| @floatFromInt(integer),
                .float => |float| float,
                .number_string => |text| std.fmt.parseFloat(f64, text) catch return error.InvalidSchema,
                else => return error.InvalidSchema,
            };
            return if (std.math.isFinite(number)) number else error.InvalidSchema;
        },
        .@"enum" => {
            if (value != .string) return error.InvalidSchema;
            return std.meta.stringToEnum(T, value.string) orelse error.InvalidSchema;
        },
        .optional => |info| return if (value == .null) null else try read(info.child, allocator, value),
        .pointer => |info| {
            if (info.size != .slice or value != .array) return error.InvalidSchema;
            const array = try allocator.alloc(info.child, value.array.items.len);
            for (array, value.array.items) |*item, field| item.* = try read(info.child, allocator, field);
            return array;
        },
        .@"struct" => |info| {
            if (value != .object) return error.InvalidSchema;
            var result: T = undefined;
            inline for (info.field_names, info.field_types, info.field_attrs) |name, Field, attributes| {
                @field(result, name) = if (value.object.get(name)) |field|
                    try read(Field, allocator, field)
                else
                    attributes.defaultValue(Field) orelse return error.InvalidSchema;
            }
            return result;
        },
        else => @compileError("Unsupported review schema"),
    }
}

pub fn isText(bytes: []const u8, limit: usize) Error!void {
    if (bytes.len > limit) return error.ReviewLimit;
    if (!std.unicode.utf8ValidateSlice(bytes)) return error.InvalidSchema;
}
