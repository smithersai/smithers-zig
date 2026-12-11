//! Bounded records from the evaluator and the offline instance index.
const std = @import("std");
const json = @import("../rpc/json.zig");
pub const Allocator = std.mem.Allocator;
pub const Json = std.json.Value;
pub const Error = Allocator.Error || std.Io.Reader.Error || error{
    InvalidInstance,
    DuplicateInstance,
    InvalidDataset,
    InvalidReport,
    ConflictingVerdicts,
    InvalidLedger,
    EvaluationLimit,
};

pub const Limits = struct {
    bytes: usize = 64 * 1024 * 1024,
    line_bytes: usize = 1024 * 1024,
    depth: usize = 64,
    tokens: usize = 1_000_000,
    items: usize = 100_000,
    matrix_cells: usize = 1_000_000,

    pub fn jsonLimits(limits: Limits, bytes: usize) json.Limits {
        return .{ .max_frame = bytes, .max_depth = limits.depth, .max_tokens = limits.tokens };
    }
};

pub const Verdict = enum {
    resolved,
    unresolved,
    @"empty patch",
    @"eval error",
    @"not graded",
};

pub const Instance = struct { instance_id: []const u8, base_commit: []const u8, repo: ?[]const u8 = null };

pub const Dataset = struct {
    arena: std.heap.ArenaAllocator,
    rows: []const Instance,
    indices: std.StringHashMapUnmanaged(usize),

    pub fn deinit(dataset: *Dataset) void {
        dataset.arena.deinit();
        dataset.* = undefined;
    }

    pub fn lookup(dataset: Dataset, id: []const u8) ?Instance {
        return if (dataset.indices.get(id)) |index| dataset.rows[index] else null;
    }

    pub fn decode(allocator: Allocator, text: []const u8, limits: Limits) Error!Dataset {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const out = arena.allocator();
        // This retains only the dataset columns needed by the offline report.
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const raw = parse(scratch.allocator(), text, limits.jsonLimits(limits.bytes)) catch |err| switch (err) {
            error.InvalidJson => return error.InvalidDataset,
            else => |host| return host,
        };
        if (raw != .array) return error.InvalidDataset;
        if (raw.array.items.len > limits.items) return error.EvaluationLimit;
        const rows = try out.alloc(Instance, raw.array.items.len);
        var indices: std.StringHashMapUnmanaged(usize) = .empty;
        for (raw.array.items, rows, 0..) |value, *row, index| {
            const id = string(value, "instance_id") orelse return error.InvalidInstance;
            if (!validInstanceId(id)) return error.InvalidInstance;
            const base = string(value, "base_commit") orelse return error.InvalidInstance;
            if (base.len == 0) return error.InvalidInstance;
            if (indices.contains(id)) return error.DuplicateInstance;
            const repo = if (field(value, "repo")) |item| blk: {
                if (item != .string) return error.InvalidDataset;
                break :blk try out.dupe(u8, item.string);
            } else null;
            row.* = .{ .instance_id = try out.dupe(u8, id), .base_commit = try out.dupe(u8, base), .repo = repo };
            try indices.putNoClobber(out, row.instance_id, index);
        }
        return .{ .arena = arena, .rows = rows, .indices = indices };
    }
};

pub const Report = struct {
    arena: std.heap.ArenaAllocator,
    outcomes: std.StringHashMapUnmanaged(Verdict) = .empty,

    pub fn deinit(report: *Report) void {
        report.arena.deinit();
        report.* = undefined;
    }

    pub fn verdict(report: Report, id: []const u8) Verdict {
        return report.outcomes.get(id) orelse .@"not graded";
    }

    /// Decode the four official evaluator ID lists. Missing lists are empty.
    /// Repeating an ID in one list leaves its single recorded verdict intact.
    pub fn decode(allocator: Allocator, text: []const u8, limits: Limits) Error!Report {
        var report: Report = .{ .arena = .init(allocator) };
        errdefer report.deinit();
        const out = report.arena.allocator();
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const raw = parse(scratch.allocator(), text, limits.jsonLimits(limits.bytes)) catch |err| switch (err) {
            error.InvalidJson => return error.InvalidReport,
            else => |host| return host,
        };
        if (raw != .object) return error.InvalidReport;

        const fields = [_]struct { name: []const u8, value: Verdict }{
            .{ .name = "resolved_ids", .value = .resolved },
            .{ .name = "unresolved_ids", .value = .unresolved },
            .{ .name = "empty_patch_ids", .value = .@"empty patch" },
            .{ .name = "error_ids", .value = .@"eval error" },
        };
        var count: usize = 0;
        for (fields) |column| {
            const items = field(raw, column.name) orelse continue;
            if (items != .array) return error.InvalidReport;
            if (items.array.items.len > limits.items - count) return error.EvaluationLimit;
            count += items.array.items.len;
            for (items.array.items) |item| {
                if (item != .string or !validInstanceId(item.string)) return error.InvalidInstance;
                if (report.outcomes.get(item.string)) |prior| {
                    if (prior != column.value) return error.ConflictingVerdicts;
                    continue;
                }
                const id = try out.dupe(u8, item.string);
                try report.outcomes.putNoClobber(out, id, column.value);
            }
        }
        return report;
    }
};

/// A nonempty alphanumeric-prefixed component on each side of a double underscore.
pub fn validInstanceId(id: []const u8) bool {
    if (id.len < 4 or !std.ascii.isAlphanumeric(id[0])) return false;
    for (id) |byte| if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "._-", byte) == null) return false;
    for (1..id.len - 2) |index| {
        if (id[index] == '_' and id[index + 1] == '_' and std.ascii.isAlphanumeric(id[index + 2])) return true;
    }
    return false;
}

pub fn field(raw: Json, name: []const u8) ?Json {
    return if (raw == .object) raw.object.get(name) else null;
}

pub fn string(raw: Json, name: []const u8) ?[]const u8 {
    const value = field(raw, name) orelse return null;
    return if (value == .string) value.string else null;
}

pub fn number(raw: Json) ?f64 {
    const value = switch (raw) {
        .integer => |n| @as(f64, @floatFromInt(n)),
        .float => |n| n,
        .number_string => |n| std.fmt.parseFloat(f64, n) catch return null,
        else => return null,
    };
    return if (std.math.isFinite(value)) value else null;
}

pub fn natural(raw: Json) ?u64 {
    const n = json.integer(raw) catch return null;
    return if (n >= 0) @intCast(n) else null;
}

pub fn parse(allocator: Allocator, text: []const u8, limits: json.Limits) (Allocator.Error || error{ InvalidJson, EvaluationLimit })!Json {
    json.preflight(allocator, text, limits) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ResourceLimit => return error.EvaluationLimit,
        else => return error.InvalidJson,
    };
    return std.json.parseFromSliceLeaky(Json, allocator, text, .{ .duplicate_field_behavior = .use_last }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidJson,
    };
}
