//! Exact pins and single-comparator runtime requirements over an injected probe.
const std = @import("std");
const model = @import("model.zig");
const text = @import("config.zig");

const Allocator = std.mem.Allocator;
const eql = std.mem.eql;
pub const Name = enum { node, bun };
pub const Platform = model.Platform;
pub const ErrorCode = enum { probe_failed, unsatisfied, unsupported_requirement };
pub const RuntimeError = Allocator.Error || std.Io.Cancelable || error{ ProbeFailed, Unsatisfied, UnsupportedRequirement };
pub const error_tag = "smithers-build/RuntimeError";
pub const maximum_version_output_bytes = model.maximum_version_output_bytes;
pub const probe_timeout_ms = 30_000;

pub fn errorCode(err: RuntimeError) ?ErrorCode {
    return switch (err) {
        error.ProbeFailed => .probe_failed,
        error.Unsatisfied => .unsatisfied,
        error.UnsupportedRequirement => .unsupported_requirement,
        error.OutOfMemory, error.Canceled => null,
    };
}

pub const VersionProbe = struct {
    context: ?*anyopaque,
    /// Returns bounded stdout from an explicitly selected executable.
    measure: *const fn (?*anyopaque, Allocator, std.Io, []const u8, u64, usize) RuntimeError![]const u8,

    pub fn output(probe: VersionProbe, arena: Allocator, io: std.Io, executable: []const u8, timeout_ms: u64) RuntimeError![]const u8 {
        if (!model.usable(executable, 4096) or timeout_ms == 0) return error.ProbeFailed;
        const data = try probe.measure(probe.context, arena, io, executable, timeout_ms, maximum_version_output_bytes);
        if (data.len > maximum_version_output_bytes or !std.unicode.utf8ValidateSlice(data)) return error.ProbeFailed;
        return if (std.mem.startsWith(u8, data, "\xef\xbb\xbf")) data[3..] else data;
    }

    pub fn version(probe: VersionProbe, arena: Allocator, io: std.Io, executable: []const u8, timeout_ms: u64) RuntimeError![]const u8 {
        const data = try probe.output(arena, io, executable, timeout_ms);
        const end = std.mem.indexOfScalar(u8, data, '\n') orelse data.len;
        const line = data[0..end];
        var cursor = std.unicode.Utf8View.initUnchecked(line).iterator();
        var start: usize = 0;
        while (true) {
            const offset = cursor.i;
            const point = cursor.nextCodepoint();
            if (point == null or text.isSpace(point.?)) {
                const token = line[start..offset];
                if (Version.parse(token, false) != null) return if (token[0] == 'v') token[1..] else token;
                if (point == null) return error.ProbeFailed;
                start = cursor.i;
            }
        }
    }
};

pub const Service = struct {
    name: Name,
    executable: []const u8,
    requirement: []const u8,
    platform: Platform,
    probe: VersionProbe,
    timeout_ms: u64 = probe_timeout_ms,

    pub fn verify(runtime: Service, arena: Allocator, io: std.Io) RuntimeError![]const u8 {
        if (!runtime.platform.validate()) return error.ProbeFailed;
        const measured = try runtime.probe.version(arena, io, runtime.executable, runtime.timeout_ms);
        return switch (satisfies(runtime.requirement, measured)) {
            .satisfied => measured,
            .unsatisfied => error.Unsatisfied,
            .unsupported_requirement => error.UnsupportedRequirement,
        };
    }
};

pub const Requirement = enum { satisfied, unsatisfied, unsupported_requirement };

pub fn satisfies(requirement: []const u8, version: []const u8) Requirement {
    const actual = Version.parse(version, true) orelse return .unsupported_requirement;
    var bound_text = text.trim(requirement);
    var relation: enum { exact, ge, le, gt, lt } = .exact;
    if (std.mem.startsWith(u8, bound_text, ">=")) {
        relation = .ge;
        bound_text = bound_text[2..];
    } else if (std.mem.startsWith(u8, bound_text, "<=")) {
        relation = .le;
        bound_text = bound_text[2..];
    } else if (bound_text.len > 0) switch (bound_text[0]) {
        '>' => {
            relation = .gt;
            bound_text = bound_text[1..];
        },
        '<' => {
            relation = .lt;
            bound_text = bound_text[1..];
        },
        '=' => bound_text = bound_text[1..],
        else => {},
    };
    const bound = Version.parse(bound_text, true) orelse return .unsupported_requirement;
    const core = compareCore(actual.core, bound.core);
    const order = if (core == .eq and bound.prerelease.len != 0) comparePrerelease(actual.prerelease, bound.prerelease) else core;
    const valid = switch (relation) {
        .exact => core == .eq and eql(u8, actual.prerelease, bound.prerelease),
        .ge => order != .lt,
        .le => order != .gt,
        .gt => order == .gt,
        .lt => order == .lt,
    };
    return if (valid) .satisfied else .unsatisfied;
}

const Version = struct {
    core: []const u8,
    prerelease: []const u8,

    fn parse(raw: []const u8, bounded_numbers: bool) ?Version {
        const trimmed = text.trim(raw);
        if (trimmed.len == 0 or trimmed.len > maximum_version_output_bytes) return null;
        const token = if (trimmed[0] == 'v') trimmed[1..] else trimmed;
        const build = std.mem.indexOfScalar(u8, token, '+') orelse token.len;
        if (build < token.len and !suffix(token[build + 1 ..])) return null;
        const dash = std.mem.indexOfScalar(u8, token[0..build], '-') orelse build;
        const pre = if (dash < build) token[dash + 1 .. build] else "";
        if (dash < build and !suffix(pre)) return null;
        const core = token[0..dash];
        var parts = std.mem.splitScalar(u8, core, '.');
        while (parts.next()) |part| {
            if (!digits(part)) return null;
            if (bounded_numbers) {
                const rank = std.fmt.parseInt(u64, part, 10) catch return null;
                if (rank > (1 << 53) - 1) return null;
            }
        }
        return .{ .core = core, .prerelease = pre };
    }
};

fn digits(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

fn suffix(value: []const u8) bool {
    var fields = std.mem.splitScalar(u8, value, '.');
    while (fields.next()) |field| {
        if (field.len == 0) return false;
        for (field) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-') return false;
    }
    return true;
}

fn compareCore(a: []const u8, b: []const u8) std.math.Order {
    var left = std.mem.splitScalar(u8, a, '.');
    var right = std.mem.splitScalar(u8, b, '.');
    while (true) {
        const x = left.next();
        const y = right.next();
        if (x == null and y == null) return .eq;
        const order = compareDigits(x orelse "0", y orelse "0");
        if (order != .eq) return order;
    }
}

fn comparePrerelease(a: []const u8, b: []const u8) std.math.Order {
    if (eql(u8, a, b)) return .eq;
    if (a.len == 0) return .gt;
    var left = std.mem.splitScalar(u8, a, '.');
    var right = std.mem.splitScalar(u8, b, '.');
    while (true) {
        const x = left.next();
        const y = right.next();
        if (x == null or y == null) return std.math.order(@intFromBool(x != null), @intFromBool(y != null));
        const nx = digits(x.?);
        const ny = digits(y.?);
        const order = if (nx and ny) compareDigits(x.?, y.?) else if (nx != ny) std.math.order(@intFromBool(ny), @intFromBool(nx)) else std.mem.order(u8, x.?, y.?);
        if (order != .eq) return order;
    }
}

fn compareDigits(a: []const u8, b: []const u8) std.math.Order {
    const left = std.mem.trimStart(u8, a, "0");
    const right = std.mem.trimStart(u8, b, "0");
    if (left.len != right.len) return std.math.order(left.len, right.len);
    return std.mem.order(u8, left, right);
}
