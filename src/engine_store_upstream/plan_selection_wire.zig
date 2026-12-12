//! Wire schemas for selection beliefs, observations and verdicts.
const std = @import("std");

const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || error{InvalidSelection};
pub const max_scope_wildcards = 8;
pub const maximum_bytes = 16 * 1024 * 1024;

pub const Edge = struct {
    scope: []const u8,
    affects: []const u8,
    confidence: f64,
    validFromMs: u53,
    evidence: []const []const u8,

    pub fn valid(edge: Edge) bool {
        if (!validName(edge.scope) or !validName(edge.affects) or !confidenceValid(edge.confidence) or
            wildcardCount(edge.scope) > max_scope_wildcards)
            return false;
        for (edge.evidence) |item| if (!std.unicode.utf8ValidateSlice(item)) return false;
        return true;
    }

    pub fn clone(edge: Edge, arena: Allocator) Allocator.Error!Edge {
        const evidence = try arena.alloc([]const u8, edge.evidence.len);
        for (edge.evidence, evidence) |source, *target| target.* = try arena.dupe(u8, source);
        return .{
            .scope = try arena.dupe(u8, edge.scope),
            .affects = try arena.dupe(u8, edge.affects),
            .confidence = edge.confidence,
            .validFromMs = edge.validFromMs,
            .evidence = evidence,
        };
    }
};

pub const Snapshot = struct {
    pinnedAtMs: u53 = 0,
    edges: []const Edge = &.{},

    pub fn valid(snapshot: Snapshot) bool {
        for (snapshot.edges) |edge| if (!edge.valid()) return false;
        return true;
    }
};

pub const Training = struct {
    scope: []const u8,
    affects: []const u8,
    outcome: enum { hit, miss },

    pub fn valid(observation: Training) bool {
        return validName(observation.scope) and validName(observation.affects);
    }
};

pub const Verdict = union(enum) {
    admit,
    defer_node: Deferral,
    propose: Proposal,

    pub const Deferral = struct { edge: Edge, likelihood: f64 };
    pub const Proposal = struct { flow: []const u8, edge: Edge, confidence: f64 };

    pub fn valid(verdict: Verdict) bool {
        return switch (verdict) {
            .admit => true,
            .defer_node => |deferral| deferral.edge.valid() and confidenceValid(deferral.likelihood),
            .propose => |proposal| validName(proposal.flow) and proposal.edge.valid() and confidenceValid(proposal.confidence),
        };
    }

    pub fn jsonStringify(verdict: Verdict, stream: *std.json.Stringify) std.json.Stringify.Error!void {
        switch (verdict) {
            .admit => try stream.write(.{ ._tag = "Admit" }),
            .defer_node => |debt| try stream.write(.{ ._tag = "Defer", .edge = debt.edge, .likelihood = debt.likelihood }),
            .propose => |suggestion| try stream.write(.{
                ._tag = "Propose",
                .flow = suggestion.flow,
                .edge = suggestion.edge,
                .confidence = suggestion.confidence,
            }),
        }
    }
};

/// Projects the pinned schema's fields into the supplied arena.
pub fn decode(comptime T: type, arena: Allocator, bytes: []const u8) Error!T {
    const value = try parseValue(arena, bytes);
    if (T == Edge) return edgeValue(arena, value);
    if (T == Snapshot) {
        try fields(value, &.{ "pinnedAtMs", "edges" });
        const edges = try member(value, "edges");
        if (edges != .array) return error.InvalidSelection;
        const captured = try arena.alloc(Edge, edges.array.items.len);
        for (edges.array.items, captured) |item, *edge| edge.* = try edgeValue(arena, item);
        return .{ .pinnedAtMs = try timestamp(try member(value, "pinnedAtMs")), .edges = captured };
    }
    if (T == Training) {
        try fields(value, &.{ "scope", "affects", "outcome" });
        const outcome = try text(try member(value, "outcome"));
        const decoded: Training = .{
            .scope = try text(try member(value, "scope")),
            .affects = try text(try member(value, "affects")),
            .outcome = std.meta.stringToEnum(@FieldType(Training, "outcome"), outcome) orelse return error.InvalidSelection,
        };
        if (!decoded.valid()) return error.InvalidSelection;
        return decoded;
    }
    if (T == Verdict) return verdictValue(arena, value);
    @compileError("expected a public selection wire type");
}

pub fn decodeEvidence(arena: Allocator, bytes: []const u8) Error![]const []const u8 {
    return evidenceValue(arena, try parseValue(arena, bytes));
}

pub fn encode(arena: Allocator, value: anytype) Error![]const u8 {
    var counter: std.Io.Writer.Discarding = .init(&.{});
    std.json.Stringify.value(value, .{}, &counter.writer) catch return error.InvalidSelection;
    if (counter.fullCount() > maximum_bytes) return error.InvalidSelection;
    return std.json.Stringify.valueAlloc(arena, value, .{});
}

/// The pattern compiler consumes Unicode code points, while the wildcard
/// limit counts adjacent pairs of ASCII asterisks as single tokens.
pub fn wildcardCount(pattern: []const u8) usize {
    var count: usize = 0;
    var index: usize = 0;
    while (std.mem.indexOfScalarPos(u8, pattern, index, '*')) |next| {
        count += 1;
        index = next + 1;
        if (index < pattern.len and pattern[index] == '*') index += 1;
    }
    return count;
}

pub fn validName(name: []const u8) bool {
    return name.len != 0 and std.unicode.utf8ValidateSlice(name);
}

pub fn confidenceValid(value: f64) bool {
    return std.math.isFinite(value) and value >= 0 and value <= 1;
}

fn parseValue(arena: Allocator, bytes: []const u8) Error!std.json.Value {
    if (bytes.len > maximum_bytes) return error.InvalidSelection;
    return std.json.parseFromSliceLeaky(std.json.Value, arena, bytes, .{
        .allocate = .alloc_always,
        .duplicate_field_behavior = .use_last,
    }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidSelection,
    };
}

fn fields(value: std.json.Value, expected: []const []const u8) Error!void {
    if (value != .object) return error.InvalidSelection;
    for (expected) |key| if (!value.object.contains(key)) return error.InvalidSelection;
}

fn member(value: std.json.Value, key: []const u8) Error!std.json.Value {
    return value.object.get(key) orelse error.InvalidSelection;
}

fn text(value: std.json.Value) Error![]const u8 {
    if (value != .string or !std.unicode.utf8ValidateSlice(value.string)) return error.InvalidSelection;
    return value.string;
}

fn number(value: std.json.Value) Error!f64 {
    return switch (value) {
        .float => |float| float,
        .integer => |integer| @floatFromInt(integer),
        else => error.InvalidSelection,
    };
}

fn timestamp(value: std.json.Value) Error!u53 {
    if (value == .integer) return std.math.cast(u53, value.integer) orelse error.InvalidSelection;
    const float = try number(value);
    if (!std.math.isFinite(float) or float < 0 or float > std.math.maxInt(u53) or @trunc(float) != float)
        return error.InvalidSelection;
    return @intFromFloat(float);
}

fn evidenceValue(arena: Allocator, value: std.json.Value) Error![]const []const u8 {
    if (value != .array) return error.InvalidSelection;
    const evidence = try arena.alloc([]const u8, value.array.items.len);
    for (value.array.items, evidence) |item, *target| target.* = try text(item);
    return evidence;
}

fn edgeValue(arena: Allocator, value: std.json.Value) Error!Edge {
    try fields(value, &.{ "scope", "affects", "confidence", "validFromMs", "evidence" });
    const edge: Edge = .{
        .scope = try text(try member(value, "scope")),
        .affects = try text(try member(value, "affects")),
        .confidence = try number(try member(value, "confidence")),
        .validFromMs = try timestamp(try member(value, "validFromMs")),
        .evidence = try evidenceValue(arena, try member(value, "evidence")),
    };
    if (!edge.valid()) return error.InvalidSelection;
    return edge;
}

fn verdictValue(arena: Allocator, value: std.json.Value) Error!Verdict {
    if (value != .object) return error.InvalidSelection;
    const tag = try text(try member(value, "_tag"));
    const verdict: Verdict = if (std.mem.eql(u8, tag, "Admit")) block: {
        try fields(value, &.{"_tag"});
        break :block .admit;
    } else if (std.mem.eql(u8, tag, "Defer")) block: {
        try fields(value, &.{ "_tag", "edge", "likelihood" });
        break :block .{ .defer_node = .{
            .edge = try edgeValue(arena, try member(value, "edge")),
            .likelihood = try number(try member(value, "likelihood")),
        } };
    } else if (std.mem.eql(u8, tag, "Propose")) block: {
        try fields(value, &.{ "_tag", "flow", "edge", "confidence" });
        break :block .{ .propose = .{
            .flow = try text(try member(value, "flow")),
            .edge = try edgeValue(arena, try member(value, "edge")),
            .confidence = try number(try member(value, "confidence")),
        } };
    } else return error.InvalidSelection;
    if (!verdict.valid()) return error.InvalidSelection;
    return verdict;
}
