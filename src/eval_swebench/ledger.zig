//! Offline projection of the append-only fullbench manifest.
const std = @import("std");
const model = @import("model.zig");
const json = @import("../rpc/json.zig");
const Allocator = model.Allocator;
const Error = model.Error;
const Json = model.Json;
const Verdict = model.Verdict;

pub const State = enum { pulled, ran, graded, cleaned, failed };
pub const Header = struct {
    subject: ?[]const u8 = null,
    subjectSource: ?[]const u8 = null,
    head: ?[]const u8 = null,
    seat: ?[]const u8 = null,
    runId: ?[]const u8 = null,
    jobs: ?u64 = null,
    budgetUsd: ?f64 = null,
    at: ?i64 = null,
};
pub const Usage = struct {
    inputTokens: u64 = 0,
    cachedInputTokens: u64 = 0,
    outputTokens: u64 = 0,
    reasoningTokens: u64 = 0,

    pub fn add(usage: *Usage, next: Usage) error{EvaluationLimit}!void {
        usage.inputTokens = std.math.add(u64, usage.inputTokens, next.inputTokens) catch return error.EvaluationLimit;
        usage.cachedInputTokens = std.math.add(u64, usage.cachedInputTokens, next.cachedInputTokens) catch return error.EvaluationLimit;
        usage.outputTokens = std.math.add(u64, usage.outputTokens, next.outputTokens) catch return error.EvaluationLimit;
        usage.reasoningTokens = std.math.add(u64, usage.reasoningTokens, next.reasoningTokens) catch return error.EvaluationLimit;
    }
};
pub const Cost = struct { usd: ?f64 = null, usage: Usage = .{} };
pub const Instance = struct {
    id: []const u8,
    state: State,
    verdict: ?Verdict = null,
    at: ?i64 = null,
    wallSeconds: ?f64 = null,
    patchBytes: ?u64 = null,
    /// Null means absent from the row. A present cost without USD is unknown.
    cost: ?Cost = null,

    pub fn isDone(instance: Instance) bool {
        return (instance.state == .graded or instance.state == .cleaned) and instance.verdict != null;
    }
};
pub const Attempt = struct { id: []const u8, cost: ?Cost };
pub const Malformed = struct { line: usize, reason: enum { syntax, shape } };

pub const Ledger = struct {
    arena: std.heap.ArenaAllocator,
    states: std.StringArrayHashMapUnmanaged(Instance),
    headers: []const Header,
    attempts: []const Attempt,
    malformed: []const Malformed,
    torn: bool,
    notes: usize,
    rowCount: usize,

    pub fn deinit(ledger: *Ledger) void {
        ledger.arena.deinit();
        ledger.* = undefined;
    }

    pub fn read(allocator: Allocator, reader: *std.Io.Reader, limits: model.Limits) Error!Ledger {
        const text = reader.allocRemaining(allocator, .limited(limits.bytes)) catch |err| switch (err) {
            error.StreamTooLong => return error.EvaluationLimit,
            else => |host| return host,
        };
        defer allocator.free(text);
        return decode(allocator, text, limits);
    }

    pub fn decode(allocator: Allocator, text: []const u8, limits: model.Limits) Error!Ledger {
        if (text.len > limits.bytes) return error.EvaluationLimit;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const out = arena.allocator();
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        var builder: Builder = .{};
        var lines = std.mem.splitScalar(u8, text, '\n');
        var line_number: usize = 0;
        var nonempty: usize = 0;
        var torn = false;
        while (lines.next()) |line| {
            line_number += 1;
            if (line.len == 0) continue;
            if (nonempty == limits.items) return error.EvaluationLimit;
            nonempty += 1;
            defer _ = scratch.reset(.retain_capacity);
            const raw = model.parse(scratch.allocator(), line, limits.jsonLimits(limits.line_bytes)) catch |err| switch (err) {
                error.InvalidJson => {
                    if (lines.index == null) {
                        torn = true;
                    } else {
                        try builder.malformed.append(out, .{ .line = line_number, .reason = .syntax });
                    }
                    continue;
                },
                else => |host| return host,
            };
            builder.rows += 1;
            builder.row(out, raw) catch |err| switch (err) {
                error.InvalidLedger => try builder.malformed.append(out, .{ .line = line_number, .reason = .shape }),
                error.OutOfMemory => return error.OutOfMemory,
            };
        }
        return .{
            .arena = arena,
            .states = builder.states,
            .headers = builder.headers.items,
            .attempts = builder.attempts.items,
            .malformed = builder.malformed.items,
            .torn = torn,
            .notes = builder.notes,
            .rowCount = builder.rows,
        };
    }
};

const Builder = struct {
    states: std.StringArrayHashMapUnmanaged(Instance) = .empty,
    headers: std.ArrayList(Header) = .empty,
    attempts: std.ArrayList(Attempt) = .empty,
    open_attempts: std.StringHashMapUnmanaged(usize) = .empty,
    malformed: std.ArrayList(Malformed) = .empty,
    notes: usize = 0,
    rows: usize = 0,

    fn row(builder: *Builder, allocator: Allocator, value: Json) (Allocator.Error || error{InvalidLedger})!void {
        if (value != .object) return error.InvalidLedger;
        const kind = model.string(value, "kind") orelse return;
        if (std.mem.eql(u8, kind, "header")) {
            const header = try decodeHeader(allocator, value);
            return builder.headers.append(allocator, header);
        }
        if (std.mem.eql(u8, kind, "note")) {
            builder.notes += 1;
            return;
        }
        if (!std.mem.eql(u8, kind, "instance")) return;
        var next = try decodeInstance(value);
        const entry = try builder.states.getOrPut(allocator, next.id);
        if (!entry.found_existing) entry.key_ptr.* = try allocator.dupe(u8, next.id);
        next.id = entry.key_ptr.*;
        if (entry.found_existing and next.state != .pulled) {
            const prior = entry.value_ptr.*;
            entry.value_ptr.* = .{
                .id = next.id,
                .state = next.state,
                .verdict = next.verdict orelse prior.verdict,
                .at = next.at orelse prior.at,
                .wallSeconds = next.wallSeconds orelse prior.wallSeconds,
                .patchBytes = next.patchBytes orelse prior.patchBytes,
                .cost = next.cost orelse prior.cost,
            };
        } else {
            entry.value_ptr.* = next;
        }

        switch (next.state) {
            .pulled => _ = builder.open_attempts.remove(next.id),
            .ran => try builder.openAttempt(allocator, next),
            .graded => if (builder.open_attempts.get(next.id)) |prior| {
                if (next.cost) |cost| builder.attempts.items[prior].cost = cost;
            } else {
                try builder.openAttempt(allocator, next);
            },
            .cleaned, .failed => {},
        }
    }

    fn openAttempt(builder: *Builder, allocator: Allocator, instance: Instance) Allocator.Error!void {
        try builder.open_attempts.put(allocator, instance.id, builder.attempts.items.len);
        try builder.attempts.append(allocator, .{ .id = instance.id, .cost = instance.cost });
    }
};

fn decodeHeader(allocator: Allocator, raw: Json) (Allocator.Error || error{InvalidLedger})!Header {
    var header: Header = .{};
    inline for (.{ "subject", "subjectSource", "head", "seat", "runId" }) |name| {
        if (model.field(raw, name)) |value| {
            if (value != .string) return error.InvalidLedger;
            @field(header, name) = try allocator.dupe(u8, value.string);
        }
    }
    header.at = try optionalInteger(raw, "at");
    if (model.field(raw, "jobs")) |value| {
        const jobs = model.natural(value) orelse return error.InvalidLedger;
        if (jobs == 0) return error.InvalidLedger;
        header.jobs = jobs;
    }
    header.budgetUsd = try optionalAmount(raw, "budgetUsd");
    return header;
}

fn decodeInstance(raw: Json) error{InvalidLedger}!Instance {
    const id = model.string(raw, "id") orelse return error.InvalidLedger;
    if (!model.validInstanceId(id)) return error.InvalidLedger;
    const tag = model.string(raw, "state") orelse return error.InvalidLedger;
    const state = std.meta.stringToEnum(State, tag) orelse return error.InvalidLedger;
    var result: Instance = .{
        .id = id,
        .state = state,
        .at = try optionalInteger(raw, "at"),
        .wallSeconds = try optionalAmount(raw, "wallSeconds"),
    };
    if (model.field(raw, "verdict")) |value| {
        if (value != .string) return error.InvalidLedger;
        const verdict = std.meta.stringToEnum(Verdict, value.string) orelse return error.InvalidLedger;
        if (verdict == .@"not graded") return error.InvalidLedger;
        result.verdict = verdict;
    }
    if (model.field(raw, "patchBytes")) |value|
        result.patchBytes = model.natural(value) orelse return error.InvalidLedger;
    if (model.field(raw, "cost")) |value| result.cost = decodeCost(value);
    return result;
}

fn decodeCost(raw: Json) Cost {
    if (raw != .object) return .{};
    var cost: Cost = .{};
    if (model.field(raw, "usage")) |usage| {
        inline for (@typeInfo(Usage).@"struct".field_names) |name| {
            if (model.field(usage, name)) |value| @field(cost.usage, name) = model.natural(value) orelse 0;
        }
    }
    if (model.field(raw, "unknown")) |unknown| {
        if (unknown == .bool and unknown.bool) return cost;
    }
    const amount = model.field(raw, "totalUsd") orelse model.field(raw, "usd") orelse return cost;
    cost.usd = nonnegative(amount);
    return cost;
}

fn optionalInteger(raw: Json, name: []const u8) error{InvalidLedger}!?i64 {
    const value = model.field(raw, name) orelse return null;
    return json.integer(value) catch return error.InvalidLedger;
}

fn optionalAmount(raw: Json, name: []const u8) error{InvalidLedger}!?f64 {
    const value = model.field(raw, name) orelse return null;
    return nonnegative(value) orelse return error.InvalidLedger;
}

fn nonnegative(value: Json) ?f64 {
    const n = model.number(value) orelse return null;
    return if (n >= 0) n else null;
}
