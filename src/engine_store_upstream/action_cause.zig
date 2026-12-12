//! Owned projection of the CauseJson envelope in pinned ActionPersistence.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const canonical = @import("../canonical.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const max_bytes = 32 * 1024 * 1024;
pub const Error = Allocator.Error || error{DecodeFailed};

pub const Site = struct {
    execution_id: []const u8,
    action: ?[]const u8,
    attempts: ?u53,
    node_id: ?[]const u8,
};

pub const Reason = struct {
    cause: union(enum) { fail: Json, die: Json, interrupt: ?f64 },
    site: ?Site,
};

pub const Owned = struct {
    document: std.json.Parsed(Json),
    allocator: Allocator,
    reasons: []const Reason,
    /// Pinned replay treats an unknown legacy error document as a defect.
    legacy_defect: ?Json = null,

    pub fn parse(allocator: Allocator, raw: []const u8, admission: enum { recorded, submission }) Error!Owned {
        const document = try parseJson(allocator, raw, admission == .submission);
        errdefer document.deinit();
        if (try project(allocator, document.value, admission == .submission)) |reasons| {
            return .{ .document = document, .allocator = allocator, .reasons = reasons };
        }
        if (admission == .submission) return error.DecodeFailed;
        return .{ .document = document, .allocator = allocator, .reasons = &.{}, .legacy_defect = document.value };
    }

    pub fn deinit(owned: *Owned) void {
        owned.allocator.free(owned.reasons);
        owned.document.deinit();
        owned.* = undefined;
    }

    pub fn interruptsOnly(owned: *const Owned) bool {
        if (owned.reasons.len == 0) return false;
        for (owned.reasons) |reason| if (reason.cause != .interrupt) return false;
        return true;
    }
};

pub fn parseJson(allocator: Allocator, raw: []const u8, submission: bool) Error!std.json.Parsed(Json) {
    const parsed = canonical.parseLegacyDocument(allocator, raw, .{
        .max_bytes = max_bytes,
        .duplicate_members = if (submission) .reject else .use_last,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    errdefer parsed.deinit();
    var admitted = try bounded.admit(allocator, parsed.value, .{
        .max_depth = 128,
        .max_members = 100_000,
        .max_nodes = 100_000,
    }, .{});
    defer admitted.deinit();
    if (admitted != .ok) return error.DecodeFailed;
    return parsed;
}

fn project(allocator: Allocator, value: Json, submission: bool) Allocator.Error!?[]const Reason {
    if (value != .object) return null;
    const encoded = value.object.get("reasons") orelse return null;
    if (encoded != .array or encoded.array.items.len == 0) return null;
    var reasons: std.ArrayList(Reason) = .empty;
    defer reasons.deinit(allocator);
    for (encoded.array.items) |item| {
        if (item != .object) return null;
        const fields = item.object;
        const kind = string(fields.get("_tag")) orelse return null;
        var reason: Reason = .{ .cause = undefined, .site = null };
        if (fields.get("failureSite")) |site| reason.site = parseSite(site) orelse return null;
        if (equal(kind, "Fail")) {
            reason.cause = .{ .fail = fields.get("error") orelse if (submission) return null else .null };
        } else if (equal(kind, "Die")) {
            reason.cause = .{ .die = fields.get("defect") orelse if (submission) return null else .null };
        } else if (equal(kind, "Interrupt")) {
            const fiber = fields.get("fiberId") orelse .null;
            reason.cause = .{ .interrupt = switch (fiber) {
                .null => null,
                .integer => |id| @floatFromInt(id),
                .float => |id| if (std.math.isFinite(id)) id else return null,
                else => return null,
            } };
        } else return null;
        try reasons.append(allocator, reason);
    }
    return try reasons.toOwnedSlice(allocator);
}

fn parseSite(value: Json) ?Site {
    if (value != .object) return null;
    const fields = value.object;
    const attempts = fields.get("attempts") orelse return null;
    return .{
        .execution_id = string(fields.get("executionId")) orelse return null,
        .action = if (fields.get("action")) |action| string(action) orelse return null else null,
        .attempts = switch (attempts) {
            .null => null,
            .integer => |number| if (number > 0) std.math.cast(u53, number) orelse return null else return null,
            else => return null,
        },
        .node_id = if (fields.get("nodeId")) |node| string(node) orelse return null else null,
    };
}

fn string(value: ?Json) ?[]const u8 {
    const actual = value orelse return null;
    return if (actual == .string) actual.string else null;
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
