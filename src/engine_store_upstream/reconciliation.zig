//! Injected decisions for observed boundary deviations and exhausted conflicts.
const std = @import("std");
const plan = @import("../plan.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const service_tag = "@smthrs/engine-store/Reconciliation";
pub const Error = Allocator.Error || Io.Cancelable || error{ReconciliationFailed};

pub const Deviation = struct {
    node_id: []const u8,
    key_digest: []const u8,
    attempt: i54,
    paths: []const []const u8,
    diff_identity: []const u8,
    declared_by: std.StringHashMapUnmanaged([]const u8),
    also_deviated_by: []const []const u8,
};

pub const Conflict = struct {
    node_id: []const u8,
    key_digest: []const u8,
    attempt: u32,
    rebases: u32,
    strategy: plan.RuntimeStrategy,
    conflicts_with: []const []const u8,
};

pub const Verdict = union(enum) {
    fail: struct { reason: []const u8 },
    reorder: struct { depends_on: []const []const u8, reason: []const u8 },
    factor_out: struct { paths: []const []const u8, reason: []const u8 },

    pub fn jsonStringify(verdict: Verdict, stream: *std.json.Stringify) Io.Writer.Error!void {
        switch (verdict) {
            .fail => |value| try stream.write(.{ ._tag = "Fail", .reason = value.reason }),
            .reorder => |value| try stream.write(.{ ._tag = "Reorder", .dependsOn = value.depends_on, .reason = value.reason }),
            .factor_out => |value| try stream.write(.{ ._tag = "FactorOut", .paths = value.paths, .reason = value.reason }),
        }
    }

    pub fn capture(verdict: Verdict, arena: Allocator) Allocator.Error!Verdict {
        return switch (verdict) {
            .fail => |value| .{ .fail = .{ .reason = try arena.dupe(u8, value.reason) } },
            .reorder => |value| .{ .reorder = .{
                .depends_on = try copyNames(arena, value.depends_on),
                .reason = try arena.dupe(u8, value.reason),
            } },
            .factor_out => |value| .{ .factor_out = .{
                .paths = try copyNames(arena, value.paths),
                .reason = try arena.dupe(u8, value.reason),
            } },
        };
    }
};

pub const Service = struct {
    context: ?*anyopaque,
    on_deviation: *const fn (?*anyopaque, Allocator, Io, Deviation) Error!Verdict,
    on_conflict: *const fn (?*anyopaque, Allocator, Io, Conflict) Error!Verdict,

    pub const deterministic: Service = .{ .context = null, .on_deviation = onDeviation, .on_conflict = onConflict };
};

fn onDeviation(_: ?*anyopaque, arena: Allocator, io: Io, value: Deviation) Error!Verdict {
    var discovered: std.StringHashMapUnmanaged(void) = .empty;
    defer discovered.deinit(arena);
    var owners: std.ArrayList([]const u8) = .empty;
    defer owners.deinit(arena);
    var complete = true;
    for (value.paths) |path| {
        try io.checkCancel();
        const owner = value.declared_by.get(path) orelse {
            complete = false;
            continue;
        };
        if (std.mem.eql(u8, owner, value.node_id)) {
            complete = false;
            continue;
        }
        if ((try discovered.getOrPut(arena, owner)).found_existing) continue;
        try owners.append(arena, owner);
    }
    if (complete and owners.items.len != 0) {
        const depends_on = try copyNames(arena, owners.items);
        const joined = try std.mem.join(arena, ", ", depends_on);
        defer arena.free(joined);
        return .{ .reorder = .{
            .depends_on = depends_on,
            .reason = try std.fmt.allocPrint(arena, "{s} wrote paths declared by {s}", .{ value.node_id, joined }),
        } };
    }
    if (value.also_deviated_by.len != 0) {
        const joined = try std.mem.join(arena, ", ", value.also_deviated_by);
        defer arena.free(joined);
        return .{ .factor_out = .{
            .paths = try copyNames(arena, value.paths),
            .reason = try std.fmt.allocPrint(arena, "{s} and {s} produced the same undeclared paths", .{ value.node_id, joined }),
        } };
    }
    const joined = try std.mem.join(arena, ", ", value.paths);
    defer arena.free(joined);
    return .{ .fail = .{ .reason = try std.fmt.allocPrint(arena, "{s} wrote {s}, which no declaration explains", .{ value.node_id, joined }) } };
}

fn onConflict(_: ?*anyopaque, arena: Allocator, io: Io, value: Conflict) Error!Verdict {
    try io.checkCancel();
    return .{ .fail = .{ .reason = try std.fmt.allocPrint(arena, "{s} could not land after {d} rebases under {s}", .{
        value.node_id, value.rebases, @tagName(value.strategy),
    }) } };
}

fn copyNames(arena: Allocator, names: []const []const u8) Allocator.Error![]const []const u8 {
    const copies = try arena.alloc([]const u8, names.len);
    for (names, copies) |name, *copy| copy.* = try arena.dupe(u8, name);
    return copies;
}

test "pinned reconciliation prefers declared owners and uses only own path keys" {
    var scratch: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const service = Service.deterministic;
    var observed: Deviation = .{
        .node_id = "build",
        .key_digest = "dispatch",
        .attempt = 1,
        .paths = &.{ "z", "a", "z" },
        .diff_identity = "diff",
        .declared_by = .empty,
        .also_deviated_by = &.{"other"},
    };
    try observed.declared_by.put(arena, "z", "write-z");
    try observed.declared_by.put(arena, "a", "write-a");
    const ordered = try service.on_deviation(service.context, arena, std.testing.io, observed);
    try std.testing.expectEqualStrings("build wrote paths declared by write-z, write-a", ordered.reorder.reason);
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "write-z", "write-a" }), ordered.reorder.depends_on);
    observed.paths = &.{ "toString", "z", "z" };
    const factored = try service.on_deviation(service.context, arena, std.testing.io, observed);
    try std.testing.expectEqualStrings("build and other produced the same undeclared paths", factored.factor_out.reason);
    try std.testing.expectEqualDeep(observed.paths, factored.factor_out.paths);
    observed.also_deviated_by = &.{};
    const failed = try service.on_deviation(service.context, arena, std.testing.io, observed);
    try std.testing.expectEqualStrings("build wrote toString, z, z, which no declaration explains", failed.fail.reason);
    const exhausted = try service.on_conflict(service.context, arena, std.testing.io, .{
        .node_id = "build",
        .key_digest = "dispatch",
        .attempt = 3,
        .rebases = 2,
        .strategy = .@"delay-rebase",
        .conflicts_with = &.{},
    });
    const json = try std.json.Stringify.valueAlloc(arena, exhausted, .{});
    try std.testing.expectEqualStrings("{\"_tag\":\"Fail\",\"reason\":\"build could not land after 2 rebases under delay-rebase\"}", json);
}
