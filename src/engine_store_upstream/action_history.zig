//! Stable, owner-fenced lifecycle records of a pinned ActionPersistence attempt.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal_upstream_store.zig");
const runs = @import("../run_store_upstream.zig");
const provenance = @import("provenance.zig");

pub const Tier = enum { sealed, compensable, irreversible };
pub const Final = enum { succeeded, failed };
pub const Phase = union(enum) { started, snapshot, finished: Final };

pub const Address = struct {
    run: []const u8,
    digest: [64]u8,
    number: u53,
};

pub const Sink = struct {
    store: journal.Store,
    services: journal.AppendServices,
    source: []const u8,

    pub fn append(sink: Sink, tx: *db.Transaction, allocator: std.mem.Allocator, owner: runs.OwnerId, address: Address, tier: Tier, cache_key: ?[64]u8, phase: Phase) journal.TransactionError!void {
        const source = try std.fmt.allocPrint(allocator, "{s}:attempt:{s}:{d}:{s}", .{ sink.source, &address.digest, address.number, @tagName(phase) });
        const payload = try provenance.object(allocator, &.{
            .{ "runId", .{ .string = address.run } },
            .{ "stepKeyDigest", .{ .string = &address.digest } },
            .{ "attempt", .{ .integer = address.number } },
            switch (phase) {
                .started => .{ "tier", .{ .string = @tagName(tier) } },
                .snapshot => .{ "carried", .{ .bool = true } },
                .finished => |status| .{ "state", .{ .string = @tagName(status) } },
            },
        });
        var meta = try provenance.object(allocator, &.{.{ "lineageId", .{ .string = try provenance.journalLineage(allocator, address.run) } }});
        if (cache_key) |*key| try meta.object.put(allocator, "cacheKey", .{ .string = key });
        _ = try sink.store.appendInTransaction(tx, allocator, .{
            .run_id = address.run,
            .source_id = source,
            .source_seq = 0,
            .event_type = switch (phase) {
                .started => "flows.engine.attempt-started",
                .snapshot => "flows.engine.snapshot-identified",
                .finished => "flows.engine.attempt-finished",
            },
            .payload = payload,
            .meta = meta,
        }, .{ .owned = owner }, sink.services);
    }
};
