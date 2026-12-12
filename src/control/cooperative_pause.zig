//! Encodes a Control pause at an ownerless native engine boundary.
const std = @import("std");
const database = @import("../database.zig");
const engine = @import("../engine.zig");
const engine_store = @import("../engine_store_sql.zig");
const runs = @import("../run_store.zig");
const sql = @import("mutation_sql.zig");

pub const Outcome = union(enum) { changed: []const u8, raced, unsupported };

pub fn set(tx: *database.Transaction, allocator: std.mem.Allocator, io: std.Io, store_config: runs.RunStore, observed: *runs.Read, paused: bool, stamp: i64) database.DatabaseError!Outcome {
    const row = observed.row();
    const source = std.json.parseFromSlice(engine.State, allocator, row.stateJson, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .unsupported,
    };
    defer source.deinit();
    var state = source.value;
    if (state.version != 1 or state.attempt == 0 or state.leaseUntil != null) return .unsupported;
    if (paused) {
        if (state.status != .pending or state.waiting != null) return .unsupported;
        state.status = .suspended;
        state.waiting = .{ .reason = runs.RunStore.control_pause_reason };
    } else {
        const waiting = state.waiting orelse return .unsupported;
        if (state.status != .suspended or waiting.token != null or waiting.wakeAt != null or waiting.request != null or
            !std.mem.eql(u8, waiting.reason, runs.RunStore.control_pause_reason)) return .unsupported;
        state.status = .pending;
        state.waiting = null;
    }
    const backing: engine_store.TransactionStore = .{ .transaction = tx };
    var store = store_config;
    store.allocator = allocator;
    store.io = io;
    store.backend = backing.service();
    const bytes = try std.json.Stringify.valueAlloc(allocator, state, .{});
    defer allocator.free(bytes);
    const swapped = store.setControlPause(row.runId, observed.revision, bytes, paused, stamp) catch |err| return sql.sqlError(err);
    return if (swapped) .{ .changed = try allocator.dupe(u8, state.flowName) } else .raced;
}
