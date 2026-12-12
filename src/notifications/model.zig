//! Notification values, receipts, and the injectable consumer service.
const std = @import("std");
const journal = @import("../journal.zig");

const Allocator = std.mem.Allocator;
pub const Json = std.json.Value;
pub const default_capacity = 128;
pub const NotificationError = error{
    NotificationUnavailable,
    NotificationClosed,
    NotificationFull,
    NotificationIdReused,
    NotificationInvalid,
    NotificationRefused,
};
pub const Error = NotificationError || journal.JournalError;

pub const NotificationErrorCode = enum {
    notification_unavailable,
    notification_closed,
    notification_full,
    notification_id_reused,
    notification_invalid,
    notification_refused,
};

pub fn errorCode(err: NotificationError) NotificationErrorCode {
    return switch (err) {
        error.NotificationUnavailable => .notification_unavailable,
        error.NotificationClosed => .notification_closed,
        error.NotificationFull => .notification_full,
        error.NotificationIdReused => .notification_id_reused,
        error.NotificationInvalid => .notification_invalid,
        error.NotificationRefused => .notification_refused,
    };
}

pub const Delivery = enum { steer, queue };
pub const Kind = enum { @"human-steer", @"human-followup", @"system-event" };
pub const Attribution = struct { key: []const u8, value: []const u8 };
pub const Provenance = struct {
    source_run_id: []const u8,
    source_lineage_id: []const u8,
    source_turn: u64,
    source_actor: []const u8,
    attribution: ?[]const Attribution = null,
};

pub const Notification = struct {
    tag: Kind,
    id: []const u8,
    target_lineage_id: []const u8,
    provenance: Provenance,
    payload: Json,
    delivery: Delivery,
    coalescing_key: ?[]const u8 = null,

    pub fn humanSteer(run_id: []const u8, id: []const u8, actor: []const u8, payload: Json, attribution: ?[]const Attribution) Notification {
        return .{
            .tag = .@"human-steer",
            .id = id,
            .target_lineage_id = run_id,
            .provenance = .{
                .source_run_id = run_id,
                .source_lineage_id = run_id,
                .source_turn = 0,
                .source_actor = actor,
                .attribution = attribution,
            },
            .payload = payload,
            .delivery = .steer,
        };
    }
};

pub const AdmissionDecision = enum { admitted, coalesced, @"rejected-full" };
pub const AdmissionReceipt = struct {
    arena: *std.heap.ArenaAllocator,
    notification_id: []const u8,
    decision: AdmissionDecision,
    seq: ?journal.Seq,
    duplicate: bool,
    consumed: bool = false,
    consumed_notification: ?Notification = null,

    pub fn deinit(receipt: *AdmissionReceipt) void {
        freeArena(receipt.arena);
        receipt.* = undefined;
    }
};

pub const DrainInput = struct {
    run_id: []const u8,
    target_lineage_id: []const u8,
    boundary: []const u8,
    would_idle: bool,
    cutoff_seq: ?journal.Seq = null,
    ids: ?[]const []const u8 = null,
    selection: enum { turn, chain_messages } = .turn,
    chain_limits: struct {
        messages: usize = 4096,
        bytes: usize = 1024 * 1024,
        message_overhead: usize = 0,
    } = .{},
};

pub const DrainReceipt = struct {
    arena: *std.heap.ArenaAllocator,
    notifications: []const Notification,
    boundary: []const u8,
    duplicate: bool,
    chain_cutoff_seq: ?journal.Seq = null,

    pub fn deinit(receipt: *DrainReceipt) void {
        freeArena(receipt.arena);
        receipt.* = undefined;
    }
};

pub const PendingReceipt = struct {
    arena: *std.heap.ArenaAllocator,
    notifications: []const Notification,

    pub fn deinit(receipt: *PendingReceipt) void {
        freeArena(receipt.arena);
        receipt.* = undefined;
    }
};

pub fn freeArena(arena: *std.heap.ArenaAllocator) void {
    const allocator = arena.child_allocator;
    arena.deinit();
    allocator.destroy(arena);
}

pub const Diagnostic = struct { path: ?[]const u8 = null };

pub const NotificationQueue = struct {
    context: ?*const anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        admit: *const fn (?*const anyopaque, Allocator, []const u8, Notification, ?u64, ?*Diagnostic) Error!AdmissionReceipt,
        drain: *const fn (?*const anyopaque, Allocator, DrainInput, ?*Diagnostic) Error!DrainReceipt,
        pending: *const fn (?*const anyopaque, Allocator, []const u8) Error!PendingReceipt,
    };

    pub fn admit(queue: NotificationQueue, allocator: Allocator, run_id: []const u8, value: Notification, version: ?u64) Error!AdmissionReceipt {
        return queue.admitWithDetail(allocator, run_id, value, version, null);
    }

    pub fn admitWithDetail(queue: NotificationQueue, allocator: Allocator, run_id: []const u8, value: Notification, version: ?u64, detail: ?*Diagnostic) Error!AdmissionReceipt {
        if (detail) |out| out.* = .{};
        return queue.vtable.admit(queue.context, allocator, run_id, value, version, detail);
    }

    pub fn drain(queue: NotificationQueue, allocator: Allocator, input: DrainInput) Error!DrainReceipt {
        return queue.drainWithDetail(allocator, input, null);
    }

    pub fn drainWithDetail(queue: NotificationQueue, allocator: Allocator, input: DrainInput, detail: ?*Diagnostic) Error!DrainReceipt {
        if (detail) |out| out.* = .{};
        return queue.vtable.drain(queue.context, allocator, input, detail);
    }

    pub fn pending(queue: NotificationQueue, allocator: Allocator, run_id: []const u8) Error!PendingReceipt {
        return queue.vtable.pending(queue.context, allocator, run_id);
    }
};
