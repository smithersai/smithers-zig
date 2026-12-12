//! Bounded packing of logical Chain CAS records and immutable event evidence.
const std = @import("std");
const json = @import("../rpc/json.zig");
const events = @import("chain_events.zig");
const projection = @import("chain_journal_projection.zig");
const storage = @import("../engine_store.zig");
const journal = @import("../journal/model.zig");
const wire = @import("chain_lineage_wire.zig");
const steering = @import("chain_steering.zig");

const Allocator = std.mem.Allocator;
const Error = storage.StoreError;
const hard_pack_bytes = 32 * 1024 * 1024;
pub const past_end = @as(u64, journal.max_sequence) + 1;

pub const Limits = struct {
    packed_bytes: usize = 24 * 1024 * 1024,
    records: usize = 4096,
    event_count: usize = 4096,
    event_bytes: usize = journal.default_max_entry_bytes - 4096,

    pub fn validate(limits: Limits) Error!void {
        if (limits.packed_bytes == 0 or limits.packed_bytes > hard_pack_bytes or
            limits.records == 0 or limits.records > 16_384 or limits.event_count == 0 or limits.event_count > 16_384 or
            limits.event_bytes == 0 or limits.event_bytes > events.max_event_bytes)
            return error.StateTooLarge;
    }
};

pub const Slot = struct { id: []const u8, revision: u64, body: []const u8, event_reserved: bool = false };
pub const Event = struct { revision: u53, body: []const u8 };

pub const Image = struct {
    version: u8 = 1,
    scope: projection.Scope,
    steering_queue: ?[]const u8 = null,
    records: []const Slot = &.{},
    first: u64 = 0,
    events: []const Event = &.{},

    pub fn next(image: Image) u64 {
        return image.first + image.events.len;
    }

    pub fn find(image: Image, id: []const u8) ?usize {
        var low: usize = 0;
        var high = image.records.len;
        while (low < high) {
            const mid = low + (high - low) / 2;
            switch (std.mem.order(u8, image.records[mid].id, id)) {
                .lt => low = mid + 1,
                .gt => high = mid,
                .eq => return mid,
            }
        }
        return null;
    }

    pub fn validate(image: Image, scope: projection.Scope, revision: u64, limits: Limits) Error!void {
        if (image.version != 1 or !image.scope.eql(scope) or image.first > past_end or image.next() > past_end or
            image.records.len == 0 or image.records.len > limits.records or image.events.len > limits.event_count or
            revision == 0 or revision > journal.max_sequence)
            return error.IntegrityMismatch;
        var last_id: ?[]const u8 = null;
        var reserved: usize = 0;
        for (image.records) |slot| {
            try validateId(slot.id);
            if (slot.revision == 0 or slot.revision > revision or !std.unicode.utf8ValidateSlice(slot.body) or
                (last_id != null and std.mem.order(u8, last_id.?, slot.id) != .lt)) return error.IntegrityMismatch;
            last_id = slot.id;
            if (slot.event_reserved) reserved += 1;
        }
        if (image.events.len + reserved > limits.event_count) return error.IntegrityMismatch;
        var last_revision: u53 = 0;
        for (image.events) |entry| {
            if (entry.revision == 0 or entry.revision < last_revision or entry.revision > revision or
                entry.body.len == 0 or entry.body.len > limits.event_bytes) return error.IntegrityMismatch;
            last_revision = entry.revision;
        }
    }
};

pub fn decode(arena: Allocator, body: []const u8, scope: projection.Scope, revision: u64, limits: Limits) Error!Image {
    json.preflight(arena, body, .{ .max_frame = limits.packed_bytes, .max_depth = 8, .max_tokens = 256 * 1024 }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.IntegrityMismatch,
    };
    const image = std.json.parseFromSliceLeaky(Image, arena, body, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.IntegrityMismatch,
    };
    try image.validate(scope, revision, limits);
    return image;
}

pub fn validateId(id: []const u8) Error!void {
    for ([_][]const u8{ "chain/v1/", "chain-author/v1/", "call/", steering.key_prefix }) |start| {
        if (std.mem.startsWith(u8, id, start) and wire.hashText(id[start.len..])) return;
    }
    return error.InvalidExecutionId;
}

pub fn lessThan(_: void, left: Slot, right: Slot) bool {
    return std.mem.order(u8, left.id, right.id) == .lt;
}
