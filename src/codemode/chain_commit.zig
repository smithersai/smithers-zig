//! Optional same-CAS Chain state and event publication.
const std = @import("std");
const events = @import("chain_events.zig");
const storage = @import("../engine_store.zig");

pub const Batch = struct { events: []const events.Event = &.{}, reserve_event: bool = false };

pub const Port = struct {
    state: storage.Store,
    chain: []const u8,
    context: *const anyopaque,
    commit: *const fn (*const anyopaque, std.mem.Allocator, std.Io, []const u8, ?u64, []const u8, Batch) storage.StoreError!u64,

    pub fn binds(port: Port, store: storage.Store, scope: []const u8) bool {
        return port.state.context == store.context and port.state.vtable == store.vtable and std.mem.eql(u8, port.chain, scope);
    }
};
