//! Attempt context supplied by a runtime that owns durable action rows.
const journal = @import("journal.zig");

pub const Fence = struct {
    run_id: []const u8,
    step_key_digest: [64]u8,
    attempt: u53,
    owner: journal.OwnerId,
};

pub const Attempt = struct {
    fence: ?Fence = null,
    redispatch: bool = false,
};
