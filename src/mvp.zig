//! Headless hosted-worker request and persistence protocols.
pub const shard_protocol = @import("mvp/shard_protocol.zig");
pub const shard = @import("mvp/shard.zig");
pub const pins = @import("mvp/pins_shard.zig");
pub const PinsShard = pins.PinsShard;
pub const PinShardRefused = pins.PinShardRefused;
pub const testing = @import("mvp/conformance.zig");

test {
    _ = testing;
}
