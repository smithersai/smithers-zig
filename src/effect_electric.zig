//! Native Electric shape proxy, retry and durable cursor admission.
pub const http = @import("effect_electric/http.zig");
pub const native_http = @import("effect_electric/native_http.zig");
pub const retry = @import("effect_electric/retry.zig");
pub const sse = @import("effect_electric/sse.zig");
pub const batch = @import("effect_electric/batch.zig");
pub const proxy = @import("effect_electric/proxy.zig");
pub const client = @import("effect_electric/client.zig");
pub const sqlite = @import("effect_electric/sqlite.zig");
pub const progressive = @import("effect_electric/progressive.zig");
pub const snapshot_tracker = @import("effect_electric/snapshot_tracker.zig");
pub const on_demand = @import("effect_electric/on_demand.zig");
pub const subset_request = @import("effect_electric/subset_request.zig");
pub const demand_compiler = @import("effect_electric/demand_compiler.zig");
pub const owner = @import("effect_electric/owner.zig");
pub const watcher = @import("effect_electric/watcher.zig");
pub const sqlite_testing = @import("effect_electric/sqlite_conformance.zig");

test {
    _ = @import("effect_electric/conformance.zig");
    _ = @import("effect_electric/native_http_conformance.zig");
    _ = @import("effect_electric/subset_request_conformance.zig");
    _ = @import("effect_electric/demand_compiler_conformance.zig");
    _ = snapshot_tracker;
    _ = owner;
    _ = sse;
}
