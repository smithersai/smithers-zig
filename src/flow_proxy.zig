//! Native flow proxy descriptors and authenticated request-scoped handlers.
pub const registry = @import("flow_proxy/registry.zig");
pub const native = @import("flow_proxy/native.zig");
pub const server = @import("flow_proxy/server.zig");
pub const Group = registry.Group;
pub const Flow = registry.Flow;
pub const Server = server.Server;

test {
    _ = @import("flow_proxy/conformance.zig");
}
