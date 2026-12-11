//! Cloudflare host-neutral execution object lifecycle and durable scheduling contract.
pub const execution_object = @import("platform_cloudflare/execution_object.zig");
pub const routing = @import("platform_cloudflare/routing.zig");
pub const ExecutionObject = execution_object.ExecutionObject;
pub const Intent = execution_object.Intent;
pub const IntentConflict = error{IntentConflict};
pub const Outcome = execution_object.Outcome;

test {
    _ = @import("platform_cloudflare/conformance.zig");
    _ = @import("platform_cloudflare/routing_conformance.zig");
}
