//! Headless bug and demo intake with explicit authority and durable storage.
pub const schema = @import("bug_worker/schema.zig");
pub const policy = @import("bug_worker/policy.zig");
pub const service = @import("bug_worker/service.zig");

pub const Worker = service.Worker;
pub const Store = service.Store;

test {
    _ = @import("bug_worker/conformance.zig");
}
