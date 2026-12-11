//! Headless build-cache worker admission, publication, and retention policy.
pub const policy = @import("build_infra/policy.zig");
pub const admission = @import("build_infra/admission.zig");
pub const publication = @import("build_infra/publication.zig");
pub const retention = @import("build_infra/retention.zig");

test {
    _ = @import("build_infra/conformance.zig");
}
