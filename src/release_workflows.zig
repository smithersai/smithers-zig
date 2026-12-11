//! Offline release, repository, rollout and maintenance workflow contracts.
pub const version = @import("release_workflows/version.zig");
pub const publication = @import("release_workflows/publication.zig");
pub const repository = @import("release_workflows/repository.zig");
pub const rollout = @import("release_workflows/rollout.zig");
pub const maintenance = @import("release_workflows/maintenance.zig");

pub const ReleaseError = @import("release_workflows/common.zig").ReleaseError;

test {
    _ = @import("release_workflows/conformance.zig");
}
