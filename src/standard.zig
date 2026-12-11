//! Headless Smithers standard tools and workspace checkpoint services.
const checkpoint = @import("standard/checkpoints.zig");
const failure = @import("standard/error.zig");

pub const StdError = failure.StdError;
pub const ErrorCode = failure.Code;
pub const errorCode = failure.codeOf;
pub const std_error_tag = failure.tag;
pub const Checkpoints = checkpoint.Checkpoints;
pub const checkpoints = checkpoint;
pub const relocation = @import("standard/relocate.zig");
pub const tree_fingerprint = @import("standard/tree_fingerprint.zig");
pub const update_plan = @import("standard/update_plan.zig");

test {
    _ = @import("standard/conformance.zig");
    _ = tree_fingerprint;
    _ = update_plan;
}
