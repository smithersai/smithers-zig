//! Host additions to provider-neutral model calls.
pub const credential_cutter = @import("model_host/cutter.zig");
pub const Source = @import("model_host/safe_model.zig").Source;
pub const outcome = @import("model_host/outcome.zig");
pub const StreamingCredentialCutter = credential_cutter.Cutter;

test {
    _ = credential_cutter;
    _ = Source;
    _ = outcome;
}
