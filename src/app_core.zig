//! Headless Smithers app principal, catalog, projection, and intent admission.
pub const principal = @import("app_core/principal.zig");
pub const credentials = @import("app_core/credentials.zig");
pub const cause = @import("app_core/cause.zig");
pub const core = @import("app_core/service.zig");
pub const AuthRefused = principal.AuthRefused;
pub const CoreError = core.CoreError;
pub const SmithersCore = core.Service;

test {
    _ = @import("app_core/conformance.zig");
}
