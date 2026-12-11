//! Provider-neutral integration boundaries and headless provider ports.
pub const core = @import("integrations/core.zig");
pub const IntegrationError = core.IntegrationError;
pub const ExternalEvent = core.ExternalEvent;
pub const ingress = @import("integrations/ingress.zig");
pub const pkce = @import("integrations/pkce.zig");
pub const signature = @import("integrations/signature.zig");
pub const credential_http = @import("integrations/credential_http.zig");
pub const github = @import("integrations/github.zig");
pub const telegram = @import("integrations/telegram.zig");

test {
    _ = @import("integrations/conformance.zig");
}
