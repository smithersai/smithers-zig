//! Host additions to provider-neutral model calls.
pub const credential_cutter = @import("model_host/cutter.zig");
pub const HttpTransport = @import("model_host/http.zig").HttpTransport;
pub const HttpPoolOptions = @import("model_host/http.zig").PoolOptions;
pub const Source = @import("model_host/safe_model.zig").Source;
pub const outcome = @import("model_host/outcome.zig");
pub const proxy_http = @import("model_host/proxy_http.zig");
pub const StreamingCredentialCutter = credential_cutter.Cutter;

test {
    _ = credential_cutter;
    _ = Source;
    _ = outcome;
    _ = proxy_http;
    _ = @import("model_host/http_conformance.zig");
}
