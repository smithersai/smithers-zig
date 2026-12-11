//! Provider-neutral model APIs with deployment-owned HTTP, authentication, and authority.
const std = @import("std");
pub const endpoint = @import("model/endpoint.zig");
pub const failure = @import("model/failure.zig");
pub const framing = @import("model/framing.zig");
pub const route = @import("model/route.zig");
pub const Model = route.Model;
pub const ModelError = failure.ModelError;
pub const ModelErrorCode = failure.ModelErrorCode;

test {
    _ = endpoint;
    _ = failure;
    _ = framing;
    _ = route;
}
