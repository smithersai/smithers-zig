//! Smithers product contracts and native transport boundaries.
pub const identity = @import("rpc/identity.zig");
pub const health = @import("rpc/health.zig");
pub const local_lsp = @import("rpc/local_lsp.zig");
pub const local_app = @import("rpc/local_app.zig");
pub const file_read = @import("rpc/file_read.zig");
pub const file_list = @import("rpc/file_list.zig");
pub const refusal = @import("rpc/refusal.zig");
pub const worker_controls = @import("rpc/worker_controls.zig");
pub const wire = @import("rpc/wire.zig");
pub const service = @import("rpc/service.zig");
pub const http_client = @import("rpc/http_client.zig");
pub const subscription = @import("rpc/subscription.zig");

test {
    _ = identity;
    _ = health;
    _ = local_lsp;
    _ = local_app;
    _ = file_read;
    _ = file_list;
    _ = refusal;
    _ = worker_controls;
    _ = wire;
    _ = service;
    _ = http_client;
    _ = subscription;
}
