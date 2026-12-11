//! Cloudflare host-neutral execution object lifecycle and durable scheduling contract.
pub const execution_object = @import("platform_cloudflare/execution_object.zig");
pub const execution_transport = @import("platform_cloudflare/execution_transport.zig");
pub const execution_inbox = @import("platform_cloudflare/execution_inbox.zig");
pub const execution_inbox_sql = @import("platform_cloudflare/execution_inbox_sql.zig");
pub const alarm_sql = @import("platform_cloudflare/alarm_sql.zig");
pub const routing = @import("platform_cloudflare/routing.zig");
pub const routing_sql = @import("platform_cloudflare/routing_sql.zig");
pub const routing_sql_writer = @import("platform_cloudflare/routing_sql_writer.zig");
pub const testing = struct {
    pub const sqliteConformance = @import("platform_cloudflare/routing_sql_conformance.zig").sqliteConformance;
    pub const sqliteWriterConformance = @import("platform_cloudflare/routing_sql_writer_conformance.zig").sqliteConformance;
    pub const sqliteInboxConformance = @import("platform_cloudflare/execution_inbox_conformance.zig").sqliteConformance;
    pub const sqliteAlarmConformance = @import("platform_cloudflare/alarm_sql_conformance.zig").sqliteConformance;
};
pub const ExecutionObject = execution_object.ExecutionObject;
pub const Intent = execution_object.Intent;
pub const IntentConflict = error{IntentConflict};
pub const Outcome = execution_object.Outcome;

test {
    _ = execution_transport;
    _ = execution_inbox;
    _ = routing_sql;
    _ = routing_sql_writer;
    _ = @import("platform_cloudflare/conformance.zig");
    _ = @import("platform_cloudflare/execution_transport_conformance.zig");
    _ = @import("platform_cloudflare/routing_conformance.zig");
}
