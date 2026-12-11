//! Native Smithers MCP server core and progressive read-only tool discovery.
const server = @import("mcp/server.zig");
const catalog = @import("mcp/catalog.zig");
const stdio = @import("mcp/stdio.zig");

pub const wire = @import("mcp/wire.zig");
pub const client = @import("mcp/client.zig");
pub const client_stdio = @import("mcp/client_stdio.zig");
pub const client_process = @import("mcp/client_process.zig");
pub const client_http = @import("mcp/client_http.zig");
pub const client_egress = @import("mcp/client_egress.zig");
pub const flows = @import("mcp/flows.zig");
pub const diagnostics = @import("mcp/diagnostics.zig");
pub const McpError = server.McpError;
pub const Protocol = server.Protocol;
pub const Info = server.Info;
pub const Server = server.Server;
pub const Session = server.Session;
pub const Principal = catalog.Principal;
pub const Catalog = catalog.Catalog;
pub const Tool = catalog.Tool;
pub const ToolError = catalog.ToolError;
pub const Invocation = catalog.Invocation;
pub const Authorizer = catalog.Authorizer;
pub const Stdio = stdio.Stdio;
pub const StdioError = stdio.Error;

test {
    _ = client;
    _ = client_stdio;
    _ = client_process;
    _ = client_http;
    _ = client_egress;
    _ = flows;
    _ = diagnostics;
    _ = @import("mcp/conformance.zig");
}
