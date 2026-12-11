//! Stdio MCP serving read-only target projections from one admitted manifest.
const std = @import("std");
const smithers = @import("smithers");
const mcp = smithers.mcp;
const targets = smithers.target_commands;
const Allocator = std.mem.Allocator;
const Io = std.Io;

const manifest_scope = "native-target-manifest";
const principal_id = "local-stdio";

pub fn serve(allocator: Allocator, io: Io, input: Io.File, output: *Io.Writer, version: []const u8, bytes: []const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const target_schema = try std.json.parseFromSliceLeaky(mcp.wire.Json, scratch,
        \\{"type":"object","properties":{"pattern":{"type":"string","minLength":1,"maxLength":4096}},"additionalProperties":false}
    , .{});
    const graph_schema = try std.json.parseFromSliceLeaky(mcp.wire.Json, scratch,
        \\{"type":"object","properties":{"pattern":{"type":"string","minLength":1,"maxLength":4096},"mermaid":{"type":"boolean"}},"additionalProperties":false}
    , .{});
    const output_schema = try std.json.parseFromSliceLeaky(mcp.wire.Json, scratch, "{\"type\":\"object\"}", .{});
    var manifest: Manifest = .{ .bytes = bytes };
    const list: []const mcp.Tool = &.{
        .{
            .name = "index",
            .description = "List labeled targets declared in the supplied package manifest",
            .input_schema = target_schema,
            .output_schema = output_schema,
            .scope = .repository,
            .open_world = false,
            .context = &manifest,
            .validate_input = validateIndex,
            .validate_output = validateOutput,
            .read = readIndex,
        },
        .{
            .name = "graph",
            .description = "Read declared target dependency edges from the supplied package manifest",
            .input_schema = graph_schema,
            .output_schema = output_schema,
            .scope = .repository,
            .open_world = false,
            .context = &manifest,
            .validate_input = validateGraph,
            .validate_output = validateOutput,
            .read = readGraph,
        },
    };
    const server: mcp.Server = .{
        .info = .{ .name = "smithers-zig", .version = version },
        .catalog = .{ .tools = list, .authorizer = .{ .context = null, .allow = authorize } },
    };
    var session = try server.open(.{ .id = principal_id, .mcp_read = true, .repository = manifest_scope });
    var transport = mcp.Stdio.init(&session, allocator, io, output);
    defer transport.deinit();
    var buffer: [8192]u8 = undefined;
    while (true) {
        const length = input.readStreaming(io, &.{&buffer}) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        try transport.push(buffer[0..length]);
    }
    try transport.finish();
}

const Manifest = struct { bytes: []const u8 };

fn authorize(_: ?*anyopaque, _: Io, principal: mcp.Principal, _: mcp.Tool, _: ?mcp.wire.Object) mcp.ToolError!bool {
    const scope = principal.repository orelse return false;
    return principal.mcp_read and std.mem.eql(u8, principal.id, principal_id) and std.mem.eql(u8, scope, manifest_scope);
}

fn validatePattern(value: mcp.wire.Json) error{InvalidParams}!void {
    if (value != .string or value.string.len == 0 or value.string.len > 4096) return error.InvalidParams;
}

fn validateIndex(args: mcp.wire.Object) error{InvalidParams}!void {
    if (args.get("pattern")) |pattern| try validatePattern(pattern);
    if (args.count() > @as(usize, @intFromBool(args.contains("pattern")))) return error.InvalidParams;
}

fn validateGraph(args: mcp.wire.Object) error{InvalidParams}!void {
    var allowed: usize = 0;
    if (args.get("pattern")) |pattern| {
        try validatePattern(pattern);
        allowed += 1;
    }
    if (args.get("mermaid")) |mermaid| {
        if (mermaid != .bool) return error.InvalidParams;
        allowed += 1;
    }
    if (args.count() > allowed) return error.InvalidParams;
}

fn validateOutput(value: mcp.wire.Json) error{InvalidResponse}!void {
    if (value != .object or !value.object.contains("targets")) return error.InvalidResponse;
}

fn readIndex(context: ?*anyopaque, allocator: Allocator, _: Io, invocation: mcp.Invocation) mcp.ToolError!mcp.wire.Json {
    return read(context, allocator, invocation, .index);
}

fn readGraph(context: ?*anyopaque, allocator: Allocator, _: Io, invocation: mcp.Invocation) mcp.ToolError!mcp.wire.Json {
    return read(context, allocator, invocation, .graph);
}

fn read(context: ?*anyopaque, allocator: Allocator, invocation: mcp.Invocation, command: targets.Command) mcp.ToolError!mcp.wire.Json {
    const manifest: *const Manifest = @ptrCast(@alignCast(context orelse return error.ToolFailed));
    const pattern = if (invocation.arguments.get("pattern")) |value| value.string else "//...";
    const use_mermaid = if (invocation.arguments.get("mermaid")) |value| value.bool else false;
    var result: Io.Writer.Allocating = .init(allocator);
    defer result.deinit();
    targets.write(allocator, &result.writer, manifest.bytes, command, pattern, if (use_mermaid) .json_mermaid else .json) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ToolFailed,
    };
    return std.json.parseFromSliceLeaky(mcp.wire.Json, allocator, result.written(), .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidResponse,
    };
}
