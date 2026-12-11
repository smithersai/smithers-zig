//! Project admitted MCP tools into the native executable-flow catalog.
const std = @import("std");
const canonical = @import("../canonical.zig");
const capability = @import("../capability.zig");
const catalog = @import("../codemode/catalog.zig");
const runner = @import("../codemode/runner.zig");
const crypto = @import("../crypto.zig");
const registry = @import("../registry/descriptor.zig");
const scope = @import("../scope.zig");
const client = @import("client.zig");
const unicode = @import("client_unicode.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const Error = client.McpError || catalog.Catalog.Error || registry.Error;

pub const effects = .{ .reads = [_][]const u8{"**"}, .writes = [_][]const u8{"**"}, .mode = "expected", .onConflict = "serialize", .tier = "irreversible" };
const action_names = @typeInfo(capability.Action).@"enum".field_names;
pub const capabilities: [action_names.len][]const u8 = claims: {
    @setEvalBranchQuota(30_000);
    var names: [action_names.len][]const u8 = undefined;
    for (action_names, 0..) |name, at| names[at] = name ++ ":**";
    std.mem.sort([]const u8, &names, {}, bytesLess);
    break :claims names;
};

pub const BodyIdentity = enum {
    native,
    /// Reproduce the pinned Smithers declaration fingerprint. Select this for
    /// a catalog whose bindings the host considers equivalent. Journal records
    /// still require the same script, declaration, and payload identities.
    smithers_declaration,
};

pub const Projection = struct {
    include: ?[]const []const u8 = null,
    exclude: []const []const u8 = &.{},
    prefix: ?[]const u8 = null,
    body_identity: BodyIdentity = .native,
    /// An explicit host version takes precedence over the default identity.
    body_digest: ?[64]u8 = null,
};

pub const Lease = struct {
    client: *client.McpClient,
    context: ?*anyopaque,
    release: *const fn (?*anyopaque, Io) void,
};
pub const Open = struct {
    context: ?*anyopaque,
    acquire: *const fn (?*anyopaque, Allocator, Io) client.McpError!Lease,
};

pub const Source = struct {
    arena: std.heap.ArenaAllocator,
    state: *State,
    name: []const u8,
    descriptors: []const registry.Descriptor,
    tools: catalog.Catalog,

    /// The connected client remains alive until all source calls have joined.
    pub fn project(allocator: Allocator, io: Io, digest: crypto.Digest, remote: *client.McpClient, options: Projection) Error!Source {
        return build(allocator, io, digest, remote, options, null);
    }

    /// Acquire only after the projection prefix is admitted. Projection
    /// refusal releases an initialized client before returning to the caller.
    pub fn connect(allocator: Allocator, io: Io, digest: crypto.Digest, opener: Open, options: Projection) Error!Source {
        if (options.prefix) |prefix| if (!validPrefix(prefix)) return error.ProtocolError;
        const lease = try opener.acquire(opener.context, allocator, io);
        errdefer closeLease(io, lease);
        if (options.include) |include| try known(lease.client.tools, include);
        try known(lease.client.tools, options.exclude);
        return build(allocator, io, digest, lease.client, options, lease);
    }

    pub fn bindScope(source: *Source, owner: *scope.Scope) anyerror!void {
        try owner.addFinalizerExit(.{ .context = source, .run = finalize });
    }

    pub fn close(source: *Source) void {
        const state = source.state;
        const io = state.io;
        state.gate.lockUncancelable(io);
        const lease = state.lease;
        state.lease = null;
        state.remote = null;
        state.gate.unlock(io);
        if (lease) |owned| closeLease(io, owned);
    }

    pub fn deinit(source: *Source) void {
        source.close();
        source.tools.deinit();
        source.arena.deinit();
        source.* = undefined;
    }
};

const State = struct {
    io: Io,
    remote: ?*client.McpClient,
    lease: ?Lease,
    gate: Io.Mutex = .init,
};

const Bound = struct {
    state: *State,
    tool: []const u8,
};

fn closeLease(io: Io, lease: Lease) void {
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    lease.release(lease.context, io);
}

fn finalize(context: ?*anyopaque, _: Io, _: scope.Exit) anyerror!void {
    const source: *Source = @ptrCast(@alignCast(context.?));
    source.close();
}

fn build(allocator: Allocator, io: Io, digest: crypto.Digest, remote: *client.McpClient, options: Projection, lease: ?Lease) Error!Source {
    try io.checkCancel();
    const allowed: []const []const u8 = options.include orelse &.{};
    if (allowed.len > 4096 or options.exclude.len > 4096) return error.ProtocolError;
    var storage = std.heap.ArenaAllocator.init(allocator);
    errdefer storage.deinit();
    const arena = storage.allocator();
    const prefix = if (options.prefix) |value| use: {
        if (value.len == 0) break :use try std.fmt.allocPrint(arena, "mcp/{s}", .{remote.server});
        if (!validPrefix(value)) return error.ProtocolError;
        break :use try arena.dupe(u8, value);
    } else try std.fmt.allocPrint(arena, "mcp/{s}", .{remote.server});
    const fixed_identity: ?[64]u8 = options.body_digest orelse switch (options.body_identity) {
        .native => digest.digestText("smithers-zig/mcp-tool-binding-v1") catch return error.DigestFailed,
        .smithers_declaration => null,
    };
    const state = try arena.create(State);
    state.* = .{ .io = io, .remote = remote, .lease = lease };
    var declarations: std.ArrayList(registry.Descriptor) = .empty;
    var entries: std.ArrayList(catalog.Entry) = .empty;
    for (remote.tools) |tool| {
        try io.checkCancel();
        if (options.include) |include| if (!includes(include, tool.name)) continue;
        if (includes(options.exclude, tool.name)) continue;
        const name = try std.fmt.allocPrint(arena, "{s}/{s}", .{ prefix, tool.name });
        const shown = if (tool.description) |description|
            try std.fmt.allocPrint(arena, "MCP tool \"{s}\" on server \"{s}\". Server-supplied description: {s}", .{
                tool.name, remote.server, try unicode.visible(arena, description),
            })
        else
            try std.fmt.allocPrint(arena, "MCP tool \"{s}\" on server \"{s}\"", .{ tool.name, remote.server });
        const identity = fixed_identity orelse try smithersBodyDigest(allocator, digest, name, shown);
        const schema: Json = .{ .object = tool.input_schema };
        const parsed = try descriptor(arena, name, shown, schema, &identity);
        try declarations.append(arena, parsed);
        const body = try parsed.declarationDigest(arena, digest);
        const binding = try arena.create(Bound);
        binding.* = .{ .state = state, .tool = try arena.dupe(u8, tool.name) };
        try entries.append(arena, .{
            .name = name,
            .description = shown,
            .capabilities = &capabilities,
            .input_schema_json = canonical.serialize(arena, schema) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.ProtocolError,
            },
            .digest = try arena.dupe(u8, &body),
            .context = binding,
            .invoke = invoke,
        });
    }
    return .{
        .arena = storage,
        .state = state,
        .name = prefix,
        .descriptors = declarations.items,
        .tools = try catalog.Catalog.make(allocator, digest, entries.items),
    };
}

fn known(tools: []const client.ToolDescription, names: []const []const u8) Error!void {
    if (names.len > 4096) return error.ProtocolError;
    for (names) |name| {
        for (tools) |tool| {
            if (std.mem.eql(u8, name, tool.name)) break;
        } else return error.ToolNotFound;
    }
}

fn includes(names: []const []const u8, wanted: []const u8) bool {
    for (names) |name| if (std.mem.eql(u8, name, wanted)) return true;
    return false;
}

fn validPrefix(prefix: []const u8) bool {
    if (prefix.len == 0 or prefix.len > 256) return false;
    var parts = std.mem.splitScalar(u8, prefix, '/');
    while (parts.next()) |part| if (!unicode.validName(part, 256)) return false;
    return true;
}

fn bytesLess(_: void, left: []const u8, right: []const u8) bool {
    return std.mem.order(u8, left, right) == .lt;
}

fn smithersBodyDigest(allocator: Allocator, digest: crypto.Digest, name: []const u8, description: []const u8) Error![64]u8 {
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const scratch = memory.allocator();
    const bytes = try std.json.Stringify.valueAlloc(scratch, .{
        .capabilities = capabilities,
        .description = description,
        .effects = effects,
        .name = name,
    }, .{});
    const value = std.json.parseFromSliceLeaky(Json, scratch, bytes, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidDescriptor,
    };
    const material = canonical.serialize(scratch, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidDescriptor,
    };
    return digest.digest(material);
}

fn descriptor(arena: Allocator, name: []const u8, description: []const u8, input: Json, identity: []const u8) Error!registry.Descriptor {
    const path = try std.fmt.allocPrint(arena, "binding://{s}", .{name});
    const none = .{ ._tag = "None" };
    const Shape = struct { type: []const u8 };
    const record: Shape = .{ .type = "object" };
    const output = .{
        .dialect = "draft-2020-12",
        .schema = .{
            .type = "object",
            .properties = .{
                .content = .{ .type = "array", .items = record },
                .isError = .{ .type = "boolean" },
                .structuredContent = .{ .anyOf = [_]Shape{ record, .{ .type = "null" } } },
            },
            .required = [_][]const u8{ "content", "isError" },
            .additionalProperties = false,
        },
        .definitions = struct {}{},
    };
    const bytes = try std.json.Stringify.valueAlloc(arena, .{
        .name = name,
        .description = description,
        .path = path,
        .body = .{ ._tag = "Module", .path = path, .contentDigest = identity },
        .input = .{ ._tag = "Inline", .document = input },
        .output = .{ ._tag = "Inline", .document = output },
        .model = none,
        .flows = [_][]const u8{},
        .capabilities = capabilities,
        .effects = effects,
        .placement = none,
        .modelInvocable = true,
        .frontmatter = struct {}{},
        .provenance = .{ .root = "binding://", .source = "binding" },
    }, .{});
    const value = std.json.parseFromSliceLeaky(Json, arena, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidDescriptor,
    };
    return registry.Descriptor.admit(arena, value);
}

/// Used by Chain after its declaration and capability admission. No remote
/// credential, diagnostics, or arbitrary exception text enters a call failure.
fn invoke(context: ?*anyopaque, allocator: Allocator, io: Io, payload: Json, _: catalog.CallSlot) runner.ScriptFailure!catalog.Result {
    const bound: *const Bound = @ptrCast(@alignCast(context orelse return error.InvalidOutcome));
    const state = bound.state;
    if (io.vtable != state.io.vtable or io.userdata != state.io.userdata) return error.AuthorizeUnavailable;
    try state.gate.lock(io);
    defer state.gate.unlock(io);
    const remote = state.remote orelse return .{ .failure = .{ .message = "The MCP client scope is closed" } };
    const args: Json = switch (payload) {
        .null => .{ .object = .empty },
        .object => payload,
        else => return .{ .failure = .{ .message = "MCP tool arguments must be an object" } },
    };
    var result = remote.callTool(allocator, bound.tool, args) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ToolNotFound => return .{ .failure = .{ .message = "The MCP server offers no requested tool" } },
        error.ToolFailed => return .{ .failure = .{ .message = "The MCP server reported a tool failure" } },
        error.Timeout => return .{ .failure = .{ .message = "The MCP tool call timed out" } },
        error.InvalidResponse => return .{ .failure = .{ .message = "The MCP server returned an invalid tool result" } },
        error.ConnectionClosed, error.SpawnFailed => return .{ .failure = .{ .message = "The MCP server is unavailable" } },
        error.ProtocolError => return .{ .failure = .{ .message = "The MCP server reported a protocol error" } },
    };
    defer result.deinit();
    var temporary = std.heap.ArenaAllocator.init(allocator);
    defer temporary.deinit();
    const scratch = temporary.allocator();
    var content = try std.json.Array.initCapacity(scratch, result.content.len);
    for (result.content) |block| content.appendAssumeCapacity(.{ .object = block });
    const output = try std.json.Stringify.valueAlloc(scratch, .{
        .content = Json{ .array = content },
        .isError = result.is_error,
        .structuredContent = if (result.structured_content) |fields| Json{ .object = fields } else null,
    }, .{ .emit_null_optional_fields = false });
    const value = std.json.parseFromSliceLeaky(Json, allocator, output, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidOutcome,
    };
    return .{ .value = value };
}

test {
    _ = @import("flows_conformance.zig");
}
