//! A verified Markdown prompt and its executable capability ceiling.
const std = @import("std");
const capability = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const frontmatter = @import("../core/skill.zig");
const registry = @import("../registry.zig");
const historical = @import("../registry/historical_source.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Ceiling = capability.CapabilitySet;
const Json = std.json.Value;
const max_claims = 256;
pub const max_prompt_bytes = 64 * 1024;
pub const Error = registry.RegistryError || error{ CapabilityOutsideGrant, ExecutionIdentityConflict, InvalidLaunch, LaunchFailed };

pub const Request = struct {
    flow: []const u8,
    execution: [64]u8,
    prompt: ?[64]u8 = null,
    phase: enum { current_admission, approved_execution },
    /// The effective host grant, including any previously approved limits.
    authority: *const Ceiling,
};

/// Owns the source and ceilings. A model granted to the host is independent
/// of the flow's request to grant tools access to external resources.
pub const Selection = struct {
    source: historical.Source,
    host: Ceiling,
    tools: ?Ceiling,

    pub fn deinit(selection: *Selection) void {
        if (selection.tools) |*tools| tools.deinit();
        selection.host.deinit();
        selection.source.deinit();
        selection.* = undefined;
    }

    pub fn descriptor(selection: *const Selection) *const registry.Descriptor {
        return selection.source.descriptor();
    }

    pub fn bytes(selection: *const Selection) []const u8 {
        return selection.source.bytes();
    }

    pub fn archived(selection: *const Selection) bool {
        return selection.source.closure() != null;
    }

    pub fn executableAuthority(selection: *const Selection) *const Ceiling {
        if (selection.tools) |*tools| return tools;
        return &selection.host;
    }

    /// Checks the host route/resource selected by the model provider. The
    /// actual model invocation still uses that provider's current grants.
    pub fn requireHostModel(selection: *const Selection, resource: []const u8) Error!void {
        if (!selection.host.allows(.{ .action = .@"model:call", .resource = resource })) return error.CapabilityOutsideGrant;
    }

    pub fn render(selection: *const Selection, allocator: Allocator, io: Io, payload: Json) Error![]u8 {
        try io.checkCancel();
        const entry = selection.descriptor();
        const body = registry.descriptor.field(entry.value, "body") orelse return error.InvalidDescriptor;
        const directory = try registry.descriptor.requiredString(body, "baseDirectory");
        if (payload != .object) return error.InvalidLaunch;
        const args = payload.object.get("args") orelse return error.InvalidLaunch;
        if (args != .string or args.string.len > max_prompt_bytes) return error.InvalidLaunch;
        const prompt = registry.markdown.render(allocator, selection.bytes(), directory, args.string) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidPrompt => return error.LaunchFailed,
        };
        errdefer allocator.free(prompt);
        if (prompt.len == 0 or prompt.len > max_prompt_bytes) return error.LaunchFailed;
        try io.checkCancel();
        return prompt;
    }
};

pub const Reader = struct {
    sources: historical.Reader,
    digest: crypto.Digest,

    pub fn load(reader: Reader, allocator: Allocator, io: Io, request: Request) Error!Selection {
        try io.checkCancel();
        var sources = reader.sources;
        if (request.phase == .current_admission) sources.archive = null;
        var source = try sources.load(allocator, request.flow, request.execution);
        errdefer source.deinit();
        const entry = source.descriptor();
        if (entry.body_kind != .Markdown) return error.NotPromptFlow;
        const input = registry.descriptor.field(entry.value, "input") orelse return error.InvalidDescriptor;
        if (!std.mem.eql(u8, try registry.descriptor.requiredString(input, "_tag"), "MarkdownArgs")) return error.InvalidDescriptor;
        if (request.prompt) |expected| {
            const actual = reader.digest.digest(frontmatter.splitFrontmatter(source.bytes()).body) catch return error.DigestFailed;
            if (!std.mem.eql(u8, &actual, &expected)) return error.ExecutionIdentityConflict;
        }
        var host = Ceiling.fromGroups(allocator, request.authority.groups) catch |err| return capabilityError(err);
        errdefer host.deinit();
        var tools = try executableCeiling(allocator, entry, &host);
        errdefer if (tools) |*ceiling| ceiling.deinit();
        try io.checkCancel();
        return .{ .source = source, .host = host, .tools = tools };
    }
};

fn executableCeiling(allocator: Allocator, entry: *const registry.Descriptor, host: *const Ceiling) Error!?Ceiling {
    const raw = registry.descriptor.field(entry.value, "capabilities") orelse return error.InvalidDescriptor;
    const metadata = registry.descriptor.field(entry.value, "frontmatter") orelse return error.InvalidDescriptor;
    if (raw != .array or metadata != .object) return error.InvalidDescriptor;
    if (raw.array.items.len > max_claims) return error.CapabilityOutsideGrant;
    var claims: [max_claims]capability.CapabilityPattern = undefined;
    const required = claims[0..raw.array.items.len];
    var wildcard = false;
    for (raw.array.items, required) |claim, *pattern| {
        if (claim != .string) return error.InvalidDescriptor;
        pattern.* = capability.parsePattern(claim.string) catch return error.CapabilityOutsideGrant;
        wildcard = wildcard or std.mem.eql(u8, claim.string, "*");
    }
    // Discovery represents an omitted project ceiling with a wildcard.
    // An explicit empty declaration still denies every executable effect.
    if (wildcard and !metadata.object.contains("capabilities")) return null;
    for (required) |pattern| if (!host.allowsPattern(pattern)) return error.CapabilityOutsideGrant;
    return host.attenuate(allocator, &.{required}) catch |err| return capabilityError(err);
}

fn capabilityError(err: Ceiling.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.CapabilityOutsideGrant,
    };
}

test {
    _ = @import("markdown_source_conformance.zig");
}
