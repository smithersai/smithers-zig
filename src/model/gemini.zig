//! The pinned Gemini deployment of the OpenAI Chat Completions protocol.
const std = @import("std");
const openai_chat = @import("openai_chat.zig");
const route = @import("route.zig");

pub const default_base_url = "https://generativelanguage.googleapis.com/v1beta/openai";
pub const route_id = "gemini";
pub const provider_name = "gcp.gemini";

pub const Services = struct {
    auth: route.Auth,
    permission: route.Permission,
    transport: route.Transport,
};

pub const Options = struct {
    base_url: ?[]const u8 = null,
    /// The chat configuration and its schema stay live for the route lifetime.
    chat: *const openai_chat.Options = &openai_chat.standard,
    extra_body: ?std.json.ObjectMap = null,
};

/// The deployment names and endpoints used by the pinned compatibility examples.
pub const Deployment = enum { gemini, cerebras, ollama };

/// Authentication stays in the injected signing service. Preparation and
/// endpoint admission run through the same route as the shared chat protocol.
pub fn make(services: Services, options: Options) route.Route {
    return compatible(.gemini, services, options);
}

pub fn compatible(deployment: Deployment, services: Services, options: Options) route.Route {
    const config = deploymentPreset(deployment);
    return .{
        .id = config.id,
        .provider_name = config.provider,
        .protocol = options.chat.protocol(),
        .endpoint_options = .{ .url = options.base_url orelse config.base_url, .path = config.path },
        .auth = services.auth,
        .permission = services.permission,
        .transport = services.transport,
        .format = .sse,
        .extra_body = options.extra_body,
    };
}

const Preset = struct { id: []const u8, provider: []const u8, base_url: []const u8, path: []const u8 };

fn deploymentPreset(deployment: Deployment) Preset {
    return switch (deployment) {
        .gemini => .{ .id = route_id, .provider = provider_name, .base_url = default_base_url, .path = "/chat/completions" },
        .cerebras => .{ .id = "cerebras", .provider = "cerebras", .base_url = "https://api.cerebras.ai/v1", .path = "/chat/completions" },
        .ollama => .{ .id = "ollama", .provider = "ollama", .base_url = "http://localhost:11434", .path = "/v1/chat/completions" },
    };
}

test {
    _ = @import("gemini/conformance.zig");
}
