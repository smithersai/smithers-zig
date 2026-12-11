//! OpenAI Responses and ChatGPT-plan routes over host-owned signing and transport.
const std = @import("std");
const affinity = @import("affinity.zig");
const json = @import("../rpc/json.zig");
const event = @import("responses/event.zig");
const request = @import("responses/request.zig");
const stream = @import("responses/stream.zig");
const route = @import("route.zig");
const failure = @import("failure.zig");

const Allocator = std.mem.Allocator;
pub const Continuation = request.Continuation;
pub const supportsDeferred = request.supportsDeferred;
pub const default_chatgpt_url = "https://chatgpt.com/backend-api";
pub const chatgpt_identity_headers = [_]route.Header{
    .{ .name = "accept", .value = "text/event-stream" },
    .{ .name = "openai-beta", .value = "responses=experimental" },
    .{ .name = "originator", .value = "codex_cli_rs" },
    .{ .name = "user-agent", .value = "codex_cli_rs/0.149.1" },
};

pub const Options = struct {
    continuation: Continuation = .stored,

    pub fn protocol(options: *const Options) route.Protocol {
        return .{
            .context = @constCast(options),
            .id = if (options.continuation == .stored) "openai-responses" else "openai-responses-chatgpt",
            .lower = lower,
            .start = start,
            .headers = headers,
            .classify_detail = classify,
            .invalid_request_detail = invalidRequest,
            .affinity_header = if (options.continuation == .encrypted) affinity.codex_header else null,
        };
    }
};

pub const standard: Options = .{};
pub const chatgpt: Options = .{ .continuation = .encrypted };

pub const RouteServices = struct {
    auth: route.Auth,
    permission: route.Permission,
    transport: route.Transport,
    affinity_store: ?affinity.Store = null,
};

pub fn chatgptRoute(services: RouteServices, base_url: ?[]const u8) route.Route {
    return .{
        .id = "openai-chatgpt",
        .provider_name = "openai",
        .protocol = chatgpt.protocol(),
        .endpoint_options = .{ .url = base_url orelse default_chatgpt_url, .path = "/codex/responses" },
        .auth = services.auth,
        .permission = services.permission,
        .transport = services.transport,
        .affinity_store = services.affinity_store,
        .headers = &chatgpt_identity_headers,
    };
}

fn lower(context: ?*anyopaque, allocator: Allocator, input: json.Json) route.ProtocolError!json.Json {
    const options: *const Options = @ptrCast(@alignCast(context orelse return error.InvalidRequest));
    const model = event.text(input, "modelId") orelse return error.InvalidRequest;
    return request.lower(allocator, input, options.continuation, supportsDeferred(options.continuation, model));
}

fn start(context: ?*anyopaque, allocator: Allocator, _: json.Json) route.ProtocolError!route.ProtocolSession {
    const options: *const Options = @ptrCast(@alignCast(context orelse return error.InvalidRequest));
    return stream.start(allocator, options.continuation == .encrypted);
}

fn headers(context: ?*anyopaque, allocator: Allocator, input: json.Json) route.ProtocolError![]const route.Header {
    const options: *const Options = @ptrCast(@alignCast(context orelse return error.InvalidRequest));
    if (options.continuation != .encrypted) return &.{};
    const key = event.text(input, "cacheKey") orelse return &.{};
    const result = try allocator.alloc(route.Header, 1);
    result[0] = .{ .name = "session-id", .value = key };
    return result;
}

fn invalidRequest(context: ?*anyopaque, input: json.Json) ?failure.ModelError {
    const options: *const Options = @ptrCast(@alignCast(context orelse return null));
    if (!request.rejectsOutputCap(input, options.continuation)) return null;
    return .{ .code = .invalid_request, .message = request.output_cap_message, .path = request.output_cap_path };
}

fn classify(_: ?*anyopaque, allocator: Allocator, status: u16, body: []const u8, _: i64) Allocator.Error!route.RefusalDetail {
    var parsed = json.parse(allocator, body, .{ .max_frame = 64 * 1024, .max_depth = 32 }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .code = try failure.classifyHttpStatus(allocator, status, null, "", .provider) },
    };
    defer parsed.deinit();
    const detail = event.field(parsed.value, "error");
    const code = event.text(detail, "code") orelse event.text(detail, "type") orelse event.text(parsed.value, "code");
    const message = event.text(detail, "message") orelse event.text(parsed.value, "message") orelse event.text(parsed.value, "detail") orelse "";
    return .{ .code = try failure.classifyHttpStatus(allocator, status, code, message, .provider), .provider_code = event.stableCode(code) };
}

test {
    _ = request;
    _ = @import("responses/stream_conformance.zig");
}
