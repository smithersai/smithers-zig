//! Public health identity and tagged gateway refusal envelopes.
const std = @import("std");

pub const max_safe_integer: u64 = (1 << 53) - 1;
pub const error_tag = "@smthrs/gateway/GatewayError";
pub const runtime_protocol = "smithers.flow-runtime/v1";

pub const Code = enum {
    bind_failed,
    invalid_host,
    invalid_origin,
    unauthorized,
    malformed_request,
    request_too_large,
    resource_limit,
    run_unavailable,
    run_not_found,
};

pub const GatewayError = struct {
    code: Code,
    message: []const u8,
    cause: ?Cause = null,

    pub const Cause = struct {
        tag: []const u8,
        code: ?[]const u8 = null,
    };

    pub fn jsonStringify(err: GatewayError, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try field(stream, "_tag", error_tag);
        try field(stream, "code", err.code);
        try field(stream, "message", err.message);
        if (err.cause) |cause| {
            try stream.objectField("cause");
            try stream.beginObject();
            try field(stream, "_tag", cause.tag);
            if (cause.code) |code| try field(stream, "code", code);
            try stream.endObject();
        }
        try stream.endObject();
    }
};

pub const Health = struct {
    workspace_hash: []const u8,
    gateway_id: []const u8,
    protocol_version: []const u8,
    version: []const u8,
    capabilities: ?[]const []const u8 = null,
    runtime_bridge: ?RuntimeIdentity = null,

    pub fn validate(health: Health) error{InvalidPayload}!void {
        const identity = [_][]const u8{
            health.workspace_hash, health.gateway_id, health.protocol_version, health.version,
        };
        for (identity) |text| {
            if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidPayload;
        }
        if (health.capabilities) |capabilities| for (capabilities) |capability| {
            if (!std.unicode.utf8ValidateSlice(capability)) return error.InvalidPayload;
        };
        if (health.runtime_bridge) |runtime| try runtime.validate();
    }

    pub fn jsonStringify(health: Health, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try field(stream, "workspaceHash", health.workspace_hash);
        try field(stream, "gatewayId", health.gateway_id);
        try field(stream, "protocolVersion", health.protocol_version);
        if (health.capabilities) |capabilities| try field(stream, "capabilities", capabilities);
        try field(stream, "version", health.version);
        if (health.runtime_bridge) |runtime| try field(stream, "runtimeBridge", runtime);
        try stream.endObject();
    }
};

pub const RuntimeIdentity = struct {
    runtime_artifact_digest: []const u8,
    source_revision: []const u8,
    owner_generation: u64,

    pub fn validate(identity: RuntimeIdentity) error{InvalidPayload}!void {
        if (!lowerHex(identity.runtime_artifact_digest, 64) or !lowerHex(identity.source_revision, 40))
            return error.InvalidPayload;
        if (identity.owner_generation == 0 or identity.owner_generation > max_safe_integer) return error.InvalidPayload;
    }

    pub fn jsonStringify(identity: RuntimeIdentity, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.write(.{
            .protocol = runtime_protocol,
            .runtimeArtifactDigest = identity.runtime_artifact_digest,
            .sourceRevision = identity.source_revision,
            .ownerGeneration = identity.owner_generation,
        });
    }
};

fn lowerHex(text: []const u8, expected: usize) bool {
    if (text.len != expected) return false;
    for (text) |c| if (!std.ascii.isHex(c) or std.ascii.isUpper(c)) return false;
    return true;
}

fn field(stream: *std.json.Stringify, name: []const u8, value: anytype) std.Io.Writer.Error!void {
    try stream.objectField(name);
    try stream.write(value);
}

test "gateway health contains the pinned workspace identity fields" {
    const allocator = std.testing.allocator;
    const health: Health = .{
        .workspace_hash = "workspace-hash",
        .gateway_id = "gateway-1",
        .protocol_version = "1",
        .version = "1.0.0-rc.0",
    };
    try health.validate();
    const encoded = try std.json.Stringify.valueAlloc(allocator, health, .{});
    defer allocator.free(encoded);
    const expected = "{\"workspaceHash\":\"workspace-hash\",\"gatewayId\":\"gateway-1\"," ++
        "\"protocolVersion\":\"1\",\"version\":\"1.0.0-rc.0\"}";
    try std.testing.expectEqualStrings(expected, encoded);
    const report: GatewayError = .{ .code = .unauthorized, .message = "A valid bearer credential is required" };
    const refusal = try std.json.Stringify.valueAlloc(allocator, report, .{});
    defer allocator.free(refusal);
    try std.testing.expectEqualStrings(
        "{\"_tag\":\"@smthrs/gateway/GatewayError\",\"code\":\"unauthorized\"," ++
            "\"message\":\"A valid bearer credential is required\"}",
        refusal,
    );
}
