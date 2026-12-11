//! Ordered rule evaluation and portable permission errors.
const std = @import("std");
const capability = @import("../capability.zig");
const resource = @import("resource.zig");
const display = @import("display.zig");
const permission_error = @import("permission_error.zig");
const schema = @import("schema.zig");

pub const PermissionRequired = permission_error.PermissionRequired;
pub const PermissionDenied = permission_error.PermissionDenied;
pub const GrantStoreError = permission_error.GrantStoreError;
pub const GrantStoreErrorCode = permission_error.GrantStoreErrorCode;
pub const PermissionError = permission_error.PermissionError;
pub const DecodedPermissionError = permission_error.DecodedPermissionError;
pub const decodePermissionError = permission_error.decodePermissionError;
pub const isPermissionError = permission_error.isPermissionError;
pub const permissionRequired = permission_error.permissionRequired;
pub const permissionDenied = permission_error.permissionDenied;

pub const max_display_field_length = display.max_field_length;

pub const RuleEffect = enum { allow, deny, ask };

pub const Rule = struct {
    effect: RuleEffect,
    pattern: capability.CapabilityPattern,

    pub const schema_id = "@smthrs/capability/Rule";

    /// Borrows the decoded pattern resource. The rule holds a nominal pattern.
    pub fn decode(input: std.json.Value) capability.SchemaError!Rule {
        const fields = try schema.record(input);
        const effect = std.meta.stringToEnum(RuleEffect, try schema.text(fields, "effect")) orelse
            return error.InvalidCapabilityPayload;
        const pattern = try capability.CapabilityPattern.decode(try schema.member(fields, "pattern"));
        return .{ .effect = effect, .pattern = pattern };
    }
};

/// Last matching rule wins, with a veto for the first ruleset's final deny.
/// Allows require all textual forms to match; restrictions require any form.
pub fn evaluate(rulesets: []const []const Rule, request: capability.Capability) RuleEffect {
    var buffer: resource.Buffer = undefined;
    const forms = resource.forms(@tagName(request.action), request.resource, &buffer) orelse return .deny;
    var configured: RuleEffect = .ask;
    var effect: RuleEffect = .ask;
    for (rulesets, 0..) |ruleset, index| {
        for (ruleset) |rule| {
            if (!capability.matchesAction(rule.pattern.action, request.action)) continue;
            if (!capability.withinMatchBudget(rule.pattern, request)) return .deny;
            if (request.action == .@"net:private" and rule.effect == .allow and
                rule.pattern.action != .@"net:private") continue;
            if (!matchesRule(rule, forms.slice())) continue;
            effect = rule.effect;
            if (index == 0) configured = rule.effect;
        }
    }
    return if (configured == .deny) .deny else effect;
}

fn matchesRule(rule: Rule, forms: []const []const u8) bool {
    const allow = rule.effect == .allow;
    for (forms) |name| if (resource.matches(rule.pattern.resource, name) != allow) return !allow;
    return allow;
}

pub const PathOrDescriptor = union(enum) { path: []const u8, descriptor: i64 };

/// Zig adapter for Effect's permission-denied SystemError. Strings and cause
/// borrow the original operation and failure data until formatted or encoded.
pub const PlatformError = struct {
    module: []const u8,
    method: []const u8,
    path_or_descriptor: ?PathOrDescriptor = null,
    cause: PermissionError,

    pub const tag = "PermissionDenied";

    pub fn write(error_value: PlatformError, writer: *std.Io.Writer) display.Error!void {
        try writer.writeAll(tag ++ ": ");
        try display.field(writer, error_value.module);
        try writer.writeByte('.');
        try display.field(writer, error_value.method);
        if (error_value.path_or_descriptor) |path| {
            try writer.writeAll(" (");
            switch (path) {
                .path => |name| try display.field(writer, name),
                .descriptor => |fd| try writer.print("{d}", .{fd}),
            }
            try writer.writeByte(')');
        }
        try writer.writeAll(": ");
        try formatError(writer, error_value.cause);
    }
};

pub fn toPlatformError(options: struct {
    module: []const u8,
    method: []const u8,
    path_or_descriptor: ?PathOrDescriptor = null,
    cause: PermissionError,
}) PlatformError {
    return .{
        .module = options.module,
        .method = options.method,
        .path_or_descriptor = options.path_or_descriptor,
        .cause = options.cause,
    };
}

pub fn fromPlatformError(error_value: PlatformError) PermissionError {
    return error_value.cause;
}

/// Borrows a foreign Effect platform reason's validated cause. The envelope
/// establishes data shape. Callers establish producer and request identity.
pub fn fromPlatformErrorRecord(allocator: std.mem.Allocator, input: std.json.Value) std.mem.Allocator.Error!?std.json.Value {
    const outer = schema.record(input) catch return null;
    const reason = schema.record(schema.member(outer, "reason") catch return null) catch return null;
    const tag = schema.text(reason, "_tag") catch return null;
    if (!std.mem.eql(u8, tag, PlatformError.tag)) return null;
    const cause = reason.get("cause") orelse return null;
    return if (try isPermissionError(allocator, cause)) cause else null;
}

pub fn formatError(writer: *std.Io.Writer, err: PermissionError) display.Error!void {
    switch (err) {
        .permission_required => |value| {
            try writer.writeAll(PermissionRequired.code ++ ": ");
            try writeCapabilityField(writer, value.capability);
            try writer.print(" (tier {s}, request ", .{@tagName(value.tier)});
            try display.field(writer, value.request_id);
            try writer.writeByte(')');
        },
        .permission_denied => |value| {
            try writer.writeAll(PermissionDenied.code ++ ": ");
            try writeCapabilityField(writer, value.capability);
            try writer.writeAll(": ");
            try display.field(writer, value.reason);
        },
        .grant_store => |value| {
            try writer.print("grant store {s}", .{@tagName(value.code)});
            if (value.message) |message| if (message.len != 0) {
                try writer.writeAll(": ");
                try display.field(writer, message);
            };
        },
    }
}

fn writeCapabilityField(writer: *std.Io.Writer, request: capability.Capability) display.Error!void {
    var buffer: [@sizeOf(resource.Buffer) + 32]u8 = undefined;
    var text: std.Io.Writer = .fixed(&buffer);
    try capability.write(&text, request);
    try display.field(writer, text.buffered());
}

test "configured deny vetoes a later approval and private writes require an explicit allow" {
    const request = try capability.parse("net:private:http://127.0.0.1:8080");
    const broad: Rule = .{ .effect = .allow, .pattern = try capability.parsePattern("net:*:*") };
    const allow: Rule = .{ .effect = .allow, .pattern = try capability.parsePattern("net:private:*") };
    const deny: Rule = .{ .effect = .deny, .pattern = try capability.parsePattern("*") };
    try std.testing.expectEqual(RuleEffect.ask, evaluate(&.{&.{broad}}, request));
    try std.testing.expectEqual(RuleEffect.allow, evaluate(&.{&.{ broad, allow }}, request));
    try std.testing.expectEqual(RuleEffect.deny, evaluate(&.{ &.{deny}, &.{allow} }, request));
    try std.testing.expectEqual(RuleEffect.allow, evaluate(&.{&.{ deny, allow }}, request));
}

test "deny and ask apply to either filesystem path form" {
    const allow: Rule = .{ .effect = .allow, .pattern = try capability.parsePattern("fs:read:**") };
    const pattern = try capability.parsePattern("fs:read:src/secret/**");
    const request = try capability.parse("fs:read:src/secret/../x");
    const ask: Rule = .{ .effect = .ask, .pattern = pattern };
    const deny: Rule = .{ .effect = .deny, .pattern = pattern };
    try std.testing.expectEqual(RuleEffect.ask, evaluate(&.{&.{ allow, ask }}, request));
    try std.testing.expectEqual(RuleEffect.deny, evaluate(&.{&.{ allow, deny }}, request));
    const outside = try capability.parse("fs:read:src/x");
    try std.testing.expectEqual(RuleEffect.allow, evaluate(&.{&.{ allow, deny }}, outside));
}

test "a malformed oversized matching rule vetoes the decision" {
    var big: [capability.max_resource_length + 1]u8 = undefined;
    @memset(&big, 'x');
    const request = try capability.parse("proc:spawn:here");
    const incomplete: Rule = .{ .effect = .deny, .pattern = .{ .action = .@"proc:spawn", .resource = &big } };
    const unrelated: Rule = .{ .effect = .deny, .pattern = .{ .action = .@"fs:read", .resource = &big } };
    const allow: Rule = .{ .effect = .allow, .pattern = try capability.parsePattern("proc:spawn:*") };
    try std.testing.expectEqual(RuleEffect.deny, evaluate(&.{ &.{incomplete}, &.{allow} }, request));
    try std.testing.expectEqual(RuleEffect.allow, evaluate(&.{ &.{unrelated}, &.{allow} }, request));
}

test "system error formatting escapes capability fields and preserves the cause" {
    const request = try capability.parse("proc:spawn:some\ncommand");
    const projected = toPlatformError(.{
        .module = "Subprocess",
        .method = "start",
        .cause = .{ .permission_denied = .{ .capability = request, .reason = "rule\x1b denied" } },
    });
    var buffer: [256]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    try projected.write(&writer);
    try std.testing.expectEqualStrings(
        "PermissionDenied: Subprocess.start: permission_denied: proc:spawn:some\\ncommand: rule\\u001B denied",
        writer.buffered(),
    );
    try std.testing.expectEqualStrings("rule\x1b denied", fromPlatformError(projected).permission_denied.reason);
}

test {
    _ = permission_error;
    _ = display;
}
