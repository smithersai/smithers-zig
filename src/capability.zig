//! Capability vocabulary, matching, and effect classification for guarded host services.
const std = @import("std");
const resource = @import("capability/resource.zig");
const schema = @import("capability/schema.zig");

pub const permission = @import("capability/permission.zig");
pub const CapabilitySet = @import("capability/set.zig").CapabilitySet;
pub const max_resource_length = resource.max_length;
pub const max_match_work = max_resource_length * max_resource_length;
pub const InvalidCapabilityAction = error{InvalidCapabilityAction};
pub const ResourceError = error{ InvalidResource, ResourceTooLong };
pub const SchemaError = schema.ShapeError || InvalidCapabilityAction || ResourceError;

pub const Action = enum {
    @"fs:read",
    @"fs:write",
    @"net:get",
    @"net:post",
    @"net:private",
    @"model:call",
    @"memory:read",
    @"memory:write",
    @"messages:read",
    @"messages:write",
    @"proc:spawn",
    @"jj:status",
    @"jj:diff",
    @"jj:snapshot",
    @"jj:restore",
    @"jj:workspace-add",
    @"jj:workspace-forget",
    @"jj:root",
    @"jj:revert",
    @"jj:op-restore",
    @"remote:acquire",
};

pub const PatternAction = enum {
    @"fs:read",
    @"fs:write",
    @"net:get",
    @"net:post",
    @"net:private",
    @"model:call",
    @"memory:read",
    @"memory:write",
    @"messages:read",
    @"messages:write",
    @"proc:spawn",
    @"jj:status",
    @"jj:diff",
    @"jj:snapshot",
    @"jj:restore",
    @"jj:workspace-add",
    @"jj:workspace-forget",
    @"jj:root",
    @"jj:revert",
    @"jj:op-restore",
    @"remote:acquire",
    @"fs:*",
    @"net:*",
    @"model:*",
    @"memory:*",
    @"messages:*",
    @"proc:*",
    @"jj:*",
    @"remote:*",
    @"*",

    pub fn exact(action: Action) PatternAction {
        return @fromBackingInt(@intCast(@backingInt(action)));
    }
};

comptime {
    const exact = @typeInfo(Action).@"enum";
    for (exact.field_names, exact.field_values) |name, value| {
        const tag = @field(PatternAction, name);
        if (@backingInt(tag) != value) @compileError("exact action tags must agree");
    }
}

pub const Capability = struct {
    action: Action,
    resource: []const u8,

    pub const schema_id = "@smthrs/capability/Capability";

    pub fn init(action: Action, name: []const u8) ResourceError!Capability {
        try validateResource(name);
        return .{ .action = action, .resource = name };
    }

    /// Borrows the decoded resource. Ordinary schema decoding projects the
    /// required fields from the input object.
    pub fn decode(input: std.json.Value) SchemaError!Capability {
        return schema.decodeResource(Capability, Action, input);
    }
};

pub const CapabilityPattern = struct {
    action: PatternAction,
    resource: []const u8,

    pub const schema_id = "@smthrs/capability/CapabilityPattern";

    pub fn init(action: PatternAction, name: []const u8) ResourceError!CapabilityPattern {
        try validateResource(name);
        return .{ .action = action, .resource = name };
    }

    pub fn decode(input: std.json.Value) SchemaError!CapabilityPattern {
        return schema.decodeResource(CapabilityPattern, PatternAction, input);
    }
};

pub const EffectTier = enum {
    sealed,
    compensable,
    irreversible,

    pub fn requiresIdempotencyKey(tier: EffectTier) bool {
        return tier == .irreversible;
    }
};

pub const TierOptions = struct { workspace_root: []const u8 };

fn validateResource(name: []const u8) ResourceError!void {
    const len = resource.utf16Length(name) orelse return error.InvalidResource;
    if (len > max_resource_length) return error.ResourceTooLong;
}

fn actionEnd(text: []const u8) ?usize {
    const first = std.mem.indexOfScalar(u8, text, ':') orelse return null;
    const second = std.mem.indexOfScalar(u8, text[first + 1 ..], ':') orelse return null;
    return first + 1 + second;
}

/// Parsed resource text borrows from `text`.
pub fn parse(text: []const u8) (InvalidCapabilityAction || ResourceError)!Capability {
    const end = actionEnd(text) orelse return error.InvalidCapabilityAction;
    const action = std.meta.stringToEnum(Action, text[0..end]) orelse return error.InvalidCapabilityAction;
    return Capability.init(action, text[end + 1 ..]);
}

/// Parsed resource text borrows from `text`, except for the static bare `*` sentinel.
pub fn parsePattern(text: []const u8) (InvalidCapabilityAction || ResourceError)!CapabilityPattern {
    if (std.mem.eql(u8, text, "*")) return CapabilityPattern.init(.@"*", "**");
    const end = if (std.mem.startsWith(u8, text, "*:")) 1 else actionEnd(text) orelse
        return error.InvalidCapabilityAction;
    const action = std.meta.stringToEnum(PatternAction, text[0..end]) orelse return error.InvalidCapabilityAction;
    return CapabilityPattern.init(action, text[end + 1 ..]);
}

/// Writes the persisted action:resource representation of a Capability or CapabilityPattern.
pub fn write(writer: *std.Io.Writer, value: anytype) std.Io.Writer.Error!void {
    comptime if (@TypeOf(value) != Capability and @TypeOf(value) != CapabilityPattern)
        @compileError("write requires a Capability or CapabilityPattern");
    try writer.print("{s}:{s}", .{ @tagName(value.action), value.resource });
}

pub fn isLiteralResource(name: []const u8) bool {
    return std.mem.indexOfAny(u8, name, "*?") == null;
}

pub fn actionSubsumes(left: PatternAction, right: PatternAction) bool {
    if (left == .@"*" or left == right) return true;
    const name = @tagName(left);
    return std.mem.endsWith(u8, name, ":*") and std.mem.startsWith(u8, @tagName(right), name[0 .. name.len - 1]);
}

pub fn matchesAction(pattern: PatternAction, action: Action) bool {
    return actionSubsumes(pattern, .exact(action));
}

pub fn withinMatchBudget(pattern: CapabilityPattern, capability: Capability) bool {
    if (!matchesAction(pattern.action, capability.action)) return true;
    const a = resource.utf16Length(pattern.resource) orelse return false;
    const b = resource.utf16Length(capability.resource) orelse return false;
    return a <= max_resource_length and b <= max_resource_length and a * b <= max_match_work;
}

pub fn matches(pattern: CapabilityPattern, capability: Capability) bool {
    if (!matchesAction(pattern.action, capability.action)) return false;
    var buffer: resource.Buffer = undefined;
    const forms = resource.forms(@tagName(capability.action), capability.resource, &buffer) orelse return false;
    for (forms.slice()) |form| if (!resource.matches(pattern.resource, form)) return false;
    return true;
}

pub fn patternFromCapability(capability: Capability) ?CapabilityPattern {
    if (!isLiteralResource(capability.resource)) return null;
    const pattern = CapabilityPattern.init(.exact(capability.action), capability.resource) catch return null;
    return if (matches(pattern, capability)) pattern else null;
}

fn resourceSubsumes(left: []const u8, right: []const u8) bool {
    if (std.mem.eql(u8, left, right) or std.mem.eql(u8, left, "**")) return true;
    return std.mem.endsWith(u8, left, "/**") and std.mem.startsWith(u8, right, left[0 .. left.len - 2]);
}

pub fn subsumes(left: CapabilityPattern, right: CapabilityPattern) bool {
    if (!actionSubsumes(left.action, right.action)) return false;
    validateResource(left.resource) catch return false;
    var buffer: resource.Buffer = undefined;
    const forms = resource.forms(@tagName(right.action), right.resource, &buffer) orelse return false;
    for (forms.slice()) |form| if (!resourceSubsumes(left.resource, form)) return false;
    return true;
}

pub fn mayOverlap(left: CapabilityPattern, right: CapabilityPattern) bool {
    if (!actionSubsumes(left.action, right.action) and !actionSubsumes(right.action, left.action)) return false;
    if (isLiteralResource(left.resource) and isLiteralResource(right.resource)) {
        return std.mem.eql(u8, left.resource, right.resource);
    }
    const a = std.mem.indexOfAny(u8, left.resource, "*?") orelse left.resource.len;
    const b = std.mem.indexOfAny(u8, right.resource, "*?") orelse right.resource.len;
    const shared = @min(a, b);
    return std.mem.eql(u8, left.resource[0..shared], right.resource[0..shared]);
}

pub fn tierOf(allocator: std.mem.Allocator, capability: Capability, options: TierOptions) !EffectTier {
    return switch (capability.action) {
        .@"memory:read",
        .@"messages:read",
        .@"fs:read",
        .@"net:get",
        .@"model:call",
        .@"jj:status",
        .@"jj:diff",
        .@"jj:root",
        => .sealed,
        .@"jj:snapshot",
        .@"jj:restore",
        .@"jj:workspace-add",
        .@"jj:workspace-forget",
        .@"jj:revert",
        .@"jj:op-restore",
        => .compensable,
        .@"memory:write",
        .@"messages:write",
        .@"net:post",
        .@"net:private",
        .@"proc:spawn",
        .@"remote:acquire",
        => .irreversible,
        .@"fs:write" => if (try resource.insideWorkspace(allocator, capability.resource, options.workspace_root))
            .compensable
        else
            .irreversible,
    };
}

test "exact and wildcard wire forms preserve colons in the resource" {
    const request = try parse("net:private:http://127.0.0.1:8080");
    try std.testing.expectEqual(Action.@"net:private", request.action);
    try std.testing.expectEqualStrings("http://127.0.0.1:8080", request.resource);
    try std.testing.expect(matches(try parsePattern("*"), request));
    try std.testing.expect(matches(try parsePattern("*:http://127.0.0.1:8080"), request));
    try std.testing.expectError(error.InvalidCapabilityAction, parse("net:*:http://127.0.0.1:8080"));
    try std.testing.expectError(error.InvalidCapabilityAction, parsePattern("other:*:resource"));
    var bytes: [128]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&bytes);
    try write(&writer, request);
    try std.testing.expectEqualStrings("net:private:http://127.0.0.1:8080", writer.buffered());
}

test "filesystem grants cover original and normalized path forms" {
    const request = try parse("fs:read:src/secret/../x");
    try std.testing.expect(matches(try parsePattern("fs:read:src/**"), request));
    try std.testing.expect(!matches(try parsePattern("fs:read:src/secret/**"), request));
    try std.testing.expect(!matches(try parsePattern("*"), try parse("fs:read:/src/secret/../x")));
    try std.testing.expect(!matches(try parsePattern("*"), try parse("fs:read:src/*/../x")));
    try std.testing.expect(!matches(try parsePattern("*"), try parse("fs:read:../x")));
    try std.testing.expect(patternFromCapability(request) == null);
    try std.testing.expect(patternFromCapability(try parse("fs:read:src/a?b")) == null);
}

test "subsumption recognizes directory tails while overlap remains conservative" {
    const envelope = try parsePattern("fs:*:src/**");
    try std.testing.expect(subsumes(envelope, try parsePattern("fs:write:src/a.txt")));
    try std.testing.expect(!subsumes(try parsePattern("fs:*:src/*"), try parsePattern("fs:write:src/a.txt")));
    try std.testing.expect(!subsumes(envelope, try parsePattern("fs:write:src/../outside.txt")));
    try std.testing.expect(mayOverlap(envelope, try parsePattern("fs:read:src?/*.zig")));
    try std.testing.expect(!mayOverlap(envelope, try parsePattern("net:get:src/**")));
}

test "capability resource bounds count UTF-16 code units" {
    var bytes: [max_resource_length * 2 + 4]u8 = undefined;
    for (0..bytes.len / 4) |i| @memcpy(bytes[4 * i ..][0..4], "😀");
    const request = try Capability.init(.@"proc:spawn", bytes[0 .. bytes.len - 4]);
    try std.testing.expect(matches(try parsePattern("proc:spawn:*"), request));
    try std.testing.expectError(error.ResourceTooLong, Capability.init(.@"proc:spawn", &bytes));
    try std.testing.expectError(error.InvalidResource, Capability.init(.@"fs:read", "\xff"));
}

test "effect tiers keep relative and absolute workspace containment" {
    const allocator = std.testing.allocator;
    const cases = [_]struct { name: []const u8, root: []const u8, tier: EffectTier }{
        .{ .name = "a/b", .root = "../..", .tier = .compensable },
        .{ .name = "../a", .root = "../..", .tier = .irreversible },
        .{ .name = "x", .root = "work/..", .tier = .irreversible },
        .{ .name = "/workspace/a", .root = "/workspace/./nested/..", .tier = .compensable },
        .{ .name = "/workspaceX/a", .root = "/workspace", .tier = .irreversible },
        .{ .name = "/file.txt", .root = "/", .tier = .compensable },
        .{ .name = "a:/X/file", .root = "A:/x", .tier = .irreversible },
    };
    for (cases) |case| {
        const request = try Capability.init(.@"fs:write", case.name);
        try std.testing.expectEqual(case.tier, try tierOf(allocator, request, .{ .workspace_root = case.root }));
    }
    try std.testing.expect((try tierOf(allocator, try parse("remote:acquire:ci"), .{
        .workspace_root = "/workspace",
    })).requiresIdempotencyKey());
}

test {
    _ = permission;
    _ = CapabilitySet;
    _ = @import("capability/boundary_conformance.zig");
}
