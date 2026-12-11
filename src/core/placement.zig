//! Serializable host-selection directives used in plan key material.
const std = @import("std");
const wire = @import("../plan/wire.zig");

pub const Name = enum { local, client, sandbox, remote };
pub const Options = struct {
    image: ?[]const u8 = null,
    profile: ?[]const u8 = null,
    target: ?[]const u8 = null,

    pub fn validate(options: Options) error{InvalidPlacement}!void {
        for ([_]?[]const u8{ options.image, options.profile, options.target }) |field| {
            if (field) |text| if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidPlacement;
        }
    }

    fn clone(options: Options, arena: std.mem.Allocator) std.mem.Allocator.Error!Options {
        return .{
            .image = if (options.image) |text| try arena.dupe(u8, text) else null,
            .profile = if (options.profile) |text| try arena.dupe(u8, text) else null,
            .target = if (options.target) |text| try arena.dupe(u8, text) else null,
        };
    }
};

pub const Placement = union(enum) {
    local,
    client,
    sandbox: Options,
    remote: Options,

    pub fn fromName(name: Name) Placement {
        return switch (name) {
            .local => .local,
            .client => .client,
            .sandbox => .{ .sandbox = .{} },
            .remote => .{ .remote = .{} },
        };
    }

    pub fn validate(placement: Placement) error{InvalidPlacement}!void {
        switch (placement) {
            .local, .client => {},
            .sandbox, .remote => |options| try options.validate(),
        }
    }

    /// Uses a caller-owned arena for the host profile strings.
    pub fn clone(placement: Placement, arena: std.mem.Allocator) std.mem.Allocator.Error!Placement {
        return switch (placement) {
            .local, .client => placement,
            .sandbox => |options| .{ .sandbox = try options.clone(arena) },
            .remote => |options| .{ .remote = try options.clone(arena) },
        };
    }

    pub fn toValue(placement: Placement, arena: std.mem.Allocator) std.mem.Allocator.Error!std.json.Value {
        const tag = switch (placement) {
            .local => "flows/core/Placement/Local",
            .client => "flows/core/Placement/Client",
            .sandbox => "flows/core/Placement/Sandbox",
            .remote => "flows/core/Placement/Remote",
        };
        var value = try wire.object(arena, &.{.{ .name = "_tag", .value = wire.str(tag) }});
        const options = switch (placement) {
            .local, .client => return value,
            .sandbox, .remote => |options| options,
        };
        if (options.image) |text| try value.object.put(arena, "image", wire.str(text));
        if (options.profile) |text| try value.object.put(arena, "profile", wire.str(text));
        if (options.target) |text| try value.object.put(arena, "target", wire.str(text));
        return value;
    }
};
