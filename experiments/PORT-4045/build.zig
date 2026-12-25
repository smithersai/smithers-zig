const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const smithers = b.dependency("smithers_zig", .{ .target = target, .optimize = optimize }).module("smithers");
    const test_step = b.step("test", "Run the projection unit tests");
    inline for (.{ "fleet", "fixture" }) |name| {
        const root = b.createModule(.{
            .root_source_file = b.path("src/" ++ name ++ ".zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "smithers", .module = smithers }},
        });
        b.installArtifact(b.addExecutable(.{ .name = name, .root_module = root }));
        if (comptime std.mem.eql(u8, name, "fleet"))
            test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = root })).step);
    }
}
