const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const library = b.addModule("smithers", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const tests = b.addTest(.{ .root_module = library });
    const run = b.addRunArtifact(tests);
    b.step("test", "Run Smithers tests").dependOn(&run.step);
    const cli = b.addExecutable(.{
        .name = "smithers-zig",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "smithers", .module = library }},
        }),
    });
    b.installArtifact(cli);
    const check = b.step("check", "Check formatting and compile the tests");
    check.dependOn(&tests.step);
    check.dependOn(&cli.step);
    check.dependOn(&b.addFmt(.{ .paths = &.{ b.path("build.zig"), b.path("src") }, .check = true }).step);
}
