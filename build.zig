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
    if (b.option([]const u8, "sqlite-library", "Absolute path to a trusted SQLite library for integration tests")) |path| {
        const options = b.addOptions();
        options.addOption([]const u8, "path", path);
        const sqlite_tests = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path("test/sqlite.zig"),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
                .imports = &.{
                    .{ .name = "smithers", .module = library },
                    .{ .name = "sqlite_options", .module = options.createModule() },
                },
            }),
        });
        b.step("test-sqlite", "Run the native SQLite integration tests").dependOn(&b.addRunArtifact(sqlite_tests).step);
    }
    const sandbox_zig = b.option([]const u8, "codemode-zig-root", "Zig distribution for sandbox integration tests");
    const bubblewrap = b.option([]const u8, "codemode-bubblewrap", "Bubblewrap executable for sandbox integration tests");
    if (sandbox_zig != null and bubblewrap != null) {
        const options = b.addOptions();
        options.addOption([]const u8, "zig_root", sandbox_zig.?);
        options.addOption([]const u8, "bubblewrap", bubblewrap.?);
        const sandbox_tests = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path("test/codemode.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "smithers", .module = library },
                    .{ .name = "sandbox_options", .module = options.createModule() },
                },
            }),
        });
        b.step("test-codemode", "Verify native sandbox execution").dependOn(&b.addRunArtifact(sandbox_tests).step);
    }
    if (b.option([]const u8, "jj-executable", "Absolute path to a trusted Jujutsu executable for integration tests")) |path| {
        const options = b.addOptions();
        options.addOption([]const u8, "path", path);
        const jj_tests = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path("test/jj.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "smithers", .module = library },
                    .{ .name = "jj_options", .module = options.createModule() },
                },
            }),
        });
        b.step("test-jj", "Run the Jujutsu integration tests").dependOn(&b.addRunArtifact(jj_tests).step);
    }
    const cli_info = b.addOptions();
    cli_info.addOption([]const u8, "version", @import("build.zig.zon").version);
    const cli = b.addExecutable(.{
        .name = "smithers-zig",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = target.result.os.tag == .linux or target.result.os.tag == .macos,
            .imports = &.{ .{ .name = "smithers", .module = library }, .{ .name = "build_info", .module = cli_info.createModule() } },
        }),
    });
    b.installArtifact(cli);
    const suffix = if (target.result.os.tag == .windows) ".exe" else "";
    inline for (.{ "smthrs", "smithers" }) |alias| {
        const installed = b.addInstallArtifact(cli, .{ .dest_sub_path = b.fmt("{s}{s}", .{ alias, suffix }) });
        b.getInstallStep().dependOn(&installed.step);
    }
    const check = b.step("check", "Check formatting and compile the tests");
    check.dependOn(&tests.step);
    check.dependOn(&cli.step);
    check.dependOn(&b.addFmt(.{ .paths = &.{ b.path("build.zig"), b.path("src"), b.path("test") }, .check = true }).step);
}
