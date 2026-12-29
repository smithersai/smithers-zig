const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const library = b.addModule("smithers", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const benchmark = b.addExecutable(.{
        .name = "bench-canonical",
        .root_module = b.createModule(.{
            .root_source_file = b.path("examples/bench-canonical.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    benchmark.root_module.addImport("smithers", library);
    b.step("bench", "Benchmark canonical JSON parsing and serialization").dependOn(&b.addRunArtifact(benchmark).step);
    const tests = b.addTest(.{ .root_module = library });
    const run = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run Smithers tests");
    test_step.dependOn(&run.step);
    const inventory = b.addTest(.{
        .name = "smithers-unit-inventory",
        .root_module = library,
        .test_runner = .{ .path = b.path("test/unit_inventory.zig"), .mode = .simple },
    });
    const inventory_run = b.addRunArtifact(inventory);
    inventory_run.addDirectoryArg(b.path("src"));
    const inventory_step = b.step("test-inventory", "Check that inline tests register in the compiled suite");
    inventory_step.dependOn(&inventory_run.step);
    // A misdirected inventory must not pass merely because the binary contains tests.
    const empty = b.addWriteFiles();
    _ = empty.add("source.zig", "const marker = true;\n");
    const reject_empty = b.addRunArtifact(inventory);
    reject_empty.addDirectoryArg(empty.getDirectory());
    reject_empty.expectExitCode(1);
    reject_empty.expectStdErrMatch("EmptyUnitInventory");
    inventory_step.dependOn(&reject_empty.step);
    addLeanVerification(b, target, optimize, library);
    const z3 = b.option([]const u8, "z3", "Z3 for checking SMT-LIB proofs") orelse "z3";
    const verify_smt = b.step("verify-smt", "Check graph, host, journal and PostgreSQL transitions in Z3");
    const transitions = b.addSystemCommand(&.{ z3, "-T:30", "-smt2" });
    transitions.addFileArg(b.path("verify/smt/bounded_transitions.smt2"));
    transitions.expectStdOutEqual("code-mode ordinal\nunsat\njournal reservation floors\nunsat\npostgres lease generation\nunsat\n");
    verify_smt.dependOn(&transitions.step);
    const capacity = b.addSystemCommand(&.{ z3, "-T:30", "-smt2" });
    capacity.addFileArg(b.path("verify/smt/lossy_capacity.smt2"));
    capacity.expectStdOutEqual("unsat\n");
    verify_smt.dependOn(&capacity.step);
    const captions = b.addSystemCommand(&.{ z3, "-T:30", "-smt2" });
    captions.addFileArg(b.path("verify/smt/graph_labels.smt2"));
    captions.expectStdOutEqual("unsat\nsat\nsat\nunsat\n");
    verify_smt.dependOn(&captions.step);
    const ffi_checks = addFfiTests(b, target, optimize);
    test_step.dependOn(ffi_checks.run);
    const sqlite_library = b.option([]const u8, "sqlite-library", "Absolute path to a trusted SQLite library for integration tests");
    if (sqlite_library) |path| {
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
    const postgres_library = b.option([]const u8, "postgres-library", "Trusted libpq for integration tests");
    const postgres_socket = b.option([]const u8, "postgres-fixture-socket", "Private Unix socket directory of an isolated PostgreSQL test cluster");
    const postgres_port = b.option(u16, "postgres-fixture-port", "Socket port of an isolated PostgreSQL test cluster") orelse 5432;
    const postgres_tls = b.option([]const u8, "postgres-fixture-cert-dir", "Certificate directory for the isolated PostgreSQL loopback TLS fixture");
    if (postgres_library != null and postgres_socket != null) {
        const options = b.addOptions();
        options.addOption([]const u8, "library", postgres_library.?);
        options.addOption([]const u8, "directory", postgres_socket.?);
        options.addOption(u16, "port", postgres_port);
        options.addOption(?[]const u8, "sqlite_library", sqlite_library);
        options.addOption(?[]const u8, "cert_directory", postgres_tls);
        const postgres_tests = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path("test/postgres.zig"),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
                .imports = &.{
                    .{ .name = "smithers", .module = library },
                    .{ .name = "postgres_options", .module = options.createModule() },
                },
            }),
        });
        b.step("test-postgres", "Verify the native driver in an isolated PostgreSQL fixture").dependOn(&b.addRunArtifact(postgres_tests).step);
    }
    const sandbox_zig = b.option([]const u8, "codemode-zig-root", "Zig distribution for sandbox integration tests");
    const bubblewrap = b.option([]const u8, "codemode-bubblewrap", "Bubblewrap executable for sandbox integration tests");
    if (sandbox_zig != null and bubblewrap != null) {
        const options = b.addOptions();
        options.addOption([]const u8, "zig_root", sandbox_zig.?);
        options.addOption([]const u8, "bubblewrap", bubblewrap.?);
        options.addOption(?[]const u8, "sqlite_library", sqlite_library);
        const probe_fixture = b.addExecutable(.{
            .name = "harness-version-fixture",
            .root_module = b.createModule(.{
                .root_source_file = b.path("test/harness_version_fixture.zig"),
                .target = b.resolveTargetQuery(.{ .cpu_arch = target.result.cpu.arch, .os_tag = .linux, .abi = .musl }),
                .optimize = .ReleaseSmall,
            }),
        });
        options.addOptionPath("probe_fixture", probe_fixture.getEmittedBin());
        const sandbox_tests = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path("test/codemode.zig"),
                .target = target,
                .optimize = optimize,
                .link_libc = sqlite_library != null,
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
    addNpmPackage(b, cli, target);
    const run_logs_tests = b.addTest(.{
        .name = "run-logs",
        .root_module = b.createModule(.{
            .root_source_file = b.path("test/run_logs.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = cli.root_module.link_libc,
            .imports = &.{
                .{ .name = "smithers", .module = library },
                .{ .name = "run_logs", .module = b.createModule(.{
                    .root_source_file = b.path("src/cli/run_logs.zig"),
                    .target = target,
                    .optimize = optimize,
                    .imports = &.{.{ .name = "smithers", .module = library }},
                }) },
            },
        }),
    });
    test_step.dependOn(&b.addRunArtifact(run_logs_tests).step);
    if (sqlite_library) |path| {
        const test_cli = b.step("test-cli", "Run the installed CLI against disposable databases and loopback services");
        const executable: std.Build.LazyPath = .{ .relative = .{
            .base = .install_bin,
            .sub_path = if (target.result.os.tag == .windows) "smithers-zig.exe" else "smithers-zig",
        } };
        const scripts = [_][]const u8{
            "test/alerts_cli.py",
            "test/disaster_recovery_cli.py",
            "test/doctor_cli.py",
            "test/evaluation_cli.py",
            "test/flow_list_cli.py",
            "test/project_gc_cli.py",
            "test/remote_flow_list_cli.py",
            "test/run_logs_cli.py",
            "test/serve_action_fact_watch_cli.py",
            "test/serve_cache_cli.py",
            "test/target_cli.py",
        };
        for (scripts) |script| addCliTest(b, test_cli, executable, path, script, &.{});
        if (b.option([]const u8, "smithers-packages", "Absolute path to a node_modules directory with @smthrs/build-cli and @smthrs/artifacts")) |packages| {
            const command = b.addSystemCommand(&.{"node"});
            command.addFileArg(b.path("test/serve_cache_client.mjs"));
            command.addFileArg2(executable, .{ .make_absolute = true });
            command.addArgs(&.{ path, packages });
            _ = command.addOutputDirectoryArg2("serve-cache-client", .{});
            command.has_side_effects = true;
            command.step.dependOn(b.getInstallStep());
            b.step("test-cache-client", "Run the published Smithers cache clients against serve-cache").dependOn(&command.step);
        }
        if (sandbox_zig != null and bubblewrap != null) {
            const test_cli_sandbox = b.step("test-cli-sandbox", "Run installed eval and gateway workflows through Zig Code Mode");
            const sandbox = [_][]const u8{ sandbox_zig.?, bubblewrap.? };
            addCliTest(b, test_cli_sandbox, executable, path, "test/evaluation_sandbox_cli.py", &sandbox);
            addCliTest(b, test_cli_sandbox, executable, path, "test/serve_markdown_cli.py", &sandbox);
        }
    }
    const seat = b.addExecutable(.{
        .name = "smithers-terminal-seat",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/terminal_seat_main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = target.result.os.tag == .linux or target.result.os.tag == .macos,
        }),
    });
    const install_seat = b.addInstallArtifact(seat, .{});
    b.step("terminal-seat", "Build the opt-in loopback terminal seat").dependOn(&install_seat.step);
    const suffix = if (target.result.os.tag == .windows) ".exe" else "";
    inline for (.{ "smthrs", "smithers" }) |alias| {
        const installed = b.addInstallArtifact(cli, .{ .dest_sub_path = b.fmt("{s}{s}", .{ alias, suffix }) });
        b.getInstallStep().dependOn(&installed.step);
    }
    const check = b.step("check", "Check formatting and compile the tests");
    check.dependOn(&tests.step);
    check.dependOn(ffi_checks.compile);
    check.dependOn(&cli.step);
    check.dependOn(&b.addFmt(.{ .paths = &.{ b.path("build.zig"), b.path("src"), b.path("test"), b.path("ffi"), b.path("npm") }, .check = true }).step);
    const test_fuzz = b.step("test-fuzz", "Replay test seeds or run the native coverage-guided fuzzers");
    const partition_locks = b.createModule(.{ .root_source_file = b.path("src/database/partition_locks.zig"), .target = target, .optimize = optimize });
    const suites = [_]struct { name: []const u8, file: []const u8, filters: []const []const u8 = &.{} }{
        .{ .name = "smithers-journal-fuzz", .file = "test/fuzz/journal.zig" },
        .{ .name = "smithers-journal-policy-fuzz", .file = "test/fuzz/policy.zig" },
        .{ .name = "smithers-journal-reservation-fuzz", .file = "test/fuzz/reservations.zig" },
        .{ .name = "smithers-partition-lock-fuzz", .file = "test/fuzz/partition_locks.zig" },
        .{ .name = "smithers-codemode-trace-fuzz", .file = "test/fuzz/codemode_frames.zig", .filters = &.{"frame traces match"} },
        .{ .name = "smithers-codemode-byte-fuzz", .file = "test/fuzz/codemode_frames.zig", .filters = &.{"arbitrary Code Mode frames"} },
        .{ .name = "smithers-testing-assertions-fuzz", .file = "test/fuzz/testing_assertions.zig" },
        .{ .name = "smithers-canonical-fuzz", .file = "test/fuzz/canonical.zig" },
        .{ .name = "smithers-projections-fuzz", .file = "test/fuzz/projections.zig" },
        .{ .name = "smithers-idna-fuzz", .file = "test/fuzz/idna.zig" },
    };
    for (suites) |suite| {
        const fuzz = b.addTest(.{
            .name = suite.name,
            .filters = suite.filters,
            .root_module = b.createModule(.{
                .root_source_file = b.path(suite.file),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "smithers", .module = library },
                    .{ .name = "partition_locks", .module = partition_locks },
                },
            }),
            .use_llvm = true,
        });
        check.dependOn(&fuzz.step);
        test_fuzz.dependOn(&b.addRunArtifact(fuzz).step);
    }
}

fn addNpmPackage(b: *std.Build, cli: *std.Build.Step.Compile, target: std.Build.ResolvedTarget) void {
    const platform = switch (target.result.os.tag) {
        .linux => "linux",
        .macos => "darwin",
        else => return,
    };
    const cpu = switch (target.result.cpu.arch) {
        .x86_64 => "x64",
        .aarch64 => "arm64",
        else => return,
    };
    const version = @import("build.zig.zon").version;
    const root = "npm/smthrs";
    const executables = "./smthrs.mjs";
    const files = b.addWriteFiles();
    const manifest = std.json.Stringify.valueAlloc(b.allocator, .{
        .name = "smthrs",
        .version = version,
        .private = true,
        .description = "Migration notice and native CLI for the Smithers Zig experiment",
        .license = "MIT",
        .type = "module",
        .sideEffects = true,
        .os = .{platform},
        .cpu = .{cpu},
        .engines = .{ .node = ">=22.19.0" },
        .bin = .{ .smthrs = executables, .smithers = executables },
        .exports = .{ .@"." = .{
            .import = .{ .types = "./index.d.ts", .default = "./index.mjs" },
            .require = .{ .types = "./index.d.cts", .default = "./index.cjs" },
        } },
        .files = .{ "bin", "index.cjs", "index.mjs", "index.d.ts", "index.d.cts", "notice.wasm", "smthrs.mjs" },
    }, .{ .whitespace = .indent_2 }) catch @panic("out of memory building the npm manifest");
    const package = b.addSystemCommand(&.{ "npm", "pack", "--offline", "--ignore-scripts", "--pack-destination" });
    package.addFileArg2(.{ .relative = .{ .base = .install_prefix, .sub_path = "npm" } }, .{ .make_absolute = true });
    package.addFileArg2(.{ .relative = .{ .base = .install_prefix, .sub_path = root } }, .{ .make_absolute = true });
    package.step.dependOn(&b.addInstallFileWithDir(files.add("package.json", manifest), .prefix, root ++ "/package.json").step);
    for ([_][]const u8{ "index.cjs", "index.mjs", "index.d.ts", "smthrs.mjs" }) |file| {
        package.step.dependOn(&b.addInstallFileWithDir(b.path(b.fmt("npm/{s}", .{file})), .prefix, b.fmt("{s}/{s}", .{ root, file })).step);
    }
    package.step.dependOn(&b.addInstallFileWithDir(b.path("npm/index.d.ts"), .prefix, root ++ "/index.d.cts").step);
    package.step.dependOn(&b.addInstallFileWithDir(b.path("LICENSE"), .prefix, root ++ "/LICENSE").step);
    package.step.dependOn(&b.addInstallArtifact(cli, .{ .dest_dir = .{ .override = .{ .custom = root ++ "/bin" } } }).step);

    const wasm = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .freestanding });
    const deprecation = b.createModule(.{ .root_source_file = b.path("src/deprecation.zig"), .target = wasm, .optimize = .ReleaseSmall });
    const notice = b.addExecutable(.{
        .name = "notice",
        .root_module = b.createModule(.{
            .root_source_file = b.path("npm/migration_notice.zig"),
            .target = wasm,
            .optimize = .ReleaseSmall,
            .imports = &.{.{ .name = "deprecation", .module = deprecation }},
        }),
    });
    notice.entry = .disabled;
    notice.rdynamic = true;
    notice.export_memory = true;
    package.step.dependOn(&b.addInstallArtifact(notice, .{ .dest_dir = .{ .override = .{ .custom = root } } }).step);
    b.step("package-npm", "Pack the local Smithers migration notice and native CLI").dependOn(&package.step);

    const smoke = b.addSystemCommand(&.{"node"});
    smoke.addFileArg(b.path("test/npm_install.mjs"));
    smoke.addFileArg2(.{ .relative = .{ .base = .install_prefix, .sub_path = b.fmt("npm/smthrs-{s}.tgz", .{version}) } }, .{ .make_absolute = true });
    smoke.addArg(version);
    smoke.step.dependOn(&package.step);
    const launcher = b.addSystemCommand(&.{"node"});
    launcher.addFileArg(b.path("test/npm_launcher.mjs"));
    launcher.addFileArg(b.path("npm/smthrs.mjs"));
    const test_npm = b.step("test-npm", "Verify both npm import conditions, the packed CLI aliases and launcher exit statuses");
    test_npm.dependOn(&smoke.step);
    test_npm.dependOn(&launcher.step);
}

fn addCliTest(b: *std.Build, step: *std.Build.Step, executable: std.Build.LazyPath, sqlite_library: []const u8, script: []const u8, extra: []const []const u8) void {
    const command = b.addSystemCommand(&.{"python3"});
    command.setCwd(b.path("."));
    command.addFileArg(b.path(script));
    command.addFileArg2(executable, .{ .make_absolute = true });
    command.addArg(sqlite_library);
    command.addArgs(extra);
    command.step.dependOn(b.getInstallStep());
    step.dependOn(&command.step);
}

fn addLeanVerification(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, library: *std.Build.Module) void {
    const lean = b.option([]const u8, "lean", "Pinned Lean 4.35.0 executable") orelse "lean";
    const verify = b.addSystemCommand(&.{ lean, "-DwarningAsError=true", "--run" });
    verify.setCwd(b.path("verify/lean"));
    verify.addFileArg(b.path("verify/lean/JournalCursor.lean"));
    const reservations = b.addSystemCommand(&.{ lean, "-DwarningAsError=true", "--run" });
    reservations.setCwd(b.path("verify/lean"));
    reservations.addFileArg(b.path("verify/lean/JournalReservation.lean"));
    const partitions = b.addSystemCommand(&.{ lean, "-DwarningAsError=true", "--run" });
    partitions.setCwd(b.path("verify/lean"));
    partitions.addFileArg(b.path("verify/lean/PartitionLocks.lean"));
    const canonical_vectors = b.addSystemCommand(&.{"python3"});
    canonical_vectors.addFileArg(b.path("verify/lean/canonical/run.py"));
    canonical_vectors.addFileArg(b.findProgramLazy(.{ .names = &.{lean} }));
    canonical_vectors.addFileInput(b.path("verify/lean/lean-toolchain"));
    canonical_vectors.addFileArg(b.path("verify/lean/canonical/Vectors.lean"));
    for ([_][]const u8{
        "verify/lean/canonical/CanonicalSpec/Basic.lean",
        "verify/lean/canonical/CanonicalSpec/Canonical.lean",
        "verify/lean/canonical/CanonicalSpec/Bounded.lean",
        "verify/lean/canonical/CanonicalSpec/Theorems.lean",
        "verify/lean/canonical/CanonicalSpec.lean",
    }) |source| canonical_vectors.addFileArg(b.path(source));

    const model = b.createModule(.{ .root_source_file = b.path("src/journal/model.zig"), .target = target, .optimize = optimize });
    const tests = b.addTest(.{
        .name = "smithers-lean-diff",
        .root_module = b.createModule(.{
            .root_source_file = b.path("test/journal_lean_diff.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "journal_model", .module = model }},
        }),
    });
    tests.root_module.addAnonymousImport("lean_vectors", .{ .root_source_file = verify.captureStdOut(.{}) });
    const reservation_tests = b.addTest(.{
        .name = "smithers-lean-reservation-diff",
        .root_module = b.createModule(.{
            .root_source_file = b.path("test/journal_reservation_lean_diff.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "smithers", .module = library }},
        }),
    });
    reservation_tests.root_module.addAnonymousImport("lean_reservations", .{ .root_source_file = reservations.captureStdOut(.{}) });
    const locks = b.createModule(.{ .root_source_file = b.path("src/database/partition_locks.zig"), .target = target, .optimize = optimize });
    const partition_tests = b.addTest(.{
        .name = "smithers-lean-partition-diff",
        .root_module = b.createModule(.{
            .root_source_file = b.path("test/partition_locks_lean_diff.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "partition_locks", .module = locks }},
        }),
    });
    partition_tests.root_module.addAnonymousImport("lean_partitions", .{ .root_source_file = partitions.captureStdOut(.{}) });
    const canonical_tests = b.addTest(.{
        .name = "smithers-lean-canonical-diff",
        .root_module = b.createModule(.{
            .root_source_file = b.path("test/canonical_lean_diff.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "smithers", .module = library }},
        }),
    });
    canonical_tests.root_module.addAnonymousImport("lean_canonical", .{ .root_source_file = canonical_vectors.captureStdOut(.{}) });
    const step = b.step("verify-lean", "Audit Lean proofs and compare native journal, database and canonical JSON invariants");
    step.dependOn(&b.addRunArtifact(tests).step);
    step.dependOn(&b.addRunArtifact(reservation_tests).step);
    step.dependOn(&b.addRunArtifact(partition_tests).step);
    step.dependOn(&b.addRunArtifact(canonical_tests).step);
}

const FfiChecks = struct { run: *std.Build.Step, compile: *std.Build.Step };

fn addFfiTests(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode) FfiChecks {
    const lines = b.createModule(.{
        .root_source_file = b.path("src/jj_wasm/lines.zig"),
        .target = target,
        .optimize = optimize,
    });
    const ffi = b.addModule("smithers_ffi", .{
        .root_source_file = b.path("ffi/src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "smithers_status_lines", .module = lines }},
    });
    const tests = b.addTest(.{ .name = "smithers-ffi", .root_module = ffi });
    const run = b.step("test-ffi", "Run native FFI contract and linkage tests");
    run.dependOn(&b.addRunArtifact(tests).step);
    const os = target.result.os.tag;
    if (os == .linux or os == .macos) {
        const fixture = b.addLibrary(.{
            .name = "smithers-status-fixture",
            .linkage = .dynamic,
            .root_module = b.createModule(.{
                .root_source_file = b.path("ffi/test/status_library.zig"),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
                .imports = &.{.{ .name = "smithers_ffi", .module = ffi }},
            }),
        });
        const smoke = b.addExecutable(.{
            .name = "smithers-status-smoke",
            .root_module = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true }),
        });
        smoke.root_module.addCSourceFile(.{ .file = b.path("ffi/test/status_smoke.c"), .flags = &.{"-std=c11"} });
        smoke.root_module.addIncludePath(b.path("ffi"));
        smoke.root_module.linkLibrary(fixture);
        run.dependOn(&b.addRunArtifact(smoke).step);
    }
    return .{ .run = run, .compile = &tests.step };
}
