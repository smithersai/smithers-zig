//! Conventional package declarations from BuildAndCheckTypeScriptPackage.
const std = @import("std");
const targets = @import("../targets.zig");
const build = @import("../build.zig");
const model = @import("model.zig");
const workspace = @import("workspace.zig");
const Error = model.Error;
const Input = model.Input;
const Allocator = std.mem.Allocator;

pub const Toolchain = struct {
    manager: build.PackageManager.Name,
    runtime: build.Runtime.Name,
};

pub const Context = struct {
    workspace: ?struct { snapshot: *const workspace.Snapshot, filesystem: workspace.Files } = null,
    toolchain: ?Toolchain = null,
};

pub const Host = enum { linux, darwin, win32 };
pub const Environment = struct { name: []const u8, value: []const u8 };
pub const Part = struct { name: []const u8, config: []const u8 };
pub const Example = struct { page: []const u8, example: []const u8, @"test": []const u8 };
pub const Config = union(enum) { inherited, disabled, file: []const u8 };

pub const Options = struct {
    cwd: []const u8,
    package_manager: ?Toolchain = null,
    dependencies: []const targets.Dependency = &.{},
    reads: ?[]const targets.Dependency = null,
    sources: Input = .{ .glob = .{ .pattern = "src/**/*.{ts,vibe}" } },
    entry: []const u8 = "src/index.ts",
    tests: Input = .{ .glob = .{ .pattern = "test/**/*.test.{ts,vibe}" } },
    test_sources: Input = .{ .glob = .{ .pattern = "test/**/*.{ts,vibe}" } },
    test_data: []const []const u8 = &.{},
    tsconfig: []const u8 = "tsconfig.json",
    test_tsconfig: []const u8 = "tsconfig.test.json",
    vitest_config: ?[]const u8 = "vitest.config.ts",
    test_program: ?[]const u8 = null,
    test_timeout_ms: u64 = 1_200_000,
    test_tools: []const []const u8 = &.{},
    test_env: []const Environment = &.{},
    test_parts: []const Part = &.{},
    test_hosts: ?[]const Host = null,
    test_deps: []const targets.Dependency = &.{},
    benches: Input = .{ .glob = .{ .pattern = "test/**/*.bench.{ts,vibe}" } },
    bench_config: Config = .inherited,
    bench_environment: []const u8 = "node",
    bench_program: ?[]const u8 = null,
    bench_args: []const []const u8 = &.{},
    bench_timeout_ms: u64 = 600_000,
    bench_tools: []const []const u8 = &.{},
    bench_env: []const Environment = &.{},
    bench_hosts: ?[]const Host = null,
    bench_deps: []const targets.Dependency = &.{},
    bench_data: []const []const u8 = &.{},
    bench_cache: bool = true,
    eslint_configs: []const []const u8 = &.{ "eslint.config.js", "//eslint.jsdoc.js", "//eslint.invariants.js" },
    lint_env: []const Environment = &.{},
    dprint_config: []const u8 = "dprint.json",
    readme: []const u8 = "README.md",
    examples: []const Example = &.{},
    build_program: []const u8 = "scripts/build.mjs",
    build_inputs: []const Input = &.{},
    lint_data: []const Input = &.{},
    circular_script: ?[]const u8 = null,
};

pub const Tools = struct {
    manager: ?build.PackageManager.Name = null,
    runtime: ?build.Runtime.Name = null,
    runtime_requirement: ?[]const u8 = null,
};

pub const Target = struct {
    declaration: targets.Declaration,
    cwd: []const u8 = "",
    toolchain: enum { none, manager, vitest, runtime, bun } = .none,
    manager_override: ?Toolchain = null,
    sources: []const Input = &.{},
    data: []const Input = &.{},
    suite: ?Input = null,
    program: ?[]const u8 = null,
    program_args: []const []const u8 = &.{},
    entry: ?[]const u8 = null,
    configs: []const []const u8 = &.{},
    outputs: []const []const u8 = &.{},
    environment: []const Environment = &.{},
    environment_name: ?[]const u8 = null,
    tools: []const []const u8 = &.{},
    timeout_ms: ?u64 = null,
    max_warnings: ?u32 = null,
    fix: ?bool = null,
    cacheable: ?bool = null,
    coverage: ?bool = null,
    pass_with_no_tests: ?bool = null,
    build_mode: ?bool = null,
    incremental: ?bool = null,
    examples: []const Example = &.{},

    /// Workspace tools stay late-bound unless authoring set an explicit override.
    pub fn resolveTools(target: Target, context: Context) Tools {
        const manager = target.manager_override orelse context.toolchain;
        return switch (target.toolchain) {
            .none => .{},
            .manager => .{ .manager = if (manager) |value| value.manager else null },
            .vitest => .{
                .manager = if (manager) |value| value.manager else null,
                .runtime = if (context.toolchain) |value| value.runtime else if (manager) |value| value.runtime else null,
            },
            .runtime => .{ .runtime = if (manager) |value| value.runtime else null },
            .bun => .{
                .manager = if (context.toolchain) |value| value.manager else null,
                .runtime = .bun,
                .runtime_requirement = ">=1.4.0",
            },
        };
    }
};

pub const PackageTargets = struct {
    arena: std.heap.ArenaAllocator,
    targets_: []const Target,
    graph: targets.Package,

    pub fn deinit(package: *PackageTargets) void {
        package.arena.deinit();
        package.* = undefined;
    }

    pub fn get(package: *const PackageTargets, name: []const u8) ?*const Target {
        for (package.targets_) |*target| {
            if (std.mem.eql(u8, name, target.declaration.name)) return target;
        }
        return null;
    }
};

const build_files = [_]Input{
    .{ .file = "//packages/repo-targets/scripts/build-library.mjs" },
    .{ .file = "//packages/repo-targets/scripts/private-effect-adapters.mjs" },
    .{ .file = "//packages/repo-targets/package.json" },
    .{ .file = "//packages/smithers/scripts/compile-commonjs.mjs" },
    .{ .file = "//packages/repo-targets/contracts/check-single-effect-version.mjs" },
};
const check_files = [_]Input{
    .{ .file = "//packages/repo-targets/test-utils/test-schemas.ts" },
    .{ .file = "//packages/smithers/flows/database/src/TestSchemas.ts" },
    .{ .file = "//packages/repo-targets/test-utils/effect-property.mjs" },
    .{ .file = "//packages/repo-targets/test-utils/effect-property.d.mts" },
    .{ .file = "//packages/repo-targets/test-utils/vitest-root-temp.d.mts" },
};
const test_files = [_]Input{
    .{ .file = "//packages/repo-targets/test-utils/effect-property.mjs" },
    .{ .file = "//packages/repo-targets/test-utils/coverage-teardown.mjs" },
    .{ .file = "//packages/repo-targets/test-utils/test-process-environment.mjs" },
    .{ .file = "//packages/repo-targets/test-utils/test-schemas.ts" },
    .{ .file = "//packages/smithers/flows/database/src/TestSchemas.ts" },
    .{ .file = "//packages/repo-targets/test-utils/vitest-root-temp.mjs" },
    .{ .file = "//packages/repo-targets/test-utils/effect-property.d.mts" },
};
const circular_files = [_]Input{
    .{ .file = "//packages/repo-targets/src/ImportAnalysis.ts" },
    .{ .file = "//packages/repo-targets/scripts/workspace-packages.mjs" },
};
const day_ms = 24 * 60 * 60 * 1000;

pub fn declare(allocator: Allocator, io: std.Io, context: Context, options: Options) Error!PackageTargets {
    try io.checkCancel();
    if (options.test_timeout_ms == 0 or options.test_timeout_ms > day_ms or
        options.bench_timeout_ms == 0 or options.bench_timeout_ms > day_ms or options.eslint_configs.len == 0)
        return error.InvalidTargetOptions;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    errdefer memory.deinit();
    const arena = memory.allocator();
    const cwd = try model.directory(arena, options.cwd);
    var builder: Builder = .{ .arena = arena, .cwd = cwd, .manager = options.package_manager };
    const reads = try builder.inheritedReads(allocator, io, context, options.reads);
    const deps = try std.mem.concat(arena, targets.Dependency, &.{ options.dependencies, reads });
    const lib_dep = [_]targets.Dependency{.{ .pattern = ":lib" }};
    const base_deps = try std.mem.concat(arena, targets.Dependency, &.{ &lib_dep, deps });
    const test_deps = try std.mem.concat(arena, targets.Dependency, &.{ base_deps, options.test_deps });
    const bench_deps = try std.mem.concat(arena, targets.Dependency, &.{ reads, options.bench_deps });
    const test_data = try globInputs(arena, options.test_data);
    const bench_data = try globInputs(arena, options.bench_data);
    const tsconfig: Input = .{ .file = options.tsconfig };
    const test_tsconfig: Input = .{ .file = options.test_tsconfig };

    try builder.add(.{
        .declaration = declaration("lib", "TsBuild", &.{.build}, deps),
        .toolchain = .manager,
        .sources = try concatInputs(arena, &.{ &.{options.sources}, &build_files, options.build_inputs }),
        .program = options.build_program,
        .entry = options.entry,
        .configs = &.{options.tsconfig},
        .outputs = &.{ "dist/esm", "dist/cjs" },
    });
    try builder.add(.{
        .declaration = declaration("check", "Typecheck", &.{.build}, base_deps),
        .toolchain = .manager,
        .sources = try concatInputs(arena, &.{
            &.{ options.sources, options.test_sources, .{ .glob = .{ .pattern = "test/**/*.json", .allow_empty = true } }, tsconfig },
            &check_files,
        }),
        .configs = &.{options.test_tsconfig},
        .build_mode = false,
        .incremental = false,
    });

    const suite_sources = try concatInputs(arena, &.{
        &.{ options.sources, options.test_sources, tsconfig, test_tsconfig }, &test_files, test_data,
    });
    const test_hosts = try hosts(arena, options.test_hosts);
    const default_test = Target{
        .declaration = declaration("test", "Vitest", &.{.@"test"}, test_deps),
        .toolchain = .vitest,
        .sources = suite_sources,
        .suite = options.tests,
        .configs = try singleConfig(arena, options.vitest_config),
        .environment_name = "node",
        .environment = options.test_env,
        .tools = options.test_tools,
        .timeout_ms = options.test_timeout_ms,
        .pass_with_no_tests = false,
    };
    const parts = try arena.alloc(targets.Dependency, options.test_parts.len);
    for (options.test_parts, parts) |part, *edge| {
        var test_part = default_test;
        test_part.declaration.name = part.name;
        test_part.declaration.hosts = test_hosts;
        test_part.configs = try singleConfig(arena, part.config);
        try builder.add(test_part);
        edge.* = .{ .pattern = try std.mem.concat(arena, u8, &.{ ":", part.name }) };
    }

    var runner = default_test;
    runner.declaration.hosts = test_hosts;
    if (options.test_program) |program| {
        runner.declaration = declaration("test", "NodeTest", &.{.@"test"}, base_deps);
        runner.declaration.hosts = test_hosts;
        runner.toolchain = .runtime;
        runner.program = program;
        runner.suite = null;
        runner.sources = try concatInputs(arena, &.{
            &.{ options.sources, options.test_sources, tsconfig, test_tsconfig, .{ .file = "package.json" } },
            if (options.vitest_config) |config| &.{.{ .file = config }} else &.{},
            &test_files,
            test_data,
        });
        runner.configs = &.{};
        runner.tools = &.{};
        runner.environment_name = null;
        runner.pass_with_no_tests = null;
    } else if (parts.len > 0) {
        runner = .{ .declaration = declaration("test", "Suite", &.{.@"test"}, parts) };
        runner.declaration.exclusive = true;
        runner.cacheable = false;
    }
    try builder.add(runner);

    var bun = default_test;
    bun.declaration.name = "bunTest";
    bun.toolchain = .bun;
    bun.timeout_ms = 1_200_000;
    bun.environment = &.{};
    bun.tools = &.{};
    bun.coverage = false;
    try builder.add(bun);

    const bench_config = switch (options.bench_config) {
        .inherited => options.vitest_config,
        .disabled => null,
        .file => |file| file,
    };
    var bench: Target = .{
        .declaration = declaration("bench", "VitestBench", &.{.bench}, bench_deps),
        .toolchain = .vitest,
        .sources = try concatInputs(arena, &.{
            &.{ options.sources, options.test_sources, tsconfig, test_tsconfig, .{ .file = "package.json" } }, bench_data,
        }),
        .suite = options.benches,
        .configs = try singleConfig(arena, bench_config),
        .environment_name = options.bench_environment,
        .environment = options.bench_env,
        .tools = options.bench_tools,
        .timeout_ms = options.bench_timeout_ms,
        .cacheable = options.bench_cache,
        .pass_with_no_tests = false,
    };
    bench.declaration.hosts = try hosts(arena, options.bench_hosts);
    if (options.bench_program) |program| {
        bench.declaration.rule = "NodeBench";
        bench.declaration.hosts = null;
        bench.toolchain = .runtime;
        bench.program = program;
        bench.program_args = options.bench_args;
        bench.suite = null;
        bench.configs = &.{};
        bench.environment_name = null;
        bench.tools = &.{};
        bench.pass_with_no_tests = null;
    }
    try builder.add(bench);

    try builder.add(.{
        .declaration = declaration("lint", "EsLint", &.{.lint}, reads),
        .toolchain = .manager,
        .sources = &.{options.sources},
        .data = try concatInputs(arena, &.{ &.{ options.test_sources, tsconfig, test_tsconfig }, options.lint_data }),
        .configs = options.eslint_configs,
        .environment = options.lint_env,
        .max_warnings = 0,
        .fix = false,
        .cacheable = false,
    });
    try builder.add(.{
        .declaration = declaration("fmt", "Dprint", &.{.lint}, &.{}),
        .toolchain = .manager,
        .sources = &.{.{ .glob = .{ .pattern = "**/*", .allow_empty = true } }},
        .configs = &.{options.dprint_config},
        .fix = false,
        .cacheable = false,
    });
    const docs_edges = [_]targets.Dependency{ .{ .pattern = ":check" }, .{ .pattern = ":test" } };
    try builder.add(.{
        .declaration = declaration("docs", "DocsParity", &.{.docs}, if (options.examples.len == 0) &.{} else &docs_edges),
        .sources = &.{.{ .file = options.readme }},
        .examples = options.examples,
        .cacheable = true,
    });
    try builder.add(.{
        .declaration = declaration("circular", "NodeTest", &.{.@"test"}, &.{}),
        .toolchain = .runtime,
        .program = options.circular_script orelse "//packages/repo-targets/scripts/circular.mjs",
        .sources = try concatInputs(arena, &.{
            &.{ options.sources, .{ .file = "tsconfig.json" } },
            if (options.circular_script == null) &circular_files else &.{},
        }),
        .cacheable = false,
    });
    try builder.add(.{
        .declaration = declaration("docsFiles", "Filegroup", &.{}, &.{}),
        .sources = &.{ .{ .glob = .{ .pattern = "docs/**/*.md" } }, .{ .file = options.readme }, .{ .file = "package.json" } },
        .cacheable = true,
    });
    const found = builder.items.items;
    const graph = try arena.alloc(targets.Declaration, found.len);
    for (found, graph) |target, *registered| registered.* = target.declaration;
    return .{ .arena = memory, .targets_ = found, .graph = .{ .path = cwd, .targets = graph } };
}

const Builder = struct {
    arena: Allocator,
    cwd: []const u8,
    manager: ?Toolchain,
    items: std.ArrayList(Target) = .empty,
    names: std.StringHashMapUnmanaged(void) = .empty,

    fn inheritedReads(
        builder: *Builder,
        allocator: Allocator,
        io: std.Io,
        context: Context,
        declared: ?[]const targets.Dependency,
    ) Error![]const targets.Dependency {
        if (declared) |reads| return reads;
        const provided = context.workspace orelse return &.{};
        var reached = (try workspace.reached(allocator, io, provided.filesystem, provided.snapshot, .{ .cwd = builder.cwd })) orelse return &.{};
        defer reached.deinit();
        const reads = try builder.arena.alloc(targets.Dependency, reached.groups.len);
        for (reached.groups, reads) |group, *dependency| {
            try builder.append(.{
                .declaration = declaration(group.name, "Filegroup", &.{}, &.{}),
                .cwd = group.cwd,
                .sources = group.inputs,
                .cacheable = true,
            });
            dependency.* = .{ .pattern = try std.mem.concat(builder.arena, u8, &.{ ":", group.name }) };
        }
        return reads;
    }

    fn add(builder: *Builder, target: Target) Error!void {
        var copy = target;
        copy.cwd = builder.cwd;
        if (target.toolchain != .none and target.toolchain != .bun) copy.manager_override = builder.manager;
        return builder.append(copy);
    }

    fn append(builder: *Builder, target: Target) Error!void {
        const arena = builder.arena;
        if (!targets.label.validKey(target.declaration.name)) return error.InvalidTargetOptions;
        var copy = target;
        copy.declaration.name = try arena.dupe(u8, target.declaration.name);
        if ((try builder.names.getOrPut(arena, copy.declaration.name)).found_existing) return error.InvalidTargetOptions;
        copy.declaration.dependencies = try model.dependencies(arena, target.declaration.dependencies);
        copy.cwd = try arena.dupe(u8, target.cwd);
        copy.sources = try copyInputs(arena, copy.cwd, target.sources);
        copy.data = try copyInputs(arena, copy.cwd, target.data);
        if (target.suite) |suite| copy.suite = try suite.copy(arena, copy.cwd);
        if (target.program) |program| copy.program = try copyPath(arena, copy.cwd, program);
        if (target.entry) |entry| copy.entry = try copyPath(arena, copy.cwd, entry);
        if (target.environment_name) |name| copy.environment_name = try arena.dupe(u8, name);
        const configs = try arena.alloc([]const u8, target.configs.len);
        for (target.configs, configs) |config, *destination| destination.* = try copyPath(arena, copy.cwd, config);
        copy.configs = configs;
        copy.program_args = try copyText(arena, target.program_args);
        copy.tools = try copyText(arena, target.tools);
        const entries = try arena.alloc(Environment, target.environment.len);
        var names: std.StringHashMapUnmanaged(void) = .empty;
        for (target.environment, entries) |environment, *destination| {
            if (!model.validText(environment.name) or std.mem.findScalar(u8, environment.name, '=') != null)
                return error.InvalidTargetOptions;
            const name = try arena.dupe(u8, environment.name);
            if ((try names.getOrPut(arena, name)).found_existing) return error.InvalidTargetOptions;
            destination.* = .{ .name = name, .value = try arena.dupe(u8, environment.value) };
        }
        copy.environment = entries;
        const examples = try arena.alloc(Example, target.examples.len);
        for (target.examples, examples) |example, *destination| destination.* = .{
            .page = try copyPath(arena, copy.cwd, example.page),
            .example = try copyPath(arena, copy.cwd, example.example),
            .@"test" = try copyPath(arena, copy.cwd, example.@"test"),
        };
        copy.examples = examples;
        try builder.items.append(arena, copy);
    }
};

fn declaration(name: []const u8, rule: []const u8, kinds: []const targets.Kind, deps: []const targets.Dependency) targets.Declaration {
    return .{ .name = name, .rule = rule, .kinds = kinds, .dependencies = deps };
}

fn hosts(arena: Allocator, names: ?[]const Host) Error!?[]const []const u8 {
    const authored = names orelse return null;
    if (authored.len == 0) return error.InvalidTargetOptions;
    const copy = try arena.alloc([]const u8, authored.len);
    for (authored, copy) |name, *destination| destination.* = @tagName(name);
    return copy;
}

fn singleConfig(arena: Allocator, config: ?[]const u8) Error![]const []const u8 {
    const file = config orelse return &.{};
    return arena.dupe([]const u8, &.{file});
}

fn copyInputs(arena: Allocator, cwd: []const u8, inputs: []const Input) Error![]const Input {
    const copy = try arena.alloc(Input, inputs.len);
    for (inputs, copy) |input, *destination| destination.* = try input.copy(arena, cwd);
    return copy;
}

fn copyPath(arena: Allocator, cwd: []const u8, path: []const u8) Error![]const u8 {
    const resolved = try model.resolve(arena, cwd, path);
    defer arena.free(resolved);
    return arena.dupe(u8, path);
}

fn copyText(arena: Allocator, strings: []const []const u8) Error![]const []const u8 {
    const copy = try arena.alloc([]const u8, strings.len);
    for (strings, copy) |string, *destination| destination.* = try arena.dupe(u8, string);
    return copy;
}

fn globInputs(arena: Allocator, patterns: []const []const u8) Error![]const Input {
    const inputs = try arena.alloc(Input, patterns.len);
    for (patterns, inputs) |pattern, *input| input.* = .{ .glob = .{ .pattern = pattern } };
    return inputs;
}

fn concatInputs(arena: Allocator, lists: []const []const Input) Error![]const Input {
    return std.mem.concat(arena, Input, lists);
}
