//! Inert repository review rubrics and workspace-rooted diff declarations.
const std = @import("std");
const targets = @import("../targets.zig");
const model = @import("model.zig");
const Allocator = std.mem.Allocator;
const Error = model.Error;
const Input = model.Input;

pub const default_base = "origin/main";
pub const default_model = "gpt-6-luna";
pub const smithersReviewPrompt = "You are reviewing a diff in \x60smithers\x60, an Effect v4 coding-agent harness written from " ++
    "scratch. Report only violations of the rubric below. Judgment calls that the rubric does not " ++
    "cover are not findings. Prefer no finding over a speculative one.";

pub const Engine = enum { claude, codex };
pub const Severity = enum { warning, @"error" };
pub const Rule = enum { docs_against_code, jsdoc_against_code, tags_migrations_and_keys };

pub const Options = struct {
    cwd: []const u8,
    include: ?[]const Input = null,
    context: ?[]const Input = null,
    dependencies: []const targets.Dependency = &.{},
    base: []const u8 = default_base,
    summary: ?[]const u8 = null,
    featured: bool = false,
    engine: Engine = .codex,
    model: ?[]const u8 = null,
};

pub const Target = struct {
    arena: std.heap.ArenaAllocator,
    cwd: []const u8,
    declaration: targets.Declaration,
    changes: Changes,
    include: []const Input,
    context: []const Input,
    prompt: []const u8 = smithersReviewPrompt,
    rubric: []const u8,
    batch_size: usize,
    fail_on: Severity,
    engine: Engine,
    model: []const u8,
    cacheable: bool = false,

    pub const Changes = struct { base: []const u8, paths: []const []const u8 };

    pub fn deinit(target: *Target) void {
        target.arena.deinit();
        target.* = undefined;
    }
};

pub fn declare(allocator: Allocator, rule: Rule, name: []const u8, options: Options) Error!Target {
    if (!targets.label.validKey(name) or !model.validText(options.base)) return error.InvalidReviewOptions;
    const selected = options.model orelse if (options.engine == .codex) default_model else return error.InvalidReviewOptions;
    if (!model.validText(selected) or std.mem.trim(u8, selected, " \t\r\n").len == 0)
        return error.InvalidReviewOptions;

    const spec = switch (rule) {
        .docs_against_code => docs,
        .jsdoc_against_code => jsdoc,
        .tags_migrations_and_keys => tags,
    };
    var memory: std.heap.ArenaAllocator = .init(allocator);
    errdefer memory.deinit();
    const arena = memory.allocator();
    const cwd = try model.directory(arena, options.cwd);
    const include = try anchor(arena, cwd, options.include orelse spec.include);
    const context = try anchor(arena, cwd, options.context orelse spec.context);
    const paths = try arena.alloc([]const u8, include.len);
    for (paths, include) |*path, input| path.* = input.path()[2..];
    var output: Target = .{
        .arena = undefined,
        .cwd = cwd,
        .declaration = .{
            .name = try arena.dupe(u8, name),
            .rule = "LlmLint",
            .summary = try arena.dupe(u8, options.summary orelse spec.summary),
            .featured = options.featured,
            .kinds = &.{.review},
            .verb_gate = &.{.review},
            .dependencies = try model.dependencies(arena, options.dependencies),
        },
        .changes = .{ .base = try arena.dupe(u8, options.base), .paths = paths },
        .include = include,
        .context = context,
        .rubric = spec.rubric,
        .batch_size = spec.batch,
        .fail_on = spec.fail_on,
        .engine = options.engine,
        .model = try arena.dupe(u8, selected),
    };
    output.arena = memory;
    return output;
}

fn anchor(arena: Allocator, cwd: []const u8, inputs: []const Input) Error![]const Input {
    const anchored = try arena.alloc(Input, inputs.len);
    for (inputs, anchored) |input, *destination| {
        const path = try rooted(arena, cwd, input.path());
        destination.* = switch (input) {
            .file => .{ .file = path },
            .glob => |glob| blk: {
                const exclusions = try arena.alloc([]const u8, glob.exclude.len);
                for (glob.exclude, exclusions) |exclude, *item| item.* = try rooted(arena, cwd, exclude);
                break :blk .{ .glob = .{ .pattern = path, .exclude = exclusions } };
            },
        };
    }
    return anchored;
}

fn rooted(arena: Allocator, cwd: []const u8, value: []const u8) Error![]const u8 {
    const resolved = try model.resolve(arena, cwd, value);
    defer arena.free(resolved);
    return std.mem.concat(arena, u8, &.{ "//", resolved });
}

const Rubric = struct {
    summary: []const u8,
    include: []const Input,
    context: []const Input = &.{},
    batch: usize,
    fail_on: Severity,
    rubric: []const u8,
};

const docs: Rubric = .{
    .summary = "A cheap Codex review of changed public APIs against package prose and matching site API references.",
    .include = &.{.{ .glob = .{ .pattern = "src/**" } }},
    .context = &.{
        .{ .glob = .{ .pattern = "README.md" } },
        .{ .glob = .{ .pattern = "docs/*.md" } },
        .{ .glob = .{ .pattern = "docs/reference/*.md" } },
    },
    .batch = 3,
    .fail_on = .warning,
    .rubric =
    \\The context files are package prose and selected site reference, concept, or guide pages.
    \\Compare their current contents against the changed source, whether or not they changed.
    \\1. A public export whose reference page still describes removed, renamed, or changed
    \\   behavior is a warning against the reference page.
    \\2. A new public export absent from its package's reference page is a warning against the
    \\   reference page.
    \\3. A concept page contradicted by the change is a warning against the concept page.
    \\Name the stale documentation page in `file`. Do not report a source file for these.
    \\Private helpers, tests, and internal modules are out of scope.
    ,
};

const jsdoc: Rubric = .{
    .summary = "A cheap Codex review of changed exports against their JSDoc.",
    .include = &.{.{ .glob = .{ .pattern = "src/**/*.{ts,vibe}" } }},
    .batch = 3,
    .fail_on = .warning,
    .rubric =
    \\For each export whose body changed in this diff:
    \\1. The JSDoc prose must still describe what the code does. Prose that describes the old
    \\   behavior is a warning.
    \\2. The documented error channel must match the actual error union the code can fail
    \\   with: its `Schema.TaggedError` classes, or in a `.vibe` file its VibeLang `error` declarations
    \\   and the `!E` of its `A!E` contracts. A documented error the code cannot raise, or a raised
    \\   error the doc never mentions, is a warning.
    \\3. A documented default must match the default in the code.
    \\4. `@since` on a NEW export must be the current unreleased version, not a value
    \\   copy-pasted from a neighboring export.
    \\Report against the source file and the line of the JSDoc block. Presence of JSDoc is
    \\already gated by eslint; only truthfulness is in scope.
    ,
};

const tags: Rubric = .{
    .summary = "A cheap Codex review of the diff against origin/main for identity strings, migrations, persisted schemas and durable keys.",
    .include = &.{.{ .glob = .{ .pattern = "src/**" } }},
    .batch = 2,
    .fail_on = .@"error",
    .rubric =
    \\1. An identity string passed to `Action.make`, `Flow.make`, a service tag, or a
    \\   `Schema.TaggedError` tag must equal the defining module path. A tag that names a
    \\   different module, a moved module that kept its old tag, or a tag that no longer
    \\   matches the file it is defined in is an error.
    \\2. A rename must rename the identity everywhere and leave no backwards-compatible
    \\   alias, re-export, or fallback branch. A compat alias is an error.
    \\3. A change to a persisted schema, a table, or a stored column must add a NEW migration
    \\   file. Editing a migration that has already shipped is an error.
    \\4. A change to a durable key: a step key, a cache key, a run key, or the material any of
    \\   them hashes, is a replay and cache hazard. It is an error unless the diff carries an
    \\   explicit note saying so.
    \\Report the offending identity or key by name. Line 1 is fine for whole-file findings.
    ,
};
