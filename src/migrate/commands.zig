//! Verification plans preserve provenance and keep repository input in argv.
const std = @import("std");
const model = @import("model.zig");

const Allocator = model.Allocator;
const Error = model.Error;

pub const default_flows_dir = ".smithers/flows";

pub const Argv = struct {
    executable: []const u8,
    args: []const []const u8,
};

pub const Command = union(enum) {
    /// Explicit operator override. Carry its text to the confined host.
    shell: []const u8,
    argv: Argv,

    pub fn jsonStringify(command: Command, stream: anytype) !void {
        switch (command) {
            .shell => |line| try stream.write(line),
            .argv => |value| try stream.write(value),
        }
    }
};

pub const Overrides = struct {
    install: ?[]const u8 = null,
    format: ?[]const u8 = null,
    typecheck: ?[]const []const u8 = null,
    @"test": ?[]const u8 = null,
};

pub const Verification = struct {
    install: ?Command,
    format: ?Command,
    typecheck: []const Command,
    @"test": ?Command,
    flows_dir: []const u8,
    notes: []const model.Note,
};

/// The caller owns args. Each argument borrows line.
pub fn simpleCommand(allocator: Allocator, line: []const u8) Allocator.Error!?Argv {
    for (line) |character| switch (character) {
        'a'...'z', 'A'...'Z', '0'...'9', '_', '@', '%', '+', '=', ':', ',', '.', '/', ' ', '-' => {},
        else => return null,
    };
    var tokens = std.mem.tokenizeScalar(u8, line, ' ');
    const executable = tokens.next() orelse return null;
    if (executable[0] == '-') return null;
    var arguments: std.ArrayList([]const u8) = .empty;
    defer arguments.deinit(allocator);
    while (tokens.next()) |argument| try arguments.append(allocator, argument);
    return .{ .executable = executable, .args = try arguments.toOwnedSlice(allocator) };
}

pub fn derive(
    arena: Allocator,
    project: model.Project,
    overrides: Overrides,
    flows_dir: []const u8,
) Error!Verification {
    try model.validatePath(flows_dir);
    const root = rootManifest(project.manifests);
    const declared = project.package_manager orelse if (root) |manifest| manifest.package_manager else null;
    const by_lock = lockManager(project.files);
    const manager = if (declared) |text| namedManager(text) else by_lock;
    const install_manager = manager orelse by_lock;
    const install = if (overrides.install) |line| try shell(arena, line) else if (install_manager) |name|
        argv(name, &.{"install"})
    else
        null;
    const format = if (overrides.format) |line| try shell(arena, line) else formatter(project.files, root);
    const typecheck = if (overrides.typecheck) |lines|
        try shellCommands(arena, lines)
    else
        try typecheckCommands(arena, project.tsconfigs);
    const scripted = scriptTest(root, manager);
    const configured = if (project.configured_test) |line|
        try simpleCommand(arena, try arena.dupe(u8, line))
    else
        null;
    var notes: []const model.Note = &.{};
    if (overrides.@"test" == null and project.configured_test != null and configured == null) {
        const line = project.configured_test.?;
        const escaped = try std.json.Stringify.valueAlloc(arena, line, .{});
        const used = if (scripted) |command| blk: {
            const rendered = try std.mem.join(arena, " ", command.argv.args);
            break :blk try std.fmt.allocPrint(arena, "`{s} {s}` ran instead", .{ command.argv.executable, rendered });
        } else "no test command ran";
        const path = project.config_path orelse "smithers.config.ts";
        try model.validatePath(path);
        notes = try arena.dupe(model.Note, &.{.{
            .construct = "smithers.config.ts repoCommands.test",
            .reason = try std.fmt.allocPrint(arena, "`{s}` needs a shell to run, and the tool runs no " ++
                "repository-authored shell syntax; {s}", .{ line, used }),
            .file = try arena.dupe(u8, path),
            .line = 1,
            .suggestion = try std.fmt.allocPrint(arena, "pass --verify-test {s} to run the line as written", .{escaped}),
        }});
    }
    return .{
        .install = install,
        .format = format,
        .typecheck = typecheck,
        .@"test" = if (overrides.@"test") |line| try shell(arena, line) else if (configured) |parsed|
            .{ .argv = parsed }
        else
            scripted,
        .flows_dir = try arena.dupe(u8, flows_dir),
        .notes = notes,
    };
}

fn rootManifest(manifests: []const model.Manifest) ?model.Manifest {
    for (manifests) |manifest| if (manifest.kind == .root) return manifest;
    return null;
}

fn lockManager(files: []const []const u8) ?[]const u8 {
    const entries = .{
        .{ "bun.lock", "bun" },   .{ "bun.lockb", "bun" },         .{ "pnpm-lock.yaml", "pnpm" },
        .{ "yarn.lock", "yarn" }, .{ "package-lock.json", "npm" },
    };
    inline for (entries) |entry| {
        for (files) |file| if (model.equal(std.fs.path.basenamePosix(file), entry[0])) return entry[1];
    }
    return null;
}

fn namedManager(declared: []const u8) ?[]const u8 {
    for ([_][]const u8{ "bun", "pnpm", "yarn", "npm" }) |manager| {
        if (std.mem.startsWith(u8, declared, manager)) return manager;
    }
    return null;
}

fn formatter(files: []const []const u8, root: ?model.Manifest) ?Command {
    for (files) |file| if (std.mem.endsWith(u8, file, "dprint.json")) return argv("dprint", &.{"check"});
    for (files) |file| {
        const base = std.fs.path.basenamePosix(file);
        if (std.mem.startsWith(u8, base, "prettierrc") or std.mem.startsWith(u8, base, ".prettierrc")) {
            return argv("prettier", &.{ "--check", "." });
        }
    }
    if (root) |manifest| {
        if (manifest.name) |name| if (model.equal(name, "prettier")) return argv("prettier", &.{ "--check", "." });
    }
    return null;
}

fn typecheckCommands(arena: Allocator, configs: []const []const u8) Error![]const Command {
    const sorted = try arena.dupe([]const u8, configs);
    defer arena.free(sorted);
    for (sorted) |path| try model.validatePath(path);
    std.mem.sort([]const u8, sorted, {}, model.less);
    var commands: std.ArrayList(Command) = .empty;
    defer commands.deinit(arena);
    for (sorted) |path| {
        if (std.mem.find(u8, path, "tsconfig.test.json") != null) continue;
        const args = try arena.dupe([]const u8, &.{ "--noEmit", "-p", try arena.dupe(u8, path) });
        try commands.append(arena, argv("tsc", args));
    }
    return commands.toOwnedSlice(arena);
}

fn scriptTest(root: ?model.Manifest, manager: ?[]const u8) ?Command {
    const manifest = root orelse return null;
    for (manifest.scripts) |script| {
        if (!model.equal(script.name, "test")) continue;
        const name = manager orelse "npm";
        const args: []const []const u8 = if (model.equal(name, "yarn")) &.{"test"} else &.{ "run", "test" };
        return argv(name, args);
    }
    return null;
}

fn argv(executable: []const u8, args: []const []const u8) Command {
    return .{ .argv = .{ .executable = executable, .args = args } };
}

fn shell(arena: Allocator, line: []const u8) Error!Command {
    try model.validateText(line);
    return .{ .shell = try arena.dupe(u8, line) };
}

fn shellCommands(arena: Allocator, lines: []const []const u8) Error![]const Command {
    const commands = try arena.alloc(Command, lines.len);
    for (commands, lines) |*command, line| command.* = try shell(arena, line);
    return commands;
}
