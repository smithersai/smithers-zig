//! Read-only local diagnostics over the native registry and SQLite adapters.
const std = @import("std");
const builtin = @import("builtin");
const smithers = @import("smithers");
const flow_discovery = @import("flow_discovery.zig");
const operator = @import("operator_output.zig");
const project_root = @import("project_root.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Level = enum { ok, warn, fail };
const Check = struct { name: []const u8, level: Level, detail: []const u8 };
const Report = struct {
    root: []const u8,
    checks: []const Check,

    fn failed(report: Report) bool {
        for (report.checks) |check| if (check.level == .fail) return true;
        return false;
    }
};
const help = "Usage: smithers-zig doctor [--root <directory>] [--sqlite-library <absolute library>] [--json]\n";

const Arguments = struct {
    root: ?[]const u8 = null,
    library: ?[]const u8 = null,
    json: bool,

    fn parse(args: []const []const u8, json: bool) error{InvalidArguments}!Arguments {
        var options: Arguments = .{ .json = json };
        var index: usize = 0;
        while (index < args.len) : (index += 1) {
            const argument = args[index];
            if (std.mem.eql(u8, argument, "--json")) {
                if (options.json) return error.InvalidArguments;
                options.json = true;
                continue;
            }
            const slot = if (std.mem.eql(u8, argument, "--root"))
                &options.root
            else if (std.mem.eql(u8, argument, "--sqlite-library"))
                &options.library
            else
                return error.InvalidArguments;
            index += 1;
            if (index == args.len or slot.* != null) return error.InvalidArguments;
            const value = args[index];
            if (value.len == 0 or std.mem.startsWith(u8, value, "--") or std.mem.indexOfScalar(u8, value, 0) != null) {
                return error.InvalidArguments;
            }
            if (slot == &options.library and !std.fs.path.isAbsolute(value)) return error.InvalidArguments;
            slot.* = value;
        }
        return options;
    }
};

pub fn run(init: std.process.Init, output: *Io.Writer, args: []const []const u8, json: bool) !u8 {
    if (args.len == 1 and std.mem.eql(u8, args[0], "--help")) {
        try output.writeAll(help);
        return 0;
    }
    var options = Arguments.parse(args, json) catch {
        try output.writeAll(help);
        return 2;
    };
    if (options.library == null) options.library = init.environ_map.get("SMITHERS_SQLITE_LIBRARY");
    var scratch: std.heap.ArenaAllocator = .init(init.gpa);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const selected = try project_root.find(arena, init.io, options.root);
    const root = try Io.Dir.cwd().realPathFileAlloc(init.io, selected, arena);
    if (!std.unicode.utf8ValidateSlice(root)) return error.InvalidProjectPath;
    const remote = init.environ_map.get("SMITHERS_REMOTE") orelse "";
    const report = if (remote.len == 0)
        try inspect(init.gpa, arena, init.io, init.environ_map, root, options.library)
    else
        Report{ .root = root, .checks = &.{.{ .name = "remote", .level = .fail, .detail = "Remote diagnosis is unavailable in the installed native CLI." }} };
    if (options.json) {
        try std.json.Stringify.value(report, .{}, output);
        try output.writeByte('\n');
    } else {
        try output.writeAll("Diagnostics: ");
        try operator.oneLine(output, report.root);
        try output.writeByte('\n');
        for (report.checks) |check| {
            try output.print("{s: <4} ", .{@tagName(check.level)});
            try operator.oneLine(output, check.name);
            try output.writeAll(": ");
            try operator.oneLine(output, check.detail);
            try output.writeByte('\n');
        }
    }
    return @intFromBool(report.failed());
}

fn inspect(
    allocator: Allocator,
    arena: Allocator,
    io: Io,
    environment: *const std.process.Environ.Map,
    root: []const u8,
    library: ?[]const u8,
) !Report {
    var checks: std.ArrayList(Check) = .empty;
    const directory = try Io.Dir.openDirAbsolute(io, root, .{ .follow_symlinks = false });
    defer directory.close(io);
    const flow_root = try std.fs.path.join(arena, &.{ root, flow_discovery.project_directory });
    try registryChecks(allocator, arena, io, directory, flow_root, &checks);
    const state = try std.fs.path.join(arena, &.{ root, ".flows" });
    const state_info: ?Io.Dir.Stat = directory.statFile(io, ".flows", .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => |cause| return cause,
    };
    const state_ready = if (state_info) |info| info.kind == .directory else false;
    try checks.append(arena, .{
        .name = "state",
        .level = if (state_info != null and !state_ready) .fail else .ok,
        .detail = if (state_ready) state else try std.fmt.allocPrint(arena, "{s} ({s})", .{
            state, if (state_info == null) "not created yet" else "expected a directory",
        }),
    });
    if (state_info == null or state_ready) {
        for ([_][]const u8{ "control.db", "engine.db" }) |file| {
            const path = try std.fs.path.join(arena, &.{ state, file });
            try checks.append(arena, try databaseCheck(allocator, arena, io, path, library, .migrations));
        }
    }
    try checks.append(arena, .{ .name = "zig", .level = .ok, .detail = builtin.zig_version_string });
    try checks.append(arena, try jujutsu(arena, io, environment));
    try checks.append(arena, try providers(arena, environment));
    const backend = environment.get("SMITHERS_BACKEND") orelse "";
    if (std.mem.eql(u8, backend, "postgres")) {
        try checks.append(arena, .{ .name = "backend", .level = .warn, .detail = "PostgreSQL selected. Local migration checks inspect SQLite files." });
    } else if (backend.len != 0 and !std.mem.eql(u8, backend, "sqlite")) {
        try checks.append(arena, .{ .name = "backend", .level = .fail, .detail = "unsupported_database: choose sqlite or postgres. PostgreSQL requires SMITHERS_POSTGRES_URL or DATABASE_URL. See https://smithers.sh/migration/1.0#databases." });
    }
    try legacyChecks(allocator, arena, io, directory, root, state_ready, library, &checks);
    return .{ .root = root, .checks = checks.items };
}

fn registryChecks(
    allocator: Allocator,
    arena: Allocator,
    io: Io,
    directory: Io.Dir,
    flow_root: []const u8,
    checks: *std.ArrayList(Check),
) !void {
    if (!try project_root.exists(directory, io, flow_discovery.project_directory)) {
        const detail = try std.fmt.allocPrint(arena, "no {s}; discovery finds nothing", .{flow_root});
        try checks.append(arena, .{ .name = "registry", .level = .warn, .detail = detail });
        return;
    }
    {
        const metadata = directory.openDir(io, ".smithers", .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return registryFailure(arena, checks, err),
        };
        defer metadata.close(io);
        const flows = metadata.openDir(io, "flows", .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return registryFailure(arena, checks, err),
        };
        flows.close(io);
    }
    var discovery: flow_discovery.FlowDiscovery = undefined;
    discovery.init(allocator, io, flow_root) catch |err| switch (err) {
        error.Canceled, error.OutOfMemory => |cause| return cause,
        else => return registryFailure(arena, checks, err),
    };
    defer discovery.deinit();
    var view = try discovery.registry.view();
    defer view.deinit();
    var count: usize = 0;
    for (view.entries()) |entry| {
        if (!flow_discovery.isReserved(entry.name)) count += 1;
    }
    try checks.append(arena, .{
        .name = "registry",
        .level = if (count == 0) .warn else .ok,
        .detail = if (count == 0)
            try std.fmt.allocPrint(arena, "{s} yielded no discovered flows; discovery finds nothing", .{flow_root})
        else
            try std.fmt.allocPrint(arena, "{d} flows discovered", .{count}),
    });
    for (view.warnings()) |warning| {
        try checks.append(arena, .{
            .name = try std.fmt.allocPrint(arena, "registry {s}", .{warning.path}),
            .level = .warn,
            .detail = try std.fmt.allocPrint(arena, "{t}: {s}", .{ warning.code, warning.message }),
        });
    }
}

fn registryFailure(arena: Allocator, checks: *std.ArrayList(Check), err: anyerror) Allocator.Error!void {
    const detail = try std.fmt.allocPrint(arena, "Cannot inspect flow catalog: {t}", .{err});
    try checks.append(arena, .{ .name = "registry", .level = .fail, .detail = detail });
}

const DatabaseKind = enum { migrations, legacy };
const Probe = struct {
    stage: enum {
        opening,
        catalog,
        counting,
        closing,

        fn label(stage: @This()) []const u8 {
            return switch (stage) {
                .opening => "opening the database",
                .catalog => "reading the catalog",
                .counting => "querying counts",
                .closing => "closing the database",
            };
        }
    } = .opening,
    sqlite_code: c_int = 0,
};

fn databaseCheck(allocator: Allocator, arena: Allocator, io: Io, path: []const u8, library_path: ?[]const u8, kind: DatabaseKind) !Check {
    const name = if (kind == .legacy) "smithers 0.x" else try std.fmt.allocPrint(arena, "database {s}", .{path});
    var probe: Probe = .{};
    return probeDatabase(allocator, arena, io, name, path, library_path, kind, &probe) catch |err| switch (err) {
        error.Canceled, error.OutOfMemory => |cause| cause,
        else => .{
            .name = name,
            .level = if (kind == .legacy) .warn else .fail,
            .detail = if (probe.sqlite_code != 0)
                try std.fmt.allocPrint(arena, "Cannot inspect {s} while {s}: {t} (SQLite code {d})", .{ path, probe.stage.label(), err, probe.sqlite_code })
            else
                try std.fmt.allocPrint(arena, "Cannot inspect {s} while {s}: {t}", .{ path, probe.stage.label(), err }),
        },
    };
}

fn probeDatabase(
    allocator: Allocator,
    arena: Allocator,
    io: Io,
    name: []const u8,
    path: []const u8,
    library_path: ?[]const u8,
    kind: DatabaseKind,
    probe: *Probe,
) !Check {
    const info = Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return .{ .name = name, .level = .ok, .detail = "not created yet" },
        else => |cause| return cause,
    };
    if (info.kind != .file) return error.UnexpectedStateFile;
    const library_name = library_path orelse return error.SqliteLibraryRequired;
    if (!std.fs.path.isAbsolute(library_name) or std.mem.indexOfScalar(u8, library_name, 0) != null) return error.InvalidSqliteLibrary;
    var library = try smithers.sqlite.Library.open(library_name);
    defer library.close();
    const terminated = try allocator.dupeSentinel(u8, path, 0);
    defer allocator.free(terminated);
    const observed: ?Summary = blk: {
        var connection = try smithers.sqlite.Connection.open(&library, io, terminated, .{ .read_only = true, .create = false, .no_follow = true });
        errdefer connection.close() catch |err| std.log.warn("doctor SQLite close failed: {t}", .{err});
        const table = if (kind == .migrations) smithers.migrations.table else "_smithers_runs";
        probe.stage = .catalog;
        const present = try querySummary(allocator, io, &connection, "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1), NULL", &.{.{ .text = table }}, probe);
        if (present.count != 0 and present.count != 1) return error.Schema;
        probe.stage = .counting;
        const summary = if (present.count == 0)
            null
        else
            try querySummary(allocator, io, &connection, switch (kind) {
                .migrations => "SELECT COUNT(*), MAX(migration_id) FROM " ++ smithers.migrations.table,
                .legacy => "SELECT COUNT(*), NULL FROM _smithers_runs WHERE status NOT IN ('finished', 'failed', 'cancelled', 'continued')",
            }, &.{}, probe);
        probe.stage = .closing;
        try connection.close();
        break :blk summary;
    };
    if (kind == .migrations) {
        const result = observed orelse {
            return .{ .name = name, .level = .warn, .detail = "no " ++ smithers.migrations.table ++ " table; this file was not created by Smithers 1.0" };
        };
        const detail = if (result.latest) |latest|
            try std.fmt.allocPrint(arena, "{d} migrations applied, latest {d}", .{ result.count, latest })
        else
            try std.fmt.allocPrint(arena, "{d} migrations applied, latest none", .{result.count});
        return .{ .name = name, .level = .ok, .detail = detail };
    }
    const active = if (observed) |summary| summary.count else 0;
    const detail = if (active == 0)
        try std.fmt.allocPrint(arena, "Found Smithers 0.x state at {s} (no non-terminal runs)", .{path})
    else
        try std.fmt.allocPrint(arena, "Found Smithers 0.x state at {s} ({d} non-terminal runs)", .{ path, active });
    return .{ .name = name, .level = .warn, .detail = detail };
}

const Summary = struct { count: i64, latest: ?i64 };

fn querySummary(allocator: Allocator, io: Io, connection: *smithers.sqlite.Connection, sql: []const u8, args: []const smithers.database.Value, probe: *Probe) smithers.database.DatabaseError!Summary {
    const Parser = struct {
        fn read(context: ?*anyopaque, fields: []const smithers.database.Field) smithers.database.DatabaseError!void {
            const result: *?Summary = @ptrCast(@alignCast(context orelse return error.Schema));
            if (result.* != null or fields.len != 2 or fields[0].value != .integer or fields[0].value.integer < 0) return error.Schema;
            const latest = switch (fields[1].value) {
                .integer => |value| value,
                .null => null,
                else => return error.Schema,
            };
            result.* = .{ .count = fields[0].value.integer, .latest = latest };
        }
    };
    var result: ?Summary = null;
    _ = connection.service().execute(allocator, io, sql, args, .{ .context = &result, .row = Parser.read }) catch |err| {
        const code = connection.extendedResultCode();
        const primary = code & 0xff;
        if (primary != 0 and primary < 100) probe.sqlite_code = code;
        return err;
    };
    return result orelse error.Schema;
}

fn legacyChecks(
    allocator: Allocator,
    arena: Allocator,
    io: Io,
    directory: Io.Dir,
    root: []const u8,
    has_state: bool,
    library: ?[]const u8,
    checks: *std.ArrayList(Check),
) !void {
    if (!has_state and try project_root.exists(directory, io, ".smithers") and !try currentState(directory, io)) {
        const dot = try std.fs.path.join(arena, &.{ root, ".smithers" });
        try checks.append(arena, .{ .name = "smithers 0.x", .level = .warn, .detail = try std.fmt.allocPrint(arena, "Found Smithers 0.x state at {s}", .{dot}) });
    }
    if (try project_root.exists(directory, io, "smithers.db")) {
        const file = try std.fs.path.join(arena, &.{ root, "smithers.db" });
        // These sidecars are part of this database. SQLite can create them
        // even on a read-only connection, so they are not independent findings.
        return checks.append(arena, try databaseCheck(allocator, arena, io, file, library, .legacy));
    }
    if (has_state) return;
    for ([_][]const u8{ "smithers.db-wal", "smithers.db-shm" }) |marker| {
        if (!try project_root.exists(directory, io, marker)) continue;
        const path = try std.fs.path.join(arena, &.{ root, marker });
        try checks.append(arena, .{ .name = "smithers 0.x", .level = .warn, .detail = try std.fmt.allocPrint(arena, "Found Smithers 0.x state at {s}", .{path}) });
    }
}

fn currentState(root: Io.Dir, io: Io) !bool {
    const directory = root.openDir(io, ".smithers", .{ .follow_symlinks = false, .iterate = true }) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return false,
    };
    defer directory.close(io);
    const build = try project_root.exists(directory, io, "WORKSPACE.ts") and try project_root.exists(directory, io, "FACTORY.ts");
    const factory = try project_root.exists(directory, io, "factory.json");
    const files = std.StaticStringMap(void).initComptime(.{
        .{"opencode.sqlite"}, .{"opencode.sqlite-wal"}, .{"opencode.sqlite-shm"}, .{"opencode.server.json"}, .{"alerts.json"},
    });
    const dirs = std.StaticStringMap(void).initComptime(.{ .{"flows"}, .{"wiki"}, .{"checks"} });
    const build_files = std.StaticStringMap(void).initComptime(.{
        .{"WORKSPACE.ts"},      .{"FACTORY.ts"},               .{"factory.json"},                   .{"home.json"},
        .{"target-index.json"}, .{"cross-package-globs.json"}, .{"environment.nix"},                .{"coding-project.json"},
        .{"front-door.json"},   .{"memory-thresholds.json"},   .{"memory-thresholds.receipt.json"},
    });
    const factory_dirs = std.StaticStringMap(void).initComptime(.{ .{"workflows"}, .{"prompts"} });
    var iterator = directory.iterate();
    var found = false;
    while (iterator.next(io) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return false,
    }) |entry| {
        found = true;
        const known = switch (entry.kind) {
            .file => files.has(entry.name) or (build and build_files.has(entry.name)),
            .directory => dirs.has(entry.name) or (build and (std.mem.eql(u8, entry.name, "plan-tree") or (factory and factory_dirs.has(entry.name)))),
            else => false,
        };
        if (!known) return false;
    }
    return found;
}

fn jujutsu(arena: Allocator, io: Io, environment: *const std.process.Environ.Map) !Check {
    if (environment.get("SMITHERS_JJ_PATH")) |override| {
        if (override.len != 0 and std.unicode.utf8ValidateSlice(override)) {
            const path = if (std.fs.path.isAbsolute(override)) override else blk: {
                const cwd = try Io.Dir.cwd().realPathFileAlloc(io, ".", arena);
                break :blk try std.fs.path.resolve(arena, &.{ cwd, override });
            };
            if (try fileKind(io, path)) |kind| {
                if (kind == .file and try canExecute(io, path)) return .{ .name = "jj", .level = .ok, .detail = path };
                return .{ .name = "jj", .level = .warn, .detail = "SMITHERS_JJ_PATH does not name an executable file" };
            }
        }
    }
    var search = std.mem.splitScalar(u8, environment.get("PATH") orelse "", std.fs.path.delimiter);
    while (search.next()) |directory| {
        if (!std.fs.path.isAbsolute(directory) or !std.unicode.utf8ValidateSlice(directory)) continue;
        const path = try std.fs.path.join(arena, &.{ directory, "jj" });
        if (try fileKind(io, path) == .file and try canExecute(io, path)) return .{ .name = "jj", .level = .ok, .detail = path };
    }
    return .{ .name = "jj", .level = .warn, .detail = "No executable jj found on the absolute host PATH" };
}

fn fileKind(io: Io, path: []const u8) Io.Cancelable!?Io.File.Kind {
    const info = Io.Dir.cwd().statFile(io, path, .{}) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return null,
    };
    return info.kind;
}

fn canExecute(io: Io, path: []const u8) Io.Cancelable!bool {
    Io.Dir.cwd().access(io, path, .{ .execute = true }) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return false,
    };
    return true;
}

fn providers(arena: Allocator, environment: *const std.process.Environ.Map) !Check {
    const names = [_][]const u8{ "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY", "MOONSHOT_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "CEREBRAS_API_KEY" };
    var configured: [names.len][]const u8 = undefined;
    var blank: [names.len][]const u8 = undefined;
    var present: usize = 0;
    var empty: usize = 0;
    for (names) |name| {
        const value = environment.get(name) orelse continue;
        if (value.len == 0) {
            blank[empty] = name;
            empty += 1;
        } else {
            configured[present] = name;
            present += 1;
        }
    }
    const missing = try std.mem.join(arena, ", ", blank[0..empty]);
    if (present == 0) {
        const detail = if (empty == 0) "no provider key set" else try std.fmt.allocPrint(arena, "no provider key set ({s} exported but empty)", .{missing});
        return .{ .name = "providers", .level = .warn, .detail = detail };
    }
    const found = try std.mem.join(arena, ", ", configured[0..present]);
    const suffix = if (empty == 0) "" else try std.fmt.allocPrint(arena, "; {s} exported but empty", .{missing});
    const session = if (std.mem.eql(u8, environment.get("SMITHERS_OPENAI_AUTH") orelse "", "chatgpt")) "; openai seats use the ChatGPT session" else "";
    return .{ .name = "providers", .level = .ok, .detail = try std.mem.concat(arena, u8, &.{ found, suffix, session }) };
}
