const std = @import("std");
const smithers = @import("smithers");
const build_info = @import("build_info");
const mcp_command = @import("cli/mcp.zig");
const init_state = @import("cli/init_state.zig");
const serve_command = @import("cli/serve.zig");
const serve_cache_command = @import("cli/serve_cache.zig");
const runs_command = @import("cli/runs.zig");
const run_logs_command = @import("cli/run_logs.zig");
const alerts_command = @import("cli/alerts.zig");
const doctor_command = @import("cli/doctor.zig");
const flow_list_command = @import("cli/flow_list.zig");
const eval_command = @import("cli/evaluation.zig");

const help =
    \\Usage: smithers-zig canonical | key | codemode <source.zig>
    \\       smithers-zig graph --packages <manifest.json> [pattern] [--json] [--mermaid]
    \\       smithers-zig index --packages <manifest.json> [pattern] [--json]
    \\       smithers-zig query --packages <manifest.json> [expression] [--json]
    \\       smithers-zig --mcp --packages <manifest.json>
    \\       smithers-zig init-state --state <absolute database> --sqlite-library <absolute library>
    \\       smithers-zig flows-backup backup|verify|restore
    \\       smithers-zig gc --dry-run|--yes --sqlite-library <library> [--older-than <duration>]
    \\       smithers-zig serve --state <database> --sqlite-library <library> [--host <host>] [--port <port>] [--listen] [--write-control] [--allow-plan-decisions] [--flow-root <dir>] [--run-markdown] [--allow-node-decisions] [--zoneinfo <dir>] [--execution-store <database>] [--plan-store <database>] [--otlp-ip <address>] [--otlp-ca <pem>]
    \\       smithers-zig serve-cache --cache-root <directory> --sqlite-library <library> --namespace <name> [--host <loopback>] [--port <port>]
    \\       smithers-zig runs list|count --state <database> --sqlite-library <library> [filters]
    \\       smithers-zig runs logs <run-id> --state <database> --sqlite-library <library> [--after <sequence> [--after-offset <n>]] [--limit <n>] [--follow]
    \\       smithers-zig ps --state <database> --sqlite-library <library> [filters]
    \\       smithers-zig alerts report|list|ack --run <id> --sqlite-library <library> [--root <dir>] [--json]
    \\       smithers-zig doctor [--root <dir>] [--sqlite-library <library>] [--json]
    \\       smithers-zig ls | flow list [--root <dir>] [--remote <url>] [--json]
    \\       smithers-zig eval list|run|baseline|compare|scores
    \\       smithers-zig --version
    \\       smithers-zig --migration-notice
    \\canonical and key accept JSON on stdin.
    \\Run filters include --flow, --status, --since, --until, --sort, --parent and --trigger.
    \\runs list and ps accept --limit and --cursor. Run commands print JSON.
    \\runs logs prints one JSON event per line. --follow waits for new events until the run settles.
    \\serve tracing uses OTEL_EXPORTER_OTLP_ENDPOINT with --otlp-ip and --otlp-ca for HTTPS.
    \\codemode requires SMITHERS_ZIG_ROOT, SMITHERS_BUBBLEWRAP and SMITHERS_CODEMODE_SCRATCH.
    \\
;

pub fn main(init: std.process.Init) !void {
    var buffer: [4096]u8 = undefined;
    var output = std.Io.File.stdout().writerStreaming(init.io, &buffer);
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const code = execute(init, &output.interface, args[1..]) catch |err| {
        var diagnostics = std.Io.File.stderr().writerStreaming(init.io, &.{});
        try diagnostics.interface.print("smithers-zig: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
    try output.interface.flush();
    if (code != 0) std.process.exit(code);
}

fn execute(init: std.process.Init, output: *std.Io.Writer, args: []const []const u8) !u8 {
    if (args.len == 0 or std.mem.eql(u8, args[0], "--help")) {
        try output.writeAll(help);
        return 0;
    }
    if ((args.len == 2 or args.len == 3) and std.mem.eql(u8, args[args.len - 1], "--help")) {
        if (try showCommandHelp(output, args[0 .. args.len - 1])) return 0;
    }
    if (args.len == 1 and std.mem.eql(u8, args[0], "--version")) {
        try output.print("{s}\n", .{build_info.version});
        return 0;
    }
    if (args.len == 1 and std.mem.eql(u8, args[0], "--migration-notice")) {
        try smithers.deprecation.writeNotice(output);
        return 0;
    }
    if (args.len == 3 and std.mem.eql(u8, args[0], "--mcp") and std.mem.eql(u8, args[1], "--packages")) {
        const bytes = try std.Io.Dir.cwd().readFileAlloc(init.io, args[2], init.arena.allocator(), .limited(smithers.target_commands.max_manifest_bytes));
        try mcp_command.serve(init.gpa, init.io, std.Io.File.stdin(), output, build_info.version, bytes);
        return 0;
    }
    if (args.len == 1 and (std.mem.eql(u8, args[0], "canonical") or std.mem.eql(u8, args[0], "key"))) {
        try jsonCommand(init, output, std.mem.eql(u8, args[0], "key"));
        return 0;
    }
    if (args.len == 2 and std.mem.eql(u8, args[0], "codemode")) {
        try codeMode(init, output, args[1]);
        return 0;
    }
    if (std.mem.eql(u8, args[0], "serve")) return serve_command.run(init, output, build_info.version, args[1..]);
    if (std.mem.eql(u8, args[0], "init-state")) return init_state.run(init, output, args[1..]);
    if (std.mem.eql(u8, args[0], "flows-backup")) return smithers.disaster_recovery_cli.run(init, output, args[1..]);
    if (std.mem.eql(u8, args[0], "gc")) return smithers.project_gc_cli.run(init, output, args[1..]);
    if (std.mem.eql(u8, args[0], "serve-cache")) return serve_cache_command.run(init, output, args[1..]);
    if (std.mem.eql(u8, args[0], "ps")) return runs_command.run(init, output, .list, args[1..]);
    if (std.mem.eql(u8, args[0], "eval")) return eval_command.run(init, output, args[1..]);
    if (std.mem.eql(u8, args[0], "alerts")) return alerts_command.run(init, output, args[1..]);
    if (std.mem.eql(u8, args[0], "doctor")) return doctor_command.run(init, output, args[1..], false);
    if (args.len >= 2 and std.mem.eql(u8, args[0], "--json") and std.mem.eql(u8, args[1], "doctor"))
        return doctor_command.run(init, output, args[2..], true);
    if (flow_list_command.match(args)) |command|
        return flow_list_command.run(init, output, args[0..command.start], args[command.end..]);
    if (std.mem.eql(u8, args[0], "runs") and args.len > 1) {
        if (std.mem.eql(u8, args[1], "logs")) return run_logs_command.run(init, output, args[2..]);
        if (std.meta.stringToEnum(runs_command.Action, args[1])) |action| return runs_command.run(init, output, action, args[2..]);
    }
    if (std.meta.stringToEnum(smithers.target_commands.Command, args[0])) |command| {
        try targetCommand(init, output, command, args[1..]);
        return 0;
    }
    try output.writeAll(help);
    return 2;
}

fn showCommandHelp(output: *std.Io.Writer, path: []const []const u8) !bool {
    if (path.len == 1) {
        if (std.mem.eql(u8, path[0], "codemode")) {
            try output.writeAll(
                \\Usage: smithers-zig codemode <source.zig>
                \\
                \\Run a Zig script in the Linux sandbox. Set these absolute paths first.
                \\  SMITHERS_ZIG_ROOT          Zig installation directory
                \\  SMITHERS_BUBBLEWRAP        Bubblewrap executable
                \\  SMITHERS_CODEMODE_SCRATCH  Existing private directory with mode 0700
                \\The runner also requires GNU timeout and util-linux prlimit.
                \\
            );
            return true;
        }
        if (std.mem.eql(u8, path[0], "serve")) {
            try output.writeAll(
                \\Usage: smithers-zig serve --state <database> --sqlite-library <library>
                \\       [--host <host>] [--port <port>] [--listen]
                \\       [--write-control] [--allow-plan-decisions] [--flow-root <dir>]
                \\       [--run-markdown] [--allow-node-decisions] [--zoneinfo <dir>]
                \\       [--execution-store <database>] [--plan-store <database>]
                \\       [--otlp-ip <address>] [--otlp-ca <pem>]
                \\
                \\Supply an existing Smithers database and the absolute path to a trusted
                \\SQLite library. The gateway defaults to read-only access on 127.0.0.1:3000.
                \\Set SMITHERS_TOKEN for --write-control. Binding outside loopback requires
                \\both --listen and SMITHERS_TOKEN.
                \\
            );
            return true;
        }
        if (std.meta.stringToEnum(smithers.target_commands.Command, path[0])) |command| {
            if (command == .query) {
                try output.writeAll("Usage: smithers-zig query --packages <manifest.json> [expression] [--json]\n");
                try output.writeAll("Use a pattern (default //...), deps(label), rdeps(label) or owners(label). Export a version 2 manifest with --include-owners for owner queries. Quote parentheses in the shell.\n");
                return true;
            }
            try output.print("Usage: smithers-zig {s} --packages <manifest.json> [pattern] [--json]{s}\n", .{
                @tagName(command), if (command == .graph) " [--mermaid]" else "",
            });
            try output.writeAll("Omit the pattern to select all packages (//...). Use :name for a target in current_package.\n");
            return true;
        }
        if (std.mem.eql(u8, path[0], "runs")) {
            try output.writeAll(
                \\Usage: smithers-zig runs list|count --state <database> --sqlite-library <library> [filters]
                \\       smithers-zig runs logs <run-id> --state <database> --sqlite-library <library>
                \\
            );
            return true;
        }
    }
    if (path.len == 2 and std.mem.eql(u8, path[0], "runs") and std.mem.eql(u8, path[1], "logs")) {
        try output.writeAll(
            \\Usage: smithers-zig runs logs <run-id> --state <database> --sqlite-library <library>
            \\       [--after <sequence> [--after-offset <n>]] [--limit <n>] [--follow] [--json]
            \\
            \\Print one recorded event per line as JSON. --after continues past a cursor and
            \\--limit accepts 1 to 10,000 events. --follow waits for new events and exits
            \\once the run has completed, failed or been cancelled.
            \\
        );
        return true;
    }
    const is_ps = path.len == 1 and std.mem.eql(u8, path[0], "ps");
    const action: runs_command.Action = if (is_ps)
        .list
    else if (path.len == 2 and std.mem.eql(u8, path[0], "runs"))
        std.meta.stringToEnum(runs_command.Action, path[1]) orelse return false
    else
        return false;
    const command = if (is_ps) "ps" else if (action == .list) "runs list" else "runs count";
    try output.print("Usage: smithers-zig {s} --state <database> --sqlite-library <library> [filters] [--json]\n", .{command});
    try output.writeAll("Filters: --flow, --status, --since, --until, --sort, --parent and --trigger.\n");
    if (action == .list) try output.writeAll("Pagination: --limit <n> and --cursor <cursor>.\n");
    return true;
}

fn targetCommand(init: std.process.Init, output: *std.Io.Writer, command: smithers.target_commands.Command, args: []const []const u8) !void {
    var file: ?[]const u8 = null;
    var pattern: ?[]const u8 = null;
    var json = false;
    var mermaid = false;
    var position: usize = 0;
    while (position < args.len) : (position += 1) {
        const arg = args[position];
        if (std.mem.eql(u8, arg, "--packages")) {
            if (file != null or position + 1 >= args.len) return error.InvalidPackageArgument;
            position += 1;
            file = args[position];
            continue;
        }
        if (std.mem.eql(u8, arg, "--json")) {
            json = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--mermaid")) {
            mermaid = true;
            continue;
        }
        if (std.mem.startsWith(u8, arg, "-") or pattern != null) return error.InvalidTargetArgument;
        pattern = arg;
    }
    const source = file orelse return error.PackageManifestRequired;
    const format: smithers.target_commands.Format = if (json) (if (mermaid) .json_mermaid else .json) else (if (mermaid) .mermaid else .text);
    const allocator = init.arena.allocator();
    const bytes = try std.Io.Dir.cwd().readFileAlloc(init.io, source, allocator, .limited(smithers.target_commands.max_manifest_bytes));
    try smithers.target_commands.write(init.gpa, output, bytes, command, pattern orelse "//...", format);
}

fn jsonCommand(init: std.process.Init, output: *std.Io.Writer, derive: bool) !void {
    const allocator = init.arena.allocator();
    var buffer: [4096]u8 = undefined;
    var input = std.Io.File.stdin().readerStreaming(init.io, &buffer);
    const bytes = try input.interface.allocRemaining(allocator, .limited(8 * 1024 * 1024));
    const value = try std.json.parseFromSliceLeaky(std.json.Value, allocator, bytes, .{});
    if (derive) {
        const key = try smithers.keys.deriveKey(allocator, .standard, value);
        try output.writeAll(&key.text());
    } else {
        const canonical = try smithers.canonical.serialize(allocator, value);
        try output.writeAll(canonical);
    }
    try output.writeByte('\n');
}

fn codeMode(init: std.process.Init, output: *std.Io.Writer, source: []const u8) !void {
    const Services = struct {
        fn observe(_: ?*anyopaque, digest: [64]u8, phase: smithers.linux_sandbox.Phase) void {
            std.log.info("code mode script={s} phase={t}", .{ &digest, phase });
        }

        fn failure(_: ?*anyopaque, digest: [64]u8, event: smithers.linux_sandbox.Failure) void {
            std.log.warn("code mode script={s} phase={t} reason={s} elapsed_ms={d}", .{
                &digest, event.phase, @errorName(event.reason), event.elapsed_ms,
            });
        }

        fn call(
            _: ?*anyopaque,
            _: std.mem.Allocator,
            _: std.Io,
            request: smithers.codemode.Request,
        ) smithers.codemode.ScriptFailure!std.json.Value {
            if (std.mem.eql(u8, request.name, "echo")) return request.payload;
            return error.ToolDenied;
        }
    };
    const env = init.environ_map;
    const sandbox: smithers.linux_sandbox.Sandbox = .{
        .zig_root = env.get("SMITHERS_ZIG_ROOT") orelse return error.RunnerUnavailable,
        .bubblewrap = env.get("SMITHERS_BUBBLEWRAP") orelse return error.RunnerUnavailable,
        .scratch = env.get("SMITHERS_CODEMODE_SCRATCH") orelse return error.RunnerUnavailable,
        .digester = .standard,
        .observer = .{ .context = null, .event_fn = Services.observe, .failure_fn = Services.failure },
    };
    const allocator = init.arena.allocator();
    const data = try std.Io.Dir.cwd().readFileAlloc(init.io, source, allocator, .limited(1024 * 1024));
    const script = try smithers.codemode.Script.make(sandbox.digester, data);
    const handler: smithers.codemode.Handler = .{ .context = null, .call_fn = Services.call };
    var result = try sandbox.runnerService().run(init.gpa, init.io, script, handler);
    defer result.deinit();
    switch (result.value) {
        .done => |value| try std.json.Stringify.value(.{ ._tag = "Done", .value = value }, .{}, output),
        .to => |next| try std.json.Stringify.value(
            .{ ._tag = "To", .script = .{ .text = next.text, .digest = &next.digest } },
            .{},
            output,
        ),
        .park => |reason| try std.json.Stringify.value(.{ ._tag = "Park", .reason = reason }, .{}, output),
    }
    try output.writeByte('\n');
}
