//! Local probe reports, standing alerts, and acknowledgment over the control journal.
const std = @import("std");
const builtin = @import("builtin");
const smithers = @import("smithers");
const config_model = @import("alerts_config.zig");
const native_read = @import("native_read.zig");
const notifications = smithers.notifications;
const journal = smithers.journal;
const db = smithers.database;
const policy = notifications.alert_policy;
const channels = notifications.channels;

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Config = config_model.Config;
const Action = enum { report, list, ack };
const Audience = enum { human, json, agent };
const Destination = enum { none, email, telegram };
const state_directory = ".flows";
const database_leaf = "control.db";

pub const help =
    \\Usage: smithers-zig alerts report --run <id> --probe <name> --state failing|ok [--summary <text>]
    \\       smithers-zig alerts list --run <id>
    \\       smithers-zig alerts ack --run <id> --id <alert> [--by <name>]
    \\       Each operation takes --sqlite-library <absolute library>, [--root <directory>] and [--json].
    \\
;

const Environment = struct {
    context: *const anyopaque,
    get: *const fn (*const anyopaque, []const u8) ?[]const u8,

    fn read(environment: Environment, key: []const u8) ?[]const u8 {
        const value = environment.get(environment.context, key) orelse return null;
        return if (value.len == 0) null else value;
    }

    fn fromMap(context: *const anyopaque, key: []const u8) ?[]const u8 {
        const map: *const std.process.Environ.Map = @ptrCast(@alignCast(context));
        return map.get(key);
    }
};

const Flags = enum { root, remote, run, probe, state, summary, id, by, @"sqlite-library", audience, json, silent };
const Arguments = struct {
    action: Action,
    root: ?[]const u8,
    remote: bool,
    run_id: []const u8,
    library: []const u8,
    audience: Audience,
    probe: ?[]const u8,
    state: ?notifications.alert_probe.ProbeState,
    summary: ?[]const u8,
    id: ?[]const u8,
    by: ?[]const u8,

    fn parse(args: []const []const u8, default_audience: Audience, field: *[]const u8) error{UsageError}!Arguments {
        const action = std.meta.stringToEnum(Action, args[0]) orelse return invalid(field, "operation");
        var slots: std.EnumArray(Flags, ?[]const u8) = .initFill(null);
        var index: usize = 1;
        while (index < args.len) : (index += 1) {
            const argument = args[index];
            if (!std.mem.startsWith(u8, argument, "--")) return invalid(field, "option");
            const flag = std.meta.stringToEnum(Flags, argument[2..]) orelse return invalid(field, "option");
            if (slots.get(flag) != null) return invalid(field, @tagName(flag));
            if (flag == .json or flag == .silent) {
                slots.set(flag, "");
                continue;
            }
            if (index + 1 == args.len) return invalid(field, @tagName(flag));
            index += 1;
            const value = args[index];
            if ((value.len == 0 and flag != .summary) or std.mem.startsWith(u8, value, "--") or std.mem.indexOfScalar(u8, value, 0) != null)
                return invalid(field, @tagName(flag));
            slots.set(flag, value);
        }
        const run_id = slots.get(.run) orelse return invalid(field, "run");
        (journal.EntriesOptions{ .run_id = run_id, .limit = 1 }).validate() catch return invalid(field, "run");
        const library = slots.get(.@"sqlite-library") orelse "";
        if (library.len != 0 and !std.fs.path.isAbsolute(library)) return invalid(field, "sqlite-library");
        const audience = if (slots.get(.audience)) |name| std.meta.stringToEnum(Audience, name) orelse return invalid(field, "audience") else default_audience;
        const state = if (slots.get(.state)) |name| std.meta.stringToEnum(notifications.alert_probe.ProbeState, name) orelse return invalid(field, "state") else null;
        for ([_]Flags{ .probe, .state, .summary }) |flag| {
            if (action != .report and slots.get(flag) != null) return invalid(field, @tagName(flag));
        }
        for ([_]Flags{ .id, .by }) |flag| {
            if (action != .ack and slots.get(flag) != null) return invalid(field, @tagName(flag));
        }
        if (action == .report and slots.get(.probe) == null) return invalid(field, "probe");
        if (action == .report and state == null) return invalid(field, "state");
        if (action == .ack and slots.get(.id) == null) return invalid(field, "id");
        return .{
            .action = action,
            .root = slots.get(.root),
            .remote = slots.get(.remote) != null,
            .run_id = run_id,
            .library = library,
            .audience = if (slots.get(.json) != null) .json else audience,
            .probe = slots.get(.probe),
            .state = state,
            .summary = slots.get(.summary),
            .id = slots.get(.id),
            .by = slots.get(.by),
        };
    }

    fn invalid(field: *[]const u8, name: []const u8) error{UsageError} {
        field.* = name;
        return error.UsageError;
    }
};

pub fn run(init: std.process.Init, output: *Io.Writer, args: []const []const u8) !u8 {
    if (args.len == 0 or std.mem.eql(u8, args[0], "--help") or (args.len == 2 and std.mem.eql(u8, args[1], "--help"))) {
        try output.writeAll(help);
        return 0;
    }
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedBackend;
    var diagnostics = Io.File.stderr().writerStreaming(init.io, &.{});
    const default_audience: Audience = if (try Io.File.stdout().isTty(init.io)) .human else .json;
    var field: []const u8 = "option";
    const options = Arguments.parse(args, default_audience, &field) catch {
        try diagnostics.interface.print("Invalid alerts {s} option\n", .{field});
        return 2;
    };
    var client: std.http.Client = .{ .allocator = init.gpa, .io = init.io };
    defer client.deinit();
    var transport: notifications.channel_http.Native = .{ .client = &client, .pin_loopback = true };
    return execute(.{
        .allocator = init.gpa,
        .io = init.io,
        .environment = .{ .context = init.environ_map, .get = Environment.fromMap },
        .transport = transport.service(),
        .clock = native_read.clock,
        .account = username,
        .output = output,
        .diagnostics = &diagnostics.interface,
    }, options);
}

const Services = struct {
    allocator: Allocator,
    io: Io,
    environment: Environment,
    transport: notifications.channel_http.Transport,
    clock: smithers.run_store.Clock,
    account: *const fn (Allocator) (Allocator.Error || error{UnknownAccount})![]const u8,
    output: *Io.Writer,
    diagnostics: *Io.Writer,
};

fn execute(services: Services, options: Arguments) !u8 {
    if (options.remote or services.environment.read("SMITHERS_REMOTE") != null) {
        return refusal(services, options, "UnsupportedError", "This command requires the host that owns the local project; --remote is not supported", 1);
    }
    if (services.environment.read("SMITHERS_BACKEND")) |backend| {
        if (!std.mem.eql(u8, backend, "sqlite")) return refusal(services, options, "unsupported_database", "Installed alerts requires a local SQLite control journal", 1);
    }
    if (options.library.len == 0) {
        return refusal(services, options, "UsageError", "Invalid alerts sqlite-library option", 2);
    }
    const allocator = services.allocator;
    const io = services.io;
    var scope: std.heap.ArenaAllocator = .init(allocator);
    defer scope.deinit();
    const arena = scope.allocator();
    const path = try projectRoot(arena, io, options.root);
    const root = try Io.Dir.cwd().openDir(io, path, .{ .follow_symlinks = false });
    defer root.close(io);
    var field: []const u8 = "configuration";
    const config = readConfig(arena, io, root, &field) catch |err| switch (err) {
        error.InvalidJson => return refusal(services, options, "UsageError", config_model.filename ++ " is not valid JSON", 2),
        error.InvalidConfiguration => {
            const message = try std.fmt.allocPrint(arena, "{s} is invalid at {s}", .{ config_model.filename, field });
            return refusal(services, options, "UsageError", message, 2);
        },
        error.ConfigReadFailed => return refusal(services, options, "UsageError", "Cannot read " ++ config_model.filename, 2),
        else => |cause| return cause,
    };

    const actor = if (options.action == .ack) options.by orelse (services.account(arena) catch |err| switch (err) {
        error.UnknownAccount => return refusal(services, options, "UsageError", "Cannot read the operating system user name; pass --by", 2),
        error.OutOfMemory => return error.OutOfMemory,
    }) else null;
    var storage: LocalState = undefined;
    try storage.open(allocator, io, root, options.library);
    defer storage.deinit();
    var history: journal.SqliteStore = .{ .writer = &storage.writer, .consensus = .{ .context = null, .guard = noOwner } };
    defer history.deinit() catch |err| std.log.err("closing alerts journal {t}", .{err});
    const log: journal.Journal = .{ .io = io, .store = history.service(), .redactor = .structural, .digest = .standard };
    if (options.action == .report) try notifications.alert_probe.report(log, allocator, .{
        .run_id = options.run_id,
        .probe = options.probe.?,
        .state = options.state.?,
        .summary = options.summary,
    }, null);
    const rules = try projectPolicy(arena, allocator, log, config, options.run_id);
    const sql: notifications.SqliteJournalStore = .{
        .writer = &storage.writer,
        .redactor = .structural,
        .clock = services.clock,
        .generation_fencing = try storage.hasTable("flows_journal_generations"),
    };
    const queue: notifications.DurableQueue = .{ .backend = sql.backend(), .digest = .standard };
    var runtime: notifications.alert_runtime.Runtime = .{
        .rules = rules,
        .journal = log,
        .queue = queue.service(),
        .sink = .{ .context = null, .deliver = unavailableSink },
        .clock = services.clock,
        .durable = .{ .store = sql.backend() },
    };
    switch (options.action) {
        .report => {
            const selected = select(config, services.environment);
            if (selected == .none) {
                try reportOutput(arena, services.output, options, path, .none, selected.none, null);
                return 0;
            }
            var sink: notifications.alert_channels.ChannelSink = .{
                .channels = channels.Channels.init(services.transport, selected.options(), null) catch
                    return refusal(services, options, "UsageError", "The selected alert provider configuration is invalid", 2),
                .destination = selected.target(),
                .digest = .standard,
            };
            runtime.sink = sink.service();
            var tick = try runtime.tick(allocator, options.run_id, null);
            defer tick.deinit();
            try reportOutput(arena, services.output, options, path, std.meta.activeTag(selected), null, tick);
        },
        .list => {
            var listing = try runtime.standing(allocator, options.run_id, null);
            defer listing.deinit();
            try listOutput(arena, services.output, options, listing.items);
        },
        .ack => {
            const id = options.id.?;
            if (!try runtime.acknowledge(allocator, options.run_id, id, actor.?, null)) {
                const message = try std.fmt.allocPrint(arena, "No open alert on run {s} has the id {s}; the probe may have reported ok since", .{
                    options.run_id, id,
                });
                return refusal(services, options, "alert_not_open", message, 1);
            }
            try acknowledgeOutput(arena, services.output, options, path, actor.?);
        },
    }
    return 0;
}

fn refusal(services: Services, options: Arguments, code: []const u8, message: []const u8, status: u8) !u8 {
    if (options.audience == .human) {
        const safe = try safeText(services.allocator, message);
        defer if (safe.ptr != message.ptr) services.allocator.free(safe);
        try services.diagnostics.print("{s}\n", .{safe});
    } else {
        try writeJson(services.output, .{ .@"error" = .{ .code = code, .message = message } });
    }
    return status;
}

const Selected = union(Destination) {
    none: []const u8,
    email: struct { host: channels.Email, to: []const []const u8 },
    telegram: struct { host: channels.Telegram, chat: []const u8 },

    fn options(selected: Selected) channels.Options {
        return switch (selected) {
            .email => |email| .{ .email = email.host },
            .telegram => |telegram| .{ .telegram = telegram.host },
            .none => .{},
        };
    }

    fn target(selected: Selected) channels.Destination {
        return switch (selected) {
            .email => |email| .{ .email = email.to },
            .telegram => |telegram| .{ .telegram = telegram.chat },
            .none => unreachable,
        };
    }
};

fn select(config: Config, environment: Environment) Selected {
    if (config.telegram) |telegram| {
        if (environment.read(config_model.telegram_token_variable)) |token| return .{ .telegram = .{
            .host = .{ .token = .init(token), .url = telegram.url },
            .chat = telegram.chat_id,
        } };
    }
    if (config.email) |email| {
        if (environment.read(config_model.email_key_variable)) |key| return .{ .email = .{
            .host = .{ .api_key = .init(key), .from = email.from, .url = email.url },
            .to = email.to,
        } };
    }
    return .{ .none = if (config.telegram != null)
        "telegram is configured but " ++ config_model.telegram_token_variable ++ " is not set; recorded only"
    else if (config.email != null)
        "email is configured but " ++ config_model.email_key_variable ++ " is not set; recorded only"
    else
        "no destination configured; recorded only" };
}

fn noOwner(_: ?*anyopaque, _: *db.Transaction, _: journal.RunId, _: journal.OwnerId) db.DatabaseError!bool {
    return false;
}

fn unavailableSink(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8, _: policy.Alert) notifications.alert_sink.Error!notifications.alert_sink.Result {
    return .{ .failed = .{ .code = .sink_misconfigured, .message = "No alert channel selected" } };
}

fn username(arena: Allocator) (Allocator.Error || error{UnknownAccount})![]const u8 {
    var account: std.c.passwd = undefined;
    var result: ?*std.c.passwd = null;
    var scratch: [16 * 1024]u8 = undefined;
    if (std.c.getpwuid_r(std.c.geteuid(), &account, &scratch, scratch.len, &result) != 0 or result == null)
        return error.UnknownAccount;
    const name = std.mem.span(account.name orelse return error.UnknownAccount);
    if (name.len == 0 or !std.unicode.utf8ValidateSlice(name)) return error.UnknownAccount;
    return arena.dupe(u8, name);
}

fn projectRoot(allocator: Allocator, io: Io, explicit: ?[]const u8) ![]const u8 {
    const current = try Io.Dir.cwd().realPathFileAlloc(io, ".", allocator);
    if (explicit) |root| return std.fs.path.resolve(allocator, &.{ current, root });
    var path: []const u8 = current;
    while (true) {
        const candidate = try Io.Dir.cwd().openDir(io, path, .{ .follow_symlinks = false });
        defer candidate.close(io);
        if (try exists(candidate, io, state_directory)) return path;
        const repository = try exists(candidate, io, ".jj") or try exists(candidate, io, ".git");
        if (repository or try exists(candidate, io, "package.json")) {
            if (try exists(candidate, io, ".smithers/flows")) return path;
        }
        if (repository) return current;
        path = std.fs.path.dirname(path) orelse return current;
    }
}

fn exists(directory: Io.Dir, io: Io, name: []const u8) !bool {
    _ = directory.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return false,
        else => return err,
    };
    return true;
}

fn readConfig(allocator: Allocator, io: Io, root: Io.Dir, field: *[]const u8) !Config {
    const config = root.openDir(io, ".smithers", .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return .{},
        error.Canceled => return error.Canceled,
        else => return error.ConfigReadFailed,
    };
    defer config.close(io);
    try io.checkCancel();
    const handle = std.posix.openat(config.handle, "alerts.json", .{
        .ACCMODE = .RDONLY,
        .NOFOLLOW = true,
        .NOCTTY = true,
        .NONBLOCK = true,
        .CLOEXEC = true,
    }, 0) catch |err| switch (err) {
        error.FileNotFound => return .{},
        else => return error.ConfigReadFailed,
    };
    const file: Io.File = .{ .handle = handle, .flags = .{ .nonblocking = true } };
    defer file.close(io);
    const stat = file.stat(io) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.ConfigReadFailed,
    };
    if (stat.kind != .file or stat.size > config_model.maximum_bytes) return error.ConfigReadFailed;
    var buffer: [4096]u8 = undefined;
    var reader = file.readerStreaming(io, &buffer);
    const text = reader.interface.allocRemaining(allocator, .limited(config_model.maximum_bytes)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            try io.checkCancel();
            return error.ConfigReadFailed;
        },
    };
    return config_model.parse(allocator, text, field);
}

const LocalState = struct {
    directory: Io.Dir,
    library: smithers.sqlite.Library,
    connection: smithers.sqlite.Connection,
    writer: db.DurableWriter,

    fn open(state: *LocalState, allocator: Allocator, io: Io, root: Io.Dir, library: []const u8) !void {
        state.library = try smithers.sqlite.Library.open(library);
        errdefer state.library.close();
        root.createDir(io, state_directory, .fromMode(0o700)) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        state.directory = try root.openDir(io, state_directory, .{ .follow_symlinks = false });
        errdefer state.directory.close(io);
        if ((try state.directory.stat(io)).permissions.toMode() & 0o022 != 0) return error.UnsafeStateDirectory;
        if (!try exists(state.directory, io, database_leaf)) {
            const fresh = state.directory.createFile(io, database_leaf, .{ .exclusive = true, .permissions = .fromMode(0o600) }) catch |err| switch (err) {
                error.PathAlreadyExists => null,
                else => return err,
            };
            if (fresh) |file| file.close(io);
        }
        const info = try state.directory.statFile(io, database_leaf, .{ .follow_symlinks = false });
        if (info.kind != .file or info.nlink != 1) return error.UnsafeStateFile;
        var file = try smithers.sqlite_file_scope.Database.inspect(allocator, io, state.directory, database_leaf);
        defer file.deinit(allocator);
        state.connection = try smithers.sqlite.Connection.open(&state.library, io, file.path, .{ .create = false, .no_follow = true, .busy_timeout_ms = 1000 });
        errdefer state.closeConnection();
        try file.check(io);
        state.writer = .{ .client = state.connection.service(), .allocator = allocator, .io = io, .observer = .{ .context = null, .event = observe } };
        if (!try state.hasTable("flows_journal_events")) {
            if (try state.isNonEmpty() and !try state.hasTable("flows_journal_events")) return error.InvalidControlSchema;
            var applied = try smithers.sqlite_state.initialize(allocator, &state.writer);
            defer applied.deinit();
        }
    }

    fn hasTable(state: *LocalState, table: []const u8) !bool {
        var present = false;
        try state.writer.query("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1", &.{.{ .text = table }}, .{ .context = &present, .row = mark });
        return present;
    }

    fn isNonEmpty(state: *LocalState) !bool {
        var present = false;
        try state.writer.query("SELECT 1 FROM sqlite_schema WHERE type = 'table' LIMIT 1", &.{}, .{ .context = &present, .row = mark });
        return present;
    }

    fn mark(context: ?*anyopaque, row: []const db.Field) db.DatabaseError!void {
        if (row.len != 1 or row[0].value != .integer or row[0].value.integer != 1) return error.Schema;
        const present: *bool = @ptrCast(@alignCast(context orelse return error.Schema));
        present.* = true;
    }

    fn deinit(state: *LocalState) void {
        state.closeConnection();
        state.library.close();
        state.directory.close(state.writer.io);
        state.* = undefined;
    }

    fn closeConnection(state: *LocalState) void {
        state.connection.close() catch |err| std.log.warn("closing alerts database {t}", .{err});
    }

    fn observe(_: ?*anyopaque, event: db.WriteObserver.Event, err: db.DatabaseError) void {
        std.log.warn("alerts database {t} {t}", .{ event, err });
    }
};

fn projectPolicy(arena: Allocator, allocator: Allocator, log: journal.Journal, config: Config, run_id: []const u8) !policy.Policy {
    var rules: @FieldType(policy.Policy, "rules") = .{};
    if ((try log.head(run_id)).max_seq) |end| {
        var cursor: ?journal.Seq = null;
        while (true) {
            var page = try log.entries(allocator, .{ .run_id = run_id, .after = cursor, .limit = 512 });
            defer page.deinit();
            for (page.entries) |entry| {
                if (entry.seq > end) break;
                if (!std.mem.eql(u8, entry.run_id, run_id) or (cursor != null and entry.seq <= cursor.?)) return error.ReadFailed;
                cursor = entry.seq;
                if (!std.mem.startsWith(u8, entry.event_type, "flows.alerts.probe.")) continue;
                const parsed = std.json.parseFromSlice(std.json.Value, allocator, entry.payload_json, .{}) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.ReadFailed,
                };
                defer parsed.deinit();
                if (parsed.value != .object) continue;
                const probe = parsed.value.object.get("probe") orelse continue;
                if (probe != .string or rules.contains(probe.string)) continue;
                const expected = notifications.alert_probe.eventType(allocator, probe.string) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => continue,
                };
                defer allocator.free(expected);
                if (std.mem.eql(u8, expected, entry.event_type)) try rules.put(arena, try arena.dupe(u8, probe.string), .{ .after_ms = 0 });
            }
            if (cursor == end) break;
            if (!page.has_more or page.entries.len == 0) return error.ReadFailed;
        }
    }
    for (config.probes.keys(), config.probes.values()) |name, rule| try rules.put(arena, name, rule);
    var result = try notifications.alert_probe.probes(arena, rules);
    result.defaults = config.defaults;
    return result;
}

const Page = struct {
    alertId: []const u8,
    condition: []const u8,
    severity: policy.Severity,
    since: []const u8,
    reminder: ?u53,
    summary: ?[]const u8,
};

const Listed = struct {
    alertId: []const u8,
    condition: []const u8,
    severity: policy.Severity,
    since: []const u8,
    reminder: ?u53,
    summary: ?[]const u8,
    state: @FieldType(notifications.alert_runtime.Standing, "state"),
    acknowledgedBy: ?[]const u8,
};

fn pageOf(arena: Allocator, alert: policy.Alert) !Page {
    var first = alert;
    first.reminder = null;
    return .{
        .alertId = try policy.alertId(arena, first),
        .condition = alert.condition,
        .severity = alert.severity,
        .since = try smithers.calendar.iso(arena, alert.since),
        .reminder = alert.reminder,
        .summary = alert.summary,
    };
}

fn pages(arena: Allocator, alerts: []const policy.Alert) ![]const Page {
    const result = try arena.alloc(Page, alerts.len);
    for (alerts, result) |alert, *page| page.* = try pageOf(arena, alert);
    return result;
}

fn reportOutput(arena: Allocator, out: *Io.Writer, options: Arguments, root: []const u8, destination: Destination, note: ?[]const u8, tick: ?notifications.alert_runtime.Tick) !void {
    const delivered = if (tick) |outcome| try pages(arena, outcome.delivered) else &.{};
    const failed = if (tick) |outcome| try pages(arena, outcome.failed) else &.{};
    const refused = if (tick) |outcome| try pages(arena, outcome.refused) else &.{};
    const suppressed = if (tick) |outcome| try pages(arena, outcome.suppressed) else &.{};
    if (options.audience != .human) return writeJson(out, .{
        .runId = options.run_id,
        .probe = options.probe.?,
        .state = options.state.?,
        .destination = destination,
        .note = note,
        .delivered = delivered,
        .failed = failed,
        .refused = refused,
        .suppressed = suppressed,
    });
    try out.print("alerts report\nRecorded {s} {s} on {s}.\n", .{
        try safeText(arena, options.probe.?), @tagName(options.state.?), try safeText(arena, options.run_id),
    });
    try lines(arena, out, try std.fmt.allocPrint(arena, "Delivered by {s}", .{@tagName(destination)}), delivered);
    try lines(arena, out, "Not delivered, retried on the next report", failed);
    try lines(arena, out, "Refused, the run's inbox is full", refused);
    try lines(arena, out, "Already paged or acknowledged", suppressed);
    if (note) |message| try out.print("{c}{s}.\n", .{ std.ascii.toUpper(message[0]), message[1..] });
    try next(out, options, root);
}

fn lines(arena: Allocator, out: *Io.Writer, label: []const u8, values: []const Page) !void {
    for (values) |page| {
        try out.print("{s}: {s} {s}", .{ label, try safeText(arena, page.condition), try safeText(arena, page.alertId) });
        if (page.reminder) |repeat| try out.print(" (reminder {d})", .{repeat});
        try out.writeByte('\n');
    }
}

fn listOutput(arena: Allocator, out: *Io.Writer, options: Arguments, items: []const notifications.alert_runtime.Standing) !void {
    const listed = try arena.alloc(Listed, items.len);
    for (items, listed) |item, *result| {
        const page = try pageOf(arena, item.alert);
        result.* = .{
            .alertId = page.alertId,
            .condition = page.condition,
            .severity = page.severity,
            .since = page.since,
            .reminder = page.reminder,
            .summary = page.summary,
            .state = item.state,
            .acknowledgedBy = item.acknowledged_by,
        };
    }
    if (options.audience != .human) return writeJson(out, .{ .runId = options.run_id, .alerts = listed });
    try out.writeAll("alerts list\n");
    if (listed.len == 0) return out.print("No open alerts on {s}.\n", .{try safeText(arena, options.run_id)});
    for (listed) |item| {
        try out.print("{s}  {s}  {s}  {s}  {s}", .{
            try safeText(arena, item.condition), @tagName(item.state),              try safeText(arena, item.acknowledgedBy orelse "-"),
            item.since,                          try safeText(arena, item.alertId),
        });
        if (item.summary) |summary| {
            const text = std.mem.trimEnd(u8, summary, &std.ascii.whitespace);
            if (text.len != 0) try out.print("  {s}", .{try safeText(arena, text)});
        }
        try out.writeByte('\n');
    }
}

fn acknowledgeOutput(arena: Allocator, out: *Io.Writer, options: Arguments, root: []const u8, actor: []const u8) !void {
    if (options.audience != .human) return writeJson(out, .{ .runId = options.run_id, .alertId = options.id.?, .by = actor, .acknowledged = true });
    try out.print("alerts ack\n{s} acknowledged {s}.\n", .{ try safeText(arena, actor), try safeText(arena, options.id.?) });
    try next(out, options, root);
}

fn writeJson(out: *Io.Writer, value: anytype) Io.Writer.Error!void {
    try std.json.Stringify.value(value, .{ .emit_null_optional_fields = false }, out);
    try out.writeByte('\n');
}

fn next(out: *Io.Writer, options: Arguments, root: []const u8) Io.Writer.Error!void {
    for ([_][]const u8{ options.run_id, root, options.library }) |argument| {
        for (argument) |byte| if (byte < 32 or byte == 127) return;
    }
    try out.writeAll("Next:\nsmithers-zig alerts list --run ");
    try shellArgument(out, options.run_id);
    try out.writeAll(" --root ");
    try shellArgument(out, root);
    try out.writeAll(" --sqlite-library ");
    try shellArgument(out, options.library);
    try out.writeByte('\n');
}

fn shellArgument(out: *Io.Writer, text: []const u8) Io.Writer.Error!void {
    for (text) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.indexOfScalar(u8, "_/.-:", byte) == null) break;
    } else return out.writeAll(text);
    try out.writeByte('\'');
    for (text) |byte| {
        switch (byte) {
            '\'' => try out.writeAll("'\\''"),
            else => try out.writeByte(byte),
        }
    }
    try out.writeByte('\'');
}

fn safeText(arena: Allocator, text: []const u8) ![]const u8 {
    for (text) |byte| {
        if (byte < 32 or byte == 127) break;
    } else return text;
    var escaped: Io.Writer.Allocating = .init(arena);
    defer escaped.deinit();
    for (text) |byte| {
        if (byte < 32 or byte == 127) {
            escaped.writer.print("\\x{x:0>2}", .{byte}) catch return error.OutOfMemory;
        } else escaped.writer.writeByte(byte) catch return error.OutOfMemory;
    }
    return escaped.toOwnedSlice();
}
