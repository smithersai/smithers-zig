//! Answers "which runs need me?" over an existing native workspace database.
//!
//! fleet list|count|board --engine live|sql --state <db> --sqlite-library <lib> [filters]
//! fleet watch            --state <db> --sqlite-library <lib> [--interval-ms <n>] [--for-ms <n>]
//! fleet shell --engine live|sql --state <db> --sqlite-library <lib>   one request per input line
//! fleet install-indexes  --state <db> --sqlite-library <lib>          writes four indexes
const std = @import("std");
const smithers = @import("smithers");
const Filter = @import("filter.zig").Filter;
const Projection = @import("live.zig").Projection;
const State = @import("state.zig").State;
const sql = @import("sql.zig");
const protocol = smithers.control.protocol;
const read = smithers.control.read;
const Allocator = std.mem.Allocator;

test {
    _ = @import("cause.zig");
}

const Action = enum { list, count, board, watch, shell, @"install-indexes" };
const Engine = enum { live, sql };
const Flag = enum { state, @"sqlite-library", engine, flow, status, since, until, sort, parent, trigger, limit, cursor, @"interval-ms", @"for-ms" };

const Request = struct {
    action: Action,
    listing: protocol.List = .{},
    state: ?[]const u8 = null,
    library: ?[]const u8 = null,
    engine: Engine = .live,
    interval_ms: i64 = 50,
    for_ms: ?i64 = null,

    /// Accepts the same filters, with the same refusals, as `runs list`.
    fn parse(args: []const []const u8) !Request {
        if (args.len == 0) return error.UsageError;
        var request: Request = .{ .action = std.meta.stringToEnum(Action, args[0]) orelse return error.UsageError };
        const listing = &request.listing;
        var seen: std.EnumSet(Flag) = .empty;
        var i: usize = 1;
        while (i < args.len) : (i += 2) {
            if (!std.mem.startsWith(u8, args[i], "--") or i + 1 == args.len) return error.UsageError;
            const flag = std.meta.stringToEnum(Flag, args[i][2..]) orelse return error.UsageError;
            if (seen.contains(flag)) return error.UsageError;
            seen.insert(flag);
            const value = args[i + 1];
            if (value.len == 0 or value.len > 65_536) return error.UsageError;
            switch (flag) {
                .state => request.state = value,
                .@"sqlite-library" => request.library = value,
                .engine => request.engine = std.meta.stringToEnum(Engine, value) orelse return error.UsageError,
                .flow => listing.filters.flowId = value,
                .status => listing.filters.status = std.meta.stringToEnum(protocol.Status, value) orelse return error.UsageError,
                .since => listing.filters.since = @floatFromInt(try smithers.run_listing.instant(value)),
                .until => listing.filters.until = @floatFromInt(try smithers.run_listing.instant(value)),
                .sort => listing.order = std.meta.stringToEnum(protocol.Order, value) orelse return error.UsageError,
                .parent => listing.filters.parentRunId = value,
                .trigger => listing.filters.triggerId = value,
                .limit => {
                    listing.limit = std.fmt.parseInt(usize, value, 10) catch return error.UsageError;
                    if (listing.limit == 0 or listing.limit > protocol.max_limit) return error.UsageError;
                },
                .cursor => listing.cursor = value,
                .@"interval-ms" => request.interval_ms = std.fmt.parseInt(u31, value, 10) catch return error.UsageError,
                .@"for-ms" => request.for_ms = std.fmt.parseInt(u31, value, 10) catch return error.UsageError,
            }
        }
        if (request.action == .count and (seen.contains(.limit) or seen.contains(.cursor))) return error.UsageError;
        try smithers.run_listing.checkedRange(listing.filters.since, listing.filters.until);
        return request;
    }
};

const Selector = struct {
    session: *Session,
    wanted: Filter,

    fn scan(context: *const anyopaque, arena: Allocator, io: std.Io, query: read.Query) read.CatalogError!read.Page {
        const selector: *const Selector = @ptrCast(@alignCast(context));
        try io.checkCancel();
        // The local command reads as the workspace owner, without a launcher scope.
        if (query.launcher != null) return error.PersistenceFailed;
        return switch (selector.session.engine) {
            .live => selector.session.projection.page(arena, selector.wanted, query),
            .sql => selector.session.pushdown.page(arena, selector.wanted, query),
        };
    }

    fn find(_: *const anyopaque, _: Allocator, _: std.Io, _: []const u8, _: ?protocol.Launcher) read.CatalogError!?read.Entry {
        return error.PersistenceFailed;
    }
};

pub const Session = struct {
    allocator: Allocator,
    io: std.Io,
    engine: Engine,
    state: State,
    snapshots: smithers.engine_store_sql.SqlStore,
    projection: Projection,
    pushdown: sql.Pushdown,

    pub fn init(session: *Session, allocator: Allocator, io: std.Io, path: []const u8, library: []const u8, engine: Engine) !void {
        session.* = .{ .allocator = allocator, .io = io, .engine = engine, .state = undefined, .snapshots = undefined, .projection = undefined, .pushdown = undefined };
        try session.state.init(allocator, io, path, library, true);
        session.snapshots = .{ .writer = &session.state.writer };
        session.projection = .init(allocator, &session.state);
        session.pushdown = try .detect(&session.state);
    }

    pub fn deinit(session: *Session) void {
        session.projection.deinit();
        session.state.deinit();
    }

    /// Answer from one read snapshot.
    pub fn answer(session: *Session, request: Request, output: *std.Io.Writer) !u8 {
        try session.state.run("BEGIN DEFERRED");
        defer session.state.run("COMMIT") catch |err| std.log.err("ending the read snapshot failed: {t}", .{err});
        var scratch: std.heap.ArenaAllocator = .init(session.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        if (session.engine == .live) session.projection.refresh() catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => return err,
            else => return unavailable(arena, output),
        };
        const wanted: Filter = .from(request.listing);
        switch (request.action) {
            .list => {
                const selector: Selector = .{ .session = session, .wanted = wanted };
                const service: read.ReadService = .{
                    .store = .{
                        .allocator = session.allocator,
                        .io = session.io,
                        .backend = session.snapshots.service(),
                        .digest = .standard,
                        .clock = .{ .context = null, .now_ms = now },
                    },
                    .catalog = .{ .context = &selector, .find = Selector.find, .scan = Selector.scan },
                    .executor_observer = .{},
                };
                const access: protocol.Access = .{
                    .principal = .{ .actor = .{ .id = "local", .kind = "workspace" }, .stamped_at = now(null, session.io) },
                    .sees_all_runs = true,
                };
                switch (try service.list(arena, session.io, access, request.listing)) {
                    .ok => |page| return write(output, page, 0),
                    .fail => |fault| return write(output, try fault.encode(arena), 1),
                }
            },
            .count => {
                const total = (switch (session.engine) {
                    .live => session.projection.count(wanted),
                    .sql => session.pushdown.count(arena, wanted),
                }) catch |err| switch (err) {
                    error.PersistenceFailed => return unavailable(arena, output),
                    else => |host| return host,
                };
                return write(output, .{ .count = total }, 0);
            },
            .board => {
                const board = (switch (session.engine) {
                    .live => session.projection.board(arena),
                    .sql => session.pushdown.board(arena),
                }) catch |err| switch (err) {
                    error.PersistenceFailed => return unavailable(arena, output),
                    else => |host| return host,
                };
                try board.write(output);
                try output.writeByte('\n');
                return 0;
            },
            else => return error.UsageError,
        }
    }

    fn unavailable(arena: Allocator, output: *std.Io.Writer) !u8 {
        const fault: protocol.ControlError = .{ .PersistenceError = "queryRuns" };
        return write(output, try fault.encode(arena), 1);
    }

    fn write(output: *std.Io.Writer, value: anytype, code: u8) !u8 {
        try std.json.Stringify.value(value, .{ .emit_null_optional_fields = false, .escape_unicode = true }, output);
        try output.writeByte('\n');
        return code;
    }

    /// Report each run that starts needing a person, once per transition.
    fn watch(session: *Session, output: *std.Io.Writer, request: Request) !void {
        const begin = std.Io.Clock.awake.now(session.io);
        var primed = false;
        while (true) {
            const looked = std.Io.Clock.awake.now(session.io);
            {
                try session.state.run("BEGIN DEFERRED");
                defer session.state.run("COMMIT") catch |err| std.log.err("ending the read snapshot failed: {t}", .{err});
                const rebuilds = session.projection.rebuilds;
                try session.projection.refresh();
                // A rebuild loses the prior statuses. Say so instead of guessing.
                if (primed and session.projection.rebuilds != rebuilds) try output.writeAll("{\"event\":\"resync\"}\n");
            }
            const refreshed = looked.durationTo(std.Io.Clock.awake.now(session.io)).toMicroseconds();
            const seen = std.Io.Clock.real.now(session.io).toMicroseconds();
            if (!primed) {
                try write_event(output, .{ .event = "ready", .runs = session.projection.slots.len, .buildUs = refreshed });
                primed = true;
            } else for (session.projection.changes.items) |change| {
                const slot = session.projection.slots.get(change.slot);
                const status = slot.status orelse continue;
                if (status != .failed and status != .@"waiting-approval") continue;
                if (change.before == status) continue;
                try write_event(output, .{
                    .event = "attention",
                    .runId = slot.run_id,
                    .flowId = session.projection.name(slot.flow),
                    .status = status,
                    .cause = session.projection.name(slot.cause),
                    .seenUs = seen,
                    .refreshUs = refreshed,
                });
            }
            try output.flush();
            if (request.for_ms) |limit| {
                if (begin.durationTo(std.Io.Clock.awake.now(session.io)).toMilliseconds() >= limit) return;
            }
            try session.io.sleep(.fromMilliseconds(request.interval_ms), .awake);
        }
    }

    fn write_event(output: *std.Io.Writer, value: anytype) !void {
        _ = try write(output, value, 0);
    }

    /// Each answer is followed by one timing line.
    fn shell(session: *Session, input: *std.Io.Reader, output: *std.Io.Writer) !void {
        while (try input.takeDelimiter('\n')) |line| {
            var arena_state: std.heap.ArenaAllocator = .init(session.allocator);
            defer arena_state.deinit();
            // JSON arrays carry arguments that contain spaces or cursors.
            const args = std.json.parseFromSliceLeaky([]const []const u8, arena_state.allocator(), line, .{}) catch {
                try output.writeAll("{\"error\":\"expected a JSON array of arguments\"}\n{\"us\":0}\n");
                try output.flush();
                continue;
            };
            const start = std.Io.Clock.awake.now(session.io);
            const request = Request.parse(args) catch |err| {
                try output.print("{{\"error\":\"{t}\"}}\n{{\"us\":0}}\n", .{err});
                try output.flush();
                continue;
            };
            _ = try session.answer(request, output);
            try output.print("{{\"us\":{d}}}\n", .{start.durationTo(std.Io.Clock.awake.now(session.io)).toMicroseconds()});
            try output.flush();
        }
    }
};

fn now(_: ?*anyopaque, io: std.Io) i64 {
    return std.Io.Clock.real.now(io).toMilliseconds();
}

fn installIndexes(allocator: Allocator, io: std.Io, path: []const u8, library: []const u8) !void {
    var state: State = undefined;
    try state.init(allocator, io, path, library, false);
    defer state.deinit();
    for (sql.install) |statement| try state.run(statement);
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var buffer: [16 * 1024]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(init.io, &buffer);
    const code = execute(init, args[1..], &stdout.interface) catch |err| {
        var stderr = std.Io.File.stderr().writerStreaming(init.io, &.{});
        try stderr.interface.print("fleet: {t}\n", .{err});
        std.process.exit(1);
    };
    try stdout.interface.flush();
    if (code != 0) std.process.exit(code);
}

fn execute(init: std.process.Init, args: []const []const u8, output: *std.Io.Writer) !u8 {
    const request = try Request.parse(args);
    const path = request.state orelse return error.MissingStatePath;
    const library = request.library orelse return error.MissingSqliteLibrary;
    if (request.action == .@"install-indexes") {
        try installIndexes(init.gpa, init.io, path, library);
        return 0;
    }
    var session: Session = undefined;
    try session.init(init.gpa, init.io, path, library, request.engine);
    defer session.deinit();
    switch (request.action) {
        .shell => {
            const buffer = try init.gpa.alloc(u8, 256 * 1024);
            defer init.gpa.free(buffer);
            var stdin = std.Io.File.stdin().readerStreaming(init.io, buffer);
            try session.shell(&stdin.interface, output);
            return 0;
        },
        .watch => {
            try session.watch(output, request);
            return 0;
        },
        else => return session.answer(request, output),
    }
}
