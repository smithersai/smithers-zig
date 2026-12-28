//! Reads or follows the recorded events of one durable run as JSON Lines.
const std = @import("std");
const smithers = @import("smithers");
const native_read = @import("native_read.zig");
const protocol = smithers.control.protocol;
const watch = smithers.control.watch;

/// How long a quiet follower waits before checking whether the run settled.
const settle_interval: std.Io.Duration = .fromMilliseconds(1000);
const max_events = 10_000;
const Flag = enum { state, @"sqlite-library", after, @"after-offset", limit, follow, json };

const Arguments = struct {
    state: []const u8,
    library: []const u8,
    run_id: []const u8,
    start: ?watch.Cursor,
    limit: ?usize,
    follow: bool,

    fn parse(args: []const []const u8) !Arguments {
        var state: ?[]const u8 = null;
        var library: ?[]const u8 = null;
        var run_id: ?[]const u8 = null;
        var after: ?u64 = null;
        var offset: ?u64 = null;
        var limit: ?usize = null;
        var flags: std.EnumSet(Flag) = .empty;
        var index: usize = 0;
        while (index < args.len) {
            const text = args[index];
            index += 1;
            if (!std.mem.startsWith(u8, text, "--")) {
                if (run_id != null or text.len == 0) return error.UsageError;
                run_id = text;
                continue;
            }
            const flag = std.meta.stringToEnum(Flag, text[2..]) orelse return error.UsageError;
            if (flags.contains(flag)) return error.UsageError;
            flags.insert(flag);
            if (flag == .follow or flag == .json) continue;
            if (index == args.len) return error.UsageError;
            const value = args[index];
            index += 1;
            if (value.len == 0 or std.mem.startsWith(u8, value, "--")) return error.UsageError;
            switch (flag) {
                .state => state = value,
                .@"sqlite-library" => library = value,
                .after => after = std.fmt.parseInt(u64, value, 10) catch return error.UsageError,
                .@"after-offset" => offset = std.fmt.parseInt(u64, value, 10) catch return error.UsageError,
                .limit => {
                    const count = std.fmt.parseInt(usize, value, 10) catch return error.UsageError;
                    if (count == 0 or count > max_events) return error.UsageError;
                    limit = count;
                },
                .follow, .json => unreachable,
            }
        }
        if (offset != null and after == null) return error.UsageError;
        const start: ?watch.Cursor = if (after) |sequence| .{ .sequence = sequence, .offset = offset } else null;
        if (start) |cursor| if (!cursor.valid()) return error.UsageError;
        return .{
            .state = state orelse return error.MissingStatePath,
            .library = library orelse return error.MissingSqliteLibrary,
            .run_id = run_id orelse return error.MissingRunId,
            .start = start,
            .limit = limit,
            .follow = flags.contains(.follow),
        };
    }
};

pub fn run(init: std.process.Init, output: *std.Io.Writer, args: []const []const u8) !u8 {
    const allocator = init.gpa;
    const io = init.io;
    const options = try Arguments.parse(args);
    var native: native_read.NativeRead = undefined;
    try native.init(allocator, io, options.state, options.library);
    defer native.deinit();
    var fence: smithers.journal.NativeConsensus = .{ .digest = .standard };
    var history: smithers.journal.SqliteStore = .{ .writer = &native.writer, .consensus = fence.service() };
    defer history.deinit() catch |err| std.log.err("run log journal close failed: {t}", .{err});

    const source: smithers.journal.Journal = .{ .io = io, .store = history.service(), .redactor = .structural, .digest = .standard };

    // An operator Watch reports an absent run as an empty history. A command
    // that names one run must tell a mistyped identifier from a quiet run.
    // Alerts and other journal-only partitions have events without a run record.
    const control = native.service();
    {
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const entry = try control.catalog.find(control.catalog.context, scratch.allocator(), io, options.run_id, null);
        if (entry == null and !try recorded(source, options.run_id)) return writeFault(allocator, output, .{ .RunNotFound = options.run_id });
    }

    var reader: Reader = .{
        .allocator = allocator,
        .output = output,
        .service = .{
            .source = source,
            .catalog = control.catalog,
        },
        .run_id = options.run_id,
        .cursor = options.start,
        .remaining = options.limit,
        .flush = options.follow,
    };
    const end = if (options.follow) try reader.follow(control.store) else try reader.read(null);
    return switch (end) {
        .settled => 0,
        .failed => 1,
        .limited => switch (try reader.rest()) {
            .settled => 0,
            .failed => 1,
            .limited => more: {
                // Leave stdout as pure JSON Lines. The hint names the whole cursor.
                var diagnostics = std.Io.File.stderr().writerStreaming(io, &.{});
                const cursor = reader.cursor.?;
                try diagnostics.interface.print("smithers-zig: more events recorded; continue with --after {d}", .{cursor.sequence});
                if (cursor.offset) |offset| try diagnostics.interface.print(" --after-offset {d}", .{offset});
                try diagnostics.interface.writeByte('\n');
                break :more 0;
            },
        },
    };
}

pub const End = enum { settled, limited, failed };

pub const Reader = struct {
    allocator: std.mem.Allocator,
    output: *std.Io.Writer,
    service: watch.Service,
    run_id: []const u8,
    cursor: ?watch.Cursor,
    remaining: ?usize,
    flush: bool,

    /// Streams until the run settles. Reading once more after observing the
    /// terminal status delivers events that committed between the last page and
    /// that status.
    pub fn follow(reader: *Reader, live: smithers.run_store.RunStore) !End {
        const end = try reader.read(live);
        return if (end == .settled) reader.read(null) else end;
    }

    /// Streams to the current end of history, or until the run settles when a
    /// live run store is supplied.
    pub fn read(reader: *Reader, live: ?smithers.run_store.RunStore) !End {
        var stream = switch (try reader.open(live != null)) {
            .stream => |stream| stream,
            .fail => |fault| return reader.fail(fault),
        };
        defer stream.deinit();
        const timeout: std.Io.Timeout = if (live != null) .{ .duration = .{ .raw = settle_interval, .clock = .awake } } else .none;
        while (true) {
            if (reader.remaining == 0) return .limited;
            switch (try stream.next(timeout)) {
                .event => |event| {
                    try std.json.Stringify.value(event, .{ .emit_null_optional_fields = false, .escape_unicode = true }, reader.output);
                    try reader.output.writeByte('\n');
                    if (reader.flush) try reader.output.flush();
                    reader.cursor = event.cursor;
                    if (reader.remaining) |*count| count.* -= 1;
                },
                .timeout => if (try settled(live.?, reader.run_id)) return .settled,
                .done => return .settled,
                .fail => |fault| return reader.fail(fault),
            }
        }
    }

    /// Reports whether recorded events remain after a limited read: `.limited`
    /// when they do and `.settled` when they do not. A failure is written like
    /// any other, so a partial log never looks complete.
    pub fn rest(reader: *Reader) !End {
        var stream = switch (try reader.open(false)) {
            .stream => |stream| stream,
            .fail => |fault| return reader.fail(fault),
        };
        defer stream.deinit();
        return switch (try stream.next(.none)) {
            .event => .limited,
            .fail => |fault| reader.fail(fault),
            .timeout, .done => .settled,
        };
    }

    fn open(reader: *Reader, live: bool) !watch.Service.Open {
        // The command already opened the database file as its owner.
        const access: protocol.Access = .{
            .principal = .{ .actor = .{ .id = "local", .kind = "workspace" }, .stamped_at = 0 },
            .sees_all_runs = true,
        };
        return reader.service.open(reader.allocator, access, .{
            .run_id = reader.run_id,
            .after_cursor = reader.cursor,
            .follow = live,
        });
    }

    fn fail(reader: *Reader, fault: watch.Fault) !End {
        _ = try writeFault(reader.allocator, reader.output, fault);
        return .failed;
    }
};

fn recorded(source: smithers.journal.Journal, run_id: []const u8) !bool {
    const head = source.head(run_id) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |host| return host,
        // Opening the Watch reports this failure with its typed code.
        else => return true,
    };
    return head.max_seq != null;
}

/// A journal-only partition has no run to wait for.
fn settled(store: smithers.run_store.RunStore, run_id: []const u8) !bool {
    var current = store.get(run_id) catch |err| switch (err) {
        error.NotFoundRow => return true,
        else => |failure| return failure,
    };
    defer current.deinit();
    return smithers.run_store.terminal(current.row().snapshot.status);
}

fn writeFault(allocator: std.mem.Allocator, output: *std.Io.Writer, fault: watch.Fault) !u8 {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    try std.json.Stringify.value(try fault.encode(scratch.allocator()), .{ .escape_unicode = true }, output);
    try output.writeByte('\n');
    return 1;
}
