//! Local read-only commands for the durable run catalog.
const std = @import("std");
const smithers = @import("smithers");
const native_read = @import("native_read.zig");
const protocol = smithers.control.protocol;

pub const Action = enum { list, count };
const Flag = enum { state, @"sqlite-library", flow, status, since, until, sort, parent, trigger, limit, cursor, json };

const Arguments = struct {
    state: []const u8,
    library: []const u8,
    listing: protocol.List = .{},

    fn parse(action: Action, args: []const []const u8) !Arguments {
        var state: ?[]const u8 = null;
        var library: ?[]const u8 = null;
        var listing: protocol.List = .{};
        var flags: std.EnumSet(Flag) = .empty;
        var index: usize = 0;
        while (index < args.len) {
            const flag_text = args[index];
            index += 1;
            if (!std.mem.startsWith(u8, flag_text, "--")) return error.UsageError;
            const flag = std.meta.stringToEnum(Flag, flag_text[2..]) orelse return error.UsageError;
            if (flags.contains(flag)) return error.UsageError;
            flags.insert(flag);
            if (flag == .json) continue;
            if (index == args.len) return error.UsageError;
            const value = args[index];
            index += 1;
            if (value.len == 0 or value.len > 65_536 or std.mem.startsWith(u8, value, "--")) return error.UsageError;
            switch (flag) {
                .state => state = value,
                .@"sqlite-library" => library = value,
                .flow => listing.filters.flowId = value,
                .status => listing.filters.status = std.meta.stringToEnum(protocol.Status, value) orelse return error.UsageError,
                .since => listing.filters.since = @floatFromInt(try smithers.run_listing.instant(value)),
                .until => listing.filters.until = @floatFromInt(try smithers.run_listing.instant(value)),
                .sort => listing.order = std.meta.stringToEnum(protocol.Order, value) orelse return error.UsageError,
                .parent => listing.filters.parentRunId = value,
                .trigger => listing.filters.triggerId = value,
                .limit => {
                    if (action == .count) return error.UsageError;
                    listing.limit = std.fmt.parseInt(usize, value, 10) catch return error.UsageError;
                    if (listing.limit == 0 or listing.limit > protocol.max_limit) return error.UsageError;
                },
                .cursor => {
                    if (action == .count) return error.UsageError;
                    listing.cursor = value;
                },
                .json => unreachable,
            }
        }
        try smithers.run_listing.checkedRange(listing.filters.since, listing.filters.until);
        return .{
            .state = state orelse return error.MissingStatePath,
            .library = library orelse return error.MissingSqliteLibrary,
            .listing = listing,
        };
    }
};

pub fn run(init: std.process.Init, output: *std.Io.Writer, action: Action, args: []const []const u8) !u8 {
    const allocator = init.gpa;
    const io = init.io;
    const options = try Arguments.parse(action, args);
    var native: native_read.NativeRead = undefined;
    try native.init(allocator, io, options.state, options.library);
    defer native.deinit();
    const access: protocol.Access = .{ .principal = .{
        .actor = .{ .id = "local", .kind = "workspace" },
        .stamped_at = native_read.clock.now_ms(native_read.clock.context, io),
    }, .sees_all_runs = true };
    try native.require("BEGIN DEFERRED");
    var committed = false;
    defer if (!committed) {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        native.require("ROLLBACK") catch |err| std.log.err("rolling back run list snapshot failed: {t}", .{err});
    };
    var control = native.service();
    if (action == .list) control.executor_observer = .{};
    const code = try switch (action) {
        .list => page: {
            var scratch: std.heap.ArenaAllocator = .init(allocator);
            defer scratch.deinit();
            const arena = scratch.allocator();
            break :page switch (try control.list(arena, io, access, options.listing)) {
                .ok => |page| writeResult(output, page, 0),
                .fail => |fault| writeResult(output, try fault.encode(arena), 1),
            };
        },
        .count => count(allocator, io, output, control, access, options.listing),
    };
    try native.require("COMMIT");
    committed = true;
    return code;
}

fn count(allocator: std.mem.Allocator, io: std.Io, output: *std.Io.Writer, control: smithers.control.ReadService, access: protocol.Access, listing: protocol.List) !u8 {
    var request = listing;
    request.limit = protocol.max_limit;
    var cursor: ?[]u8 = null;
    defer if (cursor) |saved| allocator.free(saved);
    var total: usize = 0;
    while (true) {
        try io.checkCancel();
        request.cursor = cursor;
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const page = switch (try control.list(arena, io, access, request)) {
            .ok => |page| page,
            .fail => |fault| return writeResult(output, try fault.encode(arena), 1),
        };
        total = std.math.add(usize, total, page.items.len) catch return error.PersistenceError;
        const next = page.nextCursor orelse return writeResult(output, .{ .count = total }, 0);
        if (cursor) |saved| {
            if (std.mem.eql(u8, saved, next)) return error.PersistenceError;
        }
        const copied = try allocator.dupe(u8, next);
        if (cursor) |saved| allocator.free(saved);
        cursor = copied;
    }
}

fn writeResult(output: *std.Io.Writer, value: anytype, code: u8) std.Io.Writer.Error!u8 {
    try std.json.Stringify.value(value, .{ .emit_null_optional_fields = false, .escape_unicode = true }, output);
    try output.writeByte('\n');
    return code;
}
