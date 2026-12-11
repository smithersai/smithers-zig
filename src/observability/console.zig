//! Effect's TTY and browser pretty log calls over an injected console.
const std = @import("std");
const record = @import("record.zig");
const format = @import("format.zig");
const canonical = @import("../canonical.zig");
const object_order = @import("../bounded_json/object_order.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Writer = std.Io.Writer;

pub const Event = struct {
    method: enum { log, @"error", group, group_collapsed, group_end },
    arguments: []const Json = &.{},
};

pub const Sink = struct {
    context: *anyopaque,
    /// The call and its arguments are borrowed for this invocation.
    write: *const fn (*anyopaque, std.Io, Event) anyerror!void,
};

pub const Options = struct {
    mode: enum { tty, browser } = .tty,
    colors: bool = false,
    tty_groups: bool = true,
    timezone_offset_minutes: i16 = 0,
};

pub fn prepare(allocator: Allocator, raw: Json, event: record.Log, now: i64, options: Options, limit: usize) format.Error![]const Event {
    const message = format.field(raw, "message") orelse return error.InvalidRecord;
    const spans = format.field(raw, "spans") orelse return error.InvalidRecord;
    const annotations = format.field(raw, "annotations") orelse return error.InvalidRecord;
    if (message != .array or spans != .array or annotations != .object) return error.InvalidRecord;
    const tty = options.mode == .tty;
    const first_text = if (message.array.items.len != 0) format.text(message.array.items[0]) else null;
    const header_line = try header(allocator, event, now, spans.array.items, first_text, options, limit);
    const method: @FieldType(Event, "method") = if (tty and event.log_to_stderr) .@"error" else .log;
    var calls: std.ArrayList(Event) = .empty;
    defer calls.deinit(allocator);
    if (tty) {
        try append(allocator, &calls, method, &.{record.str(header_line)});
        if (options.tty_groups) try append(allocator, &calls, .group, &.{});
    } else {
        const args = [_]Json{ record.str(header_line), record.str("color:gray"), record.str(browserColor(event.level)), record.str(""), record.str("color:deepskyblue") };
        try append(allocator, &calls, .group_collapsed, args[0..if (!options.colors) @as(usize, 1) else if (first_text == null) @as(usize, 4) else @as(usize, 5)]);
    }
    if (format.field(raw, "cause")) |cause| {
        const text = try format.causeText(allocator, cause, limit);
        try append(allocator, &calls, if (tty) method else .@"error", &.{record.str(text)});
    }
    for (message.array.items[@intFromBool(first_text != null)..]) |value| try append(allocator, &calls, method, &.{value});

    const keys = annotations.object.keys();
    const order = try object_order.indices(allocator, keys);
    defer if (order) |indices| allocator.free(indices);
    for (0..keys.len) |position| {
        const index = if (order) |indices| indices[position] else position;
        const key = keys[index];
        const value = annotations.object.values()[index];
        if (!std.unicode.utf8ValidateSlice(key) or key.len > limit) return error.InvalidRecord;
        const prefix = if (!options.colors) "" else if (tty) "\x1b[1m\x1b[37m" else "%c";
        const suffix = if (options.colors and tty) ":\x1b[0m" else ":";
        const label = record.str(try std.fmt.allocPrint(allocator, "{s}{s}{s}", .{ prefix, key, suffix }));
        if (!tty and options.colors) {
            try append(allocator, &calls, .log, &.{ label, record.str("color:gray"), value });
        } else try append(allocator, &calls, method, &.{ label, value });
    }
    if (!tty or options.tty_groups) try append(allocator, &calls, .group_end, &.{});
    return calls.toOwnedSlice(allocator);
}

fn append(allocator: Allocator, calls: *std.ArrayList(Event), method: @FieldType(Event, "method"), args: []const Json) Allocator.Error!void {
    try calls.append(allocator, .{ .method = method, .arguments = try allocator.dupe(Json, args) });
}

fn header(allocator: Allocator, event: record.Log, now: i64, spans: []const Json, message: ?[]const u8, options: Options, limit: usize) format.Error![]const u8 {
    const buffer = try allocator.alloc(u8, limit);
    errdefer allocator.free(buffer);
    var writer: Writer = .fixed(buffer);
    const tty = options.mode == .tty;
    if (options.colors) try writer.writeAll(if (tty) "\x1b[37m" else "%c");
    const local = @mod(now, 86_400_000) + @as(i64, options.timezone_offset_minutes) * 60_000;
    try writer.print("[{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}]", .{
        @as(u8, @intCast(@mod(@divFloor(local, 3_600_000), 24))),
        @as(u8, @intCast(@mod(@divFloor(local, 60_000), 60))),
        @as(u8, @intCast(@mod(@divFloor(local, 1_000), 60))),
        @as(u16, @intCast(@mod(local, 1_000))),
    });
    if (options.colors and tty) try writer.writeAll("\x1b[0m");
    try writer.writeByte(' ');
    if (options.colors) try writer.writeAll(if (tty) ttyColor(event.level) else "%c");
    try writer.writeAll(event.level.structured());
    if (options.colors) try writer.writeAll(if (tty) "\x1b[0m" else "%c");
    try writer.print(" (#{d})", .{@min(event.fiber_id, (1 << 53) - 1)});
    for (spans) |span| {
        const label = format.text(format.field(span, "label")) orelse return error.InvalidRecord;
        const elapsed = format.field(span, "elapsed") orelse return error.InvalidRecord;
        if (elapsed != .integer) return error.InvalidRecord;
        try writer.writeByte(' ');
        try writeLabel(&writer, label);
        try writer.writeByte('=');
        canonical.writeNumber(&writer, @floatFromInt(elapsed.integer)) catch |err| switch (err) {
            error.WriteFailed => return error.WriteFailed,
            else => return error.InvalidRecord,
        };
        try writer.writeAll("ms");
    }
    try writer.writeByte(':');
    if (message) |text| {
        if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidRecord;
        try writer.writeByte(' ');
        if (options.colors) try writer.writeAll(if (tty) "\x1b[1m\x1b[36m" else "%c");
        try writer.writeAll(text);
        if (options.colors and tty) try writer.writeAll("\x1b[0m");
    }
    return allocator.realloc(buffer, writer.buffered().len);
}

fn writeLabel(writer: *Writer, label: []const u8) format.Error!void {
    const view = std.unicode.Utf8View.init(label) catch return error.InvalidRecord;
    var iterator = view.iterator();
    while (iterator.nextCodepointSlice()) |slice| {
        const point = std.unicode.utf8Decode(slice) catch return error.InvalidRecord;
        switch (point) {
            0x9...0xd, 0x20, '"', '=', 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => try writer.writeByte('_'),
            else => try writer.writeAll(slice),
        }
    }
}

fn ttyColor(level: record.Level) []const u8 {
    return switch (level) {
        .trace => "\x1b[90m",
        .debug => "\x1b[34m",
        .info => "\x1b[32m",
        .warn => "\x1b[33m",
        .err => "\x1b[31m",
        .fatal => "\x1b[101m\x1b[30m",
    };
}

fn browserColor(level: record.Level) []const u8 {
    return switch (level) {
        .trace => "color:gray",
        .debug => "color:blue",
        .info => "color:green",
        .warn => "color:orange",
        .err => "color:red",
        .fatal => "background-color:red;color:white",
    };
}
