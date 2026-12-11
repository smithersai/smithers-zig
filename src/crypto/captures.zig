//! Native inert values and the v5 callback capture encoding in Identity.ts.
const std = @import("std");
const canonical = @import("../canonical.zig");

pub const max_depth = 256;
const Allocator = std.mem.Allocator;

pub const Value = union(enum) {
    null,
    boolean: bool,
    number: f64,
    string: []const u8,
    container: *const Container,
};

pub const Member = struct {
    name: []const u8,
    value: Value,
};

/// Containers use explicit identity so shared empty containers stay distinct.
pub const Container = union(enum) {
    array: []const Value,
    record: []const Member,

    pub fn get(container: *const Container, name: []const u8) ?Value {
        if (container.* != .record) return null;
        for (container.record) |member| {
            if (std.mem.eql(u8, name, member.name)) return member.value;
        }
        return null;
    }
};

pub const Error = Allocator.Error || std.Io.Writer.Error || error{
    CaptureCycle,
    CaptureDepthExceeded,
    InvalidCapture,
    InvalidText,
};

/// Write one declaration and return its snapshot, owned by the supplied arena.
pub fn snapshot(allocator: Allocator, owner: *std.heap.ArenaAllocator, writer: *std.Io.Writer, root: *const Container) Error!*const Container {
    var state: Snapshot = .{ .allocator = allocator, .owner = owner.allocator(), .writer = writer };
    defer state.seen.deinit(allocator);
    switch (root.*) {
        .record => {},
        .array => return error.InvalidCapture,
    }
    const result = try state.container(root, 0);
    return result.value.container;
}

const Snapshot = struct {
    allocator: Allocator,
    owner: Allocator,
    writer: *std.Io.Writer,
    seen: std.AutoHashMapUnmanaged(*const Container, Seen) = .empty,

    const Seen = struct {
        copy: *Container,
        ordinal: usize,
        height: ?usize = null,
    };

    const Encoded = struct {
        value: Value,
        height: usize = 0,
    };

    fn scalar(state: *Snapshot, value: Value, depth: usize) Error!Encoded {
        if (depth > max_depth) return error.CaptureDepthExceeded;
        switch (value) {
            .container => |node| return state.container(node, depth),
            .null => try state.writer.writeAll("null"),
            .boolean => |flag| try state.writer.writeAll(if (flag) "true" else "false"),
            .number => |number| {
                if (!std.math.isFinite(number)) return error.InvalidCapture;
                try state.writer.writeAll("[\"number\",");
                if (number == 0 and std.math.signbit(number)) {
                    try state.writer.writeAll("\"-0\"");
                } else {
                    canonical.writeNumber(state.writer, number) catch |err| switch (err) {
                        error.WriteFailed => return error.WriteFailed,
                        else => return error.InvalidCapture,
                    };
                }
                try state.writer.writeByte(']');
            },
            .string => |text| {
                const copy = try state.copyText(text);
                try state.writer.writeAll("[\"string\",");
                try std.json.Stringify.encodeJsonString(copy, .{}, state.writer);
                try state.writer.writeByte(']');
                return .{ .value = .{ .string = copy } };
            },
        }
        return .{ .value = value };
    }

    fn container(state: *Snapshot, source: *const Container, depth: usize) Error!Encoded {
        if (depth > max_depth) return error.CaptureDepthExceeded;
        if (state.seen.get(source)) |previous| {
            const height = previous.height orelse return error.CaptureCycle;
            if (height > max_depth - depth) return error.CaptureDepthExceeded;
            try state.writer.print("[\"reference\",{d}]", .{previous.ordinal});
            return .{ .value = .{ .container = previous.copy }, .height = height };
        }

        const ordinal = state.seen.count();
        const copy = try state.owner.create(Container);
        try state.seen.put(state.allocator, source, .{ .copy = copy, .ordinal = ordinal });
        const height = switch (source.*) {
            .array => |items| try state.array(copy, items, ordinal, depth),
            .record => |members| try state.record(copy, members, ordinal, depth),
        };
        // Recursive insertions can resize the map.
        const entry = state.seen.getPtr(source) orelse return error.InvalidCapture;
        entry.height = height;
        return .{ .value = .{ .container = copy }, .height = height };
    }

    fn array(state: *Snapshot, output: *Container, items: []const Value, ordinal: usize, depth: usize) Error!usize {
        if (items.len > std.math.maxInt(u32)) return error.InvalidCapture;
        try state.writer.print("[\"array\",{d},[", .{ordinal});
        const copies = try state.owner.alloc(Value, items.len);
        var height: usize = 0;
        for (items, copies, 0..) |item, *copy, index| {
            if (index != 0) try state.writer.writeByte(',');
            const child = try state.scalar(item, depth + 1);
            copy.* = child.value;
            height = @max(height, child.height + 1);
        }
        try state.writer.writeAll("]]");
        output.* = .{ .array = copies };
        return height;
    }

    fn record(state: *Snapshot, output: *Container, members: []const Member, ordinal: usize, depth: usize) Error!usize {
        try state.writer.print("[\"object\",{d},{{", .{ordinal});
        const copies = try state.owner.dupe(Member, members);
        for (copies) |*member| member.name = try state.copyText(member.name);
        std.mem.sortUnstable(Member, copies, {}, lessThan);
        var height: usize = 0;
        for (copies, 0..) |*member, index| {
            if (index != 0) {
                if (std.mem.eql(u8, copies[index - 1].name, member.name)) return error.InvalidCapture;
                try state.writer.writeByte(',');
            }
            try std.json.Stringify.encodeJsonString(member.name, .{}, state.writer);
            try state.writer.writeByte(':');
            const child = try state.scalar(member.value, depth + 1);
            member.value = child.value;
            height = @max(height, child.height + 1);
        }
        try state.writer.writeAll("}]");
        output.* = .{ .record = copies };
        return height;
    }

    fn copyText(state: *Snapshot, text: []const u8) Error![]const u8 {
        if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidText;
        return state.owner.dupe(u8, text);
    }

    fn lessThan(_: void, a: Member, b: Member) bool {
        return canonical.utf16LessThan(a.name, b.name);
    }
};
