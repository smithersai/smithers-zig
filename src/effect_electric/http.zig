//! Narrow HTTP transport and owned body-lifetime contracts for Electric.
const std = @import("std");

pub const Allocator = std.mem.Allocator;
pub const Text = []const u8;
pub const Header = struct { name: Text, value: Text };
pub const Error = Allocator.Error || std.Io.Cancelable || error{ RequestFailed, RequestDenied, BodyFailed, BodyTooLarge };

pub fn header(headers: []const Header, key: Text) ?Text {
    for (headers) |entry| if (std.ascii.eqlIgnoreCase(entry.name, key)) return entry.value;
    return null;
}

pub const Finish = enum { complete, canceled };
pub const Stream = struct {
    context: ?*anyopaque,
    /// Returns zero only at EOF; never returns more than output.len.
    read: *const fn (?*anyopaque, std.Io, []u8) Error!usize,
    /// Releases the upstream response. Must tolerate protected cancellation.
    finish: *const fn (?*anyopaque, std.Io, Finish) void,
};

pub const Response = struct {
    status: u16,
    headers: []const Header = &.{},
    body: ?Stream = null,
};

pub const Sensitive = struct {
    bytes: Text,

    pub fn format(_: Sensitive, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("[REDACTED]");
    }

    pub fn jsonStringify(_: Sensitive, stream: anytype) !void {
        try stream.write("[REDACTED]");
    }
};

pub const max_subset_post_bytes = 128 * 1024;
pub const Payload = union(enum) { none, subset_post: Sensitive };

pub const Request = struct {
    url: Sensitive,
    authorization: ?Sensitive = null,
    request_id: Text,
    accept: enum { unspecified, event_stream } = .unspecified,
    payload: Payload = .none,
    redirect: enum { manual } = .manual,
    tracing: enum { redacted } = .redacted,
};

pub const Transport = struct {
    context: ?*anyopaque,
    /// Request data borrows this call. The response's headers and body remain
    /// live until the supplied allocator or body is released.
    send: *const fn (?*anyopaque, Allocator, std.Io, Request) Error!Response,
};

pub fn finish(body: ?Stream, io: std.Io, outcome: Finish) void {
    const stream = body orelse return;
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    stream.finish(stream.context, io, outcome);
}

/// Buffer a finite body and settle it on every exit. The caller transfers
/// the body's lifetime for this call.
pub fn collect(allocator: Allocator, io: std.Io, body: ?Stream, maximum: usize) Error![]u8 {
    const stream = body orelse return allocator.alloc(u8, 0);
    var result: Finish = .canceled;
    defer finish(stream, io, result);
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);
    var scratch: [16 * 1024]u8 = undefined;
    while (true) {
        try io.checkCancel();
        const count = try stream.read(stream.context, io, &scratch);
        if (count > scratch.len) return error.BodyFailed;
        if (count == 0) {
            result = .complete;
            break;
        }
        if (count > maximum - bytes.items.len) return error.BodyTooLarge;
        try bytes.appendSlice(allocator, scratch[0..count]);
    }
    return bytes.toOwnedSlice(allocator);
}

pub fn validText(value: Text) bool {
    if (!std.unicode.utf8ValidateSlice(value)) return false;
    for (value) |byte| if (byte < 0x20 or byte == 0x7f) return false;
    return true;
}

pub fn equal(left: Text, right: Text) bool {
    return std.mem.eql(u8, left, right);
}

pub fn own(allocator: Allocator) Allocator.Error!*std.heap.ArenaAllocator {
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    return arena;
}

pub fn release(arena: *std.heap.ArenaAllocator) void {
    const allocator = arena.child_allocator;
    arena.deinit();
    allocator.destroy(arena);
}
