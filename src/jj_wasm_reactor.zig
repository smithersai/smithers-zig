//! Allocation and export boundary for a single-threaded Jujutsu WASI reactor.
const std = @import("std");
const builtin = @import("builtin");
const wire = @import("jj_wasm.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const max_live_buffers = 64;
const max_live_bytes = 2 * wire.max_response_bytes;

pub const Reactor = struct {
    allocator: Allocator,
    io: Io,
    call: wire.Call,
    buffers: std.AutoHashMapUnmanaged(usize, []u8) = .empty,
    bytes_live: usize = 0,
    calling: bool = false,

    pub fn init(allocator: Allocator, io: Io, call: wire.Call) Reactor {
        return .{ .allocator = allocator, .io = io, .call = call };
    }

    pub fn deinit(reactor: *Reactor) void {
        var values = reactor.buffers.valueIterator();
        while (values.next()) |bytes| reactor.allocator.free(bytes.*);
        reactor.buffers.deinit(reactor.allocator);
        reactor.* = undefined;
    }

    /// The host owns the bytes until it returns the exact address and size.
    pub fn allocate(reactor: *Reactor, len: usize) Allocator.Error!?[]u8 {
        if (reactor.calling or len == 0 or len > wire.max_request_bytes or !reactor.canTrack(len)) return null;
        try reactor.buffers.ensureUnusedCapacity(reactor.allocator, 1);
        const bytes = try reactor.allocator.alloc(u8, len);
        reactor.track(bytes);
        return bytes;
    }

    pub fn release(reactor: *Reactor, address: usize, len: usize) bool {
        if (reactor.calling) return false;
        const bytes = reactor.buffers.get(address) orelse return false;
        if (bytes.len != len) return false;
        _ = reactor.buffers.remove(address);
        reactor.bytes_live -= bytes.len;
        reactor.allocator.free(bytes);
        return true;
    }

    /// Only an exact live allocation can serve as input. The empty input
    /// carries the same JSON error as the pinned Rust reactor.
    pub fn dispatch(reactor: *Reactor, address: usize, len: usize) wire.HostError!?[]u8 {
        // Refuse before the engine can mutate state if a full reply would exceed the budget.
        if (reactor.calling or len > wire.max_request_bytes or !reactor.canTrack(wire.max_response_bytes)) return null;
        const input = if (len == 0) &.{} else reactor.buffers.get(address) orelse return null;
        if (input.len != len) return null;
        reactor.calling = true;
        defer reactor.calling = false;
        try reactor.buffers.ensureUnusedCapacity(reactor.allocator, 1);
        const reply = try reactor.call.callJson(reactor.allocator, reactor.io, input);
        if (reply.len == 0 or reply.len > wire.max_response_bytes or !reactor.canTrack(reply.len)) {
            reactor.allocator.free(reply);
            return null;
        }
        reactor.track(reply);
        return reply;
    }

    fn canTrack(reactor: *const Reactor, len: usize) bool {
        return reactor.buffers.count() < max_live_buffers and len <= max_live_bytes - reactor.bytes_live;
    }

    fn track(reactor: *Reactor, bytes: []u8) void {
        reactor.buffers.putAssumeCapacityNoClobber(@intFromPtr(bytes.ptr), bytes);
        reactor.bytes_live += bytes.len;
    }
};

/// Called at comptime by the final wasm32 module, whose composition root
/// supplies policy, engine, I/O and allocation through `provide`. Link as a
/// reactor with no entry point and explicitly export these four symbols and memory.
pub fn exportAbi(comptime provide: fn () Reactor) void {
    if (builtin.cpu.arch != .wasm32) @compileError("Jujutsu reactor exports require wasm32");
    const Bindings = struct {
        var instance: ?Reactor = null;

        fn initialize() callconv(.c) void {
            if (instance == null) instance = provide();
        }

        fn allocate(len: u32) callconv(.c) u32 {
            const reactor = if (instance) |*active| active else return 0;
            const bytes = (reactor.allocate(len) catch return 0) orelse return 0;
            return @intFromPtr(bytes.ptr);
        }

        fn release(address: u32, len: u32) callconv(.c) void {
            if (instance) |*reactor| _ = reactor.release(address, len);
        }

        fn call(address: u32, len: u32) callconv(.c) u64 {
            const reactor = if (instance) |*active| active else return 0;
            const bytes = (reactor.dispatch(address, len) catch return 0) orelse return 0;
            return (wire.Buffer{ .pointer = @intFromPtr(bytes.ptr), .len = @intCast(bytes.len) }).pack();
        }
    };
    @export(&Bindings.initialize, .{ .name = "_initialize" });
    @export(&Bindings.allocate, .{ .name = "flows_jj_alloc" });
    @export(&Bindings.release, .{ .name = "flows_jj_free" });
    @export(&Bindings.call, .{ .name = "flows_jj_call" });
}

test "Jujutsu reactor guards live allocation identity and keeps request ownership with the host" {
    const Fixture = struct {
        reactor: *Reactor,
        request: []const u8 = "",

        fn admit(_: ?*anyopaque, _: Io, request: wire.Request) wire.HostError!bool {
            return std.mem.eql(u8, request.root, "/repo");
        }

        fn apply(context: ?*anyopaque, _: Allocator, _: Io, _: wire.Request) wire.HostError!wire.Result {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            const address = @intFromPtr(fixture.request.ptr);
            if (fixture.reactor.release(address, fixture.request.len) or
                try fixture.reactor.allocate(1) != null or
                try fixture.reactor.dispatch(address, fixture.request.len) != null)
                return .{ .err = .{ .code = .unknown, .message = "unexpected reentrancy" } };
            return .{ .ok = .unit };
        }
    };
    const allocator = std.testing.allocator;
    var reactor: Reactor = undefined;
    var fixture: Fixture = .{ .reactor = &reactor };
    reactor = .init(allocator, std.testing.io, .{
        .authority = .{ .context = null, .admit = Fixture.admit },
        .engine = .{ .context = &fixture, .apply = Fixture.apply },
    });
    defer reactor.deinit();
    const raw = "{\"op\":\"init\",\"root\":\"/repo\"}";
    const input = (try reactor.allocate(raw.len)).?;
    @memcpy(input, raw);
    fixture.request = input;
    const address = @intFromPtr(input.ptr);
    try std.testing.expect(try reactor.dispatch(address + 1, input.len) == null);
    try std.testing.expect(try reactor.dispatch(address, input.len - 1) == null);
    try std.testing.expect(!reactor.release(address, input.len + 1));
    const answer = (try reactor.dispatch(address, input.len)).?;
    try std.testing.expectEqualStrings("{\"ok\":{}}", answer);
    try std.testing.expectEqualStrings(raw, input);
    try std.testing.expect(reactor.release(address, input.len));
    try std.testing.expect(!reactor.release(address, input.len));
    try std.testing.expect(try reactor.dispatch(address, input.len) == null);
    try std.testing.expect(reactor.release(@intFromPtr(answer.ptr), answer.len));
    try std.testing.expectEqual(@as(usize, 0), reactor.bytes_live);

    const empty = (try reactor.dispatch(0, 0)).?;
    try std.testing.expectEqualStrings("{\"err\":{\"code\":\"unknown\",\"message\":\"jj: malformed request\",\"command\":\"jj\"}}", empty);
    try std.testing.expect(reactor.release(@intFromPtr(empty.ptr), empty.len));
    for (0..max_live_buffers) |_| try std.testing.expect(try reactor.allocate(1) != null);
    try std.testing.expect(try reactor.allocate(1) == null);
    try std.testing.expect(try reactor.dispatch(0, 0) == null);
}
