//! Nonblocking inotify for an already pinned and authorized volume root.
const std = @import("std");
const builtin = @import("builtin");
const events = @import("directory_watch_events.zig");
const kernel = @import("../kernel.zig");
const metadata = @import("metadata.zig");

const linux = std.os.linux;
const Io = std.Io;
const File = Io.File;
const Error = kernel.HostError || error{WatchUnavailable};

pub const supported = builtin.os.tag == .linux and @sizeOf(usize) == 8 and
    (builtin.cpu.arch == .x86_64 or builtin.cpu.arch == .aarch64);
pub const read_bytes = 16 * 1024;
const procfs_magic = 0x9fa0;
const control_path = "/proc/self/fdinfo";
const notifications = linux.IN.CREATE | linux.IN.DELETE | linux.IN.MOVE | linux.IN.MODIFY | linux.IN.ATTRIB |
    linux.IN.CLOSE_WRITE | linux.IN.DELETE_SELF | linux.IN.MOVE_SELF | linux.IN.UNMOUNT;

pub const Mark = struct {
    stream: File,
    id: i32,
};

pub fn next(allocator: std.mem.Allocator, io: Io, mark: Mark, timeout: Io.Timeout) Error!events.Result {
    if (!try wait(io, mark.stream, timeout)) return .pending;
    var buffer: [read_bytes]u8 = undefined;
    const length = try read(io, mark.stream, &buffer) orelse return .pending;
    return events.decode(allocator, buffer[0..length], mark.id);
}

pub fn register(io: Io, root: Io.Dir, expected: metadata.Identity) Error!Mark {
    if (comptime !supported) return error.WatchUnavailable;
    try io.checkCancel();
    const evidence_dir = Io.Dir.openDirAbsolute(io, control_path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.WatchUnavailable,
    };
    defer evidence_dir.close(io);
    try verifyProc(evidence_dir.handle);

    const opened = linux.inotify_init1(linux.IN.CLOEXEC | linux.IN.NONBLOCK);
    if (linux.errno(opened) != .SUCCESS) return classify(linux.errno(opened));
    const stream: File = .{ .handle = @intCast(opened), .flags = .{ .nonblocking = true } };
    errdefer stream.close(io);

    // The followed leaf is a kernel descriptor link, never the workspace
    // pathname. Verify below that the actual watch mark names this inode.
    var path_buffer: [64]u8 = undefined;
    const descriptor_path = std.fmt.bufPrintSentinel(&path_buffer, "/proc/self/fd/{d}", .{root.handle}, 0) catch
        return error.WatchUnavailable;
    const registered = linux.inotify_add_watch(stream.handle, descriptor_path, notifications | linux.IN.ONLYDIR | linux.IN.EXCL_UNLINK);
    if (linux.errno(registered) != .SUCCESS) return classify(linux.errno(registered));
    const watch_id: i32 = std.math.cast(i32, registered) orelse return error.WatchUnavailable;
    try proveMark(io, evidence_dir, stream, watch_id, expected);
    return .{ .stream = stream, .id = watch_id };
}

fn verifyProc(fd: File.Handle) Error!void {
    // On supported 64-bit Linux ABIs, statfs starts with a native-word
    // filesystem magic. Reserve more than the full ABI record size.
    var raw: [256]u8 align(@alignOf(usize)) = undefined;
    const result = linux.syscall2(.fstatfs, @intCast(fd), @intFromPtr(&raw));
    if (linux.errno(result) != .SUCCESS or
        std.mem.readInt(usize, raw[0..@sizeOf(usize)], builtin.cpu.arch.endian()) != procfs_magic)
        return error.WatchUnavailable;
}

fn proveMark(io: Io, dir: Io.Dir, stream: File, watch_id: i32, expected: metadata.Identity) Error!void {
    var name_buffer: [32]u8 = undefined;
    const name = std.fmt.bufPrint(&name_buffer, "{d}", .{stream.handle}) catch return error.WatchUnavailable;
    const proof = dir.openFile(io, name, .{ .follow_symlinks = false, .allow_directory = false }) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.WatchUnavailable,
    };
    defer proof.close(io);
    try verifyProc(proof.handle);
    var bytes: [4096]u8 = undefined;
    var length: usize = 0;
    while (length < bytes.len) {
        const n = proof.readStreaming(io, &.{bytes[length..]}) catch |err| switch (err) {
            error.EndOfStream => break,
            error.Canceled => return error.Canceled,
            else => return error.WatchUnavailable,
        };
        if (n == 0) break;
        length += n;
    }
    if (length == bytes.len or length == 0 or bytes[length - 1] != '\n') return error.WatchUnavailable;

    // fdinfo prints the kernel's internal dev_t, not stat's userspace layout.
    const device = expected.device;
    const major = (device >> 8) & 0xfff;
    const minor = (device & 0xff) | ((device >> 12) & 0xfff00);
    const kernel_device = (major << 20) | minor;
    const encoded_device = (minor & 0xff) | (major << 8) | ((minor & ~@as(u64, 0xff)) << 12);
    if (encoded_device != device) return error.WatchUnavailable;

    var seen = false;
    var lines = std.mem.splitScalar(u8, bytes[0..length], '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "inotify ")) continue;
        if (seen) return error.WatchUnavailable;
        var tokens = std.mem.tokenizeScalar(u8, line["inotify ".len..], ' ');
        if (try parseField(tokens.next(), "wd:") != @as(u64, @intCast(watch_id)) or
            try parseField(tokens.next(), "ino:") != expected.inode or
            try parseField(tokens.next(), "sdev:") != kernel_device) return error.WatchUnavailable;
        seen = true;
    }
    if (!seen) return error.WatchUnavailable;
}

fn parseField(token: ?[]const u8, prefix: []const u8) error{WatchUnavailable}!u64 {
    const data = token orelse return error.WatchUnavailable;
    if (!std.mem.startsWith(u8, data, prefix)) return error.WatchUnavailable;
    return std.fmt.parseInt(u64, data[prefix.len..], 16) catch error.WatchUnavailable;
}

pub fn wait(io: Io, stream: File, timeout: Io.Timeout) Error!bool {
    if (comptime !supported) return error.WatchUnavailable;
    const maximum: Io.Duration = .fromMilliseconds(250);
    const duration = if (timeout.toDurationFromNow(io)) |requested|
        Io.Duration.fromNanoseconds(@min(maximum.nanoseconds, requested.raw.nanoseconds))
    else
        maximum;
    const until: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = duration });
    while (true) {
        try io.checkCancel();
        const remaining = until.durationFromNow(io).raw.nanoseconds;
        if (remaining <= 0) return false;
        const ms: i32 = @intCast(@min(5, @divFloor(remaining - 1, std.time.ns_per_ms) + 1));
        var polls: [1]linux.pollfd = .{.{ .fd = stream.handle, .events = linux.POLL.IN, .revents = 0 }};
        const ready = linux.poll(&polls, polls.len, ms);
        switch (linux.errno(ready)) {
            .SUCCESS => if (ready != 0) {
                if (polls[0].revents & (linux.POLL.HUP | linux.POLL.ERR | linux.POLL.NVAL) != 0)
                    return error.WatchUnavailable;
                return polls[0].revents & linux.POLL.IN != 0;
            },
            .INTR => continue,
            else => return error.WatchUnavailable,
        }
    }
}

pub fn read(io: Io, stream: File, buffer: []u8) Error!?usize {
    if (comptime !supported) return error.WatchUnavailable;
    while (true) {
        try io.checkCancel();
        const result = linux.read(stream.handle, buffer.ptr, buffer.len);
        switch (linux.errno(result)) {
            .SUCCESS => return if (result > 0) result else error.WatchUnavailable,
            .INTR => continue,
            .AGAIN => return null,
            else => return error.WatchUnavailable,
        }
    }
}

fn classify(reason: linux.E) Error {
    return switch (reason) {
        .NOMEM => error.OutOfMemory,
        .ACCES, .PERM => error.PermissionDenied,
        .NOSPC, .MFILE, .NFILE => error.ResourceLimit,
        else => error.WatchUnavailable,
    };
}
