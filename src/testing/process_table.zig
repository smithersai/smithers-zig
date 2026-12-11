//! Bounded process-table probes with an explicitly injected transport.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Column = enum { pid, ppid, pgid, stat, comm, args, rss, lstart };
pub const Platform = enum { posix, windows };
pub const Query = struct {
    columns: []const Column,
    pid: ?i64 = null,
    timeout_ms: ?u64 = null,
    platform: Platform = .posix,
    /// Explicit Windows environment bootstrap. The default matches the pin.
    system_root: ?[]const u8 = null,
};

pub const Environment = struct { name: []const u8, value: []const u8 };
pub const max_buffer_bytes = 64 * 1024 * 1024;
pub const Request = struct {
    argv: []const []const u8,
    environment: []const Environment,
    timeout_ms: ?u64,
    max_buffer_bytes: usize = max_buffer_bytes,
};

pub const Transport = struct {
    context: ?*anyopaque,
    /// Return UTF-8 text within the requested buffer cap. The caller owns both
    /// buffers, including on a nonzero exit code.
    run: *const fn (?*anyopaque, Allocator, Io, Request) anyerror!std.process.RunResult,
};

const max_columns = 256;
const max_system_root_bytes = 32_768;
const windows_fields = std.EnumArray(Column, []const u8).init(.{
    .pid = "[string]$p.ProcessId",
    .ppid = "[string]$p.ParentProcessId",
    .pgid = "",
    .stat = "'S'",
    .comm = "[string]$p.Name",
    .args = "([string]$p.CommandLine -replace '[\\r\\n]+', ' ')",
    .rss = "[string][math]::Ceiling([double]$p.WorkingSetSize / 1024)",
    .lstart = "$p.CreationDate.ToString('ddd MMM dd HH:mm:ss yyyy', [Globalization.CultureInfo]::InvariantCulture)",
});

/// Builds the pinned probe command and checks its outcome. There is no default
/// transport. Returned stdout belongs to the caller and is never trimmed.
pub fn query(allocator: Allocator, io: Io, input: Query, transport: Transport) anyerror![]u8 {
    try io.checkCancel();
    if (input.columns.len == 0 or input.columns.len > max_columns) return error.InvalidProcessColumns;
    if (input.pid) |pid| if (pid <= 0) return error.InvalidProcessId;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const owner = scratch.allocator();
    return switch (input.platform) {
        .posix => queryPosix(allocator, owner, io, input, transport),
        .windows => queryWindows(allocator, owner, io, input, transport),
    };
}

fn queryPosix(allocator: Allocator, scratch: Allocator, io: Io, input: Query, transport: Transport) anyerror![]u8 {
    var format: std.Io.Writer.Allocating = .init(scratch);
    defer format.deinit();
    for (input.columns, 0..) |field, i| {
        if (i != 0) format.writer.writeByte(',') catch return error.OutOfMemory;
        format.writer.print("{s}=", .{@tagName(field)}) catch return error.OutOfMemory;
    }
    const argv: [6][]const u8 = if (input.pid) |pid| selected: {
        const number = try std.fmt.allocPrint(scratch, "{d}", .{pid});
        break :selected [_][]const u8{ "ps", "-p", number, "-ww", "-o", format.written() };
    } else .{ "ps", "-A", "-ww", "-o", format.written(), "" };
    return run(allocator, io, input, transport, .{
        .argv = argv[0..if (input.pid == null) @as(usize, 5) else 6],
        .environment = &.{ .{ .name = "LC_ALL", .value = "C" }, .{ .name = "PATH", .value = "/usr/bin:/bin" } },
        .timeout_ms = input.timeout_ms,
    });
}

fn queryWindows(allocator: Allocator, scratch: Allocator, io: Io, input: Query, transport: Transport) anyerror![]u8 {
    for (input.columns) |column| if (column == .pgid) return error.UnsupportedProcessGroup;
    const root = input.system_root orelse "C:\\Windows";
    if (root.len > max_system_root_bytes or !qualifiedWindows(root)) return error.InvalidProcessSystemRoot;
    const system32 = try windowsPath(scratch, root, &.{ root, "System32" });
    const executable = try windowsPath(scratch, root, &.{ system32, "WindowsPowerShell", "v1.0", "powershell.exe" });
    var script: std.Io.Writer.Allocating = .init(scratch);
    defer script.deinit();
    script.writer.writeAll("$ErrorActionPreference = 'Stop'; foreach ($p in (Get-CimInstance Win32_Process") catch return error.OutOfMemory;
    if (input.pid) |pid| script.writer.print(" -Filter 'ProcessId = {d}'", .{pid}) catch return error.OutOfMemory;
    script.writer.writeAll(")) { [Console]::Out.WriteLine((@(") catch return error.OutOfMemory;
    for (input.columns, 0..) |column, i| {
        if (i != 0) script.writer.writeAll(", ") catch return error.OutOfMemory;
        script.writer.writeAll(windows_fields.get(column)) catch return error.OutOfMemory;
    }
    script.writer.writeAll(") -join ' ')) }") catch return error.OutOfMemory;
    return run(allocator, io, input, transport, .{
        .argv = &.{ executable, "-NoProfile", "-NonInteractive", "-Command", script.written() },
        .environment = &.{ .{ .name = "SystemRoot", .value = root }, .{ .name = "PATH", .value = system32 } },
        .timeout_ms = input.timeout_ms,
    });
}

fn windowsPath(allocator: Allocator, root: []const u8, parts: []const []const u8) Allocator.Error![]u8 {
    const path = try std.fs.path.resolveAllocWindows(allocator, parts);
    // Node's win32.join retains the spelling of the declared drive.
    if (std.ascii.isAlphabetic(root[0]) and path.len > 1 and path[1] == ':') path[0] = root[0];
    return path;
}

fn run(allocator: Allocator, io: Io, input: Query, transport: Transport, request: Request) anyerror![]u8 {
    const result = try transport.run(transport.context, allocator, io, request);
    defer allocator.free(result.stderr);
    errdefer allocator.free(result.stdout);
    if (result.stdout.len > request.max_buffer_bytes or result.stderr.len > request.max_buffer_bytes) return error.ProcessProbeBufferLimit;
    if (result.term != .exited) return error.ProcessProbeFailed;
    const code = result.term.exited;
    const present = try containsText(result.stdout);
    switch (input.platform) {
        .posix => if (code == 0 and present or code == 1 and input.pid != null and !present) return result.stdout,
        .windows => if (code == 0 and (input.pid != null or present)) return result.stdout,
    }
    return error.ProcessProbeFailed;
}

fn containsText(bytes: []const u8) error{InvalidProcessProbeOutput}!bool {
    const view = std.unicode.Utf8View.init(bytes) catch return error.InvalidProcessProbeOutput;
    var iter = view.iterator();
    while (iter.nextCodepoint()) |point| switch (point) {
        0x09...0x0d, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => {},
        else => return true,
    };
    return false;
}

fn sep(byte: u8) bool {
    return byte == '\\' or byte == '/';
}

fn qualifiedWindows(path: []const u8) bool {
    if (path.len < 3 or std.mem.findScalar(u8, path, 0) != null) return false;
    if (std.ascii.isAlphabetic(path[0]) and path[1] == ':' and sep(path[2])) return true;
    if (!sep(path[0]) or !sep(path[1]) or sep(path[2])) return false;
    const suffix = path[2..];
    const end_server = std.mem.findAny(u8, suffix, "\\/") orelse return false;
    const share = suffix[end_server + 1 ..];
    return share.len != 0 and !sep(share[0]);
}

test {
    _ = @import("process_table_conformance.zig");
}
