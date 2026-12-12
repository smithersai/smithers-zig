//! Adapts a proven trusted PTY child to the terminal registry's owner port.
const std = @import("std");
const registry = @import("terminal_registry.zig");
const terminal = @import("../platform_node/terminal.zig");
const launch = @import("../platform_node/terminal_pty_launch.zig");
const linux = @import("../platform_node/terminal_pty_launch_linux.zig");

const Io = std.Io;

/// The host keeps the process and this adapter at stable addresses through
/// registry removal. Drive output through the mux and let registry retirement
/// serialize process shutdown with that bridge. Inspect status through port.
pub const NativeOwner = struct {
    binding: registry.Binding,
    process: *launch.Session,
    child: linux.Prepared,
    master: Io.File,

    pub fn init(binding: registry.Binding, process: *launch.Session) registry.Error!NativeOwner {
        if (comptime !launch.supported) return error.TerminalOwnerUnavailable;
        const request = process.request();
        if (!std.mem.eql(u8, &binding.terminal_id, &request.id) or !std.meta.eql(binding.child, request.child))
            return error.InvalidTerminalOwner;
        return .{
            .binding = binding,
            .process = process,
            .child = .{ .pid = process.child.pid, .pidfd = process.child.pidfd, .channel = null },
            .master = process.existing.master,
        };
    }

    pub fn port(owner: *NativeOwner) registry.Custody {
        return .{ .context = owner, .observe = observe, .stop = stop };
    }

    fn observe(context: ?*anyopaque, io: Io, binding: registry.Binding) registry.Error!registry.OwnerStatus {
        if (comptime !launch.supported) return .unavailable;
        const owner: *NativeOwner = @ptrCast(@alignCast(context orelse return error.InvalidTerminalOwner));
        if (!std.meta.eql(owner.binding, binding)) return error.InvalidTerminalOwner;
        const term = owner.child.observe(io, false) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.ChildIdentityMismatch => return .lost,
            else => return .unavailable,
        };
        if (term != null) return .lost;
        owner.child.verifyTerminal(owner.master) catch return .lost;
        return .live;
    }

    fn stop(context: ?*anyopaque, io: Io, binding: registry.Binding, _: terminal.EndReason) registry.Error!void {
        if (comptime !launch.supported) return error.TerminalOwnerUnavailable;
        const owner: *NativeOwner = @ptrCast(@alignCast(context orelse return error.InvalidTerminalOwner));
        if (!std.meta.eql(owner.binding, binding)) return error.InvalidTerminalOwner;
        _ = owner.process.stop(io) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.CleanupFailed,
        };
    }
};
