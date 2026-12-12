//! Standalone opt-in terminal seat. It shares no default CLI credentials.
const std = @import("std");
const builtin = @import("builtin");
const seat = @import("gateway/terminal_seat.zig");
const registry = @import("gateway/terminal_registry.zig");
const terminal = @import("platform_node/terminal.zig");
const pty = @import("platform_node/terminal_pty.zig");
const filesystem = @import("platform_node/filesystem.zig");
const metadata = @import("platform_node/metadata.zig");
const ledger = @import("platform_node/process_ledger.zig");
const capability = @import("capability.zig");
const kernel = @import("kernel.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const usage =
    \\Usage: smithers-terminal-seat --cwd <absolute directory> --terminal-id <UUID>
    \\  --branch-id <UUID> --machine-generation <number> --ttl-seconds <1..3600>
    \\  --owner-token-file <absolute file> [--viewer-token-file <absolute file>]
    \\  [--run-id <id>] [--port <number>] -- <absolute trusted executable> [literal arguments]
    \\Token files contain 64 lowercase hex characters and may end with LF. Keep them in a private directory.
    \\Supply a fresh, randomly generated credential for each role.
    \\This Linux listener binds to 127.0.0.1. The child receives an empty environment.
    \\
;

pub fn main(init: std.process.Init) !void {
    var buffer: [512]u8 = undefined;
    var output = Io.File.stdout().writerStreaming(init.io, &buffer);
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len == 2 and std.mem.eql(u8, args[1], "--help")) {
        try output.interface.writeAll(usage);
        return output.interface.flush();
    }
    run(init.gpa, init.io, &output.interface, args[1..]) catch |err| {
        var diagnostics = Io.File.stderr().writerStreaming(init.io, &.{});
        try diagnostics.interface.print("smithers-terminal-seat: {t}\n", .{err});
        std.process.exit(1);
    };
}

const Arguments = struct {
    cwd: []const u8,
    terminal_id: terminal.SessionId,
    branch: registry.BranchId,
    generation: u64,
    ttl_ms: u64,
    owner_file: []const u8,
    viewer_file: ?[]const u8,
    run_id: ?registry.RunId,
    port: u16,
    argv: []const []const u8,

    fn parse(args: []const []const u8) !Arguments {
        var fields: [9]?[]const u8 = @splat(null);
        const flags = [_][]const u8{ "--cwd", "--terminal-id", "--branch-id", "--machine-generation", "--ttl-seconds", "--owner-token-file", "--viewer-token-file", "--run-id", "--port" };
        var index: usize = 0;
        while (index < args.len and !std.mem.eql(u8, args[index], "--")) : (index += 2) {
            if (index + 1 >= args.len or args[index + 1].len == 0) return error.InvalidArguments;
            const slot = for (flags, 0..) |flag, position| {
                if (std.mem.eql(u8, args[index], flag)) break position;
            } else return error.InvalidArguments;
            if (fields[slot] != null) return error.InvalidArguments;
            fields[slot] = args[index + 1];
        }
        if (index + 1 >= args.len) return error.InvalidArguments;
        const duration = try std.fmt.parseInt(u64, fields[4] orelse return error.InvalidArguments, 10);
        if (duration == 0 or duration > seat.max_lifetime_ms / 1000) return error.InvalidArguments;
        return .{
            .cwd = fields[0] orelse return error.InvalidArguments,
            .terminal_id = try parseId(fields[1]),
            .branch = try parseId(fields[2]),
            .generation = try std.fmt.parseInt(u64, fields[3] orelse return error.InvalidArguments, 10),
            .ttl_ms = duration * 1000,
            .owner_file = fields[5] orelse return error.InvalidArguments,
            .viewer_file = fields[6],
            .run_id = if (fields[7]) |run_id| try .init(run_id) else null,
            .port = if (fields[8]) |port| try std.fmt.parseInt(u16, port, 10) else 0,
            .argv = args[index + 1 ..],
        };
    }

    fn parseId(value: ?[]const u8) !terminal.SessionId {
        const parsed = value orelse return error.InvalidArguments;
        if (parsed.len != 36) return error.InvalidArguments;
        const id = parsed[0..36].*;
        if (!terminal.isSessionId(id)) return error.InvalidArguments;
        return id;
    }
};

fn run(allocator: Allocator, io: Io, output: *Io.Writer, raw_args: []const []const u8) !void {
    if (comptime !pty.launch.supported) return error.ProcessPreparationUnavailable;
    const options = try Arguments.parse(raw_args);
    var owner_token = try readCredential(allocator, io, options.owner_file);
    defer std.crypto.secureZero(u8, &owner_token);
    var viewer_token: ?[64]u8 = if (options.viewer_file) |path| try readCredential(allocator, io, path) else null;
    defer if (viewer_token) |*token| std.crypto.secureZero(u8, token);

    var root = try filesystem.LocalFileSystem.init(allocator, io, options.cwd, .{});
    defer root.deinit();
    const grants: Grants = .{ .program = options.argv[0], .cwd = root.rootPath(), .id = options.terminal_id };
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{
        try .init(.@"proc:spawn", grants.program), try .init(.@"fs:read", grants.cwd),
    });
    defer ceiling.deinit();
    var identities: [4][16]u8 = undefined;
    try io.randomSecure(std.mem.asBytes(&identities));
    const bridge: terminal.Authorizer = .{ .context = null, .check = Grants.bridge };
    // Only the immutable literal invocation and the explicit cwd are allowed.
    const child = try pty.launch.prepare(allocator, io, .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = @constCast(&grants), .check = Grants.command },
        .program = .{ .argv = options.argv, .environment = null },
        .owner = .{ .context = @constCast(&grants), .check = Grants.owner },
        .birth = .{ .context = null, .birth = Grants.birth },
        .viewer = bridge,
    }, .{ .id = options.terminal_id, .size = .{ .cols = 80, .rows = 24 } }, .{
        .argv = options.argv,
        .timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } },
    });
    const selected = child.request();
    const binding: registry.Binding = .{
        .terminal_id = selected.id,
        .namespace = .{ .branch = options.branch, .run = options.run_id },
        .owner = identities[0],
        .machine_generation = options.generation,
        .incarnation = identities[1],
        .child = selected.child,
    };
    var resources: Resources = .{ .binding = binding, .process = child };
    var adopted = false;
    defer if (!adopted) resources.close(io) catch |err| std.log.err("terminal seat owner cleanup: {t}", .{err});
    var owner = try registry.NativeOwner.init(binding, child);
    var mux = try terminal.multiplexer.Session.init(allocator, io, child.driver(), bridge, selected, .{
        .principal = binding.owner,
        .incarnation = binding.incarnation,
    }, .{});
    resources.mux = &mux;
    const clock: registry.Clock = .{ .context = null, .now = monotonic };
    const expiry = std.math.add(u64, clock.now(clock.context, io), options.ttl_ms) catch return error.InvalidArguments;
    var config: seat.policy.Configuration = .{
        .binding = binding,
        .owner = .{ .token = &owner_token, .principal = binding.owner, .session = identities[2] },
        .expires_at_ms = expiry,
    };
    if (viewer_token) |*token| {
        var principal: terminal.multiplexer.Principal = undefined;
        try io.randomSecure(&principal);
        config.viewer = .{ .token = token, .principal = principal, .session = identities[3] };
    }
    const listener = try seat.Seat.open(allocator, io, clock, .standard, config, .{
        .registration = .{ .binding = binding, .session = &mux, .custody = owner.port() },
        .release = .{ .context = &resources, .run = Resources.release },
    }, .{ .port = options.port });
    adopted = true;
    std.crypto.secureZero(u8, &owner_token);
    if (viewer_token) |*token| std.crypto.secureZero(u8, token);
    const result: anyerror!void = serving: {
        child.activate(io) catch |err| break :serving err;
        output.print("ws://127.0.0.1:{d}/api/terminals/{s}\n", .{ listener.address().getPort(), binding.terminal_id }) catch |err| break :serving err;
        output.flush() catch |err| break :serving err;
        _ = listener.run(io) catch |err| break :serving err;
        break :serving {};
    };
    try listener.deinit(io);
    return result;
}

fn readCredential(allocator: Allocator, io: Io, path: []const u8) ![64]u8 {
    if (comptime builtin.os.tag != .linux) return error.ProcessPreparationUnavailable;
    try filesystem.validateAbsolute(path);
    const parent_name = std.fs.path.dirname(path) orelse return error.InvalidCredentialFile;
    const leaf = std.fs.path.basename(path);
    if (leaf.len == 0) return error.InvalidCredentialFile;
    var parent = try filesystem.LocalFileSystem.init(allocator, io, parent_name, .{ .max_file_bytes = 65 });
    defer parent.deinit();
    const uid = std.os.linux.geteuid();
    const directory = try metadata.describeFile(io, .{ .handle = parent.root.handle, .flags = .{ .nonblocking = false } });
    if (directory.kind != .directory or directory.uid != uid or directory.mode & 0o077 != 0)
        return error.InvalidCredentialFile;
    const component = std.posix.toPosixPath(leaf) catch return error.InvalidCredentialFile;
    const name = std.mem.sliceTo(&component, 0);
    const probe = metadata.Probe.native;
    const named = (try probe.stat(probe.context, io, parent.root, name)) orelse return error.InvalidCredentialFile;
    if (!privateCredential(named, uid)) return error.InvalidCredentialFile;
    const opener = parent.options.leaf_opener;
    const file = try opener.open(opener.context, io, parent.root, leaf, .read);
    defer file.close(io);
    const before = try metadata.describeFile(io, file);
    if (!privateCredential(before, uid) or !sameCredential(named, before)) return error.InvalidCredentialFile;
    var token: [65]u8 = undefined;
    defer std.crypto.secureZero(u8, &token);
    const count = try file.readPositionalAll(io, &token, 0);
    const after = try metadata.describeFile(io, file);
    const still_named = (try probe.stat(probe.context, io, parent.root, name)) orelse return error.InvalidCredentialFile;
    if (!privateCredential(after, uid) or !sameCredential(before, after) or !sameCredential(still_named, after) or
        count != after.size or (count == 65 and token[64] != '\n') or !seat.policy.validToken(token[0..64]))
        return error.InvalidCredentialFile;
    return token[0..64].*;
}

fn privateCredential(info: metadata.Info, uid: u32) bool {
    return info.kind == .file and info.uid == uid and info.nlink == 1 and info.mode & 0o7177 == 0 and
        info.mode & 0o400 != 0 and (info.size == 64 or info.size == 65);
}

fn sameCredential(before: metadata.Info, after: metadata.Info) bool {
    return std.meta.eql(before.identity, after.identity) and before.mode == after.mode and before.uid == after.uid and
        before.nlink == after.nlink and before.size == after.size and before.mtime_ns == after.mtime_ns and before.ctime_ns == after.ctime_ns;
}

fn monotonic(_: ?*anyopaque, io: Io) u64 {
    return std.math.cast(u64, Io.Clock.awake.now(io).toMilliseconds()) orelse 0;
}

const Grants = struct {
    program: []const u8,
    cwd: []const u8,
    id: terminal.SessionId,

    fn command(context: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
        const self: *const Grants = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        const expected = switch (claim.action) {
            .@"proc:spawn" => self.program,
            .@"fs:read" => self.cwd,
            else => return error.PermissionDenied,
        };
        if (!std.mem.eql(u8, expected, claim.resource)) return error.PermissionDenied;
    }

    fn owner(context: ?*anyopaque, _: Allocator, _: Io, request: pty.creation.Request) terminal.Error!void {
        const self: *const Grants = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (!std.mem.eql(u8, &request.id, &self.id)) return error.PermissionDenied;
    }

    fn birth(_: ?*anyopaque, _: Allocator, io: Io, _: *const std.process.Child) ledger.Error!ledger.Birth {
        var nonce: ledger.Birth = undefined;
        io.randomSecure(&nonce) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.ProcessIdentityUnavailable,
        };
        return nonce;
    }

    fn bridge(_: ?*anyopaque, _: Io, _: terminal.SessionId, _: terminal.Identity) terminal.Error!terminal.Grant {
        // The physical bridge is owner-scoped. Individual network permissions
        // are independently enforced by the registry.
        return .{ .write = @splat(0x53) };
    }
};

const Resources = struct {
    binding: registry.Binding,
    process: ?*pty.launch.Session,
    mux: ?*terminal.multiplexer.Session = null,

    fn release(context: ?*anyopaque, _: Allocator, io: Io, binding: registry.Binding) registry.Error!void {
        const resources: *Resources = @ptrCast(@alignCast(context orelse return error.InvalidTerminalOwner));
        if (!std.meta.eql(resources.binding, binding)) return error.InvalidTerminalOwner;
        return resources.close(io);
    }

    fn close(resources: *Resources, io: Io) registry.Error!void {
        if (resources.mux) |mux| {
            const report = try mux.deinit(io);
            resources.mux = null;
            if (report.cleanup_error) |err| return err;
        }
        if (resources.process) |process| {
            process.deinit(io) catch |err| switch (err) {
                error.ResourceLimit => return error.ResourceLimit,
                else => return error.CleanupFailed,
            };
            resources.process = null;
        }
    }
};
